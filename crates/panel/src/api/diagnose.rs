// v0.4.8: in-memory rule-diagnosis task registry.
//
// A diagnosis run is started by POST /rules/{id}/diagnose. The panel:
//   1. generates a request_id (uuid)
//   2. records the rule_id + the set of node_ids it expects results from
//   3. sends DiagnoseRuleMessage to the rule's inbound group over WS
//   4. waits up to DIAGNOSE_TIMEOUT for results to arrive via POST
//      /api/v1/node/diagnose_result (correlated by request_id + node_id)
//
// Results are collected here as they arrive. The HTTP handler that started a
// run polls the registry and returns once all expected nodes replied or the
// deadline elapses (whichever first).
//
// Everything is in memory: a panel restart loses in-flight runs, which the
// frontend surfaces as "诊断已中断". This is acceptable — diagnosis is an
// on-demand read-only probe, not persistent state.

use relay_shared::protocol::{
    node_supports_directed_diagnose, DiagnoseResult, DiagnoseRuleMessage,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::api::middleware::AuthUser;
use crate::api::node::extract_node_token;
use crate::api::AppState;
use crate::db::repo::ResourceScope;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use relay_shared::protocol::ApiResponse;

/// How long a diagnosis run waits for node results before giving up.
pub const DIAGNOSE_TIMEOUT: Duration = Duration::from_secs(8);

/// Hard cap on concurrently registered diagnosis runs (process-wide).
pub const MAX_ACTIVE_RUNS: usize = 256;
/// Concurrent diagnosis runs one user may hold open.
pub const MAX_RUNS_PER_USER: usize = 2;

/// A node participating in a run, scoped by the device group whose token it
/// authenticates with. node_id alone is NOT an identity: any node holding a
/// group token can claim any node_id string.
pub type NodeKey = (i64, String);

/// One in-flight (or recently-finished) diagnosis run.
#[derive(Debug)]
pub struct DiagnoseRun {
    pub rule_id: i64,
    pub user_id: i64,
    pub started_at: Instant,
    /// (group_id, node_id) → result. A node that was sent the probe but hasn't
    /// replied yet is absent; the caller treats that as "timeout".
    pub results: HashMap<NodeKey, DiagnoseResult>,
    /// The nodes we expect results from, in display order.
    pub expected: Vec<NodeKey>,
    /// Per-node opaque challenge. A recorded result MUST echo the challenge
    /// that was sent to THAT node, so one node cannot forge another node's
    /// result even inside the same group.
    pub challenges: HashMap<NodeKey, String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DiagnoseStartError {
    /// Too many concurrent runs (globally, for this user, or for this rule).
    Busy,
}

/// In-memory registry of active diagnosis runs, keyed by request_id. Runs are
/// removed by the [`RunGuard`] returned from [`DiagnoseRegistry::start`] (also
/// when the HTTP request is cancelled), and expired runs are swept on start.
#[derive(Clone, Default)]
pub struct DiagnoseRegistry {
    inner: Arc<Mutex<HashMap<String, DiagnoseRun>>>,
}

/// Removes its run from the registry when dropped.
pub struct RunGuard {
    registry: DiagnoseRegistry,
    pub request_id: String,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        self.registry.remove(&self.request_id);
    }
}

impl DiagnoseRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, DiagnoseRun>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a new run for `user_id` and return its guard plus the
    /// per-node challenge map (each node's DiagnoseRuleMessage carries its own
    /// challenge). Fails with `Busy` when the global, per-user, or per-rule
    /// concurrency budget is exhausted.
    pub fn start(
        &self,
        rule_id: i64,
        user_id: i64,
        expected: Vec<NodeKey>,
    ) -> Result<(RunGuard, HashMap<NodeKey, String>), DiagnoseStartError> {
        let mut map = self.lock();
        let now = Instant::now();
        map.retain(|_, run| now.duration_since(run.started_at) < DIAGNOSE_TIMEOUT * 2);
        if map.len() >= MAX_ACTIVE_RUNS
            || map.values().filter(|r| r.user_id == user_id).count() >= MAX_RUNS_PER_USER
            || map.values().any(|r| r.rule_id == rule_id)
        {
            return Err(DiagnoseStartError::Busy);
        }
        let request_id = uuid_v4_str();
        let challenges: HashMap<NodeKey, String> = expected
            .iter()
            .map(|key| (key.clone(), uuid_v4_str()))
            .collect();
        map.insert(
            request_id.clone(),
            DiagnoseRun {
                rule_id,
                user_id,
                started_at: now,
                results: HashMap::new(),
                expected,
                challenges: challenges.clone(),
            },
        );
        Ok((
            RunGuard {
                registry: self.clone(),
                request_id,
            },
            challenges,
        ))
    }

    /// Record a result posted by a node authenticated for `group_id`. Returns
    /// false (caller rejects the POST with one uniform error) if the
    /// request_id is unknown/expired, (group_id, node_id) was not sent this
    /// run's probe, the rule_id differs from the run's, or the echoed
    /// challenge is empty / not the one sent to that node.
    ///
    /// Duplicate results for an already-replied node overwrite (last write
    /// wins is fine for a probe).
    pub fn record(&self, group_id: i64, result: DiagnoseResult) -> bool {
        let mut map = self.lock();
        let Some(run) = map.get_mut(&result.request_id) else {
            return false;
        };
        if Instant::now().duration_since(run.started_at) >= DIAGNOSE_TIMEOUT * 2 {
            return false;
        }
        if result.rule_id != run.rule_id {
            return false;
        }
        let key: NodeKey = (group_id, result.node_id.clone());
        if !run.expected.contains(&key) {
            return false;
        }
        match run.challenges.get(&key) {
            Some(challenge) if !result.challenge.is_empty() && *challenge == result.challenge => {}
            _ => return false,
        }
        run.results.insert(key, result);
        true
    }

    /// Prune a run's expected set to ONLY the nodes the probe was actually
    /// delivered to, so a node whose WS dropped between the online check and
    /// `send_node` cannot hold the wait open. Returns the pruned count.
    pub fn retain_expected(
        &self,
        request_id: &str,
        keep: &std::collections::HashSet<NodeKey>,
    ) -> usize {
        let mut map = self.lock();
        let Some(run) = map.get_mut(request_id) else {
            return 0;
        };
        run.expected.retain(|n| keep.contains(n));
        run.expected.len()
    }

    /// Whether all expected nodes have replied.
    pub fn all_received(&self, request_id: &str) -> bool {
        let map = self.lock();
        let Some(run) = map.get(request_id) else {
            return true; // gone → stop waiting
        };
        run.results.len() >= run.expected.len()
    }

    /// Collect the results so far for a run in expected order (does NOT
    /// remove it).
    pub fn snapshot(&self, request_id: &str) -> Option<(i64, Vec<(i64, DiagnoseResult)>)> {
        let map = self.lock();
        let run = map.get(request_id)?;
        Some((
            run.rule_id,
            run.expected
                .iter()
                .filter_map(|key| run.results.get(key).map(|r| (key.0, r.clone())))
                .collect(),
        ))
    }

    /// Remove a finished/abandoned run.
    pub fn remove(&self, request_id: &str) {
        self.lock().remove(request_id);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }
}

fn uuid_v4_str() -> String {
    // uuid crate is already a dependency (used by the node for session ids);
    // use a fresh v4 here. Falls back to a timestamp+random string if the uuid
    // crate isn't available at this call site for any reason.
    uuid::Uuid::new_v4().to_string()
}

// === HTTP handlers ===

/// A single node's diagnosis view, returned to the frontend. Wraps the node's
/// DiagnoseResult with a status the frontend renders directly.
///
/// Serialized with `tag = "status"` (internally tagged) + snake_case, so the
/// frontend sees `{"status":"result", ...result-fields...}` etc. — a flat
/// discriminated object rather than the default externally-tagged form.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NodeDiagnoseStatus {
    /// The node replied with a DiagnoseResult.
    ///
    /// v0.4.15: group_name + public_ip are PANEL-supplied display fields (from
    /// kvs/the group), NOT part of the node's diagnose wire message — the
    /// DiagnoseResult protocol is unchanged. Flattened so the result fields stay
    /// inline on the wire (frontend reads them flat).
    Result {
        group_name: String,
        public_ip: Option<String>,
        #[serde(flatten)]
        result: DiagnoseResult,
    },
    /// Node version < 0.4.14 — has no X-Node-ID, so it can't be targeted by
    /// directed diagnosis even with a healthy socket. Surfaced as
    /// "节点版本过旧，请升级". v0.4.15: carries group_name/public_ip for display.
    Unsupported {
        node_id: String,
        node_version: String,
        group_name: String,
        public_ip: Option<String>,
    },
    /// Node is recent enough but its WS control channel is offline. v0.4.15:
    /// carries group_name/public_ip for display.
    ControlChannelOffline {
        node_id: String,
        group_name: String,
        public_ip: Option<String>,
    },
    /// Probe was sent but no reply within the deadline. v0.4.15: carries
    /// group_name/public_ip for display.
    Timeout {
        node_id: String,
        group_name: String,
        public_ip: Option<String>,
    },
}

#[derive(Debug, serde::Serialize)]
pub struct DiagnoseResponse {
    pub request_id: String,
    pub rule_id: i64,
    /// Display metadata resolved by the panel. The relay-node intentionally
    /// keeps reporting the stable numeric tunnel id on the wire; API clients
    /// use these fields to present the administrator-defined tunnel name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_name: Option<String>,
    pub nodes: Vec<NodeDiagnoseStatus>,
}

/// A node's status row from kvs, parsed for diagnosis scheduling. v0.4.15:
/// carries group_name + public_ip so each NodeDiagnoseStatus can show
/// "分组名 · 公网IP" without exposing the raw node_id as the label.
/// v1.2.0: `pub(crate)` so `api::restart` can reuse the same node enumeration.
/// Restart and diagnose both need "the nodes of this rule's inbound group, with
/// their versions", and duplicating that logic would let the two drift apart on
/// which nodes are considered live.
pub(crate) struct NodeStatusRow {
    pub(crate) node_id: String,
    pub(crate) node_version: Option<String>,
    pub(crate) public_ip: Option<String>,
    pub(crate) group_name: String,
}

/// POST /api/v1/rules/{id}/diagnose — start a diagnosis run for a rule.
///
/// Resolves the groups that participate in the rule's path:
///   - direct: the inbound group only
///   - chain: every hop group (entry → intermediate → exit), so each hop
///     probes its own next target (next hop, or final targets on the last hop)
///
/// Enumerates nodes that reported status, sends a directed DiagnoseRuleMessage
/// over WS, and waits up to DIAGNOSE_TIMEOUT for results (correlated by
/// request_id). Nodes that are too old, offline, or silent are surfaced
/// explicitly so the frontend doesn't confuse "no reply" with "network timeout".
///
/// v0.4.9: diagnosis is TCP-only. A pure-UDP rule is rejected (400) — UDP
/// can't be probed cheaply. A tcp_udp rule probes its TCP listener.
/// v1.2.x: multi-hop chain diagnosis dispatches to every hop group, not only
/// device_group_in — previously the UI only showed entry→next-hop reachability.
pub async fn diagnose_rule(
    user: AuthUser,
    State(state): State<AppState>,
    Path(rule_id): Path<i64>,
) -> Json<ApiResponse<DiagnoseResponse>> {
    // SECURITY (v0.4.9 SSRF boundary; v0.4.10 scoped): the probe targets are
    // read DIRECTLY from the database (the rule's stored targets + the inbound
    // group's connect_host) — the request body carries NO host/port override,
    // so a caller cannot redirect the probe at an arbitrary address. Private-
    // network targets are NOT blocked: RelayPanel legitimately forwards to
    // internal hosts, so a private target is a valid config, not an attack.
    //
    // v0.4.10: this is now usable by regular users, but ONLY for THEIR OWN
    // rules — the resource scope folds `uid = ?` into the rule + group lookups,
    // so a non-admin diagnosing someone else's (or a non-existent) rule_id gets
    // a uniform 404. An admin keeps unscoped access. Do NOT accept caller-
    // supplied probe addresses without a full threat review — the only inputs
    // are a rule_id the caller already owns.
    let scope = user.resource_scope();
    tracing::info!(
        action = "diagnose_rule",
        rule_id = rule_id,
        actor_id = user.user_id,
        actor_admin = user.admin,
        "rule diagnosis requested"
    );

    // 1. Load the rule to find its inbound group.
    let rule = match state.db.find_rule_by_id(rule_id, &scope).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Json(ApiResponse {
                code: 404,
                message: "Rule not found".into(),
                data: None,
            })
        }
        Err(e) => {
            tracing::error!("diagnose_rule {}: find_rule_by_id failed: {}", rule_id, e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
    };

    // A regular user may only diagnose a rule that is live for them: a paused,
    // revoked, expired or over-quota rule must not keep dispatching probes to
    // (and revealing) node infrastructure the user no longer has access to.
    if !user.admin {
        match crate::service::rules::rule_is_live_for_owner(state.db.as_ref(), &rule).await {
            Ok(true) => {}
            Ok(false) => {
                return Json(ApiResponse {
                    code: 403,
                    message: "规则未生效（已暂停、未授权或账户受限），无法诊断".into(),
                    data: None,
                })
            }
            Err(e) => {
                tracing::error!("diagnose_rule {}: eligibility check failed: {}", rule_id, e);
                return Json(ApiResponse {
                    code: 500,
                    message: "database error".into(),
                    data: None,
                });
            }
        }
    }

    // v0.4.9: diagnosis is TCP-only. Reject a pure-UDP rule before doing any
    // work — there's no TCP listener to probe and UDP liveness can't be
    // verified cheaply. (tcp_udp rules are fine: they have a TCP listener.)
    if rule.protocol == "udp" {
        return Json(ApiResponse {
            code: 400,
            message: "UDP 暂不支持诊断".into(),
            data: None,
        });
    }

    // 2. Resolve which device groups participate in this rule's path.
    //    - direct: only the inbound group (device_group_in)
    //    - chain: every hop group in order (entry → mid → exit). Each hop node
    //      probes ITS own next target (next hop connect_host:port, or the final
    //      targets on the last hop), so the UI shows the full multi-hop path.
    let hop_group_ids: Vec<i64> = if rule.tunnel_id.is_some() {
        // A preset tunnel uses one authenticated end-to-end probe from the
        // public entry. Dispatching the rule id to shared intermediate nodes
        // would be wrong: they intentionally have no rule-level public
        // listener to diagnose.
        vec![rule.device_group_in]
    } else if rule.route_mode == "chain" {
        match state.db.list_rule_hops(rule_id).await {
            Ok(hops) if !hops.is_empty() => hops.into_iter().map(|h| h.device_group_id).collect(),
            Ok(_) => {
                // Chain with no hop rows — fall back to inbound group so we
                // still surface something useful rather than an empty diagnose.
                tracing::warn!(
                    "diagnose_rule {}: chain rule has no hops; falling back to device_group_in",
                    rule_id
                );
                vec![rule.device_group_in]
            }
            Err(e) => {
                tracing::error!("diagnose_rule {}: list_rule_hops failed: {}", rule_id, e);
                return Json(ApiResponse {
                    code: 500,
                    message: "database error".into(),
                    data: None,
                });
            }
        }
    } else {
        vec![rule.device_group_in]
    };

    // 3. Enumerate nodes across all hop groups. Every node is identified by
    //    (group_id, node_id): node_id is self-reported, so the same string in
    //    two groups is two different identities.
    //
    // Use ResourceScope::All for group name lookup: a regular user may diagnose
    // a rule on an admin-owned shared group (name is display-only; the rule's
    // owner was already validated above). A hidden group's name and node
    // addresses are not shown to regular users.
    let mut nodes: Vec<(i64, NodeStatusRow)> = Vec::new();
    for gid in &hop_group_ids {
        let (group_name, hidden) = match crate::db::repo::GroupRepository::find_by_id(
            state.db.as_ref(),
            *gid,
            &ResourceScope::All,
        )
        .await
        {
            Ok(Some(g)) => (g.name, g.hidden),
            Ok(None) => (format!("#{gid}"), false),
            Err(e) => {
                tracing::error!("diagnose_rule {}: group find_by_id failed: {}", rule_id, e);
                return Json(ApiResponse {
                    code: 500,
                    message: "database error".into(),
                    data: None,
                });
            }
        };
        let redact = hidden && !user.admin;
        let display_name = if redact {
            "隐藏线路".to_string()
        } else {
            group_name
        };
        let group_nodes = match group_node_statuses(&state, *gid, display_name).await {
            Ok(n) => n,
            Err(e) => {
                tracing::error!(
                    "diagnose_rule {}: group_node_statuses({}) failed: {}",
                    rule_id,
                    gid,
                    e
                );
                return Json(ApiResponse {
                    code: 500,
                    message: "database error".into(),
                    data: None,
                });
            }
        };
        for mut n in group_nodes {
            if redact {
                n.public_ip = None;
            }
            nodes.push((*gid, n));
        }
    }

    // 4. Classify each node. v0.4.14 ordering — VERSION first, THEN WS liveness:
    //    - version < 0.4.14: the node has no X-Node-ID, so it can't be targeted
    //      by directed diagnosis even with a healthy socket → Unsupported
    //      ("please upgrade"), NOT a misleading "control channel offline".
    //    - recent enough but no live WS connection IN ITS OWN GROUP →
    //      ControlChannelOffline.
    //    - recent + online → a dispatch candidate.
    let mut online_by_group: std::collections::HashMap<i64, std::collections::HashSet<String>> =
        std::collections::HashMap::new();
    for gid in &hop_group_ids {
        online_by_group.insert(*gid, state.node_connections.online_node_ids(*gid).await);
    }
    let empty = std::collections::HashSet::new();
    let mut candidates: Vec<NodeKey> = Vec::new();
    let mut unsupported: Vec<NodeDiagnoseStatus> = Vec::new();
    let mut offline: Vec<NodeDiagnoseStatus> = Vec::new();
    for (gid, n) in &nodes {
        let online = online_by_group.get(gid).unwrap_or(&empty);
        tracing::debug!(
            rule_id,
            group_id = gid,
            node_id = %n.node_id,
            raw_node_version = ?n.node_version,
            ws_online = online.contains(&n.node_id),
            "diagnose classification"
        );
        match classify_node(n, online) {
            ClassifyOutcome::Candidate(nid) => {
                let key = (*gid, nid);
                if !candidates.contains(&key) {
                    candidates.push(key);
                }
            }
            ClassifyOutcome::Status(s) => match s {
                NodeDiagnoseStatus::Unsupported { .. } => unsupported.push(s),
                _ => offline.push(s),
            },
        }
    }

    // 5. No dispatch candidate → return IMMEDIATELY (never wait the 8s deadline
    //    when there's no node to hear from).
    if candidates.is_empty() {
        let mut statuses = unsupported;
        statuses.extend(offline);
        tracing::info!(
            "diagnose_rule: actor_id={} actor_admin={} rule_id={} no dispatchable node (immediate)",
            user.user_id,
            user.admin,
            rule_id
        );
        return Json(ApiResponse::success(DiagnoseResponse {
            request_id: String::new(),
            rule_id,
            tunnel_id: rule.tunnel_id,
            tunnel_name: rule.tunnel_name.clone(),
            nodes: statuses,
        }));
    }

    // 6. Register the run + dispatch a DIRECTED probe (own challenge) to each
    //    candidate. The guard removes the run when this handler returns OR is
    //    cancelled because the client disconnected, so abandoned requests
    //    cannot accumulate registry entries.
    let (guard, challenges) = match state
        .diagnose
        .start(rule_id, user.user_id, candidates.clone())
    {
        Ok(v) => v,
        Err(DiagnoseStartError::Busy) => {
            return Json(ApiResponse {
                code: 429,
                message: "诊断进行中，请稍后再试".into(),
                data: None,
            })
        }
    };
    let request_id = guard.request_id.clone();
    let node_by_key: std::collections::HashMap<(i64, &str), &NodeStatusRow> = nodes
        .iter()
        .map(|(gid, n)| ((*gid, n.node_id.as_str()), n))
        .collect();
    let mut expected: Vec<NodeKey> = Vec::new();
    for key in &candidates {
        let row = node_by_key.get(&(key.0, key.1.as_str())).copied();
        let challenge = challenges.get(key).cloned().unwrap_or_default();
        let msg = serde_json::to_string(&DiagnoseRuleMessage::new(
            request_id.clone(),
            rule_id,
            challenge,
        ))
        .expect("diagnose-rule message is serializable");
        if state.node_connections.send_node(key.0, &key.1, &msg).await > 0 {
            expected.push(key.clone());
        } else {
            // Dropped between the online check and the send — treat as offline.
            offline.push(NodeDiagnoseStatus::ControlChannelOffline {
                node_id: key.1.clone(),
                group_name: row.map(|r| r.group_name.clone()).unwrap_or_default(),
                public_ip: row.and_then(|r| r.public_ip.clone()),
            });
        }
    }
    let keep: std::collections::HashSet<NodeKey> = expected.iter().cloned().collect();
    state.diagnose.retain_expected(&request_id, &keep);

    if expected.is_empty() {
        drop(guard);
        let mut statuses = unsupported;
        statuses.extend(offline);
        tracing::info!(
            "diagnose_rule: actor_id={} actor_admin={} rule_id={} all sends failed (immediate offline)",
            user.user_id,
            user.admin,
            rule_id
        );
        return Json(ApiResponse::success(DiagnoseResponse {
            request_id: String::new(),
            rule_id,
            tunnel_id: rule.tunnel_id,
            tunnel_name: rule.tunnel_name.clone(),
            nodes: statuses,
        }));
    }

    // 7. Wait for results up to the deadline, polling the registry.
    let deadline = Instant::now() + DIAGNOSE_TIMEOUT;
    while Instant::now() < deadline {
        if state.diagnose.all_received(&request_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let (_, received) = state
        .diagnose
        .snapshot(&request_id)
        .unwrap_or((rule_id, Vec::new()));
    drop(guard);
    let mut statuses: Vec<NodeDiagnoseStatus> = Vec::new();
    let mut replied: std::collections::HashSet<(i64, String)> = std::collections::HashSet::new();
    for (gid, r) in &received {
        replied.insert((*gid, r.node_id.clone()));
        let row = node_by_key.get(&(*gid, r.node_id.as_str())).copied();
        statuses.push(NodeDiagnoseStatus::Result {
            group_name: row.map(|x| x.group_name.clone()).unwrap_or_default(),
            public_ip: row.and_then(|x| x.public_ip.clone()),
            result: r.clone(),
        });
    }
    for key in &expected {
        if !replied.contains(key) {
            let row = node_by_key.get(&(key.0, key.1.as_str())).copied();
            statuses.push(NodeDiagnoseStatus::Timeout {
                node_id: key.1.clone(),
                group_name: row.map(|x| x.group_name.clone()).unwrap_or_default(),
                public_ip: row.and_then(|x| x.public_ip.clone()),
            });
        }
    }
    statuses.extend(unsupported);
    statuses.extend(offline);

    // v0.4.9 audit log: record who ran a diagnose, on which rule, and how many
    // nodes actually replied. This is an SSRF-adjacent capability (directs
    // outbound probes), so every run is attributed.
    let replied_count = statuses
        .iter()
        .filter(|s| matches!(s, NodeDiagnoseStatus::Result { .. }))
        .count();
    tracing::info!(
        "diagnose_rule: actor_id={} actor_admin={} rule_id={} dispatched={} replied={}",
        user.user_id,
        user.admin,
        rule_id,
        expected.len(),
        replied_count
    );

    Json(ApiResponse::success(DiagnoseResponse {
        request_id,
        rule_id,
        tunnel_id: rule.tunnel_id,
        tunnel_name: rule.tunnel_name,
        nodes: statuses,
    }))
}

/// POST /api/v1/node/diagnose_result — a node reports its probe results back.
/// Authenticated by NODE_TOKEN; the panel verifies the rule belongs to the
/// token's inbound group before recording (defense against a node reporting
/// for a rule it isn't part of).
pub async fn receive_diagnose_result(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DiagnoseResult>,
) -> Json<ApiResponse<()>> {
    let Some(token) = extract_node_token(&headers) else {
        return Json(ApiResponse {
            code: 401,
            message: "Invalid token".into(),
            data: None,
        });
    };
    // Resolve the group this token belongs to.
    let group = match state.db.find_by_token(&token).await {
        Ok(Some(g)) => g,
        Ok(None) => {
            return Json(ApiResponse {
                code: 401,
                message: "Invalid token".into(),
                data: None,
            })
        }
        Err(e) => {
            tracing::error!("diagnose_result: find_by_token failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
    };
    // Authorization is the active run itself: the result must match a run
    // that dispatched THIS rule to THIS (group, node) with THIS challenge.
    // No database lookup happens before that check, and every rejection uses
    // one uniform response, so a node token cannot be used as an oracle for
    // which rule ids exist in other groups.
    if !state.diagnose.record(group.id, req) {
        return Json(ApiResponse {
            code: 409,
            message: "diagnose task unknown, expired, or unexpected node".into(),
            data: None,
        });
    }
    Json(ApiResponse::success(()))
}

/// Parse the kvs node_status rows for one group into structured rows. v0.4.15:
/// `group_name` is passed in by the caller (which has already loaded the group)
/// and attached to each row; `public_ip` is read from the status JSON for
/// display. No extra DB lookup here.
pub(crate) async fn group_node_statuses(
    state: &AppState,
    group_id: i64,
    group_name: String,
) -> Result<Vec<NodeStatusRow>, crate::db::error::DbError> {
    let rows = state.db.scan_prefix("node_status:").await?;
    let prefix = format!("node_status:{}:", group_id);
    let legacy_key = format!("node_status:{}", group_id);
    let mut out: Vec<NodeStatusRow> = Vec::new();
    for (key, value) in &rows {
        // Match either the per-node key (node_status:{gid}:{nid}) or the legacy
        // per-group key (node_status:{gid}). Skip other groups entirely.
        let node_id = if key == &legacy_key {
            // Legacy single-node-per-group row. Use a synthetic id so it doesn't
            // collide with real per-node ids; the frontend shows it once.
            "__legacy__".to_string()
        } else if let Some(rest) = key.strip_prefix(&prefix) {
            rest.to_string()
        } else {
            continue;
        };
        let v: serde_json::Value = match serde_json::from_str(value) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let node_version = v
            .get("node_version")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        // Prefer the JSON node_id field if present (canonical), else the key.
        let nid = v
            .get("node_id")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or(node_id);
        let public_ip = display_public_ip(&v);
        out.push(NodeStatusRow {
            node_id: nid,
            node_version,
            public_ip,
            group_name: group_name.clone(),
        });
    }
    Ok(out)
}

/// The address to show beside a node in diagnose output ("分组名 · 公网IP").
///
/// v0.4.15 read only the legacy `public_ip`. v1.3.16 falls back the same way
/// the node board does (groups.rs) — otherwise the two screens disagree about
/// the same node. `public_ip` is only populated when the node successfully
/// detected an IPv4 egress address; a node whose outbound IPv4 probe is blocked
/// while its reports reach the panel fine left it null, and the diagnose dialog
/// showed "IP 未上报" for a node the board was displaying an address for.
///
/// `report_ip` is the last resort deliberately: it is the panel's OWN view of
/// where the node's reports arrived from, so it exists for any node that is
/// reporting at all — but it is the proxy-observed address, not the node's
/// self-detected one, hence lowest priority.
fn display_public_ip(v: &serde_json::Value) -> Option<String> {
    ["public_ip", "public_ipv4", "public_ipv6", "report_ip"]
        .into_iter()
        .find_map(|key| {
            v.get(key)
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
        })
}

/// v0.4.15: pure classification decision for one node, extracted so the four
/// scenarios (recent+online, old version, recent+WS-down, multi-node) can be
/// unit-tested WITHOUT AppState/HTTP. Version-first: <0.4.14 → Unsupported
/// ("please upgrade"); recent but no live WS → ControlChannelOffline; recent +
/// online → Candidate (dispatchable).
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // test helper; Status holds NodeDiagnoseStatus
enum ClassifyOutcome {
    Candidate(String),
    Status(NodeDiagnoseStatus),
}

fn classify_node(n: &NodeStatusRow, online: &std::collections::HashSet<String>) -> ClassifyOutcome {
    let nid = n.node_id.clone();
    if !node_supports_directed_diagnose(n.node_version.as_deref()) {
        return ClassifyOutcome::Status(NodeDiagnoseStatus::Unsupported {
            node_id: nid,
            node_version: n.node_version.clone().unwrap_or_default(),
            group_name: n.group_name.clone(),
            public_ip: n.public_ip.clone(),
        });
    }
    if !online.contains(&nid) {
        return ClassifyOutcome::Status(NodeDiagnoseStatus::ControlChannelOffline {
            node_id: nid,
            group_name: n.group_name.clone(),
            public_ip: n.public_ip.clone(),
        });
    }
    ClassifyOutcome::Candidate(nid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_shared::protocol::{DiagnoseResult, TargetProbeOutcome};

    fn mk_result(req: &str, nid: &str) -> DiagnoseResult {
        DiagnoseResult {
            msg_type: "diagnose_result".into(),
            request_id: req.into(),
            rule_id: 1,
            node_id: nid.into(),
            // Default empty challenge; tests that exercise the challenge check
            // override this with `with_challenge`.
            challenge: String::new(),
            listener_running: true,
            listen_port: 10000,
            protocol: "tcp".into(),
            transport: "raw".into(),
            results: vec![],
        }
    }

    /// Stamp a result with the run's challenge so it passes the record() check.
    fn with_challenge(mut r: DiagnoseResult, challenge: &str) -> DiagnoseResult {
        r.challenge = challenge.into();
        r
    }

    /// v1.3.16: the diagnose label must resolve an address whenever the node
    /// board can, or the two screens contradict each other for the same node.
    /// The real-world case that motivated this is the last one: a node whose
    /// outbound IPv4 detection is blocked reports no public_ip/public_ipv4 at
    /// all, and used to render as "IP 未上报".
    #[test]
    fn display_public_ip_falls_back_through_every_address_field() {
        let ip = |json: serde_json::Value| display_public_ip(&json);

        assert_eq!(
            ip(serde_json::json!({"public_ip": "1.2.3.4", "report_ip": "5.6.7.8"})),
            Some("1.2.3.4".into()),
            "legacy public_ip wins when present"
        );
        assert_eq!(
            ip(serde_json::json!({"public_ipv4": "1.2.3.4", "report_ip": "5.6.7.8"})),
            Some("1.2.3.4".into()),
            "self-detected v4 outranks the panel-observed report_ip"
        );
        assert_eq!(
            ip(serde_json::json!({"public_ipv6": "2402::1", "report_ip": "5.6.7.8"})),
            Some("2402::1".into()),
            "a v6-only node shows its v6 address"
        );
        assert_eq!(
            ip(
                serde_json::json!({"public_ip": null, "public_ipv4": null, "report_ip": "203.0.113.93"})
            ),
            Some("203.0.113.93".into()),
            "blocked IPv4 detection still yields the panel-observed address"
        );
        assert_eq!(
            ip(serde_json::json!({"public_ip": "", "report_ip": "5.6.7.8"})),
            Some("5.6.7.8".into()),
            "an empty string is not an address"
        );
        assert_eq!(ip(serde_json::json!({"cpu": 1})), None, "nothing to show");
    }

    fn key(gid: i64, nid: &str) -> NodeKey {
        (gid, nid.to_string())
    }

    #[test]
    fn record_accepts_expected_rejects_unknown_node() {
        let reg = DiagnoseRegistry::new();
        let (guard, ch) = reg.start(1, 7, vec![key(10, "n1"), key(10, "n2")]).unwrap();
        let rid = guard.request_id.clone();
        assert!(reg.record(
            10,
            with_challenge(mk_result(&rid, "n1"), &ch[&key(10, "n1")])
        ));
        assert!(reg.record(
            10,
            with_challenge(mk_result(&rid, "n2"), &ch[&key(10, "n2")])
        ));
        assert!(reg.all_received(&rid), "both expected nodes replied");
        assert!(
            !reg.record(
                10,
                with_challenge(mk_result(&rid, "evil"), &ch[&key(10, "n1")])
            ),
            "result from a node not in the expected set must be rejected"
        );
    }

    /// node_id is self-reported: the same id in another group (another token)
    /// is a different identity and cannot answer for the real node.
    #[test]
    fn record_rejects_same_node_id_from_another_group() {
        let reg = DiagnoseRegistry::new();
        let (guard, ch) = reg.start(1, 7, vec![key(10, "n1")]).unwrap();
        let rid = guard.request_id.clone();
        let forged = with_challenge(mk_result(&rid, "n1"), &ch[&key(10, "n1")]);
        assert!(!reg.record(11, forged.clone()), "wrong group token");
        assert!(reg.record(10, forged));
    }

    /// Each node gets its own challenge, so a node in the same group cannot
    /// replay its challenge to forge a sibling's result.
    #[test]
    fn challenge_is_per_node() {
        let reg = DiagnoseRegistry::new();
        let (guard, ch) = reg.start(1, 7, vec![key(10, "n1"), key(10, "n2")]).unwrap();
        let rid = guard.request_id.clone();
        assert_ne!(ch[&key(10, "n1")], ch[&key(10, "n2")]);
        assert!(!reg.record(
            10,
            with_challenge(mk_result(&rid, "n2"), &ch[&key(10, "n1")])
        ));
    }

    #[test]
    fn record_rejects_mismatched_rule_id() {
        let reg = DiagnoseRegistry::new();
        let (guard, ch) = reg.start(1, 7, vec![key(10, "n1")]).unwrap();
        let mut r = with_challenge(mk_result(&guard.request_id, "n1"), &ch[&key(10, "n1")]);
        r.rule_id = 2;
        assert!(!reg.record(10, r));
    }

    /// v0.4.14 disconnect-race: a node that was online at the check but whose
    /// send failed is pruned from the expected set.
    #[test]
    fn retain_expected_prunes_unreached_nodes() {
        let reg = DiagnoseRegistry::new();
        let (guard, ch) = reg
            .start(1, 7, vec![key(10, "n1"), key(10, "n2"), key(10, "n3")])
            .unwrap();
        let rid = guard.request_id.clone();
        let keep: std::collections::HashSet<NodeKey> =
            [key(10, "n1"), key(10, "n2")].into_iter().collect();
        assert_eq!(
            reg.retain_expected(&rid, &keep),
            2,
            "n3 pruned from expected"
        );
        reg.record(
            10,
            with_challenge(mk_result(&rid, "n1"), &ch[&key(10, "n1")]),
        );
        reg.record(
            10,
            with_challenge(mk_result(&rid, "n2"), &ch[&key(10, "n2")]),
        );
        assert!(reg.all_received(&rid));
    }

    #[test]
    fn record_rejects_unknown_request_id() {
        let reg = DiagnoseRegistry::new();
        assert!(!reg.record(10, mk_result("does-not-exist", "n1")));
    }

    #[test]
    fn record_rejects_empty_or_mismatched_challenge() {
        let reg = DiagnoseRegistry::new();
        let (guard, ch) = reg.start(1, 7, vec![key(10, "n1")]).unwrap();
        let rid = guard.request_id.clone();
        assert!(
            !reg.record(10, mk_result(&rid, "n1")),
            "empty challenge must be rejected"
        );
        assert!(
            !reg.record(10, with_challenge(mk_result(&rid, "n1"), "wrong")),
            "mismatched challenge must be rejected"
        );
        assert!(reg.record(
            10,
            with_challenge(mk_result(&rid, "n1"), &ch[&key(10, "n1")])
        ));
    }

    #[test]
    fn snapshot_preserves_expected_order_and_skips_missing() {
        let reg = DiagnoseRegistry::new();
        let (guard, ch) = reg
            .start(1, 7, vec![key(10, "n1"), key(10, "n2"), key(10, "n3")])
            .unwrap();
        let rid = guard.request_id.clone();
        reg.record(
            10,
            with_challenge(mk_result(&rid, "n2"), &ch[&key(10, "n2")]),
        );
        let (rule_id, got) = reg.snapshot(&rid).unwrap();
        assert_eq!(rule_id, 1);
        assert_eq!(got.len(), 1, "only n2 has replied");
        assert_eq!(got[0].1.node_id, "n2");
    }

    /// Dropping the guard (handler finished or HTTP request cancelled)
    /// removes the run; per-rule and per-user concurrency are bounded.
    #[test]
    fn guard_cleans_up_and_concurrency_is_bounded() {
        let reg = DiagnoseRegistry::new();
        let (g1, _) = reg.start(1, 7, vec![key(10, "n1")]).unwrap();
        assert_eq!(
            reg.start(1, 8, vec![key(10, "n1")]).err(),
            Some(DiagnoseStartError::Busy),
            "one run per rule"
        );
        let (g2, _) = reg.start(2, 7, vec![key(10, "n1")]).unwrap();
        assert_eq!(
            reg.start(3, 7, vec![key(10, "n1")]).err(),
            Some(DiagnoseStartError::Busy),
            "per-user cap"
        );
        assert_eq!(reg.len(), 2);
        drop(g1);
        drop(g2);
        assert_eq!(reg.len(), 0);
        for rule in 0..MAX_ACTIVE_RUNS as i64 {
            std::mem::forget(reg.start(100 + rule, 1000 + rule, vec![]).unwrap());
        }
        assert_eq!(
            reg.start(9, 9, vec![]).err(),
            Some(DiagnoseStartError::Busy),
            "global cap"
        );
    }

    #[tokio::test]
    async fn snapshot_missing_outcome_keeps_enum_honest() {
        // Sanity: a result with no targets serializes cleanly (no outcome blob
        // leaks). v0.4.9 dropped RouteOnly; this just keeps the enum honest.
        let r = mk_result("r", "n");
        assert!(r.results.is_empty());
        let _ = TargetProbeOutcome::Timeout; // variant exists
    }

    /// v0.4.15: every NodeDiagnoseStatus variant carries group_name + public_ip
    /// (panel-supplied display fields) on the wire, so the frontend can always
    /// render "分组名 · 公网IP" — node_id is NEVER the visible label.
    #[test]
    fn all_variants_carry_group_name_and_public_ip() {
        // Result variant (result fields stay flattened; group_name/public_ip inline).
        let res = NodeDiagnoseStatus::Result {
            group_name: "g1".into(),
            public_ip: Some("1.2.3.4".into()),
            result: mk_result("r", "n"),
        };
        let j = serde_json::to_string(&res).unwrap();
        assert!(j.contains("\"status\":\"result\""), "{j}");
        assert!(
            j.contains("\"group_name\":\"g1\""),
            "group_name missing: {j}"
        );
        assert!(
            j.contains("\"public_ip\":\"1.2.3.4\""),
            "public_ip missing: {j}"
        );
        // Result's own fields must still be present (flatten intact).
        assert!(
            j.contains("\"node_id\":\"n\""),
            "flattened result field lost: {j}"
        );

        let cases = [
            (
                NodeDiagnoseStatus::Unsupported {
                    node_id: "n".into(),
                    node_version: "0.4.13".into(),
                    group_name: "g1".into(),
                    public_ip: Some("1.2.3.4".into()),
                },
                "unsupported",
            ),
            (
                NodeDiagnoseStatus::ControlChannelOffline {
                    node_id: "n".into(),
                    group_name: "g1".into(),
                    public_ip: None,
                },
                "control_channel_offline",
            ),
            (
                NodeDiagnoseStatus::Timeout {
                    node_id: "n".into(),
                    group_name: "g1".into(),
                    public_ip: Some("9.9.9.9".into()),
                },
                "timeout",
            ),
        ];
        for (s, tag) in &cases {
            let j = serde_json::to_string(s).unwrap();
            assert!(j.contains(&format!("\"status\":\"{tag}\"")), "{tag}: {j}");
            assert!(j.contains("\"group_name\":\"g1\""), "{tag} group_name: {j}");
            // node_id stays present on the wire (for the tooltip), just not as
            // the visible label — that's a frontend concern.
            assert!(j.contains("\"node_id\":\"n\""), "{tag} node_id: {j}");
        }
        // public_ip serializes as null when None (control_channel_offline above).
        let off = serde_json::to_string(&cases[1].0).unwrap();
        assert!(
            off.contains("\"public_ip\":null"),
            "None public_ip must be explicit null, not omitted: {off}"
        );
    }

    /// v0.4.15: the four classification scenarios via the pure classify_node.
    fn row(node_id: &str, ver: Option<&str>, ip: Option<&str>) -> NodeStatusRow {
        NodeStatusRow {
            node_id: node_id.into(),
            node_version: ver.map(String::from),
            public_ip: ip.map(String::from),
            group_name: "g1".into(),
        }
    }

    /// Scenario 1: v0.4.14+ and WS online → Candidate (dispatchable).
    #[test]
    fn classify_recent_online_is_candidate() {
        let online: std::collections::HashSet<String> = ["n1".into()].into_iter().collect();
        assert!(matches!(
            classify_node(&row("n1", Some("0.4.14"), Some("1.1.1.1")), &online),
            ClassifyOutcome::Candidate(n) if n == "n1"
        ));
    }

    /// Scenario 2: old version (<0.4.14) → Unsupported, even if WS is online.
    #[test]
    fn classify_old_version_is_unsupported() {
        let online: std::collections::HashSet<String> = ["n2".into()].into_iter().collect();
        match classify_node(&row("n2", Some("0.4.13"), Some("2.2.2.2")), &online) {
            ClassifyOutcome::Status(NodeDiagnoseStatus::Unsupported { node_version, .. }) => {
                assert_eq!(node_version, "0.4.13")
            }
            other => panic!("expected Unsupported for 0.4.13, got {other:?}"),
        }
    }

    /// Scenario 3: recent version but WS offline → ControlChannelOffline.
    #[test]
    fn classify_recent_ws_offline() {
        let online: std::collections::HashSet<String> = [].into_iter().collect();
        match classify_node(&row("n3", Some("0.4.14"), Some("3.3.3.3")), &online) {
            ClassifyOutcome::Status(NodeDiagnoseStatus::ControlChannelOffline { .. }) => {}
            other => panic!("expected ControlChannelOffline, got {other:?}"),
        }
    }

    /// Scenario 4: same group, multiple nodes classified independently.
    #[test]
    fn classify_multi_node_group() {
        let online: std::collections::HashSet<String> = ["a".into()].into_iter().collect(); // only node 'a' is online
        let nodes = vec![
            row("a", Some("0.4.14"), Some("1.1.1.1")), // online → candidate
            row("b", Some("0.4.13"), None),            // old → unsupported
            row("c", Some("0.4.14"), Some("3.3.3.3")), // recent but offline
        ];
        let mut candidates = 0;
        let mut unsupported = 0;
        let mut offline = 0;
        for n in &nodes {
            match classify_node(n, &online) {
                ClassifyOutcome::Candidate(_) => candidates += 1,
                ClassifyOutcome::Status(NodeDiagnoseStatus::Unsupported { .. }) => unsupported += 1,
                ClassifyOutcome::Status(NodeDiagnoseStatus::ControlChannelOffline { .. }) => {
                    offline += 1
                }
                _ => {}
            }
        }
        assert_eq!(candidates, 1, "node a is the only candidate");
        assert_eq!(unsupported, 1, "node b is old");
        assert_eq!(offline, 1, "node c is WS-offline");
    }

    /// v0.4.15 #1: group_name is filled on every status (for the "分组名·公网IP"
    /// label). A regular user binding an admin-shared group must see the real
    /// group name, not #group_id.
    #[test]
    fn classify_carries_group_name_and_ip() {
        let online: std::collections::HashSet<String> = [].into_iter().collect();
        match classify_node(&row("n4", Some("0.4.14"), Some("9.9.9.9")), &online) {
            ClassifyOutcome::Status(NodeDiagnoseStatus::ControlChannelOffline {
                group_name,
                public_ip,
                ..
            }) => {
                assert_eq!(group_name, "g1");
                assert_eq!(public_ip.as_deref(), Some("9.9.9.9"));
            }
            other => panic!("got {other:?}"),
        }
    }
}
