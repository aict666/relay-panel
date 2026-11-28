use super::{tunnel_advisory_lock_key, PgRepository};
use crate::db::error::DbError;
use crate::db::repo::*;
use async_trait::async_trait;
use relay_shared::models::{ForwardRule, ForwardRuleTarget};

// ── RuleRepository ──

#[async_trait]
impl RuleRepository for PgRepository {
    async fn list_rules(&self, scope: &ResourceScope) -> Result<Vec<ForwardRule>, DbError> {
        let mut rules: Vec<ForwardRule> = match scope.owner_id() {
            None => sqlx::query_as("SELECT * FROM forward_rules ORDER BY id"),
            Some(uid) => {
                sqlx::query_as("SELECT * FROM forward_rules WHERE uid = $1 ORDER BY id").bind(uid)
            }
        }
        .fetch_all(&self.pool)
        .await?;
        let tunnel_ids: std::collections::HashSet<i64> =
            rules.iter().filter_map(|rule| rule.tunnel_id).collect();
        let mut tunnel_cache = std::collections::HashMap::with_capacity(tunnel_ids.len());
        for tunnel_id in tunnel_ids {
            if let Some(tunnel) = self.find_tunnel_by_id(tunnel_id).await? {
                tunnel_cache.insert(tunnel_id, tunnel);
            }
        }
        for rule in &mut rules {
            rule.targets = self.list_rule_targets(rule.id, scope).await?;
            rule.hops = self.list_rule_hops_enriched(rule.id).await?;
            if let Some(tunnel_id) = rule.tunnel_id {
                if let Some(tunnel) = tunnel_cache.get(&tunnel_id) {
                    rule.tunnel_name = Some(tunnel.name.clone());
                    rule.tunnel_enabled = Some(tunnel.enabled);
                    rule.tunnel_shared = Some(tunnel.shared);
                    rule.tunnel_hops = tunnel
                        .hops
                        .iter()
                        .cloned()
                        .map(|mut hop| {
                            hop.connect_host = None;
                            hop
                        })
                        .collect();
                }
            }
        }
        Ok(rules)
    }

    async fn find_rule_by_id(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<ForwardRule>, DbError> {
        let mut rule: Option<ForwardRule> = match scope.owner_id() {
            None => sqlx::query_as("SELECT * FROM forward_rules WHERE id = $1").bind(rule_id),
            Some(uid) => sqlx::query_as("SELECT * FROM forward_rules WHERE id = $1 AND uid = $2")
                .bind(rule_id)
                .bind(uid),
        }
        .fetch_optional(&self.pool)
        .await?;
        if let Some(r) = &mut rule {
            r.targets = self.list_rule_targets(r.id, scope).await?;
            r.hops = self.list_rule_hops_enriched(r.id).await?;
            if let Some(tunnel_id) = r.tunnel_id {
                if let Some(tunnel) = self.find_tunnel_by_id(tunnel_id).await? {
                    r.tunnel_name = Some(tunnel.name);
                    r.tunnel_enabled = Some(tunnel.enabled);
                    r.tunnel_shared = Some(tunnel.shared);
                    r.tunnel_hops = tunnel
                        .hops
                        .into_iter()
                        .map(|mut hop| {
                            hop.connect_host = None;
                            hop
                        })
                        .collect();
                }
            }
        }
        Ok(rule)
    }

    async fn list_rule_targets(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
    ) -> Result<Vec<relay_shared::models::ForwardRuleTarget>, DbError> {
        let targets = match scope.owner_id() {
            None => sqlx::query_as(
                "SELECT * FROM forward_rule_targets WHERE rule_id = $1 ORDER BY position, id",
            )
            .bind(rule_id),
            Some(uid) => sqlx::query_as(
                "SELECT * FROM forward_rule_targets WHERE rule_id = $1 AND EXISTS \
                 (SELECT 1 FROM forward_rules WHERE id = forward_rule_targets.rule_id AND uid = $2) \
                 ORDER BY position, id",
            )
            .bind(rule_id)
            .bind(uid),
        }
        .fetch_all(&self.pool)
        .await?;
        Ok(targets)
    }

    async fn list_enabled_rule_targets(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
    ) -> Result<Vec<relay_shared::models::ForwardRuleTarget>, DbError> {
        let targets = match scope.owner_id() {
            None => sqlx::query_as(
                "SELECT * FROM forward_rule_targets WHERE rule_id = $1 AND enabled = TRUE ORDER BY position, id",
            )
            .bind(rule_id),
            Some(uid) => sqlx::query_as(
                "SELECT * FROM forward_rule_targets WHERE rule_id = $1 AND enabled = TRUE AND EXISTS \
                 (SELECT 1 FROM forward_rules WHERE id = forward_rule_targets.rule_id AND uid = $2) \
                 ORDER BY position, id",
            )
            .bind(rule_id)
            .bind(uid),
        }
        .fetch_all(&self.pool)
        .await?;
        Ok(targets)
    }

    async fn replace_rule_targets(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        targets: &[relay_shared::protocol::RuleTargetRequest],
    ) -> Result<(), DbError> {
        // Scope guard: under Owner scope, no-op unless the rule is owned by uid.
        if let Some(uid) = scope.owner_id() {
            let owned: Option<(i32,)> =
                sqlx::query_as("SELECT 1 FROM forward_rules WHERE id = $1 AND uid = $2")
                    .bind(rule_id)
                    .bind(uid)
                    .fetch_optional(&self.pool)
                    .await?;
            if owned.is_none() {
                return Ok(());
            }
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM forward_rule_targets WHERE rule_id = $1")
            .bind(rule_id)
            .execute(&mut *tx)
            .await?;
        for (idx, target) in targets.iter().enumerate() {
            sqlx::query(
                "INSERT INTO forward_rule_targets (rule_id, host, port, position, enabled, weight) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(rule_id)
            .bind(target.host.trim())
            .bind(target.port as i32)
            .bind(idx as i32 + 1)
            .bind(target.enabled)
            .bind(target.weight.clamp(1, 100) as i32)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn set_rule_load_balance_strategy(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        strategy: &str,
    ) -> Result<u64, DbError> {
        let result = match scope.owner_id() {
            None => {
                sqlx::query("UPDATE forward_rules SET load_balance_strategy = $1 WHERE id = $2")
                    .bind(strategy)
                    .bind(rule_id)
            }
            Some(uid) => sqlx::query(
                "UPDATE forward_rules SET load_balance_strategy = $1 WHERE id = $2 AND uid = $3",
            )
            .bind(strategy)
            .bind(rule_id)
            .bind(uid),
        }
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    async fn set_rule_rate_limits(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        upload_limit_mbps: i32,
        download_limit_mbps: i32,
    ) -> Result<u64, DbError> {
        let result = match scope.owner_id() {
            None => sqlx::query(
                "UPDATE forward_rules SET upload_limit_mbps = $1, download_limit_mbps = $2 WHERE id = $3",
            )
            .bind(upload_limit_mbps)
            .bind(download_limit_mbps)
            .bind(rule_id),
            Some(uid) => sqlx::query(
                "UPDATE forward_rules SET upload_limit_mbps = $1, download_limit_mbps = $2 \
                 WHERE id = $3 AND uid = $4",
            )
            .bind(upload_limit_mbps)
            .bind(download_limit_mbps)
            .bind(rule_id)
            .bind(uid),
        }
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    async fn set_rule_connection_controls(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        max_connections: i32,
        auto_restart_minutes: i32,
    ) -> Result<u64, DbError> {
        let result = match scope.owner_id() {
            None => sqlx::query(
                "UPDATE forward_rules SET max_connections = $1, auto_restart_minutes = $2 WHERE id = $3",
            )
            .bind(max_connections)
            .bind(auto_restart_minutes)
            .bind(rule_id),
            Some(uid) => sqlx::query(
                "UPDATE forward_rules SET max_connections = $1, auto_restart_minutes = $2 \
                 WHERE id = $3 AND uid = $4",
            )
            .bind(max_connections)
            .bind(auto_restart_minutes)
            .bind(rule_id)
            .bind(uid),
        }
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    async fn list_auto_restart_rules(&self) -> Result<Vec<(i64, i64, i32)>, DbError> {
        // `paused = FALSE` — PG stores paused as a real BOOLEAN, unlike SQLite's
        // INTEGER 0/1. See the exclusion rationale in the SQLite implementation.
        Ok(sqlx::query_as(
            "SELECT id, device_group_in, auto_restart_minutes FROM forward_rules \
             WHERE auto_restart_minutes > 0 AND paused = FALSE",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    async fn set_rule_tunnel_profile(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        profile_id: Option<i64>,
    ) -> Result<u64, DbError> {
        let result = match scope.owner_id() {
            None => sqlx::query("UPDATE forward_rules SET tunnel_profile_id = $1 WHERE id = $2")
                .bind(profile_id)
                .bind(rule_id),
            Some(uid) => sqlx::query(
                "UPDATE forward_rules SET tunnel_profile_id = $1 WHERE id = $2 AND uid = $3",
            )
            .bind(profile_id)
            .bind(rule_id)
            .bind(uid),
        }
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    async fn list_group_port_protocols(
        &self,
        device_group_in: i64,
    ) -> Result<Vec<(i32, String)>, DbError> {
        let mut rows: Vec<(i32, String)> = sqlx::query_as(
            "SELECT listen_port, protocol FROM forward_rules WHERE device_group_in = $1",
        )
        .bind(device_group_in)
        .fetch_all(&self.pool)
        .await?;
        let hop_rows: Vec<(i32, String)> = sqlx::query_as(
            "SELECT h.listen_port, fr.protocol \
             FROM forward_rule_hops h \
             JOIN forward_rules fr ON fr.id = h.rule_id \
             WHERE h.device_group_id = $1",
        )
        .bind(device_group_in)
        .fetch_all(&self.pool)
        .await?;
        rows.extend(hop_rows);
        let tunnel_rows: Vec<(i32, String)> = sqlx::query_as(
            "SELECT tunnel_port, 'tcp' FROM forward_rule_hops \
             WHERE device_group_id = $1 AND tunnel_port IS NOT NULL",
        )
        .bind(device_group_in)
        .fetch_all(&self.pool)
        .await?;
        rows.extend(tunnel_rows);
        let preset_tunnel_rows: Vec<(i32, String)> = sqlx::query_as(
            "SELECT listen_port, 'tcp' FROM tunnel_hops \
             WHERE device_group_id = $1 AND listen_port IS NOT NULL",
        )
        .bind(device_group_in)
        .fetch_all(&self.pool)
        .await?;
        rows.extend(preset_tunnel_rows);
        let transition_rows: Vec<(i32, String)> = sqlx::query_as(
            "SELECT listen_port,protocol FROM forward_rule_route_transitions \
             WHERE device_group_id=$1 AND expires_at>=EXTRACT(EPOCH FROM now())::BIGINT",
        )
        .bind(device_group_in)
        .fetch_all(&self.pool)
        .await?;
        rows.extend(transition_rows);
        Ok(rows)
    }

    async fn group_port_range(&self, group_id: i64) -> Result<Option<String>, DbError> {
        // port_range is TEXT NOT NULL, so the Option here reflects row existence
        // (missing group -> None), not a null column.
        let range: Option<String> =
            sqlx::query_scalar("SELECT port_range FROM device_groups WHERE id = $1")
                .bind(group_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(range)
    }

    async fn count_by_uid(&self, uid: i64) -> Result<i64, DbError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM forward_rules WHERE uid = $1")
            .bind(uid)
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    async fn max_rules_for_uid(&self, uid: i64) -> Result<i32, DbError> {
        let max_rules: i32 =
            sqlx::query_scalar("SELECT COALESCE(max_rules, 0) FROM users WHERE id = $1")
                .bind(uid)
                .fetch_one(&self.pool)
                .await?;
        Ok(max_rules)
    }

    async fn insert_quota_guarded(
        &self,
        name: &str,
        uid: i64,
        listen_port: i32,
        protocol: &str,
        public_transport: &str,
        node_transport: &str,
        route_mode: &str,
        entry_transport: &str,
        ws_path: Option<&str>,
        device_group_in: i64,
        device_group_out: Option<i64>,
        forward_mode: &str,
        target_addr: &str,
        target_port: i32,
    ) -> Result<u64, DbError> {
        // v0.4.4: serialize concurrent inserts for the SAME user with a row lock.
        // PostgreSQL's MVCC means two concurrent transactions can both read the
        // same COUNT(*) and both pass the quota check, overshooting max_rules.
        // SQLite avoids this via single-writer serialization; PG needs an
        // explicit lock. We take `SELECT ... FOR UPDATE` on the user row inside a
        // transaction, so a second creator for the same uid blocks until the
        // first commits and then re-evaluates the (now-updated) count.
        //
        // v0.4.11 PR4: ALSO serialize concurrent inserts for the SAME inbound
        // group with a per-group advisory xact lock, so the port-conflict
        // pre-check below is race-safe (two users sharing one group can't both
        // pass the check for the same port). Lock order is ALWAYS advisory(group)
        // then row(user) across every caller, so no deadlock cycle can form.
        //
        // The INSERT keeps its own WHERE guard as the authoritative quota check
        // and the partial unique indexes are the authoritative port backstop;
        // the locks only make the reads stable for the duration.
        let needs_tcp = matches!(protocol, "tcp" | "tcp_udp");
        let needs_udp = matches!(protocol, "udp" | "tcp_udp");

        let mut tx = self.pool.begin().await?;

        // Per-group advisory lock (released automatically at tx end).
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(device_group_in)
            .execute(&mut *tx)
            .await?;

        // Lock the user row. If the user doesn't exist, there's nothing to lock
        // and the INSERT's FK on uid would fail anyway — let it surface naturally.
        sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await?;

        // Port-conflict pre-check: same inbound group + same port + an
        // overlapping socket type. A pure-TCP and a pure-UDP rule do NOT conflict.
        let conflict: Result<Option<(i32,)>, sqlx::Error> = sqlx::query_as(
            "SELECT 1 WHERE EXISTS(SELECT 1 FROM forward_rules \
               WHERE device_group_in=$1 AND listen_port=$2 \
                 AND (($3 AND protocol IN ('tcp','tcp_udp')) \
                   OR ($4 AND protocol IN ('udp','tcp_udp')))) \
             OR EXISTS(SELECT 1 FROM forward_rule_route_transitions \
               WHERE device_group_id=$1 AND listen_port=$2 \
                 AND expires_at>=EXTRACT(EPOCH FROM now())::BIGINT \
                 AND (($3 AND protocol IN ('tcp','tcp_udp')) \
                   OR ($4 AND protocol IN ('udp','tcp_udp')))) LIMIT 1",
        )
        .bind(device_group_in)
        .bind(listen_port)
        .bind(needs_tcp)
        .bind(needs_udp)
        .fetch_optional(&mut *tx)
        .await;
        match conflict {
            Ok(Some(_)) => {
                let _ = tx.rollback().await;
                return Err(DbError::PortConflict);
            }
            Ok(None) => {}
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e.into());
            }
        }

        // 14 row-value binds ($1..$14) + 3 uid binds for the WHERE subqueries
        // ($15..$17). Same atomic quota-guarded INSERT shape as SQLite.
        let result = sqlx::query(
            "INSERT INTO forward_rules \
               (name, uid, listen_port, protocol, public_transport, node_transport, \
                route_mode, entry_transport, ws_path, \
                device_group_in, device_group_out, forward_mode, target_addr, target_port) \
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14 \
             WHERE (SELECT max_rules FROM users WHERE id = $15) = 0 \
                OR (SELECT COUNT(*) FROM forward_rules WHERE uid = $16) \
                   < (SELECT max_rules FROM users WHERE id = $17)",
        )
        .bind(name)
        .bind(uid)
        .bind(listen_port)
        .bind(protocol)
        .bind(public_transport)
        .bind(node_transport)
        .bind(route_mode)
        .bind(entry_transport)
        .bind(ws_path)
        .bind(device_group_in)
        .bind(device_group_out)
        .bind(forward_mode)
        .bind(target_addr)
        .bind(target_port)
        .bind(uid)
        .bind(uid)
        .bind(uid)
        .execute(&mut *tx)
        .await;

        match result {
            Ok(r) => {
                tx.commit().await?;
                Ok(r.rows_affected())
            }
            Err(e) => {
                // Roll back so the user-row lock is released; map the error
                // (e.g. UNIQUE on listen_port) the same way as elsewhere.
                let _ = tx.rollback().await;
                Err(e.into())
            }
        }
    }

    async fn create_rule_full_with_tunnel(
        &self,
        name: &str,
        uid: i64,
        listen_port: i32,
        protocol: &str,
        public_transport: &str,
        node_transport: &str,
        route_mode: &str,
        entry_transport: &str,
        ws_path: Option<&str>,
        device_group_in: i64,
        device_group_out: Option<i64>,
        forward_mode: &str,
        target_addr: &str,
        target_port: i32,
        targets: &[relay_shared::protocol::RuleTargetRequest],
        hops: &[(i64, i32)],
        load_balance_strategy: &str,
        upload_limit_mbps: i32,
        download_limit_mbps: i32,
        tunnel_profile_id: Option<i64>,
        tunnel_id: Option<i64>,
        max_connections: i32,
        auto_restart_minutes: i32,
    ) -> Result<Option<i64>, DbError> {
        // v1.2: atomic create. Same advisory-xact-lock + user-row FOR UPDATE +
        // conflict pre-check + quota-guarded INSERT shape as
        // insert_quota_guarded, but the INSERT is a RETURNING-id, followed by
        // the targets / LB / rate-limit / tunnel writes INSIDE the same tx.
        // The new id comes from RETURNING (not a post-commit listen_port
        // re-lookup), so two inbound groups reusing a port can't cross-write.

        let needs_tcp = matches!(protocol, "tcp" | "tcp_udp");
        let needs_udp = matches!(protocol, "udp" | "tcp_udp");

        let mut tx = self.pool.begin().await?;

        // Convert any sqlx error into a rollback + DbError early return so the
        // body stays linear. Evaluates to `!`, so `try_!(expr)` is well-typed
        // for any sqlx::Error-producing statement.
        macro_rules! try_ {
            ($tx:expr, $expr:expr) => {
                match $expr {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = $tx.rollback().await;
                        return Err(DbError::from(e));
                    }
                }
            };
        }

        // Every socket-placement group participates in the same ordered lock
        // domain as tunnel writers and hop-port claimers.
        let mut locked_groups: Vec<i64> = std::iter::once(device_group_in)
            .chain(hops.iter().map(|(group_id, _)| *group_id))
            .collect();
        locked_groups.sort_unstable();
        locked_groups.dedup();
        for group_id in locked_groups {
            try_!(
                tx,
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(group_id)
                    .execute(&mut *tx)
                    .await
            );
        }
        if let Some(tunnel_id) = tunnel_id {
            try_!(
                tx,
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(tunnel_advisory_lock_key(tunnel_id))
                    .execute(&mut *tx)
                    .await
            );
        }

        let owner: Option<(bool, bool, bool)> = try_!(
            tx,
            sqlx::query_as(
                "SELECT admin,all_device_groups,banned FROM users WHERE id=$1 FOR UPDATE",
            )
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await
        );
        let Some((owner_is_admin, owner_all_groups, owner_banned)) = owner else {
            let _ = tx.rollback().await;
            return Err(DbError::RuleGroupAccessDenied);
        };
        if owner_banned {
            let _ = tx.rollback().await;
            return Err(DbError::RuleGroupAccessDenied);
        }
        // The role bit is not mutable through repository/API writes. Locking
        // the owner row here would invert regular-user deletion's user -> group
        // row order; the device-group row is the only mutable validation input.
        let valid_entry: Option<i64> = try_!(
            tx,
            sqlx::query_scalar(
                "SELECT dg.id FROM device_groups dg \
                 JOIN users group_owner ON group_owner.id=dg.uid \
                 WHERE dg.id=$1 AND dg.group_type IN ('in','both') \
                   AND group_owner.admin=TRUE FOR SHARE OF dg",
            )
            .bind(device_group_in)
            .fetch_optional(&mut *tx)
            .await
        );
        if valid_entry.is_none() {
            let _ = tx.rollback().await;
            return Err(DbError::RuleGroupUnavailable);
        }
        if !owner_is_admin && !owner_all_groups {
            let authorized: Option<i32> = try_!(
                tx,
                sqlx::query_scalar(
                    "SELECT 1 FROM user_device_groups \
                     WHERE user_id=$1 AND device_group_id=$2",
                )
                .bind(uid)
                .bind(device_group_in)
                .fetch_optional(&mut *tx)
                .await
            );
            if authorized.is_none() {
                let _ = tx.rollback().await;
                return Err(DbError::RuleGroupAccessDenied);
            }
        }
        for (position, (group_id, _)) in hops.iter().enumerate().skip(1) {
            let valid: Option<i64> = try_!(
                tx,
                sqlx::query_scalar(
                    "SELECT dg.id FROM device_groups dg \
                     JOIN users owner ON owner.id=dg.uid \
                     WHERE dg.id=$1 AND dg.group_type<>'monitor' \
                       AND BTRIM(dg.connect_host)<>'' AND owner.admin=TRUE \
                     FOR SHARE OF dg",
                )
                .bind(group_id)
                .fetch_optional(&mut *tx)
                .await
            );
            if valid.is_none() {
                tracing::debug!("create_rule_full: invalid downstream hop at {position}");
                let _ = tx.rollback().await;
                return Err(DbError::RuleGroupUnavailable);
            }
            if !owner_is_admin {
                let authorized: Option<i32> = try_!(
                    tx,
                    sqlx::query_scalar(
                        "SELECT 1 FROM device_groups dg \
                         JOIN users group_owner ON group_owner.id=dg.uid \
                         WHERE dg.id=$1 AND dg.group_type IN ('in','both') \
                           AND group_owner.admin=TRUE AND ($2 OR EXISTS (\
                             SELECT 1 FROM user_device_groups udg \
                             WHERE udg.user_id=$3 AND udg.device_group_id=dg.id))",
                    )
                    .bind(group_id)
                    .bind(owner_all_groups)
                    .bind(uid)
                    .fetch_optional(&mut *tx)
                    .await
                );
                if authorized.is_none() {
                    let _ = tx.rollback().await;
                    return Err(DbError::RuleGroupAccessDenied);
                }
            }
        }

        if let Some(profile_id) = tunnel_profile_id {
            if protocol != "tcp" {
                let _ = tx.rollback().await;
                return Err(DbError::ProfileUnavailable);
            }
            let valid: Option<i64> = try_!(
                tx,
                sqlx::query_scalar(
                    "SELECT id FROM tunnel_profiles \
                     WHERE id = $1 AND transport = $2 FOR SHARE",
                )
                .bind(profile_id)
                .bind(public_transport)
                .fetch_optional(&mut *tx)
                .await
            );
            if valid.is_none() {
                let _ = tx.rollback().await;
                return Err(DbError::ProfileUnavailable);
            }
        }

        // Close the service-validation race by locking and checking the preset
        // route in the same transaction that inserts the rule.
        if let Some(tunnel_id) = tunnel_id {
            let topology: Option<(bool, bool, i64, i64)> = try_!(
                tx,
                sqlx::query_as(
                    "SELECT t.enabled, \
                       (u.admin OR (t.shared AND (u.all_device_groups OR EXISTS \
                         (SELECT 1 FROM user_device_groups udg WHERE udg.user_id=u.id AND udg.device_group_id=entry.device_group_id)))), \
                       entry.device_group_id, exit.device_group_id \
                     FROM tunnels t \
                     JOIN users u ON u.id=$2 \
                     JOIN tunnel_hops entry ON entry.tunnel_id=t.id AND entry.position=0 \
                     JOIN tunnel_hops exit ON exit.tunnel_id=t.id \
                       AND exit.position=(SELECT MAX(position) FROM tunnel_hops WHERE tunnel_id=t.id) \
                     WHERE t.id=$1 \
                       AND (SELECT COUNT(*) FROM tunnel_hops h WHERE h.tunnel_id=t.id) BETWEEN 2 AND 8 \
                       AND (SELECT COUNT(DISTINCT h.device_group_id) FROM tunnel_hops h WHERE h.tunnel_id=t.id) = \
                           (SELECT COUNT(*) FROM tunnel_hops h WHERE h.tunnel_id=t.id) \
                       AND NOT EXISTS (SELECT 1 FROM tunnel_hops checked \
                         JOIN device_groups dg ON dg.id=checked.device_group_id \
                         JOIN users owner ON owner.id=dg.uid \
                         WHERE checked.tunnel_id=t.id AND (owner.admin=FALSE \
                           OR (checked.position=0 AND (dg.group_type NOT IN ('in','both') OR checked.listen_port IS NOT NULL)) \
                           OR (checked.position>0 AND (dg.group_type='monitor' OR BTRIM(dg.connect_host)='' OR checked.listen_port IS NULL)))) \
                     FOR SHARE OF t",
                )
                .bind(tunnel_id)
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await
            );
            match topology {
                Some((true, true, entry, exit))
                    if entry == device_group_in && Some(exit) == device_group_out => {}
                Some((true, false, entry, exit))
                    if entry == device_group_in && Some(exit) == device_group_out =>
                {
                    let _ = tx.rollback().await;
                    return Err(DbError::TunnelAccessDenied);
                }
                _ => {
                    let _ = tx.rollback().await;
                    return Err(DbError::TunnelUnavailable);
                }
            }
        }

        let conflict: Option<(i32,)> = try_!(
            tx,
            sqlx::query_as(
                "SELECT 1 WHERE \
                 EXISTS (SELECT 1 FROM forward_rules WHERE device_group_in=$1 AND listen_port=$2 \
                   AND (($3 AND protocol IN ('tcp','tcp_udp')) OR ($4 AND protocol IN ('udp','tcp_udp')))) \
                 OR EXISTS (SELECT 1 FROM forward_rule_hops h JOIN forward_rules r ON r.id=h.rule_id \
                   WHERE h.device_group_id=$1 AND h.listen_port=$2 \
                   AND (($3 AND r.protocol IN ('tcp','tcp_udp')) OR ($4 AND r.protocol IN ('udp','tcp_udp')))) \
                 OR ($3 AND EXISTS (SELECT 1 FROM forward_rule_hops WHERE device_group_id=$1 AND tunnel_port=$2)) \
                 OR ($3 AND EXISTS (SELECT 1 FROM tunnel_hops WHERE device_group_id=$1 AND listen_port=$2)) \
                 OR EXISTS (SELECT 1 FROM forward_rule_route_transitions \
                   WHERE device_group_id=$1 AND listen_port=$2 \
                     AND expires_at>=EXTRACT(EPOCH FROM now())::BIGINT \
                     AND (($3 AND protocol IN ('tcp','tcp_udp')) \
                       OR ($4 AND protocol IN ('udp','tcp_udp')))) LIMIT 1",
            )
            .bind(device_group_in)
            .bind(listen_port)
            .bind(needs_tcp)
            .bind(needs_udp)
            .fetch_optional(&mut *tx)
            .await
        );
        if conflict.is_some() {
            let _ = tx.rollback().await;
            return Err(DbError::PortConflict);
        }
        for (group_id, hop_port) in hops {
            let hop_conflict: Option<(i32,)> = try_!(
                tx,
                sqlx::query_as(
                    "SELECT 1 WHERE \
                     EXISTS (SELECT 1 FROM forward_rules WHERE device_group_in=$1 AND listen_port=$2 \
                       AND (($3 AND protocol IN ('tcp','tcp_udp')) OR ($4 AND protocol IN ('udp','tcp_udp')))) \
                     OR EXISTS (SELECT 1 FROM forward_rule_hops h JOIN forward_rules r ON r.id=h.rule_id \
                       WHERE h.device_group_id=$1 AND h.listen_port=$2 \
                       AND (($3 AND r.protocol IN ('tcp','tcp_udp')) OR ($4 AND r.protocol IN ('udp','tcp_udp')))) \
                     OR ($3 AND EXISTS (SELECT 1 FROM forward_rule_hops WHERE device_group_id=$1 AND tunnel_port=$2)) \
                     OR ($3 AND EXISTS (SELECT 1 FROM tunnel_hops WHERE device_group_id=$1 AND listen_port=$2)) \
                     OR EXISTS (SELECT 1 FROM forward_rule_route_transitions \
                       WHERE device_group_id=$1 AND listen_port=$2 \
                         AND expires_at>=EXTRACT(EPOCH FROM now())::BIGINT \
                         AND (($3 AND protocol IN ('tcp','tcp_udp')) \
                           OR ($4 AND protocol IN ('udp','tcp_udp')))) LIMIT 1",
                )
                .bind(group_id).bind(hop_port).bind(needs_tcp).bind(needs_udp)
                .fetch_optional(&mut *tx)
                .await
            );
            if hop_conflict.is_some() {
                let _ = tx.rollback().await;
                return Err(DbError::PortConflict);
            }
        }

        // RETURNING id so we get the new row's id directly. The WHERE quota
        // guard is the same as SQLite's; when it matches 0 rows the SELECT
        // yields no id → Option<i64> None → quota exhausted.
        let rule_id: Option<i64> = try_!(
            tx,
            sqlx::query_scalar(
                "INSERT INTO forward_rules \
                   (name, uid, listen_port, protocol, public_transport, node_transport, \
                    route_mode, entry_transport, ws_path, \
                    device_group_in, device_group_out, forward_mode, target_addr, target_port, tunnel_id) \
                 SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15 \
                 WHERE (SELECT max_rules FROM users WHERE id = $16) = 0 \
                    OR (SELECT COUNT(*) FROM forward_rules WHERE uid = $17) \
                       < (SELECT max_rules FROM users WHERE id = $18) \
                 RETURNING id",
            )
            .bind(name)
            .bind(uid)
            .bind(listen_port)
            .bind(protocol)
            .bind(public_transport)
            .bind(node_transport)
            .bind(route_mode)
            .bind(entry_transport)
            .bind(ws_path)
            .bind(device_group_in)
            .bind(device_group_out)
            .bind(forward_mode)
            .bind(target_addr)
            .bind(target_port)
            .bind(tunnel_id)
            .bind(uid)
            .bind(uid)
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await
        );

        let Some(rule_id) = rule_id else {
            // Quota exhausted — nothing inserted. Commit the empty tx.
            tx.commit().await?;
            return Ok(None);
        };

        try_!(
            tx,
            sqlx::query("DELETE FROM forward_rule_targets WHERE rule_id = $1")
                .bind(rule_id)
                .execute(&mut *tx)
                .await
        );
        for (idx, target) in targets.iter().enumerate() {
            try_!(
                tx,
                sqlx::query(
                    "INSERT INTO forward_rule_targets (rule_id, host, port, position, enabled, weight) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(rule_id)
                .bind(target.host.trim())
                .bind(target.port as i32)
                .bind(idx as i32 + 1)
                .bind(target.enabled)
                .bind(target.weight.clamp(1, 100) as i32)
                .execute(&mut *tx)
                .await
            );
        }

        for (position, (group_id, hop_port)) in hops.iter().enumerate() {
            try_!(
                tx,
                sqlx::query(
                    "INSERT INTO forward_rule_hops \
                     (rule_id, position, device_group_id, listen_port) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(rule_id)
                .bind(position as i32)
                .bind(group_id)
                .bind(hop_port)
                .execute(&mut *tx)
                .await
            );
        }

        if load_balance_strategy != "first" {
            try_!(
                tx,
                sqlx::query("UPDATE forward_rules SET load_balance_strategy = $1 WHERE id = $2")
                    .bind(load_balance_strategy)
                    .bind(rule_id)
                    .execute(&mut *tx)
                    .await
            );
        }

        if upload_limit_mbps != 0 || download_limit_mbps != 0 {
            try_!(
                tx,
                sqlx::query(
                    "UPDATE forward_rules SET upload_limit_mbps = $1, download_limit_mbps = $2 \
                     WHERE id = $3",
                )
                .bind(upload_limit_mbps)
                .bind(download_limit_mbps)
                .bind(rule_id)
                .execute(&mut *tx)
                .await
            );
        }

        if max_connections != 0 || auto_restart_minutes != 0 {
            try_!(
                tx,
                sqlx::query(
                    "UPDATE forward_rules SET max_connections = $1, auto_restart_minutes = $2 \
                     WHERE id = $3",
                )
                .bind(max_connections)
                .bind(auto_restart_minutes)
                .bind(rule_id)
                .execute(&mut *tx)
                .await
            );
        }

        if let Some(pid) = tunnel_profile_id {
            try_!(
                tx,
                sqlx::query("UPDATE forward_rules SET tunnel_profile_id = $1 WHERE id = $2")
                    .bind(pid)
                    .bind(rule_id)
                    .execute(&mut *tx)
                    .await
            );
        }

        tx.commit().await?;
        Ok(Some(rule_id))
    }

    async fn find_transport_by_id(
        &self,
        id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<(String, String)>, DbError> {
        let row: Option<(String, String)> = match scope.owner_id() {
            None => {
                sqlx::query_as("SELECT protocol, public_transport FROM forward_rules WHERE id = $1")
                    .bind(id)
            }
            Some(uid) => sqlx::query_as(
                "SELECT protocol, public_transport FROM forward_rules WHERE id = $1 AND uid = $2",
            )
            .bind(id)
            .bind(uid),
        }
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    async fn find_device_group_out_by_id(
        &self,
        id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<Option<i64>>, DbError> {
        let row: Option<(Option<i64>,)> = match scope.owner_id() {
            None => {
                sqlx::query_as("SELECT device_group_out FROM forward_rules WHERE id = $1").bind(id)
            }
            Some(uid) => sqlx::query_as(
                "SELECT device_group_out FROM forward_rules WHERE id = $1 AND uid = $2",
            )
            .bind(id)
            .bind(uid),
        }
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(v,)| v))
    }

    async fn update_rule_fields(
        &self,
        id: i64,
        scope: &ResourceScope,
        name: Option<&str>,
        listen_port: Option<i32>,
        protocol: Option<&str>,
        public_transport: Option<&str>,
        node_transport: Option<&str>,
        entry_transport: Option<&str>,
        route_mode: Option<&str>,
        ws_path: Option<Option<&str>>,
        device_group_in: Option<i64>,
        device_group_out: Option<Option<i64>>,
        forward_mode: Option<&str>,
        target_addr: Option<&str>,
        target_port: Option<i32>,
        paused: Option<bool>,
    ) -> Result<u64, DbError> {
        // Same field-order logic as SQLite. PG needs numbered placeholders;
        // we walk the SET list twice — once to know which fields are present,
        // once to bind them in order.
        let mut sets: Vec<&str> = Vec::new();
        if name.is_some() {
            sets.push("name = ");
        }
        if listen_port.is_some() {
            sets.push("listen_port = ");
        }
        if protocol.is_some() {
            sets.push("protocol = ");
        }
        if public_transport.is_some() {
            sets.push("public_transport = ");
            sets.push("node_transport = ");
            sets.push("entry_transport = ");
        }
        if route_mode.is_some() {
            sets.push("route_mode = ");
        }
        if ws_path.is_some() {
            sets.push("ws_path = ");
        }
        if device_group_in.is_some() {
            sets.push("device_group_in = ");
        }
        if device_group_out.is_some() {
            sets.push("device_group_out = ");
        }
        if forward_mode.is_some() {
            sets.push("forward_mode = ");
        }
        if target_addr.is_some() {
            sets.push("target_addr = ");
        }
        if target_port.is_some() {
            sets.push("target_port = ");
        }
        if paused.is_some() {
            sets.push("paused = ");
            // v1.0.8: an explicit paused write is always a human action (the
            // on/off switch, batch pause/resume) — clear auto_paused so a later
            // buy_plan re-authorization doesn't treat this rule as something IT
            // needs to reconcile.
            sets.push("auto_paused = ");
        }

        if sets.is_empty() {
            return Ok(0);
        }

        // Number placeholders. id is the next bind; uid (if scoped) is after it.
        let mut ph = 1;
        let sets_with_ph: Vec<String> = sets
            .iter()
            .map(|s| {
                let p = format!("{s}${ph}");
                ph += 1;
                p
            })
            .collect();
        let id_ph = ph;
        let uid_ph = ph + 1;
        let sql = match scope.owner_id() {
            None => format!(
                "UPDATE forward_rules SET {} WHERE id = ${}",
                sets_with_ph.join(", "),
                id_ph
            ),
            Some(_) => format!(
                "UPDATE forward_rules SET {} WHERE id = ${} AND uid = ${}",
                sets_with_ph.join(", "),
                id_ph,
                uid_ph
            ),
        };

        let mut q = sqlx::query(&sql);
        if let Some(v) = name {
            q = q.bind(v);
        }
        if let Some(v) = listen_port {
            q = q.bind(v);
        }
        if let Some(v) = protocol {
            q = q.bind(v);
        }
        if let Some(v) = public_transport {
            q = q.bind(v);
            q = q.bind(node_transport.unwrap_or(v));
            q = q.bind(entry_transport.unwrap_or(v));
        }
        if let Some(v) = route_mode {
            q = q.bind(v);
        }
        if let Some(v) = ws_path {
            q = q.bind(v);
        }
        if let Some(v) = device_group_in {
            q = q.bind(v);
        }
        if let Some(v) = device_group_out {
            q = q.bind(v);
        }
        if let Some(v) = forward_mode {
            q = q.bind(v);
        }
        if let Some(v) = target_addr {
            q = q.bind(v);
        }
        if let Some(v) = target_port {
            q = q.bind(v);
        }
        if let Some(v) = paused {
            q = q.bind(v);
            q = q.bind(false); // auto_paused reset
        }
        q = q.bind(id);
        if let Some(uid) = scope.owner_id() {
            q = q.bind(uid);
        }

        if paused == Some(false) {
            let mut tx = self.pool.begin().await?;
            let uid: Option<i64> = sqlx::query_scalar(
                "SELECT uid FROM forward_rules WHERE id=$1 AND ($2::bigint IS NULL OR uid=$2)",
            )
            .bind(id)
            .bind(scope.owner_id())
            .fetch_optional(&mut *tx)
            .await?;
            let Some(uid) = uid else {
                tx.rollback().await?;
                return Ok(0);
            };
            let (max_rules, admin): (i32, bool) =
                sqlx::query_as("SELECT max_rules,admin FROM users WHERE id=$1 FOR UPDATE")
                    .bind(uid)
                    .fetch_one(&mut *tx)
                    .await?;
            let is_paused: Option<bool> = sqlx::query_scalar(
                "SELECT paused FROM forward_rules WHERE id=$1 AND uid=$2 FOR UPDATE",
            )
            .bind(id)
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(is_paused) = is_paused else {
                tx.rollback().await?;
                return Ok(0);
            };
            let active: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM forward_rules WHERE uid=$1 AND paused=FALSE",
            )
            .bind(uid)
            .fetch_one(&mut *tx)
            .await?;
            if is_paused && !admin && max_rules > 0 && active >= i64::from(max_rules) {
                tx.rollback().await?;
                return Err(DbError::QuotaExceeded);
            }
            let result = q.execute(&mut *tx).await?;
            tx.commit().await?;
            return Ok(result.rows_affected());
        }
        let result = q.execute(&self.pool).await?;
        Ok(result.rows_affected())
    }

    async fn update_rule_full(&self, update: &RuleUpdateData) -> Result<u64, DbError> {
        if update.is_pause_only() {
            let result = if let Some(uid) = update.owner_uid {
                sqlx::query(
                    "UPDATE forward_rules SET paused=TRUE,auto_paused=FALSE WHERE id=$1 AND uid=$2",
                )
                .bind(update.id)
                .bind(uid)
                .execute(&self.pool)
                .await?
            } else {
                sqlx::query("UPDATE forward_rules SET paused=TRUE,auto_paused=FALSE WHERE id=$1")
                    .bind(update.id)
                    .execute(&self.pool)
                    .await?
            };
            return Ok(result.rows_affected());
        }

        let mut tx = self.pool.begin().await?;
        macro_rules! try_ {
            ($expr:expr) => {
                match $expr {
                    Ok(value) => value,
                    Err(error) => {
                        let _ = tx.rollback().await;
                        return Err(DbError::from(error));
                    }
                }
            };
        }

        let rule_snapshot: Option<(i64, Option<i64>)> = if let Some(uid) = update.owner_uid {
            try_!(
                sqlx::query_as("SELECT uid,tunnel_id FROM forward_rules WHERE id=$1 AND uid=$2",)
                    .bind(update.id)
                    .bind(uid)
                    .fetch_optional(&mut *tx)
                    .await
            )
        } else {
            try_!(
                sqlx::query_as("SELECT uid,tunnel_id FROM forward_rules WHERE id=$1")
                    .bind(update.id)
                    .fetch_optional(&mut *tx)
                    .await
            )
        };
        let Some((rule_owner_id, initial_tunnel_id)) = rule_snapshot else {
            let _ = tx.rollback().await;
            return Ok(0);
        };

        // Include the current placement as well as the requested placement.
        // Route-transition rows reserve the old ports, so their groups must use
        // the same advisory-lock order as every other port writer.
        let current_groups: Vec<i64> = try_!(
            sqlx::query_scalar(
                "SELECT device_group_in FROM forward_rules WHERE id=$1 \
                 UNION SELECT h.device_group_id FROM forward_rule_hops h WHERE h.rule_id=$1 \
                 UNION SELECT th.device_group_id FROM tunnel_hops th \
                   JOIN forward_rules r ON r.tunnel_id=th.tunnel_id WHERE r.id=$1",
            )
            .bind(update.id)
            .fetch_all(&mut *tx)
            .await
        );

        // Match create/tunnel/claim writers: sorted group advisory locks first.
        let mut locked_groups: Vec<i64> = std::iter::once(update.effective_device_group_in)
            .chain(
                update
                    .hops
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|(group_id, _)| *group_id),
            )
            .chain(current_groups)
            .collect();
        locked_groups.sort_unstable();
        locked_groups.dedup();
        for group_id in &locked_groups {
            try_!(
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(*group_id)
                    .execute(&mut *tx)
                    .await
            );
        }

        let mut locked_tunnel_ids: Vec<i64> = initial_tunnel_id
            .into_iter()
            .chain(update.tunnel_id.flatten())
            .collect();
        locked_tunnel_ids.sort_unstable();
        locked_tunnel_ids.dedup();
        for tunnel_id in &locked_tunnel_ids {
            try_!(
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(tunnel_advisory_lock_key(*tunnel_id))
                    .execute(&mut *tx)
                    .await
            );
        }

        // User authorization writers lock this row before pausing rules. Take
        // it before the rule row so revoke-vs-resume has a single lock order
        // (user -> rule) and cannot commit a stale authorization decision.
        let owner: Option<(bool, bool, bool)> = try_!(
            sqlx::query_as(
                "SELECT admin,all_device_groups,banned FROM users WHERE id=$1 FOR UPDATE",
            )
            .bind(rule_owner_id)
            .fetch_optional(&mut *tx)
            .await
        );

        let existing: Option<(
            String,
            i32,
            i64,
            Option<i64>,
            Option<i64>,
            bool,
            String,
            String,
            Option<i64>,
        )> = if let Some(uid) = update.owner_uid {
            try_!(
                    sqlx::query_as(
                        "SELECT protocol,listen_port,device_group_in,device_group_out,tunnel_id,paused,route_mode,public_transport,tunnel_profile_id \
                     FROM forward_rules WHERE id=$1 AND uid=$2 FOR UPDATE",
                    )
                    .bind(update.id)
                    .bind(uid)
                    .fetch_optional(&mut *tx)
                    .await
                )
        } else {
            try_!(
                    sqlx::query_as(
                        "SELECT protocol,listen_port,device_group_in,device_group_out,tunnel_id,paused,route_mode,public_transport,tunnel_profile_id \
                     FROM forward_rules WHERE id=$1 FOR UPDATE",
                    )
                    .bind(update.id)
                    .fetch_optional(&mut *tx)
                    .await
                )
        };
        let Some((
            old_protocol,
            old_port,
            old_group,
            old_out,
            old_tunnel_id,
            old_paused,
            old_route_mode,
            old_public_transport,
            old_profile_id,
        )) = existing
        else {
            let _ = tx.rollback().await;
            return Ok(0);
        };
        // We may have waited for another rule/tunnel edit after taking the
        // optimistic placement snapshot above. The rule row is locked now, and
        // tunnel editors share the tunnel advisory lock, so re-read the live
        // placement and reject a stale request if it contains a group/tunnel
        // whose lock this transaction did not acquire.
        if old_tunnel_id.is_some_and(|id| locked_tunnel_ids.binary_search(&id).is_err()) {
            let _ = tx.rollback().await;
            return Err(DbError::TunnelUnavailable);
        }
        let live_groups: Vec<i64> = try_!(
            sqlx::query_scalar(
                "SELECT device_group_in FROM forward_rules WHERE id=$1 \
                 UNION SELECT h.device_group_id FROM forward_rule_hops h WHERE h.rule_id=$1 \
                 UNION SELECT th.device_group_id FROM tunnel_hops th \
                   JOIN forward_rules r ON r.tunnel_id=th.tunnel_id WHERE r.id=$1",
            )
            .bind(update.id)
            .fetch_all(&mut *tx)
            .await
        );
        if live_groups
            .iter()
            .any(|group_id| locked_groups.binary_search(group_id).is_err())
        {
            let _ = tx.rollback().await;
            return Err(DbError::PortConflict);
        }
        let effective_protocol = update.protocol.as_deref().unwrap_or(&old_protocol);
        let effective_port = update.listen_port.unwrap_or(old_port);
        let effective_group = update.device_group_in.unwrap_or(old_group);
        let effective_out = update.device_group_out.unwrap_or(old_out);
        let effective_tunnel_id = update.tunnel_id.unwrap_or(old_tunnel_id);
        let effective_paused = update.paused.unwrap_or(old_paused);
        if old_paused && !effective_paused {
            // Owner is already locked above, serializing create/resume/buy.
            let (max_rules, admin): (i32, bool) = try_!(
                sqlx::query_as("SELECT max_rules,admin FROM users WHERE id=$1")
                    .bind(rule_owner_id)
                    .fetch_one(&mut *tx)
                    .await
            );
            let active: i64 = try_!(
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM forward_rules WHERE uid=$1 AND paused=FALSE"
                )
                .bind(rule_owner_id)
                .fetch_one(&mut *tx)
                .await
            );
            if !admin && max_rules > 0 && active >= i64::from(max_rules) {
                tx.rollback().await?;
                return Err(DbError::QuotaExceeded);
            }
        }
        let effective_route_mode = update.route_mode.as_deref().unwrap_or(&old_route_mode);
        let route_update_requested = update.protocol.is_some()
            || update.tunnel_id.is_some()
            || update.hops.is_some()
            || update.route_mode.is_some()
            || update.device_group_in.is_some()
            || update.device_group_out.is_some();
        let authorization_required = route_update_requested || (old_paused && !effective_paused);
        if authorization_required {
            let Some((owner_is_admin, owner_all_groups, owner_banned)) = owner else {
                let _ = tx.rollback().await;
                return Err(DbError::RuleGroupAccessDenied);
            };
            // Keep the mutable group row stable without also locking its owner;
            // users.admin is immutable and user deletion locks owner then group.
            let valid_entry: Option<i64> = try_!(
                sqlx::query_scalar(
                    "SELECT dg.id FROM device_groups dg \
                     JOIN users group_owner ON group_owner.id=dg.uid \
                     WHERE dg.id=$1 AND dg.group_type IN ('in','both') \
                       AND group_owner.admin=TRUE FOR SHARE OF dg",
                )
                .bind(effective_group)
                .fetch_optional(&mut *tx)
                .await
            );
            if valid_entry.is_none() {
                let _ = tx.rollback().await;
                return Err(DbError::RuleGroupUnavailable);
            }
            if owner_banned || (!owner_is_admin && !owner_all_groups) {
                let authorized: Option<i32> = if owner_banned {
                    None
                } else {
                    try_!(
                        sqlx::query_scalar(
                            "SELECT 1 FROM user_device_groups \
                             WHERE user_id=$1 AND device_group_id=$2",
                        )
                        .bind(rule_owner_id)
                        .bind(effective_group)
                        .fetch_optional(&mut *tx)
                        .await
                    )
                };
                if authorized.is_none() {
                    let _ = tx.rollback().await;
                    return Err(DbError::RuleGroupAccessDenied);
                }
            }
            if effective_tunnel_id.is_none() && effective_route_mode == "chain" {
                let downstream_groups: Vec<i64> = if let Some(hops) = &update.hops {
                    hops.iter().skip(1).map(|(group_id, _)| *group_id).collect()
                } else {
                    try_!(
                        sqlx::query_scalar(
                            "SELECT device_group_id FROM forward_rule_hops \
                             WHERE rule_id=$1 AND position>0 ORDER BY position",
                        )
                        .bind(update.id)
                        .fetch_all(&mut *tx)
                        .await
                    )
                };
                for group_id in downstream_groups {
                    let valid: Option<i64> = try_!(
                        sqlx::query_scalar(
                            "SELECT dg.id FROM device_groups dg \
                             JOIN users owner ON owner.id=dg.uid \
                             WHERE dg.id=$1 AND dg.group_type<>'monitor' \
                               AND BTRIM(dg.connect_host)<>'' AND owner.admin=TRUE \
                             FOR SHARE OF dg",
                        )
                        .bind(group_id)
                        .fetch_optional(&mut *tx)
                        .await
                    );
                    if valid.is_none() {
                        let _ = tx.rollback().await;
                        return Err(DbError::RuleGroupUnavailable);
                    }
                    if !owner_is_admin {
                        let authorized: Option<i32> = try_!(
                            sqlx::query_scalar(
                                "SELECT 1 FROM device_groups dg \
                                 JOIN users group_owner ON group_owner.id=dg.uid \
                                 WHERE dg.id=$1 AND dg.group_type IN ('in','both') \
                                   AND group_owner.admin=TRUE AND ($2 OR EXISTS (\
                                     SELECT 1 FROM user_device_groups udg \
                                     WHERE udg.user_id=$3 AND udg.device_group_id=dg.id))",
                            )
                            .bind(group_id)
                            .bind(owner_all_groups)
                            .bind(rule_owner_id)
                            .fetch_optional(&mut *tx)
                            .await
                        );
                        if authorized.is_none() {
                            let _ = tx.rollback().await;
                            return Err(DbError::RuleGroupAccessDenied);
                        }
                    }
                }
            }
        }
        let effective_public_transport = update
            .public_transport
            .as_deref()
            .unwrap_or(&old_public_transport);
        let effective_profile_id = update.tunnel_profile_id.unwrap_or(old_profile_id);
        if let Some(profile_id) = effective_profile_id {
            if effective_protocol != "tcp" {
                let _ = tx.rollback().await;
                return Err(DbError::ProfileUnavailable);
            }
            let valid: Option<i64> = try_!(
                sqlx::query_scalar(
                    "SELECT id FROM tunnel_profiles \
                     WHERE id = $1 AND transport = $2 FOR SHARE",
                )
                .bind(profile_id)
                .bind(effective_public_transport)
                .fetch_optional(&mut *tx)
                .await
            );
            if valid.is_none() {
                let _ = tx.rollback().await;
                return Err(DbError::ProfileUnavailable);
            }
        }
        let mut old_downstream_ports: Vec<(i64, i32, String)> =
            if route_update_requested && !old_paused {
                if let Some(tunnel_id) = old_tunnel_id {
                    try_!(
                        sqlx::query_as(
                            "SELECT device_group_id,listen_port,'tcp' FROM tunnel_hops \
                         WHERE tunnel_id=$1 AND position>0 AND listen_port IS NOT NULL \
                         ORDER BY position",
                        )
                        .bind(tunnel_id)
                        .fetch_all(&mut *tx)
                        .await
                    )
                } else if old_route_mode == "chain" {
                    try_!(
                        sqlx::query_as(
                            "SELECT device_group_id,listen_port,$2::TEXT FROM forward_rule_hops \
                         WHERE rule_id=$1 AND position>0 \
                         UNION ALL SELECT device_group_id,tunnel_port,'tcp' \
                         FROM forward_rule_hops WHERE rule_id=$1 AND position>0 \
                           AND tunnel_port IS NOT NULL",
                        )
                        .bind(update.id)
                        .bind(&old_protocol)
                        .fetch_all(&mut *tx)
                        .await
                    )
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
        let needs_tcp = matches!(effective_protocol, "tcp" | "tcp_udp");
        let needs_udp = matches!(effective_protocol, "udp" | "tcp_udp");

        if let Some(tunnel_id) = effective_tunnel_id {
            let topology: Option<(bool, bool, i64, i64)> = try_!(
                sqlx::query_as(
                    "SELECT t.enabled, \
                       (u.admin OR (t.shared AND (u.all_device_groups OR EXISTS \
                         (SELECT 1 FROM user_device_groups udg WHERE udg.user_id=u.id AND udg.device_group_id=entry.device_group_id)))), \
                       entry.device_group_id, exit.device_group_id \
                     FROM tunnels t \
                     JOIN users u ON u.id=(SELECT uid FROM forward_rules WHERE id=$2) \
                     JOIN tunnel_hops entry ON entry.tunnel_id=t.id AND entry.position=0 \
                     JOIN tunnel_hops exit ON exit.tunnel_id=t.id \
                       AND exit.position=(SELECT MAX(position) FROM tunnel_hops WHERE tunnel_id=t.id) \
                     WHERE t.id=$1 \
                       AND (SELECT COUNT(*) FROM tunnel_hops h WHERE h.tunnel_id=t.id) BETWEEN 2 AND 8 \
                       AND (SELECT COUNT(DISTINCT h.device_group_id) FROM tunnel_hops h WHERE h.tunnel_id=t.id) = \
                           (SELECT COUNT(*) FROM tunnel_hops h WHERE h.tunnel_id=t.id) \
                       AND NOT EXISTS (SELECT 1 FROM tunnel_hops checked \
                         JOIN device_groups dg ON dg.id=checked.device_group_id \
                         JOIN users owner ON owner.id=dg.uid \
                         WHERE checked.tunnel_id=t.id AND (owner.admin=FALSE \
                           OR (checked.position=0 AND (dg.group_type NOT IN ('in','both') OR checked.listen_port IS NOT NULL)) \
                           OR (checked.position>0 AND (dg.group_type='monitor' OR BTRIM(dg.connect_host)='' OR checked.listen_port IS NULL)))) \
                     FOR SHARE OF t",
                )
                .bind(tunnel_id)
                .bind(update.id)
                .fetch_optional(&mut *tx)
                .await
            );
            let enabled_required = old_tunnel_id != Some(tunnel_id);
            let access_required = enabled_required || update.paused == Some(false);
            match topology {
                Some((enabled, allowed, entry, exit))
                    if (!enabled_required || enabled)
                        && entry == effective_group
                        && Some(exit) == effective_out =>
                {
                    if access_required && !allowed {
                        let _ = tx.rollback().await;
                        return Err(DbError::TunnelAccessDenied);
                    }
                }
                _ => {
                    let _ = tx.rollback().await;
                    return Err(DbError::TunnelUnavailable);
                }
            }
        }

        let conflict: Option<(i32,)> = try_!(
            sqlx::query_as(
                "SELECT 1 WHERE \
                 EXISTS (SELECT 1 FROM forward_rules WHERE id<>$1 AND device_group_in=$2 AND listen_port=$3 \
                   AND (($4 AND protocol IN ('tcp','tcp_udp')) OR ($5 AND protocol IN ('udp','tcp_udp')))) \
                 OR EXISTS (SELECT 1 FROM forward_rule_hops h JOIN forward_rules r ON r.id=h.rule_id \
                   WHERE h.rule_id<>$1 AND h.device_group_id=$2 AND h.listen_port=$3 \
                   AND (($4 AND r.protocol IN ('tcp','tcp_udp')) OR ($5 AND r.protocol IN ('udp','tcp_udp')))) \
                 OR ($4 AND EXISTS (SELECT 1 FROM forward_rule_hops WHERE rule_id<>$1 AND device_group_id=$2 AND tunnel_port=$3)) \
                 OR ($4 AND EXISTS (SELECT 1 FROM tunnel_hops WHERE device_group_id=$2 AND listen_port=$3)) \
                 OR EXISTS (SELECT 1 FROM forward_rule_route_transitions \
                   WHERE rule_id<>$1 AND device_group_id=$2 AND listen_port=$3 \
                     AND expires_at>=EXTRACT(EPOCH FROM NOW())::BIGINT \
                     AND (($4 AND protocol IN ('tcp','tcp_udp')) \
                       OR ($5 AND protocol IN ('udp','tcp_udp')))) LIMIT 1",
            )
            .bind(update.id).bind(effective_group).bind(effective_port).bind(needs_tcp).bind(needs_udp)
            .fetch_optional(&mut *tx)
            .await
        );
        if conflict.is_some() {
            let _ = tx.rollback().await;
            return Err(DbError::PortConflict);
        }

        let effective_hops = if let Some(hops) = &update.hops {
            hops.clone()
        } else {
            try_!(
                sqlx::query_as::<_, (i64, i32)>(
                    "SELECT device_group_id,listen_port FROM forward_rule_hops WHERE rule_id=$1 ORDER BY position",
                )
                .bind(update.id)
                .fetch_all(&mut *tx)
                .await
            )
        };
        for (group_id, port) in &effective_hops {
            let conflict: Option<(i32,)> = try_!(
                sqlx::query_as(
                    "SELECT 1 WHERE \
                     EXISTS (SELECT 1 FROM forward_rules WHERE id<>$1 AND device_group_in=$2 AND listen_port=$3 \
                       AND (($4 AND protocol IN ('tcp','tcp_udp')) OR ($5 AND protocol IN ('udp','tcp_udp')))) \
                     OR EXISTS (SELECT 1 FROM forward_rule_hops h JOIN forward_rules r ON r.id=h.rule_id \
                       WHERE h.rule_id<>$1 AND h.device_group_id=$2 AND h.listen_port=$3 \
                       AND (($4 AND r.protocol IN ('tcp','tcp_udp')) OR ($5 AND r.protocol IN ('udp','tcp_udp')))) \
                     OR ($4 AND EXISTS (SELECT 1 FROM forward_rule_hops WHERE rule_id<>$1 AND device_group_id=$2 AND tunnel_port=$3)) \
                     OR ($4 AND EXISTS (SELECT 1 FROM tunnel_hops WHERE device_group_id=$2 AND listen_port=$3)) \
                     OR EXISTS (SELECT 1 FROM forward_rule_route_transitions \
                       WHERE rule_id<>$1 AND device_group_id=$2 AND listen_port=$3 \
                         AND expires_at>=EXTRACT(EPOCH FROM NOW())::BIGINT \
                         AND (($4 AND protocol IN ('tcp','tcp_udp')) \
                           OR ($5 AND protocol IN ('udp','tcp_udp')))) LIMIT 1",
                )
                .bind(update.id).bind(group_id).bind(port).bind(needs_tcp).bind(needs_udp)
                .fetch_optional(&mut *tx)
                .await
            );
            if conflict.is_some() {
                let _ = tx.rollback().await;
                return Err(DbError::PortConflict);
            }
        }

        let has_scalar = update.name.is_some()
            || update.listen_port.is_some()
            || update.protocol.is_some()
            || update.public_transport.is_some()
            || update.route_mode.is_some()
            || update.ws_path.is_some()
            || update.device_group_in.is_some()
            || update.device_group_out.is_some()
            || update.forward_mode.is_some()
            || update.target_addr.is_some()
            || update.target_port.is_some()
            || update.paused.is_some();

        let rows = if has_scalar {
            let mut query = sqlx::QueryBuilder::<sqlx::Postgres>::new("UPDATE forward_rules SET ");
            {
                let mut set = query.separated(", ");
                if let Some(value) = update.name.as_deref() {
                    set.push("name = ").push_bind_unseparated(value);
                }
                if let Some(value) = update.listen_port {
                    set.push("listen_port = ").push_bind_unseparated(value);
                }
                if let Some(value) = update.protocol.as_deref() {
                    set.push("protocol = ").push_bind_unseparated(value);
                }
                if let Some(value) = update.public_transport.as_deref() {
                    set.push("public_transport = ").push_bind_unseparated(value);
                    set.push("node_transport = ")
                        .push_bind_unseparated(update.node_transport.as_deref().unwrap_or(value));
                    set.push("entry_transport = ")
                        .push_bind_unseparated(update.entry_transport.as_deref().unwrap_or(value));
                }
                if let Some(value) = update.route_mode.as_deref() {
                    set.push("route_mode = ").push_bind_unseparated(value);
                }
                if let Some(value) = &update.ws_path {
                    set.push("ws_path = ")
                        .push_bind_unseparated(value.as_deref());
                }
                if let Some(value) = update.device_group_in {
                    set.push("device_group_in = ").push_bind_unseparated(value);
                }
                if let Some(value) = update.device_group_out {
                    set.push("device_group_out = ").push_bind_unseparated(value);
                }
                if let Some(value) = update.forward_mode.as_deref() {
                    set.push("forward_mode = ").push_bind_unseparated(value);
                }
                if let Some(value) = update.target_addr.as_deref() {
                    set.push("target_addr = ").push_bind_unseparated(value);
                }
                if let Some(value) = update.target_port {
                    set.push("target_port = ").push_bind_unseparated(value);
                }
                if let Some(value) = update.paused {
                    set.push("paused = ").push_bind_unseparated(value);
                    set.push("auto_paused = ").push_bind_unseparated(false);
                }
            }
            query.push(" WHERE id = ").push_bind(update.id);
            if let Some(uid) = update.owner_uid {
                query.push(" AND uid = ").push_bind(uid);
            }
            try_!(query.build().execute(&mut *tx).await).rows_affected()
        } else {
            let found: Option<i64> = if let Some(uid) = update.owner_uid {
                try_!(
                    sqlx::query_scalar(
                        "SELECT id FROM forward_rules WHERE id = $1 AND uid = $2 FOR UPDATE",
                    )
                    .bind(update.id)
                    .bind(uid)
                    .fetch_optional(&mut *tx)
                    .await
                )
            } else {
                try_!(
                    sqlx::query_scalar("SELECT id FROM forward_rules WHERE id = $1 FOR UPDATE",)
                        .bind(update.id)
                        .fetch_optional(&mut *tx)
                        .await
                )
            };
            u64::from(found.is_some())
        };

        if rows == 0 {
            let _ = tx.rollback().await;
            return Ok(0);
        }

        if route_update_requested || effective_paused {
            try_!(
                sqlx::query("DELETE FROM forward_rule_route_transitions WHERE rule_id=$1")
                    .bind(update.id)
                    .execute(&mut *tx)
                    .await
            );
        }
        if route_update_requested && !old_paused && !effective_paused {
            // A direct→chain/preset change has no old downstream listener to
            // retain, but it still needs an entry staging marker so the newly
            // added path can bind before the public listener switches.
            if old_downstream_ports.is_empty() {
                if let Some(tunnel_id) = effective_tunnel_id {
                    if let Some(marker) = try_!(
                        sqlx::query_as::<_, (i64, i32, String)>(
                            "SELECT device_group_id,listen_port,'tcp' FROM tunnel_hops \
                             WHERE tunnel_id=$1 AND position=1 AND listen_port IS NOT NULL",
                        )
                        .bind(tunnel_id)
                        .fetch_optional(&mut *tx)
                        .await
                    ) {
                        old_downstream_ports.push(marker);
                    }
                } else if effective_route_mode == "chain" {
                    if let Some((group_id, listen_port)) = effective_hops.get(1) {
                        old_downstream_ports.push((
                            *group_id,
                            *listen_port,
                            effective_protocol.to_string(),
                        ));
                    }
                }
            }
            for (group_id, listen_port, protocol) in old_downstream_ports {
                try_!(
                    sqlx::query(
                        "INSERT INTO forward_rule_route_transitions \
                         (rule_id,device_group_id,listen_port,protocol,activate_at,expires_at) \
                         VALUES ($1,$2,$3,$4,EXTRACT(EPOCH FROM now())::BIGINT+$5, \
                           EXTRACT(EPOCH FROM now())::BIGINT+$6) \
                         ON CONFLICT(rule_id,device_group_id,listen_port,protocol) DO UPDATE \
                           SET activate_at=excluded.activate_at,expires_at=excluded.expires_at",
                    )
                    .bind(update.id)
                    .bind(group_id)
                    .bind(listen_port)
                    .bind(protocol)
                    .bind(ROUTE_TRANSITION_STAGE_SECS)
                    .bind(ROUTE_TRANSITION_LEASE_TTL_SECS)
                    .execute(&mut *tx)
                    .await
                );
            }
        }

        if old_group != effective_group && !effective_paused {
            if let Some(source_tunnel_id) = old_tunnel_id {
                try_!(
                    sqlx::query(
                        "INSERT INTO forward_rule_retired_entries \
                         (rule_id,tunnel_id,device_group_id,expires_at) \
                         SELECT fr.id,$1,$2,EXTRACT(EPOCH FROM now())::BIGINT+$3 \
                         FROM forward_rules fr JOIN users u ON u.id=fr.uid \
                         JOIN tunnels source_tunnel ON source_tunnel.id=$1 \
                         WHERE fr.id=$4 AND source_tunnel.enabled=TRUE AND fr.paused=FALSE \
                           AND u.banned=FALSE AND u.suspended=FALSE \
                           AND (u.traffic_limit=0 OR u.traffic_used<u.traffic_limit) \
                           AND (u.plan_expire_at IS NULL OR u.plan_expire_at> \
                             to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS')) \
                           AND (u.admin=TRUE OR (source_tunnel.shared=TRUE AND \
                             (u.all_device_groups=TRUE OR EXISTS(SELECT 1 FROM user_device_groups udg \
                               WHERE udg.user_id=u.id AND udg.device_group_id=$2)))) \
                         ON CONFLICT(rule_id,tunnel_id,device_group_id) DO UPDATE \
                           SET expires_at=excluded.expires_at,created_at=excluded.created_at",
                    )
                    .bind(source_tunnel_id)
                    .bind(old_group)
                    .bind(ENTRY_DRAIN_LEASE_TTL_SECS)
                    .bind(update.id)
                    .execute(&mut *tx)
                    .await
                );
                try_!(
                    sqlx::query(
                        "DELETE FROM forward_rule_retired_entries \
                     WHERE rule_id=$1 AND device_group_id=$2",
                    )
                    .bind(update.id)
                    .bind(effective_group)
                    .execute(&mut *tx)
                    .await
                );
            }
        }

        if let Some(hops) = &update.hops {
            let old_tunnel_ports: std::collections::HashMap<(i64, i32), Option<i32>> = try_!(
                sqlx::query_as::<_, (i64, i32, Option<i32>)>(
                    "SELECT device_group_id, listen_port, tunnel_port FROM forward_rule_hops WHERE rule_id = $1",
                )
                .bind(update.id)
                .fetch_all(&mut *tx)
                .await
            )
            .into_iter()
            .map(|(group_id, listen_port, tunnel_port)| {
                ((group_id, listen_port), tunnel_port)
            })
            .collect();
            try_!(
                sqlx::query("DELETE FROM forward_rule_hops WHERE rule_id = $1")
                    .bind(update.id)
                    .execute(&mut *tx)
                    .await
            );
            for (position, (group_id, listen_port)) in hops.iter().enumerate() {
                try_!(
                    sqlx::query(
                        "INSERT INTO forward_rule_hops \
                     (rule_id, position, device_group_id, listen_port, tunnel_port) \
                     VALUES ($1, $2, $3, $4, $5)",
                    )
                    .bind(update.id)
                    .bind(position as i32)
                    .bind(group_id)
                    .bind(listen_port)
                    .bind(
                        old_tunnel_ports
                            .get(&(*group_id, *listen_port))
                            .copied()
                            .flatten(),
                    )
                    .execute(&mut *tx)
                    .await
                );
            }
        }

        if let Some(targets) = &update.targets {
            try_!(
                sqlx::query("DELETE FROM forward_rule_targets WHERE rule_id = $1")
                    .bind(update.id)
                    .execute(&mut *tx)
                    .await
            );
            for (position, target) in targets.iter().enumerate() {
                try_!(
                    sqlx::query(
                        "INSERT INTO forward_rule_targets \
                     (rule_id, host, port, position, enabled, weight) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    )
                    .bind(update.id)
                    .bind(target.host.trim())
                    .bind(target.port as i32)
                    .bind(position as i32 + 1)
                    .bind(target.enabled)
                    .bind(target.weight.clamp(1, 100) as i32)
                    .execute(&mut *tx)
                    .await
                );
            }
        }

        if let Some(strategy) = update.load_balance_strategy.as_deref() {
            try_!(
                sqlx::query("UPDATE forward_rules SET load_balance_strategy = $1 WHERE id = $2",)
                    .bind(strategy)
                    .bind(update.id)
                    .execute(&mut *tx)
                    .await
            );
        }
        if let Some((upload, download)) = update.rate_limits {
            try_!(sqlx::query(
                "UPDATE forward_rules SET upload_limit_mbps = $1, download_limit_mbps = $2 WHERE id = $3",
            )
            .bind(upload)
            .bind(download)
            .bind(update.id)
            .execute(&mut *tx)
            .await);
        }
        if let Some((max_connections, auto_restart_minutes)) = update.connection_controls {
            try_!(sqlx::query(
                "UPDATE forward_rules SET max_connections = $1, auto_restart_minutes = $2 WHERE id = $3",
            )
            .bind(max_connections)
            .bind(auto_restart_minutes)
            .bind(update.id)
            .execute(&mut *tx)
            .await);
        }
        if let Some(profile_id) = update.tunnel_profile_id {
            try_!(
                sqlx::query("UPDATE forward_rules SET tunnel_profile_id = $1 WHERE id = $2",)
                    .bind(profile_id)
                    .bind(update.id)
                    .execute(&mut *tx)
                    .await
            );
        }
        if let Some(tunnel_id) = update.tunnel_id {
            try_!(
                sqlx::query("UPDATE forward_rules SET tunnel_id = $1 WHERE id = $2")
                    .bind(tunnel_id)
                    .bind(update.id)
                    .execute(&mut *tx)
                    .await
            );
        }

        tx.commit().await?;
        Ok(rows)
    }

    async fn increment_rule_traffic(
        &self,
        id: i64,
        upload: u64,
        download: u64,
    ) -> Result<(), DbError> {
        sqlx::query("UPDATE forward_rules SET traffic_used = traffic_used + $1 + $2 WHERE id = $3")
            .bind(upload as i64)
            .bind(download as i64)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn find_rule_owner(
        &self,
        rule_id: i64,
        device_group_in: i64,
    ) -> Result<Option<(i64, i64)>, DbError> {
        let row: Option<(i64, i64)> = sqlx::query_as(
            "SELECT id, uid FROM forward_rules WHERE id = $1 AND device_group_in = $2",
        )
        .bind(rule_id)
        .bind(device_group_in)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    async fn delete_rule(&self, id: i64, scope: &ResourceScope) -> Result<u64, DbError> {
        let result = match scope.owner_id() {
            None => sqlx::query("DELETE FROM forward_rules WHERE id = $1").bind(id),
            Some(uid) => sqlx::query("DELETE FROM forward_rules WHERE id = $1 AND uid = $2")
                .bind(id)
                .bind(uid),
        }
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    async fn delete_rules_by_uid(&self, uid: i64) -> Result<u64, DbError> {
        let result = sqlx::query("DELETE FROM forward_rules WHERE uid = $1")
            .bind(uid)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    async fn list_active_for_config(&self, group_id: i64) -> Result<Vec<ForwardRule>, DbError> {
        // Shared entries are administrator-managed. Revalidate their current
        // type, owner role, and the rule owner's current grant here so legacy
        // rows or out-of-band edits cannot reach a node config.
        // v1.0.8: FOUR gating conditions (banned, suspended, over-quota,
        // expired). Mirrors the SQLite WHERE clause. PG uses now() for the
        // expiry comparison; plan_expire_at is TEXT UTC 'YYYY-MM-DD HH:MM:SS'.
        let mut rules: Vec<ForwardRule> = sqlx::query_as(
            "SELECT fr.* FROM forward_rules fr \
             JOIN users u ON fr.uid = u.id \
             LEFT JOIN tunnels t ON t.id = fr.tunnel_id \
             WHERE fr.device_group_in = $1 AND fr.paused = FALSE \
             AND u.banned = FALSE \
             AND u.suspended = FALSE \
             AND EXISTS(SELECT 1 FROM device_groups entry \
               JOIN users entry_owner ON entry_owner.id=entry.uid \
               WHERE entry.id=fr.device_group_in AND entry.group_type IN ('in','both') \
                 AND entry_owner.admin=TRUE) \
             AND (u.admin = TRUE OR (\
               (fr.tunnel_id IS NULL OR t.shared = TRUE) AND \
               (u.all_device_groups = TRUE OR EXISTS (SELECT 1 FROM user_device_groups udg \
                 WHERE udg.user_id = u.id AND udg.device_group_id = fr.device_group_in)))) \
             AND (u.traffic_limit = 0 OR u.traffic_used < u.traffic_limit) \
             AND (u.plan_expire_at IS NULL OR u.plan_expire_at > to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'))",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;
        let targets: Vec<ForwardRuleTarget> = sqlx::query_as(
            "SELECT rt.* FROM forward_rule_targets rt \
             JOIN forward_rules fr ON fr.id=rt.rule_id \
             WHERE fr.device_group_in=$1 AND rt.enabled=TRUE \
             ORDER BY rt.rule_id,rt.position,rt.id",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;
        let mut targets_by_rule: std::collections::HashMap<i64, Vec<ForwardRuleTarget>> =
            std::collections::HashMap::new();
        for target in targets {
            targets_by_rule
                .entry(target.rule_id)
                .or_default()
                .push(target);
        }
        for rule in &mut rules {
            rule.targets = targets_by_rule.remove(&rule.id).unwrap_or_default();
        }
        Ok(rules)
    }

    async fn replace_rule_hops(&self, rule_id: i64, hops: &[(i64, i32)]) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;
        let old_tunnel_ports: std::collections::HashMap<i64, Option<i32>> =
            sqlx::query_as::<_, (i64, Option<i32>)>(
                "SELECT device_group_id, tunnel_port FROM forward_rule_hops WHERE rule_id = $1",
            )
            .bind(rule_id)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();
        sqlx::query("DELETE FROM forward_rule_hops WHERE rule_id = $1")
            .bind(rule_id)
            .execute(&mut *tx)
            .await?;
        for (pos, (gid, port)) in hops.iter().enumerate() {
            sqlx::query(
                "INSERT INTO forward_rule_hops \
                 (rule_id, position, device_group_id, listen_port, tunnel_port) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(rule_id)
            .bind(pos as i32)
            .bind(gid)
            .bind(port)
            .bind(old_tunnel_ports.get(gid).copied().flatten())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn claim_rule_hop_tunnel_port(
        &self,
        hop_id: i64,
        port: i32,
    ) -> Result<Option<i32>, DbError> {
        let mut tx = self.pool.begin().await?;
        let Some(group_id): Option<i64> =
            sqlx::query_scalar("SELECT device_group_id FROM forward_rule_hops WHERE id=$1")
                .bind(hop_id)
                .fetch_optional(&mut *tx)
                .await?
        else {
            tx.commit().await?;
            return Ok(None);
        };
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(group_id)
            .execute(&mut *tx)
            .await?;
        let row: Option<(i64, Option<i32>)> = sqlx::query_as(
            "SELECT device_group_id,tunnel_port FROM forward_rule_hops WHERE id=$1 FOR UPDATE",
        )
        .bind(hop_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((locked_group_id, stored)) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        if locked_group_id != group_id {
            tx.rollback().await?;
            return Err(DbError::PortConflict);
        }
        if stored.is_some() {
            tx.commit().await?;
            return Ok(stored);
        }
        let conflict: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 WHERE \
             EXISTS (SELECT 1 FROM forward_rules WHERE device_group_in=$1 AND listen_port=$2 AND protocol IN ('tcp','tcp_udp')) \
             OR EXISTS (SELECT 1 FROM forward_rule_hops h JOIN forward_rules r ON r.id=h.rule_id \
               WHERE h.device_group_id=$1 AND h.listen_port=$2 AND r.protocol IN ('tcp','tcp_udp')) \
             OR EXISTS (SELECT 1 FROM forward_rule_hops WHERE id<>$3 AND device_group_id=$1 AND tunnel_port=$2) \
             OR EXISTS (SELECT 1 FROM tunnel_hops WHERE device_group_id=$1 AND listen_port=$2) \
             OR EXISTS (SELECT 1 FROM forward_rule_route_transitions \
               WHERE device_group_id=$1 AND listen_port=$2 \
                 AND expires_at>=EXTRACT(EPOCH FROM NOW())::BIGINT \
                 AND protocol IN ('tcp','tcp_udp')) LIMIT 1",
        )
        .bind(group_id).bind(port).bind(hop_id)
        .fetch_optional(&mut *tx)
        .await?;
        if conflict.is_some() {
            tx.rollback().await?;
            return Err(DbError::PortConflict);
        }
        sqlx::query("UPDATE forward_rule_hops SET tunnel_port=$1 WHERE id=$2")
            .bind(port)
            .bind(hop_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(port))
    }

    async fn list_rule_hops(
        &self,
        rule_id: i64,
    ) -> Result<Vec<relay_shared::models::ForwardRuleHop>, DbError> {
        let hops = sqlx::query_as(
            "SELECT * FROM forward_rule_hops WHERE rule_id = $1 ORDER BY position, id",
        )
        .bind(rule_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(hops)
    }

    async fn list_active_chain_hops_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<relay_shared::models::ForwardRuleHop>, DbError> {
        let hops = sqlx::query_as(
            "SELECT h.* FROM forward_rule_hops h \
             JOIN forward_rules fr ON fr.id = h.rule_id \
             JOIN users u ON fr.uid = u.id \
             WHERE h.device_group_id = $1 \
             AND fr.route_mode = 'chain' AND fr.tunnel_id IS NULL AND fr.paused = FALSE \
             AND u.banned = FALSE AND u.suspended = FALSE \
             AND EXISTS(SELECT 1 FROM device_groups entry \
               JOIN users entry_owner ON entry_owner.id=entry.uid \
               WHERE entry.id=fr.device_group_in AND entry.group_type IN ('in','both') \
                 AND entry_owner.admin=TRUE) \
             AND (u.admin = TRUE OR u.all_device_groups = TRUE OR EXISTS (\
               SELECT 1 FROM user_device_groups udg WHERE udg.user_id = u.id \
                 AND udg.device_group_id = fr.device_group_in)) \
             AND (u.traffic_limit = 0 OR u.traffic_used < u.traffic_limit) \
             AND (u.plan_expire_at IS NULL OR u.plan_expire_at > to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')) \
             ORDER BY h.rule_id, h.position",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(hops)
    }

    async fn list_active_chain_rules_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<ForwardRule>, DbError> {
        let mut rules: Vec<ForwardRule> = sqlx::query_as(
            "SELECT DISTINCT fr.* FROM forward_rules fr \
             JOIN forward_rule_hops h ON h.rule_id=fr.id \
             JOIN users u ON u.id=fr.uid \
             WHERE h.device_group_id=$1 AND fr.route_mode='chain' \
             AND fr.tunnel_id IS NULL AND fr.paused=FALSE \
             AND u.banned=FALSE AND u.suspended=FALSE \
             AND EXISTS(SELECT 1 FROM device_groups entry \
               JOIN users entry_owner ON entry_owner.id=entry.uid \
               WHERE entry.id=fr.device_group_in AND entry.group_type IN ('in','both') \
                 AND entry_owner.admin=TRUE) \
             AND (u.admin=TRUE OR u.all_device_groups=TRUE OR EXISTS (\
               SELECT 1 FROM user_device_groups udg WHERE udg.user_id=u.id \
                 AND udg.device_group_id=fr.device_group_in)) \
             AND (u.traffic_limit=0 OR u.traffic_used<u.traffic_limit) \
             AND (u.plan_expire_at IS NULL OR u.plan_expire_at>to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS')) \
             ORDER BY fr.id",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;
        let targets: Vec<ForwardRuleTarget> = sqlx::query_as(
            "SELECT DISTINCT rt.* FROM forward_rule_targets rt \
             JOIN forward_rules fr ON fr.id=rt.rule_id \
             JOIN forward_rule_hops h ON h.rule_id=fr.id \
             JOIN users u ON u.id=fr.uid \
             WHERE h.device_group_id=$1 AND fr.route_mode='chain' \
             AND fr.tunnel_id IS NULL AND fr.paused=FALSE \
             AND rt.enabled=TRUE AND u.banned=FALSE AND u.suspended=FALSE \
             AND EXISTS(SELECT 1 FROM device_groups entry \
               JOIN users entry_owner ON entry_owner.id=entry.uid \
               WHERE entry.id=fr.device_group_in AND entry.group_type IN ('in','both') \
                 AND entry_owner.admin=TRUE) \
             AND (u.admin=TRUE OR u.all_device_groups=TRUE OR EXISTS (\
               SELECT 1 FROM user_device_groups udg WHERE udg.user_id=u.id \
                 AND udg.device_group_id=fr.device_group_in)) \
             AND (u.traffic_limit=0 OR u.traffic_used<u.traffic_limit) \
             AND (u.plan_expire_at IS NULL OR u.plan_expire_at>to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS')) \
             ORDER BY rt.rule_id,rt.position,rt.id",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;
        let mut targets_by_rule: std::collections::HashMap<i64, Vec<ForwardRuleTarget>> =
            std::collections::HashMap::new();
        for target in targets {
            targets_by_rule
                .entry(target.rule_id)
                .or_default()
                .push(target);
        }
        for rule in &mut rules {
            rule.targets = targets_by_rule.remove(&rule.id).unwrap_or_default();
        }
        Ok(rules)
    }

    async fn find_rule_hop_at(
        &self,
        rule_id: i64,
        position: i32,
    ) -> Result<Option<relay_shared::models::ForwardRuleHop>, DbError> {
        let hop =
            sqlx::query_as("SELECT * FROM forward_rule_hops WHERE rule_id = $1 AND position = $2")
                .bind(rule_id)
                .bind(position)
                .fetch_optional(&self.pool)
                .await?;
        Ok(hop)
    }
}

impl PgRepository {
    async fn list_rule_hops_enriched(
        &self,
        rule_id: i64,
    ) -> Result<Vec<relay_shared::models::ForwardRuleHop>, DbError> {
        let mut hops = self.list_rule_hops(rule_id).await?;
        for hop in &mut hops {
            if let Some((name, host)) = sqlx::query_as::<_, (String, String)>(
                "SELECT name, connect_host FROM device_groups WHERE id = $1",
            )
            .bind(hop.device_group_id)
            .fetch_optional(&self.pool)
            .await?
            {
                hop.group_name = Some(name);
                hop.connect_host = Some(host);
            }
        }
        Ok(hops)
    }
}
