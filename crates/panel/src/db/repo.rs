// v0.4.3: Repository trait layer.
//
// Domain-specific traits (UserRepository, RuleRepository, ...) define the data
// access contract. The aggregate `Repository` trait combines them so handlers
// take a single `Arc<dyn Repository>` dependency.
//
// PR1: only SqliteRepository implements these traits. PR2 will add
// PgRepository (PostgreSQL) implementing the same traits.
//
// Design principles:
//   - Methods return domain models (User, ForwardRule, ...) — no DB types leak.
//   - Transactions are encapsulated inside methods (e.g. apply_traffic_batch,
//     reset_traffic) — no `begin()` / `Tx` leaks to handlers.
//   - Errors are DbError (unified codes), not raw sqlx::Error.
//   - Service-layer logic (config assembly, protocol derivation, stale sweep)
//     stays in the caller, NOT in the repository.
//
// dead_code: some trait methods in this module are part of the contract but
// not yet wired to a handler in PR1 (e.g. increment_user_traffic,
// delete_rules_by_uid). They're reachable through the trait object and will be
// used by future callers / PgRepository parity tests; silence the lints rather
// than delete the contract.
#![allow(dead_code)]

use async_trait::async_trait;
use relay_shared::models::{
    DeviceGroup, ForwardRule, ForwardRuleTarget, Order, Plan, SharedGroupSummary, Statistic,
    Tunnel, TunnelHop, TunnelProfile, User,
};
use relay_shared::protocol::{RuleTargetRequest, TrafficEntry};
use serde::Serialize;

use super::error::DbError;

/// PostgreSQL advisory-lock namespace for registration settings + user
/// provisioning. SQLite uses its single-writer lock for the same invariant.
pub const REGISTRATION_SETTINGS_LOCK_KEY: i64 = 0x5250_5345_5454;

// ── Resource scoping (v0.4.10 multi-user isolation) ──

/// The ownership scope a resource query is restricted to.
///
/// `All` = the caller may see/modify every row (administrators). `Owner(uid)`
/// = only rows whose `uid` column equals `uid`. This is the single type the
/// Repository layer uses to enforce per-user isolation; the API layer builds it
/// from the authenticated user (see `AuthUser::resource_scope` in middleware.rs)
/// and the db layer never imports from the api layer.
///
/// `Owner(uid)` is folded into the SQL WHERE clause (e.g.
/// `WHERE id = ? AND uid = ?`), so a miss — "row doesn't exist" vs "row belongs
/// to someone else" — is indistinguishable to the caller (both return None →
/// 404). That closes a resource-id existence oracle.
#[derive(Debug, Clone, Copy)]
pub enum ResourceScope {
    All,
    Owner(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupDeleteOutcome {
    Deleted,
    NotFound,
    InUse {
        rule_count: i64,
        tunnel_count: i64,
        fallback_group_count: i64,
        plan_count: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupUpdateResult {
    pub rows_affected: u64,
    /// Exact values observed and committed while the repository held its
    /// per-group write lock. None means the scoped row did not exist.
    pub blocked_protocols_before: Option<String>,
    pub blocked_protocols_after: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminUserPlanEditOutcome {
    PrepaidCyclesPresent,
    Updated,
    NotFound,
    AdminTarget,
    PlanChanged,
    ExpiryNotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanDeleteOutcome {
    Deleted,
    NotFound,
    RegistrationDefault,
    RegistrationAllowed,
    InUse { users: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileUpdateOutcome {
    Updated,
    NotFound,
    BuiltinReadOnly,
    BindingConflict { count: i64, sample: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileDeleteOutcome {
    Deleted,
    NotFound,
    BuiltinReadOnly,
    InUse { rules: i64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserProvisionOutcome {
    Created,
    RegistrationDisabled,
    PlanNotAllowed,
    PlanMissing(i64),
}

/// Complete, already-validated rule update passed from the service layer to a
/// repository.  Repositories apply every populated scalar/child-table field in
/// one transaction so callers never observe a half-updated forwarding graph.
#[derive(Debug, Default)]
pub struct RuleUpdateData {
    pub id: i64,
    pub owner_uid: Option<i64>,
    pub effective_device_group_in: i64,
    pub name: Option<String>,
    pub listen_port: Option<i32>,
    pub protocol: Option<String>,
    pub public_transport: Option<String>,
    pub node_transport: Option<String>,
    pub entry_transport: Option<String>,
    pub route_mode: Option<String>,
    pub ws_path: Option<Option<String>>,
    pub device_group_in: Option<i64>,
    pub device_group_out: Option<Option<i64>>,
    pub forward_mode: Option<String>,
    pub target_addr: Option<String>,
    pub target_port: Option<i32>,
    pub paused: Option<bool>,
    pub targets: Option<Vec<RuleTargetRequest>>,
    pub hops: Option<Vec<(i64, i32)>>,
    pub load_balance_strategy: Option<String>,
    pub rate_limits: Option<(i32, i32)>,
    pub connection_controls: Option<(i32, i32)>,
    pub tunnel_profile_id: Option<Option<i64>>,
    pub tunnel_id: Option<Option<i64>>,
}

impl RuleUpdateData {
    /// Pausing must remain possible even when a legacy rule references a
    /// topology/profile that no longer passes today's validation.  It is a
    /// single safe state transition; every resume or route edit still goes
    /// through the full transactional invariant checks.
    pub fn is_pause_only(&self) -> bool {
        self.paused == Some(true)
            && self.name.is_none()
            && self.listen_port.is_none()
            && self.protocol.is_none()
            && self.public_transport.is_none()
            && self.node_transport.is_none()
            && self.entry_transport.is_none()
            && self.route_mode.is_none()
            && self.ws_path.is_none()
            && self.device_group_in.is_none()
            && self.device_group_out.is_none()
            && self.forward_mode.is_none()
            && self.target_addr.is_none()
            && self.target_port.is_none()
            && self.targets.is_none()
            && self.hops.is_none()
            && self.load_balance_strategy.is_none()
            && self.rate_limits.is_none()
            && self.connection_controls.is_none()
            && self.tunnel_profile_id.is_none()
            && self.tunnel_id.is_none()
    }
}

impl ResourceScope {
    /// `Some(uid)` when scoped to one owner, `None` when unscoped (admin).
    /// Repository impls use this to pick the scoped vs unscoped SQL branch.
    pub fn owner_id(&self) -> Option<i64> {
        match self {
            ResourceScope::All => None,
            ResourceScope::Owner(uid) => Some(*uid),
        }
    }
}

/// Scope for tunnel-profile reads. Distinct from [`ResourceScope`] because
/// profile isolation is by usage-context, not ownership:
/// - `AvailableTemplates`: templates available for rule selection (ws/tls_simple,
///   builtin + admin-created custom). Used by `GET /tunnel-profiles` so any
///   logged-in user can select a template for their rules.
/// - `ManageableCustomTemplates`: custom templates the admin can manage
///   (is_builtin = false, ws/tls_simple only). Used by `GET /admin/tunnel-profiles`.
/// - `All`: internal use (config generation, audit, migration).
///
/// v0.4.11 PR1: replaced `BuiltinOnly` with context-based scopes. A regular
/// user may now select any available WS/TLS Simple template (builtin or admin-
/// created custom), not just builtin ones.
#[derive(Debug, Clone, Copy)]
pub enum ProfileScope {
    /// Internal: all profiles (config generation, audit, migration).
    All,
    /// Available for rule selection: ws/tls_simple, builtin + admin custom.
    AvailableTemplates,
    /// Manageable custom templates: is_builtin=false, ws/tls_simple only.
    ManageableCustomTemplates,
}

// ── User ──

#[async_trait]
pub trait UserRepository: Send + Sync {
    /// Login lookup: username must exist AND not be banned.
    async fn find_by_username_not_banned(&self, username: &str) -> Result<Option<User>, DbError>;
    /// Register existing check: username exists (regardless of banned).
    async fn find_by_username(&self, username: &str) -> Result<Option<User>, DbError>;
    /// Load full user by id.
    async fn find_by_id(&self, id: i64) -> Result<Option<User>, DbError>;
    /// Password hash for change_password.
    async fn find_password_by_id(&self, id: i64) -> Result<Option<String>, DbError>;
    /// banned flag for auth extractor. Returns None if user doesn't exist.
    async fn find_banned_by_id(&self, id: i64) -> Result<Option<bool>, DbError>;
    /// v0.4.10 PR4: the auth state the middleware needs in ONE query —
    /// (banned, token_version, must_change_password). None = user deleted.
    /// Replaces three separate lookups per request.
    async fn find_auth_state_by_id(&self, id: i64) -> Result<Option<(bool, i64, bool)>, DbError>;
    /// Check if user is admin (returns None if not found or not admin).
    async fn is_admin(&self, id: i64) -> Result<bool, DbError>;
    /// Check if user exists by id.
    async fn exists_by_id(&self, id: i64) -> Result<bool, DbError>;
    /// Insert a new user (register).
    async fn insert_user(
        &self,
        username: &str,
        password_hash: &str,
        plan_id: i64,
    ) -> Result<(), DbError>;
    /// v0.4.10 PR3: register a user whose quota fields (max_rules,
    /// traffic_limit, speed_limit, ip_limit) are inherited ATOMICALLY from the
    /// plan via `INSERT ... SELECT`. This closes the race where a separate
    /// "validate plan then insert" sequence could see the plan change (or be
    /// deleted) between the two steps. Returns rows_affected: 0 means the plan
    /// does not exist (the SELECT matched no row) and no user was created —
    /// the caller surfaces this as a registration failure. A UNIQUE violation
    /// on username still surfaces as `DbError::UniqueViolation` (→ 409).
    async fn insert_user_from_plan(
        &self,
        username: &str,
        password_hash: &str,
        plan_id: i64,
    ) -> Result<u64, DbError>;
    /// Public signup with registration-enabled, default/explicit plan choice,
    /// allowed-list membership, plan quota copy, and INSERT checked atomically.
    async fn insert_public_registered_user(
        &self,
        username: &str,
        password_hash: &str,
        requested_plan_id: Option<i64>,
    ) -> Result<UserProvisionOutcome, DbError>;
    /// Administrator provisioning uses the default plan current at commit
    /// time (or fallback id 1 when settings have not yet been seeded).
    async fn insert_admin_user_from_default(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<UserProvisionOutcome, DbError>;
    /// Update password.
    async fn update_password(&self, id: i64, new_hash: &str) -> Result<u64, DbError>;
    /// v0.4.10 PR4: self-service password change. Atomically compares the hash
    /// that was verified by the handler, sets the new hash, bumps token_version
    /// (revoking all sessions), and clears must_change_password. The compare-
    /// and-swap prevents an in-flight old-password request from overwriting a
    /// concurrent administrator reset. Returns 0 when the account or verified
    /// credential changed before the write.
    async fn change_own_password(
        &self,
        id: i64,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<u64, DbError>;
    /// v0.4.10 PR4: admin password reset. Atomically sets the new hash, bumps
    /// token_version (revoking the target's sessions), and sets
    /// must_change_password to the given value (so a temporary password forces
    /// a change on first use). The write also checks that the target is not a
    /// different administrator, closing a promotion race after bcrypt work.
    /// Returns rows affected (0 = missing or protected target).
    /// Server-side logout: bump token_version so every JWT issued to this
    /// user so far stops authenticating. Returns rows affected.
    async fn revoke_sessions(&self, id: i64) -> Result<u64, DbError>;
    async fn admin_reset_password(
        &self,
        actor_id: i64,
        id: i64,
        new_hash: &str,
        must_change_password: bool,
    ) -> Result<u64, DbError>;
    /// Dynamic field update (balance/max_rules/traffic_limit/banned).
    /// v0.4.10 PR4: when `banned` is set to `Some(true)`, the same UPDATE also
    /// bumps token_version so the ban instantly revokes the user's JWTs (the
    /// per-request banned check already blocks them, but bumping keeps the
    /// revocation signal uniform with admin-reset / self-change).
    async fn update_user_fields(
        &self,
        id: i64,
        balance: Option<&str>,
        max_rules: Option<i32>,
        traffic_limit: Option<i64>,
        banned: Option<bool>,
        suspended: Option<bool>,
    ) -> Result<u64, DbError>;
    /// Edit expiry or remove the current plan without charging. The expected
    /// plan id is checked while the user row is locked, so a stale admin view
    /// cannot overwrite/remove a concurrently purchased plan. Clear also
    /// revokes group authorization and pauses active rules in the same tx.
    async fn admin_edit_user_plan(
        &self,
        user_id: i64,
        expected_plan_id: i64,
        clear: bool,
        plan_expire_at: Option<&str>,
    ) -> Result<AdminUserPlanEditOutcome, DbError>;
    /// Toggle recurring billing for the user's current monthly plan. Disabling
    /// is always allowed; enabling fails closed unless the current plan is
    /// still a monthly plan at the time of the update.
    async fn set_plan_auto_renew(
        &self,
        user_id: i64,
        enabled: bool,
    ) -> Result<PlanAutoRenewUpdateOutcome, DbError> {
        self.set_plan_auto_renew_guarded(user_id, enabled, None, None, None)
            .await
    }
    /// HTTP-facing variant that atomically compares the plan id, price and
    /// billing revision shown to the user before recording a recurring-charge
    /// authorization. Internal callers may use `set_plan_auto_renew` when no
    /// stale-view guard is required.
    async fn set_plan_auto_renew_guarded(
        &self,
        user_id: i64,
        enabled: bool,
        expected_price: Option<&str>,
        expected_revision: Option<i64>,
        expected_plan_id: Option<i64>,
    ) -> Result<PlanAutoRenewUpdateOutcome, DbError>;
    /// Increment user traffic_used (called inside traffic batch tx).
    async fn increment_user_traffic(&self, id: i64, delta: i64) -> Result<(), DbError>;
    /// Reset traffic_used to 0 for user AND their rules (atomic).
    /// Returns rows affected on the user row (0 = user not found); the rule
    /// reset is skipped and the transaction rolled back for a missing target.
    async fn reset_traffic(&self, id: i64) -> Result<u64, DbError>;
    /// Delete user (only if not admin). Returns rows affected (0 = not found or admin).
    async fn delete_non_admin(&self, id: i64) -> Result<u64, DbError>;
    /// Delete a non-admin user AND all their owned resources (rules,
    /// tunnel_profiles, device_groups) in ONE transaction. Returns rows affected
    /// on the users table (0 = not found or admin → nothing deleted, fully rolled
    /// back). Replaces the old non-transactional cascade that missed
    /// tunnel_profiles and could leave a half-deleted account.
    async fn delete_user_cascade(&self, uid: i64) -> Result<u64, DbError>;
    /// List all users (public projection, no password).
    async fn list_users_public(&self) -> Result<Vec<crate::api::admin::UserPublic>, DbError>;
    /// Atomically replace the seeded/legacy initial administrator password.
    /// The expected hash is compared byte-for-byte so concurrent panel
    /// instances cannot both publish different first-install credentials.
    /// Returns rows affected (0 means another instance already initialized it).
    async fn replace_initial_admin_password(
        &self,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<u64, DbError>;
}

// ── Rule (forward_rules) ──

#[async_trait]
pub trait RuleRepository: Send + Sync {
    async fn list_rules(&self, scope: &ResourceScope) -> Result<Vec<ForwardRule>, DbError>;
    /// Look up a single rule by id within the scope. None = no such rule OR a
    /// rule that exists but is outside the caller's scope (indistinguishable,
    /// by design — closes a resource-id existence oracle).
    async fn find_rule_by_id(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<ForwardRule>, DbError>;
    /// List all target rows for a rule (within scope), ordered by position.
    async fn list_rule_targets(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
    ) -> Result<Vec<ForwardRuleTarget>, DbError>;
    /// List enabled target rows for a rule (within scope), ordered by position.
    async fn list_enabled_rule_targets(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
    ) -> Result<Vec<ForwardRuleTarget>, DbError>;
    /// Replace all targets for an existing rule (within scope). Positions are
    /// assigned by input order.
    async fn replace_rule_targets(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        targets: &[RuleTargetRequest],
    ) -> Result<(), DbError>;
    /// Update a rule's load-balancing strategy (within scope). Returns rows affected.
    async fn set_rule_load_balance_strategy(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        strategy: &str,
    ) -> Result<u64, DbError>;
    /// Update a rule's per-rule upload/download Mbps caps (0 = unlimited),
    /// within scope.
    async fn set_rule_rate_limits(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        upload_limit_mbps: i32,
        download_limit_mbps: i32,
    ) -> Result<u64, DbError>;
    /// v1.2.0: update a rule's connection cap (0 = unlimited) and scheduled
    /// restart interval in minutes (0 = off), within scope.
    ///
    /// Written together because they are one form section and one semantic
    /// concern — "how this rule sheds load". The caller validates
    /// `auto_restart_minutes` against `MIN_AUTO_RESTART_MINUTES` first; this
    /// layer stores what it is given.
    async fn set_rule_connection_controls(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        max_connections: i32,
        auto_restart_minutes: i32,
    ) -> Result<u64, DbError>;
    /// v1.2.0: rules with a scheduled restart enabled (`auto_restart_minutes >
    /// 0`) that are not paused. Returns (rule_id, device_group_in,
    /// auto_restart_minutes) — everything the scheduler needs to fan a restart
    /// out to the rule's nodes, without loading whole rules every tick.
    async fn list_auto_restart_rules(&self) -> Result<Vec<(i64, i64, i32)>, DbError>;
    /// Bind (or unbind, when profile_id is None) a rule to a tunnel profile,
    /// within scope.
    async fn set_rule_tunnel_profile(
        &self,
        rule_id: i64,
        scope: &ResourceScope,
        profile_id: Option<i64>,
    ) -> Result<u64, DbError>;
    /// v0.4.11 PR4: the (listen_port, protocol) pairs already in use on a
    /// specific inbound group. Used by auto_assign_port to pick a free port
    /// scoped to the rule's device_group_in — different groups (and different
    /// users sharing the same group's pool) are evaluated independently.
    async fn list_group_port_protocols(
        &self,
        device_group_in: i64,
    ) -> Result<Vec<(i32, String)>, DbError>;
    /// v1.2.x: the auto-assign port pool configured on a device group
    /// (`device_groups.port_range`, e.g. "10000-65535"). `auto_assign_port`
    /// parses this to bound its search. Returns `None` when the group id
    /// doesn't exist (the caller falls back to the default pool).
    async fn group_port_range(&self, group_id: i64) -> Result<Option<String>, DbError>;
    /// Count rules for a user (quota reporting).
    async fn count_by_uid(&self, uid: i64) -> Result<i64, DbError>;
    /// Get max_rules for a user (quota ceiling; 0 = unlimited).
    async fn max_rules_for_uid(&self, uid: i64) -> Result<i32, DbError>;
    /// Insert a rule with quota guard AND port-conflict guard, in ONE
    /// transaction. The port check is socket-type aware (TCP-bearing rules
    /// conflict with TCP-bearing, UDP-bearing with UDP-bearing) and scoped to
    /// device_group_in.
    ///
    /// Returns `Ok(1)` on success, `Ok(0)` if the user's max_rules quota is
    /// exhausted, `Err(DbError::PortConflict)` if the port is already occupied
    /// on the group by a conflicting socket type, or `Err(DbError::UniqueViolation)`
    /// as the DB-layer backstop (partial unique index) when a concurrent insert
    /// won the race.
    ///
    /// Concurrency: SQLite uses BEGIN IMMEDIATE (acquire the write lock up
    /// front); PostgreSQL takes a per-group advisory xact lock plus the
    /// existing user-row FOR UPDATE quota lock.
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<u64, DbError>;

    /// v1.2: create a rule AND write its targets / load-balance strategy /
    /// rate limits / tunnel profile in ONE transaction, returning the new
    /// rule's id directly.
    ///
    /// This supersedes the old `insert_quota_guarded`-then-`list_rules`-by-
    /// `listen_port`-lookup dance for `create_rule`. The old lookup keyed only
    /// on `(owner_uid, listen_port)` and ignored `device_group_in`, so when two
    /// inbound groups (both legal owners of the same listen_port under the
    /// per-group partial unique index) reused a port, the lookup returned the
    /// WRONG rule and the targets/LB/limits were written to it. Returning the
    /// id from the INSERT itself closes that bug, and putting every write in
    /// one transaction means a mid-creation failure leaves no half-rule.
    ///
    /// Returns:
    /// - `Ok(Some(id))` — rule created; the id is the freshly inserted row.
    /// - `Ok(None)` — the owner's max_rules quota is exhausted (the
    ///   quota-guarded INSERT matched 0 rows); no row was written.
    /// - `Err(DbError::PortConflict)` — listen_port already occupied on the
    ///   inbound group by a conflicting socket type.
    /// - `Err(DbError::UniqueViolation)` — DB-layer backstop (partial unique
    ///   index) when a concurrent creator won the race.
    ///
    /// `load_balance_strategy` is the stable DB string ("first"/"round_robin"/
    /// "failover"); it is only written when it differs from "first" (mirrors
    /// the service's existing behaviour, since "first" is the column default).
    /// `hops` are inserted in the same transaction as the rule and its targets,
    /// so a hop write failure rolls the entire creation back. `upload_limit_mbps`
    /// / `download_limit_mbps` are only written when either
    /// is non-zero (0 = unlimited = the column default). `tunnel_profile_id` is
    /// only written when `Some`.
    #[allow(clippy::too_many_arguments)]
    async fn create_rule_full(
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
        targets: &[RuleTargetRequest],
        hops: &[(i64, i32)],
        load_balance_strategy: &str,
        upload_limit_mbps: i32,
        download_limit_mbps: i32,
        tunnel_profile_id: Option<i64>,
    ) -> Result<Option<i64>, DbError> {
        self.create_rule_full_with_tunnel(
            name,
            uid,
            listen_port,
            protocol,
            public_transport,
            node_transport,
            route_mode,
            entry_transport,
            ws_path,
            device_group_in,
            device_group_out,
            forward_mode,
            target_addr,
            target_port,
            targets,
            hops,
            load_balance_strategy,
            upload_limit_mbps,
            download_limit_mbps,
            tunnel_profile_id,
            None,
            0,
            0,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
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
        targets: &[RuleTargetRequest],
        hops: &[(i64, i32)],
        load_balance_strategy: &str,
        upload_limit_mbps: i32,
        download_limit_mbps: i32,
        tunnel_profile_id: Option<i64>,
        tunnel_id: Option<i64>,
        max_connections: i32,
        auto_restart_minutes: i32,
    ) -> Result<Option<i64>, DbError>;
    /// Find (protocol, public_transport) for effective-combo validation, scoped.
    async fn find_transport_by_id(
        &self,
        id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<(String, String)>, DbError>;
    /// Find device_group_out for update_rule, scoped.
    async fn find_device_group_out_by_id(
        &self,
        id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<Option<i64>>, DbError>;
    /// Dynamic update of rule fields, scoped. Returns rows affected.
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<u64, DbError>;
    /// Apply a complete rule patch atomically, including targets, hops and all
    /// auxiliary control columns. Returns the number of matching rule rows.
    async fn update_rule_full(&self, update: &RuleUpdateData) -> Result<u64, DbError>;
    /// Increment rule traffic (upload, download).
    async fn increment_rule_traffic(
        &self,
        id: i64,
        upload: u64,
        download: u64,
    ) -> Result<(), DbError>;
    /// Find rule owner (rule_id, uid) for traffic report ownership check.
    async fn find_rule_owner(
        &self,
        rule_id: i64,
        device_group_in: i64,
    ) -> Result<Option<(i64, i64)>, DbError>;
    /// Delete rule by id, scoped. Returns rows affected.
    async fn delete_rule(&self, id: i64, scope: &ResourceScope) -> Result<u64, DbError>;
    /// Delete all rules for a user (cascade cleanup).
    async fn delete_rules_by_uid(&self, uid: i64) -> Result<u64, DbError>;
    /// List active rules for config build (the JOIN+filter query).
    /// This returns raw ForwardRule rows; config assembly is service-layer.
    /// For multi-hop chain: returns rules whose **entry** is this group
    /// (`device_group_in`), including chain entry hops. Intermediate/exit
    /// placements are loaded via [`list_active_chain_hops_for_group`].
    async fn list_active_for_config(&self, group_id: i64) -> Result<Vec<ForwardRule>, DbError>;

    /// Replace all hops for a chain rule (delete + insert in order).
    /// `hops` is `(device_group_id, listen_port)` ordered by position 0..n-1.
    async fn replace_rule_hops(&self, rule_id: i64, hops: &[(i64, i32)]) -> Result<(), DbError>;

    /// Atomically claim a dedicated TCP tunnel port for one hop if it does not
    /// have one yet, then return the stored value. Concurrent config builds for
    /// the same hop converge on the first successful claim.
    async fn claim_rule_hop_tunnel_port(
        &self,
        hop_id: i64,
        port: i32,
    ) -> Result<Option<i32>, DbError>;

    /// List hops for a rule ordered by position ascending.
    async fn list_rule_hops(
        &self,
        rule_id: i64,
    ) -> Result<Vec<relay_shared::models::ForwardRuleHop>, DbError>;

    /// Active chain hop placements for this device group (any position).
    /// Used when building node config so intermediate/exit groups receive
    /// listeners. Includes the owning rule's user gating (banned/suspended/quota/expiry).
    async fn list_active_chain_hops_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<relay_shared::models::ForwardRuleHop>, DbError>;

    /// Active custom-chain rules that place any hop on this device group.
    /// Implementations batch-populate `ForwardRule.targets` so config assembly
    /// does not perform one target lookup per exit listener.
    async fn list_active_chain_rules_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<ForwardRule>, DbError>;

    /// Look up a single hop's next sibling (position + 1) for a rule, if any.
    async fn find_rule_hop_at(
        &self,
        rule_id: i64,
        position: i32,
    ) -> Result<Option<relay_shared::models::ForwardRuleHop>, DbError>;
}

// ── Group (device_groups) ──

#[async_trait]
pub trait GroupRepository: Send + Sync {
    /// Returns all groups the caller has access to, scoped by ownership.
    /// Non-admins see only their own groups.
    async fn list_groups(&self, scope: &ResourceScope) -> Result<Vec<DeviceGroup>, DbError>;
    /// v0.4.12 PR1: returns a summary of ADMIN-owned inbound-capable (`in` or
    /// `both`) groups,
    /// available for ANY regular user to attach rules to — independent of
    /// whether the user already has rules. Admins get an empty list (they manage
    /// groups directly, not via shared infrastructure). Never includes sensitive
    /// fields (token, uid, config, fallback_group). The companion node-status
    /// aggregation is done in the handler layer over the `node_status:*` kvs
    /// keys (there is NO node_status table), so it is NOT a Repository method.
    async fn list_shared_groups(
        &self,
        uid: i64,
        is_admin: bool,
    ) -> Result<Vec<SharedGroupSummary>, DbError>;
    async fn find_by_token(&self, token: &str) -> Result<Option<DeviceGroup>, DbError>;
    /// Non-secret monotonic token generations for control-plane revocation.
    async fn list_group_credential_revisions(&self) -> Result<Vec<(i64, i64)>, DbError>;
    /// Look up a group by id within the scope. None = no such group OR a group
    /// outside the caller's scope (indistinguishable → 404).
    async fn find_by_id(
        &self,
        id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<DeviceGroup>, DbError>;
    async fn find_name_by_id(
        &self,
        id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<String>, DbError>;
    #[allow(clippy::too_many_arguments)]
    async fn insert_group(
        &self,
        name: &str,
        group_type: &str,
        token: &str,
        uid: i64,
        connect_host: &str,
        port_range: &str,
        rate: f64,
        hidden: bool,
        blocked_protocols: &str,
    ) -> Result<(), DbError>;
    async fn find_by_token_after_insert(&self, token: &str)
        -> Result<Option<DeviceGroup>, DbError>;
    #[allow(clippy::too_many_arguments)]
    async fn update_group_fields(
        &self,
        id: i64,
        scope: &ResourceScope,
        name: Option<&str>,
        group_type: Option<&str>,
        connect_host: Option<&str>,
        port_range: Option<&str>,
        rate: Option<f64>,
        hidden: Option<bool>,
        blocked_protocols: Option<&str>,
    ) -> Result<GroupUpdateResult, DbError>;
    async fn update_group_token(
        &self,
        id: i64,
        scope: &ResourceScope,
        new_token: &str,
    ) -> Result<u64, DbError>;
    /// v1.0.4: count how many forward_rules reference this group via
    /// device_group_in, device_group_out, or a chain hop. Used as a
    /// pre-delete safety check so the admin sees a clear 409 instead of
    /// a cryptic FK violation or orphaned references.
    async fn count_rules_by_group(&self, id: i64) -> Result<i64, DbError>;
    async fn delete_group(&self, id: i64, scope: &ResourceScope) -> Result<u64, DbError>;
    /// Administrator deletion with the existence check, rule/tunnel reference
    /// counts and DELETE serialized in one repository transaction.
    async fn delete_group_checked(&self, id: i64) -> Result<GroupDeleteOutcome, DbError>;
    async fn delete_groups_by_uid(&self, uid: i64) -> Result<u64, DbError>;
    /// v1.0.8: list all inbound-capable device groups (`in` or `both`). Used by the
    /// purchase flow to compute the authorized set when grant_all_groups=true
    /// — in that mode the user gains access to every inbound group, so rules
    /// bound to inbound groups are NOT paused.
    async fn list_all_inbound_group_ids(&self) -> Result<Vec<i64>, DbError>;
    /// v1.0.8: resolve device-group NAMES for the given ids, for display (e.g.
    /// the account page's "可用线路" and the shop's plan-grant hint). Unlike
    /// `list_shared_groups`, this is NOT filtered by ownership/authorization —
    /// callers already know the ids are safe to show to the caller (their own
    /// authorized set, or a plan's grant set). Order is not guaranteed; callers
    /// that need it presented in `ids` order should sort client-side.
    async fn list_group_names_by_ids(&self, ids: &[i64]) -> Result<Vec<String>, DbError>;
}

// ── v1.0.7: per-user device-group authorization ──
// Replaces the v1.0.4 user-permission-group layer (user → named group →
// device-group allowlist) with a direct user ↔ device_group link plus a
// per-user `all_device_groups` flag. Admins are always treated as all-allowed.

/// Complete administrator edit for a user. The scalar user fields and the
/// authorization fields belong to one logical operation and therefore must be
/// committed (or rolled back) together.
#[derive(Debug, Clone, Copy, Default)]
pub struct AdminUserUpdate<'a> {
    pub actor_id: Option<i64>,
    pub balance: Option<&'a str>,
    pub expected_balance: Option<&'a str>,
    pub max_rules: Option<i32>,
    pub traffic_limit: Option<i64>,
    pub banned: Option<bool>,
    pub suspended: Option<bool>,
    pub all_device_groups: Option<bool>,
    pub device_group_ids: Option<&'a [i64]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminUserUpdateOutcome {
    pub paused_rules: u64,
}

#[async_trait]
pub trait DeviceGroupAuthRepository: Send + Sync {
    /// List the device-group IDs explicitly assigned to this user (the raw
    /// `user_device_groups` rows). Does NOT expand `all_device_groups`; use
    /// `authorized_device_group_ids` for the effective set. For the admin UI.
    async fn list_user_device_groups(&self, user_id: i64) -> Result<Vec<i64>, DbError>;
    /// Replace a user's explicit device-group assignments (clear + re-insert).
    async fn set_user_device_groups(
        &self,
        user_id: i64,
        device_group_ids: &[i64],
    ) -> Result<(), DbError>;
    /// Set the per-user `all_device_groups` flag. Returns rows affected
    /// (0 = user not found).
    async fn set_user_all_device_groups(&self, user_id: i64, all: bool) -> Result<u64, DbError>;
    /// Atomically update a user's editable scalar fields, authorization flag,
    /// explicit device-group assignments, and pause rules that fall outside
    /// the resulting authorization. `None` means the user did not exist.
    async fn update_user_with_authorization(
        &self,
        user_id: i64,
        update: AdminUserUpdate<'_>,
    ) -> Result<Option<AdminUserUpdateOutcome>, DbError>;
    /// Effective set of inbound-capable (`in` or `both`) device-group IDs the user may use:
    /// admins and `all_device_groups` users get ALL administrator-managed,
    /// inbound-capable groups; everyone else gets only valid explicit
    /// assignments. Empty = cannot forward.
    async fn authorized_device_group_ids(&self, user_id: i64) -> Result<Vec<i64>, DbError>;
    /// v1.0.4: pause all of `user_id`'s rules whose device_group_in is NOT in
    /// `allowed_group_ids` (the user lost authorization for that group). Rules
    /// are paused, never deleted, so an admin can re-authorize and resume them.
    /// An empty `allowed_group_ids` pauses ALL the user's rules. Returns the
    /// number of rules newly paused (0 = nothing to do, skip node broadcast).
    async fn pause_rules_outside_groups(
        &self,
        user_id: i64,
        allowed_group_ids: &[i64],
    ) -> Result<u64, DbError>;
    /// Whether the user is subject to device-group restriction — i.e. a
    /// non-admin without `all_device_groups`. The rule API uses this to decide
    /// whether to enforce the allowlist. Admins / all-device-groups users → false.
    async fn is_user_restricted(&self, user_id: i64) -> Result<bool, DbError>;
}

// ── Tunnel Profile ──

#[async_trait]
pub trait TunnelProfileRepository: Send + Sync {
    async fn list_profiles(&self, scope: &ProfileScope) -> Result<Vec<TunnelProfile>, DbError>;
    async fn find_builtin_flag_by_id(
        &self,
        id: i64,
        scope: &ResourceScope,
    ) -> Result<Option<bool>, DbError>;
    async fn find_by_name(&self, name: &str) -> Result<Option<TunnelProfile>, DbError>;
    /// Look up a full profile row by id, scoped by builtin-ness (NOT ownership —
    /// see [`ProfileScope`]). `None` = no such profile OR outside scope
    /// (indistinguishable, so a caller can't tell "exists but foreign" from
    /// "doesn't exist").
    ///
    /// v0.4.10 fix: the scope was previously `ResourceScope` (owner-based), but
    /// tunnel-profile isolation is by builtin-ness per the v0.4.10 roadmap §5:
    /// a regular user may bind ONLY builtin profiles, an admin may bind any.
    /// The scoping decision is made by the CALLER based on the RULE OWNER's
    /// role (not the operator's), so an admin creating a rule on behalf of a
    /// regular user is still restricted to builtin profiles for that rule.
    /// Internal consistency checks (e.g. protocol-vs-bound-profile validation)
    /// and node-config builds use `ProfileScope::All` since they must resolve
    /// the real binding without leaking existence to the user.
    async fn find_profile_by_id(
        &self,
        id: i64,
        scope: &ProfileScope,
    ) -> Result<Option<TunnelProfile>, DbError>;
    /// Count rules currently bound to this profile (for delete-protection),
    /// scoped.
    async fn count_rules_by_profile(
        &self,
        profile_id: i64,
        scope: &ResourceScope,
    ) -> Result<i64, DbError>;
    /// List the stored protocols of rules bound to this profile (for
    /// transport-change validation: a new transport must be compatible with
    /// every referencing rule's protocol), scoped.
    async fn list_rule_protocols_by_profile(
        &self,
        profile_id: i64,
        scope: &ResourceScope,
    ) -> Result<Vec<String>, DbError>;
    #[allow(clippy::too_many_arguments)]
    async fn insert_profile(
        &self,
        name: &str,
        transport: &str,
        tls_mode: &str,
        ws_path: &str,
        host_header: &str,
        sni: &str,
        uid: i64,
    ) -> Result<(), DbError>;
    #[allow(clippy::too_many_arguments)]
    async fn update_profile_fields(
        &self,
        id: i64,
        scope: &ResourceScope,
        name: Option<&str>,
        transport: Option<&str>,
        tls_mode: Option<&str>,
        ws_path: Option<&str>,
        host_header: Option<&str>,
        sni: Option<&str>,
    ) -> Result<u64, DbError>;
    async fn delete_profile(&self, id: i64, scope: &ResourceScope) -> Result<u64, DbError>;
    /// Administrator profile edit with builtin protection and bound-rule
    /// compatibility checked under the same lock/transaction as the update.
    #[allow(clippy::too_many_arguments)]
    async fn update_profile_checked(
        &self,
        id: i64,
        name: Option<&str>,
        transport: Option<&str>,
        tls_mode: Option<&str>,
        ws_path: Option<&str>,
        host_header: Option<&str>,
        sni: Option<&str>,
    ) -> Result<ProfileUpdateOutcome, DbError>;
    /// Administrator deletion with builtin/reference checks serialized with
    /// the DELETE. Rule writers share-lock the selected profile in their tx.
    async fn delete_profile_checked(&self, id: i64) -> Result<ProfileDeleteOutcome, DbError>;
}

// ── Reusable preset tunnels ──

/// A retired entry keeps accounting authority only while a node with an
/// established TCP stream renews it through status reports. Five minutes is
/// long enough for several default poll cycles and bounds authority after the
/// final stream closes or the old node disappears.
pub const ENTRY_DRAIN_LEASE_TTL_SECS: i64 = 5 * 60;
/// Absolute ceiling for one retired-entry drain lease, measured from when it
/// was minted. Renewals extend it in TTL steps only up to this bound, so a
/// retired (possibly compromised) node cannot keep cross-group accounting
/// authority alive forever by reporting a stream that never closes.
pub const MAX_ENTRY_DRAIN_LEASE_SECS: i64 = 60 * 60;
/// Active route changes keep the previous downstream listeners/routes valid
/// long enough for independently polling nodes to converge. This is not an
/// accounting or authorization lease and is deliberately much shorter than an
/// established-connection drain lease.
pub const ROUTE_TRANSITION_LEASE_TTL_SECS: i64 = 60;
/// Online nodes receive an immediate staging push and a second activation push
/// after this delay. Periodic polling is the fallback if the panel restarts.
pub const ROUTE_TRANSITION_STAGE_SECS: i64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelDeleteOutcome {
    Deleted,
    NotFound,
    InUse(i64),
}

#[async_trait]
pub trait TunnelRepository: Send + Sync {
    async fn list_tunnels(&self) -> Result<Vec<Tunnel>, DbError>;
    async fn find_tunnel_by_id(&self, id: i64) -> Result<Option<Tunnel>, DbError>;
    async fn list_tunnel_hops(&self, tunnel_id: i64) -> Result<Vec<TunnelHop>, DbError>;
    /// Count distinct preset tunnels whose path references a device group.
    /// Kept separate from rule references so group-deletion errors can tell
    /// operators exactly which kind of resource must be migrated first.
    async fn count_tunnels_by_group(&self, group_id: i64) -> Result<i64, DbError>;
    async fn count_rules_by_tunnel(&self, tunnel_id: i64) -> Result<i64, DbError>;
    async fn list_tunnel_rule_owners(&self, tunnel_id: i64) -> Result<Vec<(i64, i64)>, DbError>;
    /// Insert the route and all hop rows atomically. `hops` is the complete
    /// ordered path; entry port is None, all later ports are Some. The method
    /// serializes allocation against rule/tunnel writers and performs the final
    /// TCP socket-conflict check inside the transaction.
    async fn create_tunnel_full(
        &self,
        name: &str,
        enabled: bool,
        shared: bool,
        uid: i64,
        hops: &[(i64, Option<i32>)],
    ) -> Result<i64, DbError>;
    /// Update only the supplied scalar fields and, when present, replace the
    /// complete path atomically. `expected_hops` is the caller's snapshot used
    /// to reject a stale path replacement instead of overwriting a concurrent
    /// administrator edit. Scalar-only updates never rewrite hop rows.
    async fn update_tunnel_full(
        &self,
        id: i64,
        name: Option<&str>,
        enabled: Option<bool>,
        shared: Option<bool>,
        hops: Option<&[(i64, Option<i32>)]>,
        expected_hops: Option<&[(i64, Option<i32>)]>,
    ) -> Result<u64, DbError>;
    /// Atomically distinguish a missing tunnel from one that is still bound.
    async fn delete_tunnel(&self, id: i64) -> Result<TunnelDeleteOutcome, DbError>;
    /// Active, user-gated rules bound to one enabled tunnel.
    async fn list_active_rules_for_tunnel(
        &self,
        tunnel_id: i64,
    ) -> Result<Vec<ForwardRule>, DbError>;
    /// Active, user-gated rules for every enabled tunnel touching one group.
    /// Used by node config generation to avoid querying rules once per tunnel.
    async fn list_active_tunnel_rules_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<ForwardRule>, DbError>;
    /// Enabled tunnels that have any hop on a node's group.
    async fn list_enabled_tunnels_for_group(&self, group_id: i64) -> Result<Vec<Tunnel>, DbError>;
    /// Group id/token pairs for an exact path snapshot. Internal node config
    /// material only; callers must never expose the tokens through APIs.
    async fn list_group_tokens(&self, group_ids: &[i64]) -> Result<Vec<(i64, String)>, DbError>;
    /// Every disabled, still-bound tunnel. The id-only termination set is sent
    /// to all nodes: an offline node may still hold a connection from a hop that
    /// was removed after the tunnel was disabled, so current-path membership is
    /// not sufficient to identify every runtime that must be killed.
    async fn list_disabled_bound_tunnel_ids(&self) -> Result<Vec<i64>, DbError>;
    /// Active rules whose preset-tunnel entry previously used this group.
    /// Their old public listeners are gone, but established TCP connections
    /// remain billable until the node reports no more bytes.
    async fn list_draining_tunnel_rule_ids_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<i64>, DbError>;
    /// Active, authorized rules whose cached old downstream path may keep
    /// accepting during a bounded active-to-active topology transition.
    async fn list_route_transition_rule_ids_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<i64>, DbError>;
    /// Active route changes that are still in phase one. Current and retired
    /// entry groups keep their old public listener generation during this time.
    async fn list_route_staging_rule_ids_for_group(
        &self,
        group_id: i64,
    ) -> Result<Vec<i64>, DbError>;
    /// Still-authorized rules whose old overlap window ended. Nodes close the
    /// old accept socket but keep established TCP streams until idle.
    async fn list_route_drain_rule_ids_for_group(&self, group_id: i64)
        -> Result<Vec<i64>, DbError>;
    /// Current entry plus every historical preset-tunnel entry recorded for a
    /// rule. Explicit restart is a termination command, so it deliberately
    /// includes expired tombstones: a stale node that still has an old runtime
    /// should be told to close it even though it no longer has accounting
    /// authority.
    async fn list_rule_restart_entry_group_ids(&self, rule_id: i64) -> Result<Vec<i64>, DbError>;
    /// Extend only still-valid drain leases for rules this node confirms have
    /// live retired streams. An expired row is a tombstone and must never be
    /// revivable by a later status report carrying an old group credential.
    async fn renew_draining_tunnel_rule_ids_for_group(
        &self,
        group_id: i64,
        rule_ids: &[i64],
    ) -> Result<u64, DbError>;
}

// ── Traffic (atomic batch) ──

/// Outcome of a traffic batch.
///
/// SECURITY (v0.4.9): the per-entry result deliberately does NOT distinguish
/// "rule doesn't exist" from "rule belongs to another group". A node holding a
/// valid group token could otherwise enumerate rule_ids and tell, from the
/// response, whether a given id exists in another group (a rule-id existence
/// oracle). Both cases now produce `Unavailable`, which the caller maps to a
/// single uniform 403 with a generic message. The specific reason (missing vs
/// foreign) is logged server-side only.
#[derive(Debug)]
pub enum TrafficEntryResult {
    AlreadyApplied,
    /// The batch was applied successfully.
    Ok,
    /// At least one entry referenced a rule that is NOT available to this node
    /// — either it does not exist, or it belongs to a different group. The
    /// whole batch is rolled back; the caller returns a uniform 403. The
    /// real rule_id / reason are logged, never returned to the node.
    Unavailable,
    /// At least one entry would overflow an i64 traffic counter (per-rule
    /// cumulative, per-user cumulative, or existing value + delta). The whole
    /// batch is rolled back; the caller returns a uniform 400.
    Overflow,
}

#[async_trait]
pub trait TrafficRepository: Send + Sync {
    /// Apply a batch of traffic entries atomically in ONE transaction.
    ///
    /// Contract (v0.4.9 hardened):
    ///   - Ownership is checked with a SINGLE query
    ///     `SELECT id, uid FROM forward_rules WHERE id = ? AND device_group_in = ?`.
    ///     A miss (rule missing OR foreign) → `Unavailable`; the whole batch is
    ///     rolled back. There is NO second "does this id exist elsewhere?"
    ///     query — that was the rule-id existence oracle.
    ///   - Duplicate rule_ids in one batch are AGGREGATED first (summed), so
    ///     the per-rule overflow check sees the batch's true cumulative delta.
    ///   - Overflow is checked with checked arithmetic for: each rule's
    ///     (existing traffic_used + batch delta) and each user's
    ///     (existing traffic_used + sum of their rules' deltas). Any overflow →
    ///     `Overflow`, whole batch rolled back.
    ///   - upload/download arrive as u64 but are converted to i64 with an
    ///     overflow guard (values > i64::MAX are rejected before any write).
    ///   - On any rejection the transaction is rolled back — NO partial update
    ///     of rules or users.
    ///
    /// Returns `Ok(vec![result])` even on the rejected paths (the single
    /// result element tells the caller which rejection happened); `Err` only
    /// for a genuine DB failure.
    async fn apply_traffic_batch_with_id(
        &self,
        group_id: i64,
        batch_id: Option<&str>,
        acked_batch_id: Option<&str>,
        entries: &[TrafficEntry],
    ) -> Result<Vec<TrafficEntryResult>, DbError>;

    async fn apply_traffic_batch(
        &self,
        group_id: i64,
        entries: &[TrafficEntry],
    ) -> Result<Vec<TrafficEntryResult>, DbError> {
        self.apply_traffic_batch_with_id(group_id, None, None, entries)
            .await
    }

    /// Unconfirmed batches never expire: an offline node may retry much later.
    /// Confirmed ids retain a grace window for delayed concurrent HTTP retries.
    async fn prune_traffic_batches(&self, confirmed_before: &str) -> Result<u64, DbError>;

    // ── v1.2.0: hourly traffic history ──

    /// Aggregated history buckets, oldest first.
    ///
    /// `since` is an inclusive 'YYYY-MM-DD HH:00:00' UTC lower bound. `daily`
    /// collapses hour rows into per-day buckets ('YYYY-MM-DD') — a 30-day
    /// hourly series is 720 points of noise, so 7d/30d views aggregate by day.
    ///
    /// `uid = None` means all users (admin); `rule_id = None` means all rules.
    /// The API layer is responsible for forcing `uid = Some(caller)` on
    /// non-admins — this layer trusts its arguments.
    async fn query_traffic_history(
        &self,
        uid: Option<i64>,
        rule_id: Option<i64>,
        since: &str,
        daily: bool,
    ) -> Result<Vec<TrafficHistoryBucket>, DbError>;

    /// Delete rows with `hour_ts < cutoff`. Returns rows deleted. Called by
    /// the retention sweeper; the table has no FK so this is the ONLY way rows
    /// die.
    async fn prune_traffic_history(&self, cutoff: &str) -> Result<u64, DbError>;

    /// v1.2.4: fold one status report into the node's hourly metrics bucket.
    ///
    /// Called on every report (~10s), so it must be a single UPSERT: sums and
    /// the sample count accumulate, the maxima take whichever is larger. The
    /// average is derived at read time from sum/samples so it stays exact
    /// instead of drifting through repeated incremental updates.
    async fn record_node_metrics(&self, m: &NodeMetricSample) -> Result<(), DbError>;

    /// Hourly (or daily, when `daily`) metric series per node since `since`.
    /// Admin-only data — this layer trusts its arguments.
    async fn query_node_metrics(
        &self,
        since: &str,
        daily: bool,
    ) -> Result<Vec<NodeMetricBucket>, DbError>;

    /// Delete rows with `hour_ts < cutoff`. Returns rows deleted. Same
    /// contract as prune_traffic_history — no FK, so this is the only way
    /// rows die.
    async fn prune_node_metrics(&self, cutoff: &str) -> Result<u64, DbError>;

    /// v1.2.4: append one audit entry. Best-effort at the call site — see
    /// service::audit for why a failure here must not undo the operation that
    /// was just performed.
    async fn record_audit(&self, e: &NewAuditEntry) -> Result<(), DbError>;

    /// Most recent entries first. `action` filters to one action when given.
    /// Admin-only data — this layer trusts its arguments.
    async fn query_audit_log(
        &self,
        action: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditEntry>, DbError>;

    /// Total matching rows, for pagination.
    async fn count_audit_log(&self, action: Option<&str>) -> Result<i64, DbError>;

    /// Delete entries older than `cutoff`. The retention sweeper is the only
    /// thing that removes them.
    async fn prune_audit_log(&self, cutoff: &str) -> Result<u64, DbError>;
}

/// v1.2.4: one site announcement.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct Announcement {
    pub id: i64,
    pub title: String,
    pub content: String,
    /// "info" | "success" | "warning" | "error".
    pub kind: String,
    pub pinned: bool,
    pub published_at: String,
    /// None = never auto-hides.
    pub expires_at: Option<String>,
    pub author_id: Option<i64>,
    /// Snapshot of who posted it — survives deletion of that admin account.
    pub author_name: String,
}

/// The writable half, for create and update.
#[derive(Debug, Clone)]
pub struct NewAnnouncement {
    pub title: String,
    pub content: String,
    pub kind: String,
    pub pinned: bool,
    pub published_at: String,
    pub expires_at: Option<String>,
    pub author_id: Option<i64>,
    pub author_name: String,
}

// ── Announcements (v1.2.4) ──

#[async_trait]
pub trait AnnouncementRepository: Send + Sync {
    /// The notice the banner shows, or None.
    ///
    /// Pinned first, then newest, with expired rows excluded. `now` is passed
    /// in rather than read here so one clock decides and tests can pin it.
    async fn active_announcement(&self, now: &str) -> Result<Option<Announcement>, DbError>;

    /// History, newest first. `include_expired` is what separates the user's
    /// archive (true — reading old notices is the point) from callers that
    /// only want live ones.
    async fn list_announcements(
        &self,
        include_expired: bool,
        now: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Announcement>, DbError>;

    async fn count_announcements(&self, include_expired: bool, now: &str) -> Result<i64, DbError>;

    async fn find_announcement(&self, id: i64) -> Result<Option<Announcement>, DbError>;

    async fn create_announcement(&self, a: &NewAnnouncement) -> Result<i64, DbError>;

    /// Returns rows affected: 0 = no such id.
    async fn update_announcement(&self, id: i64, a: &NewAnnouncement) -> Result<u64, DbError>;

    async fn delete_announcement(&self, id: i64) -> Result<u64, DbError>;

    /// Highest announcement id, or 0 when there are none.
    ///
    /// Drives the header bell's unread dot: the client stores the id it last
    /// looked at and compares. Deliberately the id and not a timestamp —
    /// editing an old notice must not re-notify everyone, and only a new row
    /// raises the maximum.
    async fn latest_announcement_id(&self) -> Result<i64, DbError>;
}

/// An audit entry being written.
///
/// `detail` MUST NOT contain secrets. Record that a token was rotated, never
/// the token; that notification settings changed, never the credentials.
#[derive(Debug, Clone)]
pub struct NewAuditEntry {
    pub ts: String,
    /// None for actions with no authenticated actor (system/scheduler).
    pub actor_id: Option<i64>,
    /// Snapshot of the actor's username — survives deletion of the account.
    pub actor_name: String,
    pub action: String,
    pub target_type: String,
    /// TEXT because targets are not uniformly numeric (rule id vs node id).
    pub target_id: String,
    pub detail: String,
}

/// An audit entry being read back.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: String,
    pub actor_id: Option<i64>,
    pub actor_name: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub detail: String,
}

/// One status report, reduced to the fields the history keeps.
#[derive(Debug, Clone)]
pub struct NodeMetricSample {
    pub node_id: String,
    pub group_id: i64,
    /// 'YYYY-MM-DD HH:00:00' UTC — the bucket this sample lands in.
    pub hour_ts: String,
    pub cpu: f64,
    pub mem: f64,
    pub connections: i64,
}

/// One point of the node-metric series, per (bucket, node).
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct NodeMetricBucket {
    /// 'YYYY-MM-DD HH:00:00' (hourly) or 'YYYY-MM-DD' (daily), UTC.
    pub bucket: String,
    pub node_id: String,
    pub group_id: i64,
    /// The group's name at query time, or "#id" once the group is deleted —
    /// resolved in SQL so the chart legend needs no second round trip.
    pub group_name: String,
    pub cpu_avg: f64,
    pub cpu_max: f64,
    pub mem_avg: f64,
    pub mem_max: f64,
    pub conn_avg: f64,
    pub conn_max: i64,
}

/// One point of the traffic-history series, per (bucket, line).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct TrafficHistoryBucket {
    /// 'YYYY-MM-DD HH:00:00' (hourly) or 'YYYY-MM-DD' (daily), UTC.
    pub bucket: String,
    /// v1.2.0: the inbound device group (line) this slice belongs to. 0 =
    /// unknown — pre-column history whose rule has since been deleted, so the
    /// attribution is unrecoverable.
    pub group_id: i64,
    /// The group's name at query time, or "#id" once the group is deleted.
    /// Resolved in SQL so the chart legend needs no second round trip.
    pub group_name: String,
    pub real_upload: i64,
    pub real_download: i64,
    /// What was actually charged against quota in this bucket — the chart's
    /// primary series, so it can never disagree with the quota numbers.
    pub billed_total: i64,
}

// ── KVS (generic key-value) ──

#[async_trait]
pub trait KvsRepository: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<String>, DbError>;
    async fn set(&self, key: &str, value: &str) -> Result<(), DbError>;
    async fn delete(&self, key: &str) -> Result<u64, DbError>;
    async fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>, DbError>;
}

// ── Statistics ──

#[async_trait]
pub trait StatisticsRepository: Send + Sync {
    /// Atomically upsert one minute bucket for a statistics series group.
    /// `values` maps stat_key -> number; every entry shares stat_type + time.
    /// The `(stat_type, stat_key, time)` unique index makes repeated sampler
    /// ticks and multiple panel instances idempotent.
    async fn upsert_stats(
        &self,
        stat_type: &str,
        time: &str,
        values: &[(&str, i64)],
    ) -> Result<(), DbError>;

    /// Delete samples for one statistics group older than the UTC cutoff.
    async fn delete_stats_before(&self, stat_type: &str, before: &str) -> Result<u64, DbError>;

    async fn query_stats(
        &self,
        stat_type: Option<&str>,
        stat_key: Option<&str>,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<Statistic>, DbError>;
}

// ── Plan ──

#[async_trait]
pub trait PlanRepository: Send + Sync {
    async fn list_due_subscription_user_ids(
        &self,
        now: &str,
        limit: i64,
    ) -> Result<Vec<i64>, DbError>;
    async fn activate_subscription_cycle(&self, user_id: i64, now: &str) -> Result<bool, DbError>;
    async fn list_plans(&self) -> Result<Vec<Plan>, DbError>;
    /// v1.0.8: plans visible to regular users for self-purchase (hidden = 0).
    async fn list_visible_plans(&self) -> Result<Vec<Plan>, DbError>;
    /// Look up a plan's name by id. None = no such plan. Used by /user/me to
    /// project the user's plan_id into a human-readable plan_name without
    /// exposing other plan columns.
    async fn find_plan_name_by_id(&self, id: i64) -> Result<Option<String>, DbError>;
    /// v1.0.8: fetch a full plan row by id (for purchase validation). None =
    /// no such plan (or hidden, when buying — gated by the caller).
    async fn find_plan_by_id(&self, id: i64) -> Result<Option<Plan>, DbError>;
    /// v1.0.8: create a plan. Returns the new row's id.
    #[allow(clippy::too_many_arguments)]
    async fn insert_plan(
        &self,
        name: &str,
        max_rules: i32,
        traffic: i64,
        price: &str,
        plan_type: &str,
        duration_days: i32,
        hidden: bool,
        reset_traffic: bool,
        description: &str,
        grant_all_groups: bool,
    ) -> Result<i64, DbError>;
    /// v1.0.9: insert a plan AND its device-group grant set in ONE transaction,
    /// so a failure mid-way can't leave a plan row with no grants (the two-call
    /// insert_plan + set_plan_device_groups sequence could). Returns the new id.
    #[allow(clippy::too_many_arguments)]
    async fn create_plan_with_groups(
        &self,
        name: &str,
        max_rules: i32,
        traffic: i64,
        price: &str,
        plan_type: &str,
        duration_days: i32,
        hidden: bool,
        reset_traffic: bool,
        description: &str,
        grant_all_groups: bool,
        device_group_ids: &[i64],
    ) -> Result<i64, DbError>;
    /// Update a plan's mutable fields and, when supplied, replace its device-group
    /// grant set in ONE transaction. Returns rows affected (0 = not found).
    /// speed_limit/ip_limit are intentionally NOT updatable here (placeholders,
    /// never enforced) to keep the API surface minimal.
    #[allow(clippy::too_many_arguments)]
    async fn update_plan_fields(
        &self,
        id: i64,
        name: Option<&str>,
        max_rules: Option<i32>,
        traffic: Option<i64>,
        price: Option<&str>,
        plan_type: Option<&str>,
        duration_days: Option<i32>,
        hidden: Option<bool>,
        reset_traffic: Option<bool>,
        description: Option<&str>,
        grant_all_groups: Option<bool>,
        device_group_ids: Option<&[i64]>,
    ) -> Result<u64, DbError>;
    /// v1.0.8: delete a plan. Returns rows affected (0 = not found).
    async fn delete_plan(&self, id: i64) -> Result<u64, DbError>;
    /// Delete with the settings/default/allowed-list and user-reference checks
    /// serialized in the same transaction as the DELETE.
    async fn delete_plan_checked(&self, id: i64) -> Result<PlanDeleteOutcome, DbError>;
    /// v1.0.8: count users whose plan_id points at this plan. Used as a
    /// pre-delete safety check (count > 0 → 409).
    async fn count_users_on_plan(&self, plan_id: i64) -> Result<i64, DbError>;

    /// v1.0.9: list the device-group ids this plan grants on purchase.
    async fn list_plan_device_groups(&self, plan_id: i64) -> Result<Vec<i64>, DbError>;
    /// v1.0.9: REPLACE the plan's grant set (delete-then-insert, deduped). Used
    /// by the admin create/update plan handlers.
    async fn set_plan_device_groups(
        &self,
        plan_id: i64,
        device_group_ids: &[i64],
    ) -> Result<(), DbError>;

    /// Bounded scheduler scan. The per-user renewal method below rechecks every
    /// predicate under a write lock, so this read is only a candidate list.
    async fn list_expired_monthly_auto_renew_user_ids(
        &self,
        now: &str,
        limit: i64,
    ) -> Result<Vec<i64>, DbError>;

    /// Atomically renew one expired monthly subscription: lock grants -> plan
    /// -> user, verify the accepted price/revision, deduct balance, reset the
    /// fixed-cycle quota and counters, replace line authorization, advance
    /// expiry from `now`, and record one order. Underfunded rows receive a
    /// retry timestamp so they cannot starve a bounded candidate batch.
    async fn renew_expired_monthly_plan(
        &self,
        user_id: i64,
        now: &str,
    ) -> Result<MonthlyRenewalOutcome, DbError>;

    /// v1.0.8: atomically purchase a plan in ONE transaction (防双花):
    ///   - lock + read the user's balance
    ///   - refuse if balance < price_cents (returns `BuyPlanError::InsufficientBalance`)
    ///   - balance -= price_cents, traffic_limit += traffic_to_add
    ///   - max_rules = plan_max_rules, plan_id = plan_id
    ///   - reset traffic_used to 0 when `reset_traffic`
    ///   - plan_expire_at = max(now, current expiry) + duration_days (NULL when duration_days=0)
    ///   - insert an orders row (snapshots plan_name + price)
    ///   - v1.0.9: grant device groups in the SAME tx. v1.0.8: purchase REPLACES
    ///     authorization — when `grant_all_groups` set all_device_groups=1 (and
    ///     clear explicit rows); else reset all_device_groups=0 and replace
    ///     user_device_groups with the plan's `device_group_ids`. Rules bound to
    ///     groups outside `new_authorized_group_ids` are paused in the same tx;
    ///     grant-all plans derive their effective set transactionally instead.
    /// All on the same tx handle so a concurrent purchase can't double-spend.
    /// This lower-level entry point applies the explicit caller snapshot. HTTP
    /// request handlers use `buy_plan_guarded` below, which additionally locks
    /// and compares the current plan + grants before charging.
    #[allow(clippy::too_many_arguments)]
    async fn buy_plan(
        &self,
        user_id: i64,
        plan_id: i64,
        plan_name: &str,
        price_cents: i64,
        traffic_to_add: i64,
        plan_max_rules: i32,
        duration_days: i32,
        reset_traffic: bool,
        grant_all_groups: bool,
        device_group_ids: &[i64],
        // v1.0.8: the NEW authorized group set AFTER purchase. Used inside the
        // transaction to pause rules outside this set (replacement semantics).
        // Computed by the caller for per-group plans. Ignored when
        // grant_all_groups=true, whose semantics are derived in-transaction.
        new_authorized_group_ids: &[i64],
    ) -> Result<(), BuyPlanError> {
        self.buy_plan_impl(
            user_id,
            plan_id,
            plan_name,
            price_cents,
            traffic_to_add,
            plan_max_rules,
            duration_days,
            reset_traffic,
            grant_all_groups,
            device_group_ids,
            new_authorized_group_ids,
            if duration_days > 0 { "time" } else { "data" },
            false,
            false,
            false,
            None,
            None,
        )
        .await
    }

    /// Purchase with atomic plan-snapshot validation and an optional visibility
    /// guard. Request handlers must use this method; `buy_plan` retains the
    /// lower-level explicit-snapshot contract used by repository tests.
    #[allow(clippy::too_many_arguments)]
    async fn buy_plan_guarded(
        &self,
        user_id: i64,
        plan_id: i64,
        plan_name: &str,
        price_cents: i64,
        traffic_to_add: i64,
        plan_max_rules: i32,
        duration_days: i32,
        reset_traffic: bool,
        grant_all_groups: bool,
        device_group_ids: &[i64],
        new_authorized_group_ids: &[i64],
        plan_type: &str,
        auto_renew: bool,
        require_visible: bool,
        expected_current_plan_id: Option<Option<i64>>,
    ) -> Result<(), BuyPlanError> {
        self.buy_plan_impl(
            user_id,
            plan_id,
            plan_name,
            price_cents,
            traffic_to_add,
            plan_max_rules,
            duration_days,
            reset_traffic,
            grant_all_groups,
            device_group_ids,
            new_authorized_group_ids,
            plan_type,
            auto_renew,
            require_visible,
            true,
            expected_current_plan_id,
            None,
        )
        .await
    }

    /// Same purchase contract, with a durable id scoped to the charged user.
    /// The immutable fingerprint includes the actor and full confirmed intent.
    async fn find_purchase_fingerprint(
        &self,
        user_id: i64,
        request_id: &str,
    ) -> Result<Option<String>, DbError>;

    #[allow(clippy::too_many_arguments)]
    async fn buy_plan_idempotent(
        &self,
        user_id: i64,
        plan_id: i64,
        plan_name: &str,
        price_cents: i64,
        traffic_to_add: i64,
        plan_max_rules: i32,
        duration_days: i32,
        reset_traffic: bool,
        grant_all_groups: bool,
        device_group_ids: &[i64],
        new_authorized_group_ids: &[i64],
        plan_type: &str,
        auto_renew: bool,
        require_visible: bool,
        expected_current_plan_id: Option<Option<i64>>,
        identity: PurchaseIdentity<'_>,
    ) -> Result<(), BuyPlanError> {
        self.buy_plan_impl(
            user_id,
            plan_id,
            plan_name,
            price_cents,
            traffic_to_add,
            plan_max_rules,
            duration_days,
            reset_traffic,
            grant_all_groups,
            device_group_ids,
            new_authorized_group_ids,
            plan_type,
            auto_renew,
            require_visible,
            true,
            expected_current_plan_id,
            Some(identity),
        )
        .await
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    async fn buy_plan_impl(
        &self,
        user_id: i64,
        plan_id: i64,
        plan_name: &str,
        price_cents: i64,
        traffic_to_add: i64,
        plan_max_rules: i32,
        duration_days: i32,
        reset_traffic: bool,
        grant_all_groups: bool,
        device_group_ids: &[i64],
        new_authorized_group_ids: &[i64],
        plan_type: &str,
        auto_renew: bool,
        require_visible: bool,
        check_plan_snapshot: bool,
        expected_current_plan_id: Option<Option<i64>>,
        identity: Option<PurchaseIdentity<'_>>,
    ) -> Result<(), BuyPlanError>;
}

/// v1.2.0: redeem codes (balance top-up). Its own trait rather than more
/// methods on `PlanRepository` — a code isn't a plan, and the existing repo
/// layer is already split by concern.
#[async_trait]
pub trait RedeemRepository: Send + Sync {
    /// Insert a generated batch in ONE transaction. Returns how many rows
    /// landed. A duplicate `code` (astronomically unlikely, but possible) is
    /// skipped rather than failing the whole batch — an admin asking for 100
    /// codes would rather get 99 than an error.
    async fn create_redeem_codes(&self, codes: &[NewRedeemCode]) -> Result<u64, DbError>;

    /// Redeem `code` for `user_id`, crediting the balance ATOMICALLY.
    ///
    /// The whole thing is one transaction, and the code is claimed with a
    /// CONDITIONAL update (`WHERE status = 'unused'`) whose affected-row count
    /// is checked. That combination is what makes a double-redeem impossible:
    /// two concurrent requests for the same code both try the update, exactly
    /// one sees `rows_affected == 1`, and the loser's transaction rolls back
    /// without touching the balance.
    ///
    /// `now` is passed in (not read from the clock here) so expiry is evaluated
    /// against the same instant the caller used, and so tests can pin it.
    ///
    /// Returns the credited amount and the user's NEW balance, both canonical
    /// strings, for the success message.
    async fn redeem_code(
        &self,
        code: &str,
        user_id: i64,
        now: &str,
    ) -> Result<(String, String), RedeemCodeError>;

    /// v1.2.4: the codes a given user redeemed, newest first.
    ///
    /// Separate from `list_redeem_codes` rather than another filter on it: this
    /// one is reachable by a NON-admin (their own account page), so the uid
    /// filter must be structural, not one more optional field that a future
    /// caller could forget to set.
    async fn list_redeem_codes_by_user(
        &self,
        user_id: i64,
    ) -> Result<Vec<relay_shared::models::RedeemCode>, DbError>;

    /// List codes for the admin UI, newest first.
    async fn list_redeem_codes(
        &self,
        filter: &RedeemCodeFilter,
    ) -> Result<Vec<relay_shared::models::RedeemCode>, DbError>;

    /// Count codes matching a filter (for pagination + batch summaries).
    async fn count_redeem_codes(&self, filter: &RedeemCodeFilter) -> Result<i64, DbError>;

    /// Void an UNUSED code so it can never be redeemed. Returns rows affected;
    /// 0 means it was already used or voided. A used code is never voidable —
    /// the money already moved, and rewriting that row would falsify the audit
    /// trail.
    async fn void_redeem_code(&self, id: i64) -> Result<u64, DbError>;

    /// Delete codes that were never used. Returns rows deleted.
    ///
    /// Deliberately refuses to delete `used` rows: they are the record of money
    /// entering the system. Cleaning up a mis-generated batch is legitimate;
    /// erasing a redemption is not.
    async fn delete_unused_redeem_codes(&self, ids: &[i64]) -> Result<u64, DbError>;
}

/// v1.0.8: errors from the atomic purchase transaction.
#[derive(Debug)]
pub enum BuyPlanError {
    PrepaidCyclesPresent,
    /// A zero-price plan may be claimed through the shop only once per user.
    FreePlanAlreadyClaimed,
    IdempotencyConflict,
    AutoRenewUnavailable,
    /// User balance < plan price. Caller → 400.
    InsufficientBalance,
    /// The plan changed after the caller loaded/confirmed it. Caller → 409.
    PlanChanged,
    /// The target user's current plan changed after an administrator opened the
    /// assignment UI. Caller → 409 without charging or changing authorization.
    UserPlanChanged,
    /// Renewing would make the cumulative traffic quota exceed i64. Caller →
    /// 409 and the whole purchase is rolled back before balance/order changes.
    QuotaOverflow,
    /// DB error. Caller → 500.
    Database(DbError),
}

#[derive(Debug, Clone, Copy)]
pub struct PurchaseIdentity<'a> {
    pub request_id: &'a str,
    pub fingerprint: &'a str,
    pub actor_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAutoRenewUpdateOutcome {
    Updated,
    UserNotFound,
    NotMonthly,
    ContractChanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonthlyRenewalOutcome {
    Renewed { plan_id: i64, plan_name: String },
    InsufficientBalance,
    ContractChanged,
    NotEligible,
}

impl From<DbError> for BuyPlanError {
    fn from(e: DbError) -> Self {
        BuyPlanError::Database(e)
    }
}

/// v1.2.0: outcome of redeeming a top-up code.
#[derive(Debug)]
pub enum RedeemCodeError {
    /// No such code, already used, or voided. ONE variant on purpose — see
    /// `models::RedeemError::NotRedeemable`: distinguishing "doesn't exist"
    /// from "already used" tells a stranger which guesses were real codes.
    NotRedeemable,
    /// Exists and unused, but past `expires_at`.
    Expired,
    /// Crediting would exceed `money::MAX_BALANCE_CENTS`.
    BalanceOverflow,
    /// DB error. Caller → 500.
    Database(DbError),
}

impl From<DbError> for RedeemCodeError {
    fn from(e: DbError) -> Self {
        RedeemCodeError::Database(e)
    }
}

impl From<sqlx::Error> for RedeemCodeError {
    fn from(e: sqlx::Error) -> Self {
        RedeemCodeError::Database(DbError::from(e))
    }
}

/// v1.2.0: one code to insert in a generation batch. `code` is the STORED form
/// (no dashes, upper-case); `amount` is a canonical balance string.
#[derive(Debug, Clone)]
pub struct NewRedeemCode {
    pub code: String,
    pub amount: String,
    pub expires_at: Option<String>,
    pub batch_id: String,
    pub remark: String,
}

/// v1.2.0: filter for listing codes in the admin UI.
#[derive(Debug, Clone, Default)]
pub struct RedeemCodeFilter {
    /// "unused" | "used" | "void"; None = all.
    pub status: Option<String>,
    pub batch_id: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

impl From<sqlx::Error> for BuyPlanError {
    fn from(e: sqlx::Error) -> Self {
        BuyPlanError::Database(DbError::from(e))
    }
}

// ── App settings (registration config) ──

/// The registration settings row (always id=1 in app_settings).
/// v0.4.21 PR2: added allowed_plan_ids for multi-plan registration support.
#[derive(Debug, Clone, Serialize)]
pub struct RegistrationSettings {
    pub registration_enabled: bool,
    pub default_registration_plan_id: i64,
    pub allowed_plan_ids: Vec<i64>,
    pub site_name: String,
}

#[derive(Debug)]
pub enum RegistrationSettingsWriteError {
    AllowedPlansEmpty,
    DefaultPlanNotInAllowed,
    PlanNotFound(i64),
    Database(DbError),
}

impl From<DbError> for RegistrationSettingsWriteError {
    fn from(error: DbError) -> Self {
        Self::Database(error)
    }
}

impl From<sqlx::Error> for RegistrationSettingsWriteError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(DbError::from(error))
    }
}

/// v0.4.10 PR3: registration settings stored in the `app_settings` single-row
/// table (NOT env vars, NOT kvs). The env var REGISTRATION_ENABLED only seeds
/// the row once on first boot via [`insert_settings_if_absent`]; after that
/// the admin owns the value via PUT /admin/settings/registration and the env
/// var is never consulted again.
#[async_trait]
pub trait SettingsRepository: Send + Sync {
    /// Read the registration settings row. `None` = the row hasn't been seeded
    /// yet (fresh DB before main.rs's first insert_settings_if_absent pass).
    async fn get_registration_settings(&self) -> Result<Option<RegistrationSettings>, DbError>;
    /// Atomically insert the settings row ONLY if it does not already exist.
    /// If a row is present this is a no-op (the env-var seed value is NOT
    /// applied over an admin-configured row). This is the sole path by which
    /// REGISTRATION_ENABLED enters the database.
    async fn insert_settings_if_absent(
        &self,
        enabled: bool,
        default_plan_id: i64,
        allowed_plan_ids: &[i64],
    ) -> Result<(), DbError>;
    /// Atomic upsert (INSERT ... ON CONFLICT DO UPDATE). Used by the admin
    /// PUT endpoint: creates the row if missing, overwrites if present, with
    /// no observable intermediate state under concurrent admin requests.
    async fn set_registration_settings(
        &self,
        enabled: bool,
        default_plan_id: i64,
        allowed_plan_ids: &[i64],
    ) -> Result<(), DbError>;
    /// Atomic upsert for the complete administrator-owned system settings row.
    async fn set_system_settings(
        &self,
        enabled: bool,
        default_plan_id: i64,
        allowed_plan_ids: &[i64],
        site_name: &str,
    ) -> Result<(), DbError>;
    /// Atomically update the expanded site JSON and the legacy site_name column.
    ///
    /// The public registration-status contract still exposes app_settings while
    /// newer clients read the JSON config. One transaction prevents those two
    /// compatibility surfaces from observing different committed names.
    async fn set_site_config_compatible(
        &self,
        config_key: &str,
        config_json: &str,
        site_name: &str,
    ) -> Result<(), DbError>;
    /// Validate every referenced plan while holding locks that serialize with
    /// checked plan deletion, then write the complete settings row atomically.
    async fn set_system_settings_checked(
        &self,
        enabled: bool,
        default_plan_id: i64,
        allowed_plan_ids: &[i64],
        site_name: &str,
    ) -> Result<(), RegistrationSettingsWriteError>;
}

// ── Aggregate ──

/// v1.0.8: purchase-order history.
#[async_trait]
pub trait OrderRepository: Send + Sync {
    async fn list_balance_entries(
        &self,
        user_id: i64,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<crate::service::billing::BalanceEntry>, DbError>;
    async fn list_subscription_cycles(
        &self,
        user_id: i64,
    ) -> Result<Vec<crate::service::billing::SubscriptionCycle>, DbError>;
    /// List a user's orders, newest first.
    async fn list_orders_by_user(&self, user_id: i64) -> Result<Vec<Order>, DbError>;
    /// v1.2.4: every user's orders, newest first, for the admin view.
    ///
    /// Paginated rather than returning the lot: this table only grows, and the
    /// per-user list it sits beside is naturally small enough not to need it.
    async fn list_all_orders(&self, limit: i64, offset: i64) -> Result<Vec<Order>, DbError>;
    async fn count_all_orders(&self) -> Result<i64, DbError>;
    /// Insert an order row (snapshots plan_name + price). Used inside the
    /// purchase transaction.
    async fn insert_order(
        &self,
        user_id: i64,
        plan_id: Option<i64>,
        plan_name: &str,
        price: &str,
    ) -> Result<(), DbError>;
}

/// The aggregate repository trait. Handlers depend on `Arc<dyn Repository>`
/// and get access to all domain-specific methods.
#[async_trait]
pub trait Repository:
    UserRepository
    + RuleRepository
    + GroupRepository
    + DeviceGroupAuthRepository
    + TunnelProfileRepository
    + TunnelRepository
    + TrafficRepository
    + KvsRepository
    + StatisticsRepository
    + PlanRepository
    + SettingsRepository
    + OrderRepository
    + RedeemRepository
    + AnnouncementRepository
    + Send
    + Sync
{
}
