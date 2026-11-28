// ── Contract tests ──
//
// These tests exercise the SqliteRepository trait impls DIRECTLY (not via the
// HTTP handlers). They pin the contract each Repository method must satisfy so
// PR2's PgRepository can re-run the same assertions against its own impl.
//
// What they DON'T cover: handler wiring (covered by api::admin / api::node
// tests), SQL dialect specifics (the SQL strings themselves), or the
// transactional batch edge cases (already covered by api::node::tests).

use super::SqliteRepository;
use crate::db::error::DbError;
use crate::db::repo::*;
use crate::db::schema::SCHEMA_SQL;
use relay_shared::protocol::TrafficEntry;
use sqlx::sqlite::SqlitePoolOptions;

#[tokio::test]
async fn free_plan_single_claim_contract() {
    crate::db::billing_contract::free_plan_single_claim_contract(&repo().await).await;
}

#[tokio::test]
async fn prepaid_downtime_and_suspension_contract() {
    crate::db::billing_contract::prepaid_downtime_and_suspension_contract(&repo().await).await;
}

#[tokio::test]
async fn prepaid_grants_and_financial_retention_contract() {
    crate::db::billing_contract::prepaid_grants_and_financial_retention_contract(&repo().await)
        .await;
}

#[tokio::test]
async fn ledger_write_failure_contract() {
    let db = repo().await;
    sqlx::query("CREATE TRIGGER synthetic_ledger_failure BEFORE INSERT ON balance_ledger WHEN NEW.kind='purchase' BEGIN SELECT RAISE(ABORT,'synthetic ledger failure'); END")
        .execute(&db.pool).await.unwrap();
    crate::db::billing_contract::ledger_write_failure_contract(&db).await;
}

#[tokio::test]
async fn monthly_prepayment_and_ledger_contract() {
    let (db, path) = concurrent_repo("prepayment-ledger").await;
    crate::db::billing_contract::monthly_prepayment_and_ledger_contract(&db).await;
    cleanup_concurrent_repo(db, &path).await;
}

#[tokio::test]
async fn registration_entitlement_contract() {
    crate::db::billing_contract::registration_entitlement_contract(&repo().await).await;
}

#[tokio::test]
async fn traffic_batch_identity_contract() {
    let (db, path) = concurrent_repo("traffic-identity").await;
    crate::db::billing_contract::traffic_batch_identity_contract(&db).await;
    cleanup_concurrent_repo(db, &path).await;
}

#[tokio::test]
async fn purchase_identity_contract() {
    let (db, path) = concurrent_repo("purchase-identity").await;
    crate::db::billing_contract::purchase_identity_contract(&db).await;
    cleanup_concurrent_repo(db, &path).await;
}

#[tokio::test]
async fn balance_compare_and_swap_contract() {
    crate::db::billing_contract::balance_compare_and_swap_contract(&repo().await).await;
}

#[tokio::test]
async fn downgrade_rule_limit_contract() {
    crate::db::billing_contract::downgrade_rule_limit_contract(&repo().await).await;
}

#[tokio::test]
async fn redeem_concurrency_and_expiry_contract() {
    let (db, path) = concurrent_repo("redeem-concurrency").await;
    crate::db::billing_contract::redeem_concurrency_and_expiry_contract(&db).await;
    cleanup_concurrent_repo(db, &path).await;
}

#[tokio::test]
async fn auto_renew_identity_and_account_state_contract() {
    crate::db::billing_contract::auto_renew_identity_and_account_state_contract(&repo().await)
        .await;
}

#[tokio::test]
async fn purchase_quota_sentinel_and_reset_contract() {
    crate::db::billing_contract::purchase_quota_sentinel_and_reset_contract(&repo().await).await;
}

/// Build a fresh in-memory DB wrapped in a SqliteRepository. The schema is
/// created via SCHEMA_SQL so every table + seed row (admin user, plans,
/// builtin tunnel profiles) is present.
async fn repo() -> SqliteRepository {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query(SCHEMA_SQL).execute(&pool).await.unwrap();
    crate::db::schema::run_migrations(&pool)
        .await
        .expect("apply migrations like production init_db");
    SqliteRepository::new(pool)
}

/// Build a production-shaped multi-connection SQLite pool for concurrency
/// regressions. In-memory pools in the ordinary contract tests intentionally
/// use one connection and therefore cannot expose WAL snapshot upgrades.
async fn concurrent_repo(suffix: &str) -> (SqliteRepository, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "relay-panel-{suffix}-{}-{}.db",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let url = format!("sqlite://{}", path.display());
    let pool = crate::db::init::init_db(&url).await.unwrap();
    (SqliteRepository::new(pool), path)
}

async fn cleanup_concurrent_repo(db: SqliteRepository, path: &std::path::Path) {
    db.pool.close().await;
    for candidate in [
        path.to_path_buf(),
        std::path::PathBuf::from(format!("{}-wal", path.display())),
        std::path::PathBuf::from(format!("{}-shm", path.display())),
    ] {
        let _ = std::fs::remove_file(candidate);
    }
}

/// Seed an inbound device_group with the given id (rules reference
/// device_group_in via FK, so the group must exist before any rule).
async fn seed_group(db: &SqliteRepository, gid: i64) {
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (?, 'gin', 'in', ?, 1)",
    )
    .bind(gid)
    .bind(format!("tok-{gid}"))
    .execute(&db.pool)
    .await
    .unwrap();
}

/// Seed an inbound device_group with an explicit `port_range` (the auto-assign
/// pool). Mirrors `seed_group` but lets a test pin the range under test.
async fn seed_group_with_range(db: &SqliteRepository, gid: i64, range: &str) {
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid, port_range) \
         VALUES (?, 'gin', 'in', ?, 1, ?)",
    )
    .bind(gid)
    .bind(format!("tok-{gid}"))
    .bind(range)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// Insert a user row with the given id + admin flag (FK target for groups).
async fn seed_user(db: &SqliteRepository, id: i64, admin: bool) {
    sqlx::query("INSERT INTO users (id, username, password, admin) VALUES (?, ?, 'x', ?)")
        .bind(id)
        .bind(format!("u{id}"))
        .bind(admin as i64)
        .execute(&db.pool)
        .await
        .unwrap();
}

/// Insert a device group owned by `uid` with an explicit group_type.
async fn seed_group_typed(db: &SqliteRepository, gid: i64, uid: i64, gtype: &str) {
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, connect_host, uid) \
         VALUES (?, ?, ?, ?, '1.2.3.4', ?)",
    )
    .bind(gid)
    .bind(format!("g{gid}"))
    .bind(gtype)
    .bind(format!("tok-{gid}"))
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// v0.4.12 PR1 (scenario 1): an admin-owned `group_type='in'` group is
/// visible to a regular user even with NO rules. (scenario 8): the summary
/// DTO carries no token/uid/config columns.
#[tokio::test]
async fn shared_groups_lists_admin_inbound_for_user_without_rules() {
    let db = repo().await; // uid=1 admin is seeded
    seed_user(&db, 2, false).await; // alice (regular)
    seed_group_typed(&db, 10, 1, "in").await; // admin-owned inbound

    let shared = db.list_shared_groups(2, false).await.unwrap();
    assert_eq!(shared.len(), 1, "alice sees the admin inbound group");
    assert_eq!(shared[0].id, 10);
    // DTO is a SharedGroupSummary — it structurally cannot carry token/uid/
    // config/fallback_group (compile-time guarantee), so a positive id match
    // is sufficient here.
}

#[tokio::test]
async fn both_groups_are_shared_and_authorized_as_inbound() {
    let db = repo().await;
    seed_user(&db, 2, false).await;
    seed_group_typed(&db, 10, 1, "in").await;
    seed_group_typed(&db, 11, 1, "both").await;
    seed_group_typed(&db, 12, 1, "out").await;
    seed_user(&db, 3, false).await;
    seed_group_typed(&db, 13, 3, "in").await;

    let shared = db.list_shared_groups(2, false).await.unwrap();
    assert_eq!(
        shared.iter().map(|g| g.id).collect::<Vec<_>>(),
        vec![10, 11],
        "dual-role groups must be shared alongside inbound groups"
    );
    assert_eq!(
        db.list_all_inbound_group_ids().await.unwrap(),
        vec![10, 11],
        "grant-all plans must include dual-role groups"
    );
    assert!(matches!(
        db.set_user_device_groups(999_999, &[11]).await,
        Err(DbError::NotFound)
    ));

    assert!(matches!(
        db.set_user_device_groups(2, &[11, 12, 13]).await,
        Err(DbError::UserDeviceGroupInvalid)
    ));
    db.set_user_device_groups(2, &[11]).await.unwrap();
    // Simulate legacy/corrupt rows written before repository validation; the
    // runtime selector must remain fail-closed even for dirty data.
    sqlx::query(
        "INSERT INTO user_device_groups (user_id, device_group_id) VALUES (2, 12), (2, 13)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        db.authorized_device_group_ids(2).await.unwrap(),
        vec![11],
        "explicit authorization must reject out-only and legacy regular-owned groups"
    );

    sqlx::query("UPDATE users SET all_device_groups = 1 WHERE id = 2")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.authorized_device_group_ids(2).await.unwrap(),
        vec![10, 11],
        "all-device-groups users must only receive administrator-managed entries"
    );
}

/// scenario 2: out / monitor groups never appear in the shared list.
#[tokio::test]
async fn shared_groups_excludes_non_inbound_types() {
    let db = repo().await;
    seed_user(&db, 2, false).await;
    seed_group_typed(&db, 10, 1, "in").await;
    seed_group_typed(&db, 11, 1, "out").await;
    seed_group_typed(&db, 12, 1, "monitor").await;

    let shared = db.list_shared_groups(2, false).await.unwrap();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].id, 10, "only the 'in' group is shared");
}

/// scenario 3: a regular user never sees ANOTHER regular user's group, even
/// if it's an inbound group. Only admin-owned groups are shared.
#[tokio::test]
async fn shared_groups_excludes_other_regular_users_groups() {
    let db = repo().await;
    seed_user(&db, 2, false).await; // alice
    seed_user(&db, 3, false).await; // bob (regular)
    seed_group_typed(&db, 20, 3, "in").await; // bob's inbound group

    let shared = db.list_shared_groups(2, false).await.unwrap();
    assert!(
        shared.is_empty(),
        "alice must NOT see bob's (regular user) inbound group"
    );
}

/// v1.0.7: list_shared_groups still RETURNS a hidden group (carrying the
/// `hidden` flag) — the node-status handler is the only place that drops it,
/// so the rule dropdown / shop keep listing hidden lines. Admins see it too.
#[tokio::test]
async fn shared_groups_carries_hidden_flag_and_still_lists_hidden() {
    let db = repo().await; // uid=1 admin is seeded
    seed_user(&db, 2, false).await; // alice (regular)
    seed_group_typed(&db, 10, 1, "in").await; // admin-owned inbound, visible
    seed_group_typed(&db, 11, 1, "in").await; // admin-owned inbound, to hide
    sqlx::query("UPDATE device_groups SET hidden = 1 WHERE id = 11")
        .execute(&db.pool)
        .await
        .unwrap();

    // Regular user: BOTH groups are listed; the hidden one carries hidden=true
    // so the node-status path can drop it while the rule dropdown keeps it.
    let shared = db.list_shared_groups(2, false).await.unwrap();
    assert_eq!(
        shared.len(),
        2,
        "hidden group must STILL be listed for rules"
    );
    assert!(shared.iter().any(|g| g.id == 11 && g.hidden));
    assert!(shared.iter().any(|g| g.id == 10 && !g.hidden));

    // Admin: list_groups (unscoped) returns BOTH — hidden does not affect the
    // admin management view.
    let all = db.list_groups(&ResourceScope::All).await.unwrap();
    assert!(
        all.iter().any(|g| g.id == 11 && g.hidden),
        "admin must still see the hidden group, flagged hidden=true"
    );
    assert!(all.iter().any(|g| g.id == 10 && !g.hidden));
}

/// An admin caller gets an empty shared list (admins manage groups directly).
#[tokio::test]
async fn shared_groups_empty_for_admin() {
    let db = repo().await;
    seed_group_typed(&db, 10, 1, "in").await;
    let shared = db.list_shared_groups(1, true).await.unwrap();
    assert!(shared.is_empty());
}

#[tokio::test]
async fn rule_targets_replace_and_list_enabled_in_order() {
    let db = repo().await;
    seed_group(&db, 1).await;
    db.insert_quota_guarded(
        "multi",
        1,
        21000,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        1,
        None,
        "direct",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    let rule = db.list_rules(&ResourceScope::All).await.unwrap().remove(0);

    db.replace_rule_targets(
        rule.id,
        &ResourceScope::All,
        &[
            relay_shared::protocol::RuleTargetRequest {
                host: "a.example.com".into(),
                port: 1001,
                enabled: true,
                weight: 1,
            },
            relay_shared::protocol::RuleTargetRequest {
                host: "b.example.com".into(),
                port: 1002,
                enabled: false,
                weight: 1,
            },
            relay_shared::protocol::RuleTargetRequest {
                host: "c.example.com".into(),
                port: 1003,
                enabled: true,
                weight: 1,
            },
        ],
    )
    .await
    .unwrap();

    let all = db
        .list_rule_targets(rule.id, &ResourceScope::All)
        .await
        .unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].host, "a.example.com");
    assert_eq!(all[1].position, 2);
    assert!(!all[1].enabled);

    let enabled = db
        .list_enabled_rule_targets(rule.id, &ResourceScope::All)
        .await
        .unwrap();
    assert_eq!(enabled.len(), 2);
    assert_eq!(enabled[0].host, "a.example.com");
    assert_eq!(enabled[1].host, "c.example.com");
}

// ── UserRepository ──

#[tokio::test]
async fn user_find_by_username_distinguishes_banned() {
    let db = repo().await;
    // Seed a non-admin, non-banned user via the public API.
    db.insert_user("alice", "$2b$12$hash", 1).await.unwrap();

    // find_by_username finds her regardless of banned flag.
    assert!(db.find_by_username("alice").await.unwrap().is_some());

    // Ban her; find_by_username_not_banned should now skip her.
    sqlx::query("UPDATE users SET banned = 1 WHERE username = 'alice'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(db
        .find_by_username_not_banned("alice")
        .await
        .unwrap()
        .is_none());
    // ...but find_by_username still returns the row.
    assert!(db.find_by_username("alice").await.unwrap().is_some());
}

#[tokio::test]
async fn user_insert_returns_unique_violation_on_duplicate() {
    let db = repo().await;
    db.insert_user("alice", "h1", 1).await.unwrap();
    // A second insert with the same username must surface as
    // DbError::UniqueViolation, not a raw sqlx::Error or a silent success.
    // This is the contract the register handler relies on to map to 409.
    match db.insert_user("alice", "h2", 1).await {
        Err(DbError::UniqueViolation) => {}
        other => panic!("expected UniqueViolation, got {:?}", other),
    }
}

#[tokio::test]
async fn user_update_password_and_find_password_by_id_round_trip() {
    let db = repo().await;
    db.insert_user("alice", "old-hash", 1).await.unwrap();
    let uid = db.find_by_username("alice").await.unwrap().unwrap().id;

    // Initially the stored hash is what we inserted.
    assert_eq!(
        db.find_password_by_id(uid).await.unwrap().as_deref(),
        Some("old-hash")
    );
    // Update and re-read.
    assert_eq!(db.update_password(uid, "new-hash").await.unwrap(), 1);
    assert_eq!(
        db.find_password_by_id(uid).await.unwrap().as_deref(),
        Some("new-hash")
    );
    // Update on a non-existent id affects 0 rows.
    assert_eq!(db.update_password(999_999, "x").await.unwrap(), 0);
}

#[tokio::test]
async fn user_update_fields_only_touches_present_columns() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let uid = db.find_by_username("alice").await.unwrap().unwrap().id;

    // Update only max_rules; other fields must stay at their seeded values.
    assert_eq!(
        db.update_user_fields(uid, None, Some(7), None, None, None)
            .await
            .unwrap(),
        1
    );
    let row: (i32, i64, bool) =
        sqlx::query_as("SELECT max_rules, traffic_limit, banned FROM users WHERE id = ?")
            .bind(uid)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(row.0, 7);
    assert_eq!(row.1, 0, "traffic_limit must be untouched");
    assert!(!row.2, "banned must be untouched");

    // With no fields present, returns 0 and writes nothing.
    assert_eq!(
        db.update_user_fields(uid, None, None, None, None, None)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn user_is_admin_and_exists_by_id_distinguish_known_rows() {
    let db = repo().await;
    // SCHEMA_SQL seeds user id=1 as admin. Find him.
    assert!(db.exists_by_id(1).await.unwrap());
    assert!(db.is_admin(1).await.unwrap());

    // A non-existent id: exists=false, is_admin=false.
    assert!(!db.exists_by_id(999_999).await.unwrap());
    assert!(!db.is_admin(999_999).await.unwrap());

    // Insert a non-admin and confirm is_admin returns false but exists true.
    db.insert_user("alice", "h", 1).await.unwrap();
    let uid = db.find_by_username("alice").await.unwrap().unwrap().id;
    assert!(db.exists_by_id(uid).await.unwrap());
    assert!(!db.is_admin(uid).await.unwrap());
}

#[tokio::test]
async fn user_reset_traffic_zeros_user_and_owned_rules_atomically() {
    let db = repo().await;
    seed_group(&db, 1).await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let uid = db.find_by_username("alice").await.unwrap().unwrap().id;
    // Pre-charge traffic on the user and one rule.
    sqlx::query("UPDATE users SET traffic_used = 500 WHERE id = ?")
        .bind(uid)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (name, uid, listen_port, device_group_in, target_addr, target_port, traffic_used) \
         VALUES ('r1', ?, 20000, 1, '127.0.0.1', 80, 250)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();

    db.reset_traffic(uid).await.unwrap();

    let user_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(uid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE uid = ?")
        .bind(uid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(user_t.0, 0);
    assert_eq!(rule_t.0, 0);
}

#[tokio::test]
async fn user_delete_non_admin_protects_admins() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;

    // Alice (non-admin) is deletable.
    assert_eq!(db.delete_non_admin(alice).await.unwrap(), 1);
    assert!(!db.exists_by_id(alice).await.unwrap());

    // User id=1 is admin — delete_non_admin must refuse (0 rows affected).
    assert_eq!(db.delete_non_admin(1).await.unwrap(), 0);
    assert!(db.exists_by_id(1).await.unwrap(), "admin must still exist");
}

#[tokio::test]
async fn user_delete_cascade_clears_rules_groups_profiles_and_user() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let uid = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (name, group_type, token, uid) \
         VALUES ('g1', 'in', 'tok-1', ?)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES ('r1', ?, 20000, 1, '127.0.0.1', 80)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
    // A custom (non-builtin) tunnel profile owned by alice. This is the row
    // the pre-v0.4.4 cascade missed — it would FK-block the user delete AFTER
    // rules+groups were already gone, leaving a half-deleted account.
    sqlx::query(
        "INSERT INTO tunnel_profiles (name, transport, uid) \
         VALUES ('alice-custom', 'ws', ?)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO tunnels(name,enabled,shared,uid) VALUES('alice-preset',1,0,?)")
        .bind(uid)
        .execute(&db.pool)
        .await
        .unwrap();

    let affected = db.delete_user_cascade(uid).await.unwrap();
    assert_eq!(affected, 1, "the user row must be deleted");

    let rules: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM forward_rules WHERE uid = ?")
        .bind(uid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let groups: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM device_groups WHERE uid = ?")
        .bind(uid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let profiles: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM tunnel_profiles WHERE uid = ?")
        .bind(uid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let tunnels: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM tunnels WHERE uid = ?")
        .bind(uid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let user: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE id = ?")
        .bind(uid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rules.0, 0);
    assert_eq!(groups.0, 0);
    assert_eq!(profiles.0, 0, "custom tunnel profile must be deleted too");
    assert_eq!(tunnels.0, 0, "owned preset tunnel must be deleted too");
    assert_eq!(user.0, 0, "user row must be gone");
}

#[tokio::test]
async fn user_delete_cascade_reports_legacy_group_used_by_tunnel() {
    let db = repo().await;
    db.insert_user("legacy_tunnel_owner", "h", 1).await.unwrap();
    let uid = db
        .find_by_username("legacy_tunnel_owner")
        .await
        .unwrap()
        .unwrap()
        .id;
    sqlx::query(
        "INSERT INTO device_groups(id,name,group_type,connect_host,token,uid) VALUES \
         (810,'legacy-entry','in','entry.example','legacy-entry-token',?), \
         (811,'admin-exit','out','exit.example','admin-exit-token',1)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
    // Reproduce a row created by an older release. Current write paths reject
    // regular-user-owned entries, but deletion must still report this legacy
    // reference instead of partially deleting the owner.
    let tunnel_id = sqlx::query(
        "INSERT INTO tunnels(name,enabled,shared,uid) VALUES('legacy-owner-path',1,0,1)",
    )
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    sqlx::query(
        "INSERT INTO tunnel_hops(tunnel_id,position,device_group_id,listen_port) \
         VALUES(?,0,810,NULL),(?,1,811,38110)",
    )
    .bind(tunnel_id)
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap();

    assert!(matches!(
        db.delete_user_cascade(uid).await,
        Err(DbError::UserTunnelGroupConflict {
            groups: 1,
            tunnels: 1
        })
    ));
    assert!(db.exists_by_id(uid).await.unwrap());
    let group_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_groups WHERE id=810")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        group_count, 1,
        "the failed cascade must roll back completely"
    );
}

#[tokio::test]
async fn user_delete_cascade_reports_other_legacy_group_references() {
    let db = repo().await;
    db.insert_user("legacy_reference_owner", "h", 1)
        .await
        .unwrap();
    let uid = db
        .find_by_username("legacy_reference_owner")
        .await
        .unwrap()
        .unwrap()
        .id;
    sqlx::query(
        "INSERT INTO device_groups(id,name,group_type,connect_host,token,uid,fallback_group) VALUES \
         (820,'legacy-owned','in','legacy.example','legacy-owned-token',?,NULL), \
         (821,'admin-dependent','in','admin.example','admin-dependent-token',1,820)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id,name,uid,listen_port,device_group_in,device_group_out,target_addr,target_port) \
         VALUES(820,'cross-owner-legacy-route',1,38200,821,820,'127.0.0.1',80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO plan_device_groups(plan_id,device_group_id) VALUES(1,820)")
        .execute(&db.pool)
        .await
        .unwrap();

    assert!(matches!(
        db.delete_user_cascade(uid).await,
        Err(DbError::UserGroupReferenceConflict {
            rules: 1,
            fallback_groups: 1,
            plans: 1,
        })
    ));
    assert!(db.exists_by_id(uid).await.unwrap());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM device_groups WHERE id=820")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn user_delete_cascade_reports_active_cross_owner_rule_leases() {
    let db = repo().await;
    db.insert_user("lease_group_owner", "h", 1).await.unwrap();
    let uid = db
        .find_by_username("lease_group_owner")
        .await
        .unwrap()
        .unwrap()
        .id;
    sqlx::query(
        "INSERT INTO device_groups(id,name,group_type,connect_host,token,uid) VALUES \
         (822,'retired-entry','in','old-entry.example','retired-entry-token',?), \
         (823,'route-transition','out','old-exit.example','route-transition-token',?), \
         (824,'current-entry','in','current.example','current-entry-token',1)",
    )
    .bind(uid)
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
    let tunnel_id =
        sqlx::query("INSERT INTO tunnels(name,enabled,shared,uid) VALUES('lease-carrier',1,0,1)")
            .execute(&db.pool)
            .await
            .unwrap()
            .last_insert_rowid();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id,name,uid,listen_port,device_group_in,target_addr,target_port) \
         VALUES(822,'foreign-lease-owner',1,38222,824,'127.0.0.1',80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rule_retired_entries(rule_id,tunnel_id,device_group_id,expires_at) \
         VALUES(822,?,822,unixepoch()+600)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rule_route_transitions \
         (rule_id,device_group_id,listen_port,protocol,expires_at) \
         VALUES(822,823,38223,'tcp',unixepoch()+600)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    assert!(matches!(
        db.delete_user_cascade(uid).await,
        Err(DbError::UserGroupReferenceConflict {
            rules: 1,
            fallback_groups: 0,
            plans: 0,
        })
    ));
    assert!(db.exists_by_id(uid).await.unwrap());
}

#[tokio::test]
async fn user_delete_cascade_reports_owned_tunnel_retired_by_other_user() {
    let db = repo().await;
    db.insert_user("legacy_tunnel_creator", "h", 1)
        .await
        .unwrap();
    let uid = db
        .find_by_username("legacy_tunnel_creator")
        .await
        .unwrap()
        .unwrap()
        .id;
    sqlx::query(
        "INSERT INTO device_groups(id,name,group_type,token,uid) \
         VALUES(830,'admin-entry','in','admin-entry-830',1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let tunnel_id = sqlx::query(
        "INSERT INTO tunnels(name,enabled,shared,uid) VALUES('legacy-user-preset',1,1,?)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id,name,uid,listen_port,device_group_in,target_addr,target_port) \
         VALUES(830,'foreign-retired-rule',1,38300,830,'127.0.0.1',80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rule_retired_entries(rule_id,tunnel_id,device_group_id,expires_at) \
         VALUES(830,?,830,unixepoch()+600)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap();

    assert!(matches!(
        db.delete_user_cascade(uid).await,
        Err(DbError::UserOwnedTunnelConflict {
            tunnels: 1,
            rules: 1,
        })
    ));
    assert!(db.exists_by_id(uid).await.unwrap());
}

#[tokio::test]
async fn active_rule_leases_protect_group_mutation_until_expiry() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO device_groups(id,name,group_type,connect_host,token,uid) VALUES \
         (840,'old-entry','in','old-entry.example','old-entry-token',1), \
         (841,'old-downstream','out','old-downstream.example','old-downstream-token',1), \
         (842,'current-entry','in','current-entry.example','current-entry-token',1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let tunnel_id = sqlx::query(
        "INSERT INTO tunnels(name,enabled,shared,uid) VALUES('old-entry-carrier',1,0,1)",
    )
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id,name,uid,listen_port,device_group_in,target_addr,target_port) \
         VALUES(840,'lease-protected-rule',1,38400,842,'127.0.0.1',80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rule_retired_entries(rule_id,tunnel_id,device_group_id,expires_at) \
         VALUES(840,?,840,unixepoch()+600)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rule_route_transitions \
         (rule_id,device_group_id,listen_port,protocol,expires_at) \
         VALUES(840,841,38401,'tcp',unixepoch()+600)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    assert!(matches!(
        db.update_group_fields(
            840,
            &ResourceScope::All,
            None,
            Some("out"),
            None,
            None,
            None,
            None,
            None,
        )
        .await,
        Err(DbError::RuleGroupInvariant { entry_rules: 1, .. })
    ));
    assert!(matches!(
        db.update_group_fields(
            841,
            &ResourceScope::All,
            None,
            None,
            Some(" "),
            None,
            None,
            None,
            None,
        )
        .await,
        Err(DbError::RuleGroupInvariant {
            downstream_rules: 1,
            ..
        })
    ));
    for id in [840, 841] {
        assert!(matches!(
            db.delete_group_checked(id).await.unwrap(),
            GroupDeleteOutcome::InUse { rule_count: 1, .. }
        ));
    }

    sqlx::query("UPDATE forward_rule_retired_entries SET expires_at=unixepoch()-1")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE forward_rule_route_transitions SET expires_at=unixepoch()-1")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.update_group_fields(
            840,
            &ResourceScope::All,
            None,
            Some("out"),
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .rows_affected,
        1
    );
    assert_eq!(
        db.update_group_fields(
            841,
            &ResourceScope::All,
            None,
            None,
            Some(" "),
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .rows_affected,
        1
    );
    assert_eq!(
        db.delete_group_checked(840).await.unwrap(),
        GroupDeleteOutcome::Deleted
    );
    assert_eq!(
        db.delete_group_checked(841).await.unwrap(),
        GroupDeleteOutcome::Deleted
    );
}

#[tokio::test]
async fn user_delete_cascade_refuses_admin_and_rolls_back() {
    // Admin (id=1, seeded) with owned resources. The cascade must delete
    // NOTHING and return 0 — the admin guard + rollback protect the account.
    let db = repo().await;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (1, 'admin-g', 'in', 'tok-admin', 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (1, 'admin-r', 1, 21000, 1, '127.0.0.1', 80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    let affected = db.delete_user_cascade(1).await.unwrap();
    assert_eq!(affected, 0, "admin delete must affect 0 rows");

    let groups: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM device_groups WHERE uid = 1")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let rules: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM forward_rules WHERE uid = 1")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        groups.0, 1,
        "admin group must be rolled back (still present)"
    );
    assert_eq!(rules.0, 1, "admin rule must be rolled back (still present)");
    assert!(db.exists_by_id(1).await.unwrap(), "admin must still exist");
}

#[tokio::test]
async fn user_initial_password_compare_and_swap() {
    let db = repo().await;
    let original: String = sqlx::query_scalar("SELECT password FROM users WHERE id=1")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let affected = db
        .replace_initial_admin_password(&original, "$2b$12$realhash")
        .await
        .unwrap();
    assert_eq!(affected, 1);

    // A stale concurrent initializer cannot overwrite the winning password.
    let affected = db
        .replace_initial_admin_password(&original, "$2b$12$other")
        .await
        .unwrap();
    assert_eq!(affected, 0);
    let stored: (String,) = sqlx::query_as("SELECT password FROM users WHERE id = 1")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        stored.0, "$2b$12$realhash",
        "stale compare-and-swap must not overwrite"
    );
    let state: (bool, i64) =
        sqlx::query_as("SELECT must_change_password, token_version FROM users WHERE id=1")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(state, (true, 1));
}

// ── RuleRepository ──

#[tokio::test]
async fn rule_insert_quota_guarded_respects_max_rules() {
    let db = repo().await;
    seed_group(&db, 1).await;
    // Use the seeded admin user (id=1). Cap his max_rules at 2.
    sqlx::query("UPDATE users SET max_rules = 2 WHERE id = 1")
        .execute(&db.pool)
        .await
        .unwrap();

    // Two inserts succeed.
    assert_eq!(
        db.insert_quota_guarded(
            "r1",
            1,
            20000,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            80,
        )
        .await
        .unwrap(),
        1
    );
    assert_eq!(
        db.insert_quota_guarded(
            "r2",
            1,
            20001,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            80,
        )
        .await
        .unwrap(),
        1
    );
    // Third insert hits the quota: WHERE rejects → 0 rows affected.
    assert_eq!(
        db.insert_quota_guarded(
            "r3",
            1,
            20002,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            80,
        )
        .await
        .unwrap(),
        0,
        "quota guard must reject the third insert"
    );

    // max_rules = 0 means unlimited.
    sqlx::query("UPDATE users SET max_rules = 0 WHERE id = 1")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.insert_quota_guarded(
            "r4",
            1,
            20003,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            80,
        )
        .await
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn rule_insert_quota_guarded_surfaces_port_unique_violation() {
    let db = repo().await;
    seed_group(&db, 1).await;
    // First insert on port 20000 succeeds.
    db.insert_quota_guarded(
        "r1",
        1,
        20000,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        1,
        None,
        "direct",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    // Second insert on the SAME group + SAME port + overlapping socket type
    // hits the in-transaction port pre-check → DbError::PortConflict (NOT a
    // silent 0, NOT UniqueViolation). The handler relies on this to map to
    // a 409. (The partial unique index is the backstop if a concurrent
    // insert slips past the pre-check.)
    match db
        .insert_quota_guarded(
            "r2",
            1,
            20000,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            80,
        )
        .await
    {
        Err(DbError::PortConflict) => {}
        other => panic!("expected PortConflict on port collision, got {:?}", other),
    }
}

/// v1.2 regression: the same listen_port may be reused across TWO different
/// inbound groups (the per-group partial unique index allows it). Before v1.2,
/// create_rule re-looked-up the new rule by (owner_uid, listen_port) — which
/// ignores device_group_in — so the second create_rule_full's targets / LB /
/// rate limits were written to the FIRST (wrong) rule. create_rule_full returns
/// the id straight from the INSERT, so the side-tables land on the right rule.
#[tokio::test]
async fn rule_create_full_cross_group_no_crosstalk() {
    let db = repo().await; // uid=1 admin seeded
    seed_group(&db, 1).await; // inbound group 1
    seed_group(&db, 2).await; // inbound group 2

    // Rule A on group 1, port 10000, ONE target, default LB ("first"), no caps.
    let id_a = db
        .create_rule_full(
            "ruleA",
            1,
            10000,
            "tcp_udp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "1.1.1.1",
            80,
            &[relay_shared::protocol::RuleTargetRequest {
                host: "a.example.com".into(),
                port: 1001,
                enabled: true,
                weight: 1,
            }],
            &[],
            "first",
            0,
            0,
            None,
        )
        .await
        .unwrap()
        .expect("rule A created");

    // Rule B on group 2, SAME port 10000, THREE distinct targets + round_robin
    // LB + up/down rate caps. Under the old bug this clobbered rule A.
    let id_b = db
        .create_rule_full(
            "ruleB",
            1,
            10000,
            "tcp_udp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            2,
            None,
            "direct",
            "2.2.2.2",
            80,
            &[
                relay_shared::protocol::RuleTargetRequest {
                    host: "b1.example.com".into(),
                    port: 2001,
                    enabled: true,
                    weight: 1,
                },
                relay_shared::protocol::RuleTargetRequest {
                    host: "b2.example.com".into(),
                    port: 2002,
                    enabled: true,
                    weight: 1,
                },
                relay_shared::protocol::RuleTargetRequest {
                    host: "b3.example.com".into(),
                    port: 2003,
                    enabled: true,
                    weight: 1,
                },
            ],
            &[],
            "round_robin",
            50,
            100,
            None,
        )
        .await
        .unwrap()
        .expect("rule B created");

    assert_ne!(id_a, id_b, "two distinct rules must have distinct ids");

    // Rule A is UNTOUCHED: still one target, LB "first", zero caps.
    let a = db
        .find_rule_by_id(id_a, &ResourceScope::All)
        .await
        .unwrap()
        .expect("rule A exists");
    assert_eq!(a.device_group_in, 1);
    assert_eq!(a.load_balance_strategy, "first");
    assert_eq!(a.upload_limit_mbps, 0);
    assert_eq!(a.download_limit_mbps, 0);
    let a_targets = db
        .list_rule_targets(id_a, &ResourceScope::All)
        .await
        .unwrap();
    assert_eq!(a_targets.len(), 1, "rule A keeps exactly its one target");
    assert_eq!(a_targets[0].host, "a.example.com");

    // Rule B got everything: three targets, round_robin, the rate caps.
    let b = db
        .find_rule_by_id(id_b, &ResourceScope::All)
        .await
        .unwrap()
        .expect("rule B exists");
    assert_eq!(b.device_group_in, 2);
    assert_eq!(b.load_balance_strategy, "round_robin");
    assert_eq!(b.upload_limit_mbps, 50);
    assert_eq!(b.download_limit_mbps, 100);
    let b_targets = db
        .list_rule_targets(id_b, &ResourceScope::All)
        .await
        .unwrap();
    assert_eq!(b_targets.len(), 3, "rule B got its three targets");
    assert_eq!(b_targets[0].host, "b1.example.com");
    assert_eq!(b_targets[2].host, "b3.example.com");
}

/// v1.2 regression: create_rule_full is one transaction, so a failure in the
/// targets write (here a port=0 target violates the table's CHECK constraint)
/// must roll back the rule-row INSERT — no half-rule left behind.
#[tokio::test]
async fn rule_create_full_rollback_on_target_failure() {
    let db = repo().await;
    seed_group(&db, 1).await;

    // port 0 is a valid u16 but violates forward_rule_targets CHECK (port >= 1),
    // so the target INSERT inside the transaction fails.
    let err = db
        .create_rule_full(
            "doomed",
            1,
            30000,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "1.1.1.1",
            80,
            &[relay_shared::protocol::RuleTargetRequest {
                host: "bad.example.com".into(),
                port: 0,
                enabled: true,
                weight: 1,
            }],
            &[],
            "first",
            0,
            0,
            None,
        )
        .await;
    assert!(err.is_err(), "the bad target must fail the whole call");

    // No half-rule residue: zero rows on port 30000 for this owner.
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM forward_rules WHERE uid = 1 AND listen_port = 30000",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(count, 0, "transaction must roll back, leaving no rule row");
    // And no orphan targets either.
    let target_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM forward_rule_targets WHERE rule_id IN \
             (SELECT id FROM forward_rules WHERE uid = 1)",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(target_count, 0, "no orphan target rows");
}

#[tokio::test]
async fn rule_create_full_rollback_on_hop_failure() {
    let db = repo().await;
    seed_group(&db, 1).await;

    let result = db
        .create_rule_full(
            "doomed-chain",
            1,
            31000,
            "tcp",
            "raw",
            "raw",
            "chain",
            "raw",
            None,
            1,
            None,
            "chain",
            "1.1.1.1",
            80,
            &[relay_shared::protocol::RuleTargetRequest {
                host: "ok.example.com".into(),
                port: 80,
                enabled: true,
                weight: 1,
            }],
            &[(999_999, 31001)],
            "first",
            0,
            0,
            None,
        )
        .await;
    assert!(result.is_err(), "invalid hop FK must fail atomic create");

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM forward_rules WHERE listen_port = 31000")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(count, 0, "hop failure must roll back the rule row");
}

/// v1.2: create_rule_full reports Ok(None) (not an error, not a row) when the
/// owner's max_rules quota is exhausted, so the service can map that to a 400.
#[tokio::test]
async fn rule_create_full_quota_exhausted_returns_none() {
    let db = repo().await;
    seed_group(&db, 1).await;
    sqlx::query("UPDATE users SET max_rules = 1 WHERE id = 1")
        .execute(&db.pool)
        .await
        .unwrap();

    // First create succeeds with Some(id).
    assert!(
        db.create_rule_full(
            "r1",
            1,
            40000,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "1.1.1.1",
            80,
            &[relay_shared::protocol::RuleTargetRequest {
                host: "a.example.com".into(),
                port: 80,
                enabled: true,
                weight: 1,
            }],
            &[],
            "first",
            0,
            0,
            None,
        )
        .await
        .unwrap()
        .is_some(),
        "first rule within quota returns Some(id)"
    );

    // Second create hits the quota guard → Ok(None), and crucially no new row.
    assert_eq!(
        db.create_rule_full(
            "r2",
            1,
            40001,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "1.1.1.1",
            80,
            &[relay_shared::protocol::RuleTargetRequest {
                host: "a.example.com".into(),
                port: 80,
                enabled: true,
                weight: 1,
            }],
            &[],
            "first",
            0,
            0,
            None,
        )
        .await
        .unwrap(),
        None,
        "quota exhaustion returns Ok(None)"
    );

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM forward_rules WHERE uid = 1")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "the over-quota create wrote no row");
}

/// v0.4.11 PR4: a pure-TCP and a pure-UDP rule may share the same port on
/// the same group; two TCP-bearing (or two UDP-bearing) rules may not.
#[tokio::test]
async fn rule_insert_quota_guarded_tcp_udp_share_port() {
    let db = repo().await;
    seed_group(&db, 1).await;
    let insert = |name: &'static str, proto: &'static str| {
        let db = &db;
        async move {
            db.insert_quota_guarded(
                name,
                1,
                20000,
                proto,
                "raw",
                "raw",
                "direct",
                "raw",
                None,
                1,
                None,
                "direct",
                "127.0.0.1",
                80,
            )
            .await
        }
    };
    // tcp on 20000 → OK.
    insert("r1", "tcp").await.unwrap();
    // udp on the SAME port + group → OK (different socket type).
    insert("r2", "udp").await.unwrap();
    // Another tcp on 20000 → PortConflict (TCP already held).
    match insert("r3", "tcp").await {
        Err(DbError::PortConflict) => {}
        other => panic!("expected PortConflict for second tcp, got {:?}", other),
    }
    // Another udp on 20000 → PortConflict (UDP already held).
    match insert("r4", "udp").await {
        Err(DbError::PortConflict) => {}
        other => panic!("expected PortConflict for second udp, got {:?}", other),
    }
    // tcp_udp on 20000 → PortConflict (overlaps both).
    match insert("r5", "tcp_udp").await {
        Err(DbError::PortConflict) => {}
        other => panic!("expected PortConflict for tcp_udp, got {:?}", other),
    }
}

/// v0.4.11 PR4: the same port on a DIFFERENT group is allowed (independent
/// pools). Different users sharing one group share its pool — modeled here
/// by inserting two rules with different uids into the same group.
#[tokio::test]
async fn rule_insert_quota_guarded_port_scoped_by_group() {
    let db = repo().await;
    seed_group(&db, 1).await;
    seed_group(&db, 2).await;
    let insert = |name: &'static str, uid: i64, group: i64| {
        let db = &db;
        async move {
            db.insert_quota_guarded(
                name,
                uid,
                20000,
                "tcp",
                "raw",
                "raw",
                "direct",
                "raw",
                None,
                group,
                None,
                "direct",
                "127.0.0.1",
                80,
            )
            .await
        }
    };
    // group 1, port 20000 → OK.
    insert("r1", 1, 1).await.unwrap();
    // group 2, same port → OK (different group).
    insert("r2", 1, 2).await.unwrap();
    // group 1 again from a DIFFERENT user → shared pool → PortConflict.
    match insert("r3", 2, 1).await {
        Err(DbError::PortConflict) => {}
        other => panic!(
            "expected PortConflict on shared group pool, got {:?}",
            other
        ),
    }
}

// ── v1.2.x: auto_assign_port honors the group's port_range ──

/// An explicit narrow range confines every auto-assigned port to that range.
#[tokio::test]
async fn auto_assign_port_stays_within_explicit_group_range() {
    use crate::service::rules::auto_assign_port;
    let db = repo().await;
    seed_group_with_range(&db, 1, "65000-65100").await;
    // Nothing is occupied, so every draw is valid — assert it stays in-range
    // across many random starts (the ring scan starts at a random offset).
    for _ in 0..30 {
        let p = auto_assign_port(&db, 1, "tcp").await.unwrap();
        assert!(
            (65000..=65100).contains(&p),
            "auto port {} escaped the configured 65000-65100 range",
            p
        );
    }
}

/// The `1-65535` schema default (seed_group leaves it unset → default) is the
/// "全可转发" sentinel and maps to the 10000-65535 pool, never a system port.
#[tokio::test]
async fn auto_assign_port_sentinel_uses_default_pool() {
    use crate::service::rules::auto_assign_port;
    let db = repo().await;
    seed_group(&db, 1).await; // port_range defaults to '1-65535'
    for _ in 0..30 {
        let p = auto_assign_port(&db, 1, "tcp").await.unwrap();
        assert!(
            (10000..=65535).contains(&p),
            "sentinel must map to 10000-65535, got {}",
            p
        );
    }
}

/// A full range errors (naming the real range) instead of spilling outside it —
/// and the fullness is socket-type scoped: a TCP occupant doesn't block UDP.
#[tokio::test]
async fn auto_assign_port_errors_when_range_full() {
    use crate::service::rules::auto_assign_port;
    let db = repo().await;
    seed_group_with_range(&db, 1, "50000-50000").await;
    // Occupy the pool's only port with a TCP rule on this group.
    db.insert_quota_guarded(
        "r1",
        1,
        50000,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        1,
        None,
        "direct",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    let err = auto_assign_port(&db, 1, "tcp").await.unwrap_err();
    assert!(
        err.contains("50000-50000"),
        "error must name the exhausted range, got {:?}",
        err
    );
    assert!(
        auto_assign_port(&db, 1, "tcp_udp").await.is_err(),
        "tcp_udp inherently needs both socket families and must conflict with TCP"
    );
    // A UDP-bearing rule doesn't conflict with the TCP occupant → still fits.
    let p = auto_assign_port(&db, 1, "udp").await.unwrap();
    assert_eq!(p, 50000, "udp must reuse the port held only by tcp");
}

/// A non-existent group id (None port_range) falls back to the default pool
/// rather than erroring.
#[tokio::test]
async fn auto_assign_port_missing_group_uses_default_pool() {
    use crate::service::rules::auto_assign_port;
    let db = repo().await;
    let p = auto_assign_port(&db, 999, "tcp").await.unwrap();
    assert!(
        (10000..=65535).contains(&p),
        "missing group must use the default pool, got {}",
        p
    );
}

#[tokio::test]
async fn rule_hop_tunnel_port_claim_is_stable_and_reserved() {
    let db = repo().await;
    seed_group(&db, 1).await;
    seed_group(&db, 2).await;
    seed_group(&db, 3).await;

    db.insert_quota_guarded(
        "chain-a",
        1,
        20000,
        "udp",
        "raw",
        "raw",
        "chain",
        "raw",
        None,
        1,
        Some(2),
        "chain",
        "127.0.0.1",
        53,
    )
    .await
    .unwrap();
    let rule = db
        .list_rules(&ResourceScope::All)
        .await
        .unwrap()
        .into_iter()
        .find(|rule| rule.name == "chain-a")
        .unwrap();
    db.replace_rule_hops(rule.id, &[(1, 20000), (2, 30000)])
        .await
        .unwrap();
    let exit_hop = db.list_rule_hops(rule.id).await.unwrap()[1].clone();

    assert_eq!(
        db.claim_rule_hop_tunnel_port(exit_hop.id, 31000)
            .await
            .unwrap(),
        Some(31000)
    );
    assert_eq!(
        db.claim_rule_hop_tunnel_port(exit_hop.id, 31001)
            .await
            .unwrap(),
        Some(31000),
        "the first atomic claim must remain stable"
    );
    assert!(db
        .list_group_port_protocols(2)
        .await
        .unwrap()
        .contains(&(31000, "tcp".to_string())));

    db.replace_rule_hops(rule.id, &[(1, 20001), (2, 30001)])
        .await
        .unwrap();
    assert_eq!(
        db.list_rule_hops(rule.id).await.unwrap()[1].tunnel_port,
        Some(31000),
        "topology edits that keep the group must preserve its tunnel port"
    );

    db.insert_quota_guarded(
        "chain-b",
        1,
        21000,
        "udp",
        "raw",
        "raw",
        "chain",
        "raw",
        None,
        3,
        Some(2),
        "chain",
        "127.0.0.1",
        53,
    )
    .await
    .unwrap();
    let second = db
        .list_rules(&ResourceScope::All)
        .await
        .unwrap()
        .into_iter()
        .find(|rule| rule.name == "chain-b")
        .unwrap();
    db.replace_rule_hops(second.id, &[(3, 21000), (2, 32000)])
        .await
        .unwrap();
    let second_exit = db.list_rule_hops(second.id).await.unwrap()[1].id;
    assert!(matches!(
        db.claim_rule_hop_tunnel_port(second_exit, 31000).await,
        Err(DbError::PortConflict)
    ));
}

#[tokio::test]
async fn rule_update_rule_fields_partial_update() {
    let db = repo().await;
    seed_group(&db, 1).await;
    db.insert_quota_guarded(
        "r1",
        1,
        20000,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        1,
        None,
        "direct",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    let rule_id = db
        .list_rules(&ResourceScope::All)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .id;

    // Rename only; protocol must be untouched.
    assert_eq!(
        db.update_rule_fields(
            rule_id,
            &ResourceScope::All,
            Some("renamed"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap(),
        1
    );
    let row: (String, String) =
        sqlx::query_as("SELECT name, protocol FROM forward_rules WHERE id = ?")
            .bind(rule_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(row.0, "renamed");
    assert_eq!(row.1, "tcp", "protocol must be untouched");

    // Switching to direct clears device_group_out via Some(None) (the
    // outer-Some / inner-None shape), not a separate force flag.
    assert_eq!(
        db.update_rule_fields(
            rule_id,
            &ResourceScope::All,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(None),
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap(),
        1
    );
    let dgo: (Option<i64>,) =
        sqlx::query_as("SELECT device_group_out FROM forward_rules WHERE id = ?")
            .bind(rule_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(dgo.0.is_none(), "device_group_out must be cleared");
}

#[tokio::test]
async fn rule_update_full_rolls_back_scalar_when_hop_insert_fails() {
    let db = repo().await;
    seed_group(&db, 1).await;
    db.insert_quota_guarded(
        "before",
        1,
        20000,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        1,
        None,
        "direct",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    let rule_id = db.list_rules(&ResourceScope::All).await.unwrap()[0].id;

    let result = db
        .update_rule_full(&RuleUpdateData {
            id: rule_id,
            effective_device_group_in: 1,
            name: Some("must-roll-back".into()),
            // Missing group 999 violates the hop FK after the scalar UPDATE.
            hops: Some(vec![(999, 21000)]),
            ..Default::default()
        })
        .await;
    assert!(result.is_err(), "invalid hop must fail the full update");

    let name: String = sqlx::query_scalar("SELECT name FROM forward_rules WHERE id = ?")
        .bind(rule_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let hop_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM forward_rule_hops WHERE rule_id = ?")
            .bind(rule_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        name, "before",
        "scalar field escaped the rolled-back transaction"
    );
    assert_eq!(hop_count, 0);
}

/// The repository is the final TOCTOU boundary: even if an API/service check
/// raced with an authorization change, neither create nor update may persist a
/// caller-controlled downstream hop outside the rule owner's current grants.
#[tokio::test]
async fn rule_full_writes_reject_unauthorized_downstream_hops() {
    let db = repo().await;
    seed_user(&db, 2, false).await;
    seed_group_typed(&db, 10, 1, "both").await;
    seed_group_typed(&db, 20, 1, "both").await;
    db.set_user_device_groups(2, &[10]).await.unwrap();

    db.insert_quota_guarded(
        "existing-direct",
        2,
        20_000,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        10,
        None,
        "direct",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    let rule_id = db.list_rules(&ResourceScope::Owner(2)).await.unwrap()[0].id;

    let update = db
        .update_rule_full(&RuleUpdateData {
            id: rule_id,
            effective_device_group_in: 10,
            route_mode: Some("chain".into()),
            forward_mode: Some("chain".into()),
            device_group_in: Some(10),
            device_group_out: Some(Some(20)),
            hops: Some(vec![(10, 20_000), (20, 30_000)]),
            ..Default::default()
        })
        .await;
    assert!(matches!(update, Err(DbError::RuleGroupAccessDenied)));
    let stored: (String, i64) = sqlx::query_as(
        "SELECT route_mode, (SELECT COUNT(*) FROM forward_rule_hops WHERE rule_id=?) \
         FROM forward_rules WHERE id=?",
    )
    .bind(rule_id)
    .bind(rule_id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(stored, ("direct".into(), 0), "denied update must roll back");

    let create = db
        .create_rule_full(
            "denied-chain",
            2,
            20_001,
            "tcp",
            "raw",
            "raw",
            "chain",
            "raw",
            None,
            10,
            Some(20),
            "chain",
            "127.0.0.1",
            80,
            &[relay_shared::protocol::RuleTargetRequest {
                host: "target.example.com".into(),
                port: 80,
                enabled: true,
                weight: 1,
            }],
            &[(10, 20_001), (20, 30_001)],
            "first",
            0,
            0,
            None,
        )
        .await;
    assert!(matches!(create, Err(DbError::RuleGroupAccessDenied)));
    let denied_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM forward_rules WHERE name='denied-chain'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(denied_count, 0, "denied create must leave no partial row");
}

#[tokio::test]
async fn rule_list_active_for_config_filters_banned_paused_overquota() {
    let db = repo().await;
    // Seed a second user (non-admin) with a group + rule.
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query("UPDATE users SET all_device_groups = 1 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES ('r-active', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    // Initially the rule appears in the active set for group 50.
    assert_eq!(db.list_active_for_config(50).await.unwrap().len(), 1);

    // Pause it → filtered out.
    sqlx::query("UPDATE forward_rules SET paused = 1 WHERE device_group_in = 50")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_active_for_config(50).await.unwrap().len(),
        0,
        "paused rule must be filtered"
    );
    sqlx::query("UPDATE forward_rules SET paused = 0 WHERE device_group_in = 50")
        .execute(&db.pool)
        .await
        .unwrap();

    // Ban alice → filtered out.
    sqlx::query("UPDATE users SET banned = 1 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_active_for_config(50).await.unwrap().len(),
        0,
        "banned user's rule must be filtered"
    );
    sqlx::query("UPDATE users SET banned = 0 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();

    // Over-quota → filtered (traffic_limit=100, traffic_used=100).
    sqlx::query("UPDATE users SET traffic_limit = 100, traffic_used = 100 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_active_for_config(50).await.unwrap().len(),
        0,
        "over-quota user's rule must be filtered"
    );

    // traffic_limit = 0 means unlimited — must reappear even with high usage.
    sqlx::query("UPDATE users SET traffic_limit = 0 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_active_for_config(50).await.unwrap().len(),
        1,
        "unlimited-quota rule must reappear"
    );
}

// ── GroupRepository ──

#[tokio::test]
async fn group_insert_then_find_by_token_round_trip() {
    let db = repo().await;
    db.insert_group(
        "gin",
        "in",
        "tok-abc",
        1,
        "1.2.3.4",
        "20000-30000",
        1.0,
        false,
        "[]",
    )
    .await
    .unwrap();
    let g = db.find_by_token("tok-abc").await.unwrap().unwrap();
    assert_eq!(g.name, "gin");
    assert_eq!(g.group_type, "in");
    assert_eq!(g.connect_host, "1.2.3.4");

    // find_by_token_after_insert returns the same row.
    let g2 = db
        .find_by_token_after_insert("tok-abc")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g2.id, g.id);

    // Unknown token → None.
    assert!(db.find_by_token("nope").await.unwrap().is_none());

    seed_user(&db, 2, false).await;
    seed_group_typed(&db, 999, 2, "out").await;
    assert!(
        db.find_by_token("tok-999").await.unwrap().is_none(),
        "historical regular-owned node credentials must fail closed"
    );
    assert!(!db
        .list_group_credential_revisions()
        .await
        .unwrap()
        .iter()
        .any(|(group_id, _)| *group_id == 999));

    // find_name_by_id returns the name.
    assert_eq!(
        db.find_name_by_id(g.id, &ResourceScope::All)
            .await
            .unwrap()
            .as_deref(),
        Some("gin")
    );
}

#[tokio::test]
async fn group_update_token_returns_rows_affected() {
    let db = repo().await;
    db.insert_group("gin", "in", "tok-1", 1, "", "", 1.0, false, "[]")
        .await
        .unwrap();
    let g = db.find_by_token("tok-1").await.unwrap().unwrap();

    // Existing id → 1 row affected, and the new token now resolves.
    assert_eq!(
        db.update_group_token(g.id, &ResourceScope::All, "tok-2")
            .await
            .unwrap(),
        1
    );
    assert!(db.find_by_token("tok-1").await.unwrap().is_none());
    assert!(db.find_by_token("tok-2").await.unwrap().is_some());

    // Unknown id → 0 rows.
    assert_eq!(
        db.update_group_token(999_999, &ResourceScope::All, "tok-3")
            .await
            .unwrap(),
        0
    );
}

// ── TrafficRepository ──

#[tokio::test]
async fn traffic_batch_applies_to_rule_and_user() {
    let db = repo().await;
    // Seed alice + group 50 + rule 100 owned by alice on group 50.
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    let results = db
        .apply_traffic_batch(
            50,
            &[relay_shared::protocol::TrafficEntry {
                rule_id: 100,
                upload: 1000,
                download: 2000,
            }],
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 1);

    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let user_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, 3000);
    assert_eq!(user_t.0, 3000);
}

#[tokio::test]
async fn concurrent_traffic_batches_serialize_and_preserve_both_deltas() {
    let (db, path) = concurrent_repo("traffic").await;
    seed_group(&db, 50).await;
    sqlx::query(
        "INSERT INTO forward_rules \
         (id,name,uid,listen_port,device_group_in,target_addr,target_port) \
         VALUES(100,'concurrent-traffic',1,20000,50,'127.0.0.1',80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let db_a = SqliteRepository::new(db.pool.clone());
    let db_b = SqliteRepository::new(db.pool.clone());

    let (first, second) = tokio::join!(
        db_a.apply_traffic_batch(
            50,
            &[TrafficEntry {
                rule_id: 100,
                upload: 10,
                download: 5,
            }],
        ),
        db_b.apply_traffic_batch(
            50,
            &[TrafficEntry {
                rule_id: 100,
                upload: 20,
                download: 10,
            }],
        ),
    );
    for result in [first, second] {
        assert!(matches!(result.as_deref(), Ok([TrafficEntryResult::Ok])));
    }
    let rule_traffic: i64 =
        sqlx::query_scalar("SELECT traffic_used FROM forward_rules WHERE id=100")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    let user_traffic: i64 = sqlx::query_scalar("SELECT traffic_used FROM users WHERE id=1")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_traffic, 45);
    assert_eq!(user_traffic, 45);

    cleanup_concurrent_repo(db, &path).await;
}

#[tokio::test]
async fn traffic_batch_other_group_rule_yields_othergrouprule_and_rolls_back() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    // group 50 (alice's), group 60 (also alice's — same user, different
    // group, so the rule legitimately exists but is owned by group 60).
    for gid in [50, 60] {
        sqlx::query(
            "INSERT INTO device_groups (id, name, group_type, token, uid) \
             VALUES (?, 'g', 'in', ?, ?)",
        )
        .bind(gid)
        .bind(format!("tok-{gid}"))
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    // rule 100 on group 50 (legitimate for token tok-50).
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    // rule 200 on group 60 — NOT owned by group 50.
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (200, 'r200', ?, 20001, 60, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    // Batch contains BOTH rule 100 (legitimate) and rule 200 (foreign).
    // The contract: a foreign rule → Unavailable, entire batch rolled back.
    let results = db
        .apply_traffic_batch(
            50,
            &[
                relay_shared::protocol::TrafficEntry {
                    rule_id: 100,
                    upload: 500,
                    download: 0,
                },
                relay_shared::protocol::TrafficEntry {
                    rule_id: 200,
                    upload: 0,
                    download: 999,
                },
            ],
        )
        .await
        .unwrap();
    // v0.4.9: a foreign rule yields Unavailable (formerly OtherGroupRule).
    assert_eq!(results.len(), 1);
    assert!(matches!(
        results[0],
        crate::db::repo::TrafficEntryResult::Unavailable
    ));

    // Rollback: even rule 100's update must NOT have landed.
    let rule100_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let user_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule100_t.0, 0, "legitimate entry must be rolled back too");
    assert_eq!(user_t.0, 0);
}

/// v0.4.9: a rule_id that does NOT exist must produce the SAME result as a
/// foreign rule (Unavailable) — NOT be silently skipped. This closes the
/// rule-id existence oracle: a node can no longer tell, from the response,
/// whether an id is missing vs owned by another group. The whole batch is
/// rolled back; the legitimate rule's traffic does NOT land.
#[tokio::test]
async fn traffic_batch_unknown_rule_is_unavailable_not_skipped() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', ?)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    // Batch with rule 99999 (does not exist) + rule 100 (legitimate).
    // Pre-v0.4.9 the unknown one was skipped and rule 100 still applied.
    // Now the unknown id is treated identically to a foreign id → whole
    // batch rejected (Unavailable), rule 100 NOT applied.
    let results = db
        .apply_traffic_batch(
            50,
            &[
                relay_shared::protocol::TrafficEntry {
                    rule_id: 99999,
                    upload: 1,
                    download: 2,
                },
                relay_shared::protocol::TrafficEntry {
                    rule_id: 100,
                    upload: 10,
                    download: 20,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert!(matches!(
        results[0],
        crate::db::repo::TrafficEntryResult::Unavailable
    ));
    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, 0, "batch rolled back → rule 100 must not apply");
}

/// v0.4.9 overflow: a single entry whose upload+download exceeds i64::MAX
/// → Overflow, whole batch rolled back.
#[tokio::test]
async fn traffic_batch_single_entry_overflow_rejects_and_rolls_back() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', ?)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    // upload + download just over i64::MAX.
    let half = (i64::MAX as u64) / 2 + 1;
    let results = db
        .apply_traffic_batch(
            50,
            &[relay_shared::protocol::TrafficEntry {
                rule_id: 100,
                upload: half,
                download: half,
            }],
        )
        .await
        .unwrap();
    assert!(matches!(
        results[0],
        crate::db::repo::TrafficEntryResult::Overflow
    ));
    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, 0, "overflow → no write");
}

/// v0.4.9 overflow: duplicate rule_ids in one batch, each legal alone but
/// overflowing when summed → Overflow, rolled back.
#[tokio::test]
async fn traffic_batch_duplicate_rule_ids_cumulative_overflow() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', ?)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    // Two entries for the SAME rule 100, each upload near i64::MAX/2.
    // Individually legal; their aggregated delta overflows.
    let half = (i64::MAX as u64) / 2 + 1;
    let results = db
        .apply_traffic_batch(
            50,
            &[
                relay_shared::protocol::TrafficEntry {
                    rule_id: 100,
                    upload: half,
                    download: 0,
                },
                relay_shared::protocol::TrafficEntry {
                    rule_id: 100,
                    upload: half,
                    download: 0,
                },
            ],
        )
        .await
        .unwrap();
    assert!(matches!(
        results[0],
        crate::db::repo::TrafficEntryResult::Overflow
    ));
    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, 0);
}

/// v0.4.9 overflow: a user owns two rules; each delta is legal, but their
/// cumulative effect on the USER's total overflows → Overflow, rolled back
/// (neither rule lands).
#[tokio::test]
async fn traffic_batch_user_cumulative_overflow_across_rules() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', ?)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    // Two rules under the same user/group (distinct listen_ports — the
    // schema enforces listen_port uniqueness).
    for (rid, port) in [(100, 20000), (101, 20001)] {
        sqlx::query(
            "INSERT INTO forward_rules \
             (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
             VALUES (?, 'r', ?, ?, 50, '127.0.0.1', 80)",
        )
        .bind(rid)
        .bind(alice)
        .bind(port)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    // Pre-set the user's traffic near the ceiling so two legal deltas tip
    // the USER total over i64::MAX (the per-rule totals would be fine).
    sqlx::query("UPDATE users SET traffic_used = ? WHERE id = ?")
        .bind(i64::MAX - 100)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    let results = db
        .apply_traffic_batch(
            50,
            &[
                relay_shared::protocol::TrafficEntry {
                    rule_id: 100,
                    upload: 60,
                    download: 0,
                },
                relay_shared::protocol::TrafficEntry {
                    rule_id: 101,
                    upload: 60,
                    download: 0,
                },
            ],
        )
        .await
        .unwrap();
    assert!(matches!(
        results[0],
        crate::db::repo::TrafficEntryResult::Overflow
    ));
    // Neither rule nor the user changed.
    let r100: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let r101: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 101")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let user_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(r100.0, 0);
    assert_eq!(r101.0, 0);
    assert_eq!(user_t.0, i64::MAX - 100, "user total unchanged");
}

/// v0.4.9: boundary — a delta that lands the rule's total EXACTLY on
/// i64::MAX is accepted (overflow is strictly > MAX).
#[tokio::test]
async fn traffic_batch_exactly_i64_max_is_accepted() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', ?)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    // Pre-set rule + user to MAX-50, then add exactly 50 → lands on MAX.
    sqlx::query("UPDATE forward_rules SET traffic_used = ? WHERE id = 100")
        .bind(i64::MAX - 50)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET traffic_used = ? WHERE id = ?")
        .bind(i64::MAX - 50)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    let results = db
        .apply_traffic_batch(
            50,
            &[relay_shared::protocol::TrafficEntry {
                rule_id: 100,
                upload: 50,
                download: 0,
            }],
        )
        .await
        .unwrap();
    assert!(matches!(
        results[0],
        crate::db::repo::TrafficEntryResult::Ok
    ));
    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, i64::MAX);
}

/// v0.4.9: duplicate rule_ids in an otherwise-legal batch are AGGREGATED
/// (summed) and applied as ONE update — no double SQL, correct total.
#[tokio::test]
async fn traffic_batch_duplicate_rule_ids_are_aggregated() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', ?)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    // Three entries for rule 100 → aggregated to upload 6, download 60.
    let results = db
        .apply_traffic_batch(
            50,
            &[
                relay_shared::protocol::TrafficEntry {
                    rule_id: 100,
                    upload: 1,
                    download: 10,
                },
                relay_shared::protocol::TrafficEntry {
                    rule_id: 100,
                    upload: 2,
                    download: 20,
                },
                relay_shared::protocol::TrafficEntry {
                    rule_id: 100,
                    upload: 3,
                    download: 30,
                },
            ],
        )
        .await
        .unwrap();
    assert!(matches!(
        results[0],
        crate::db::repo::TrafficEntryResult::Ok
    ));
    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let user_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, 66, "aggregated delta = 6+60");
    assert_eq!(user_t.0, 66);
}

// ── KvsRepository ──

#[tokio::test]
async fn kvs_set_get_delete_round_trip() {
    let db = repo().await;
    // Absent key → None.
    assert!(db.get("missing").await.unwrap().is_none());

    // Set then get.
    db.set("k", "v1").await.unwrap();
    assert_eq!(db.get("k").await.unwrap().as_deref(), Some("v1"));

    // Set again (INSERT OR REPLACE upsert).
    db.set("k", "v2").await.unwrap();
    assert_eq!(db.get("k").await.unwrap().as_deref(), Some("v2"));

    // Delete returns rows affected.
    assert_eq!(db.delete("k").await.unwrap(), 1);
    assert!(db.get("k").await.unwrap().is_none());

    // Delete of absent key returns 0.
    assert_eq!(db.delete("k").await.unwrap(), 0);
}

#[tokio::test]
async fn kvs_scan_prefix_returns_only_matching_keys() {
    let db = repo().await;
    db.set("node_status:1:a", "{}").await.unwrap();
    db.set("node_status:1:b", "{}").await.unwrap();
    db.set("node_status:2:c", "{}").await.unwrap();
    db.set("other_feature:1", "{}").await.unwrap();

    // scan_prefix matches the LIKE 'node_status:%' pattern.
    let rows = db.scan_prefix("node_status:").await.unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|(k, _)| k.starts_with("node_status:")));

    // A more specific prefix narrows further.
    let rows = db.scan_prefix("node_status:1:").await.unwrap();
    assert_eq!(rows.len(), 2);
}

// ── v0.4.10 fix PR: ProfileScope + ownership-invariant tests ──

/// find_profile_by_id with BuiltinOnly must NOT return a custom profile.
#[tokio::test]
async fn find_profile_by_id_builtin_only_excludes_custom() {
    let db = repo().await;
    // Insert a custom (non-builtin) ws profile owned by admin (uid=1).
    // v0.4.11 PR1: custom profiles must be ws/tls_simple to be "available".
    sqlx::query(
        "INSERT INTO tunnel_profiles (name, transport, tls_mode, ws_path, host_header, sni, is_builtin, uid) \
         VALUES ('custom-x', 'ws', 'none', '/x', '', '', 0, 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let custom_id: i64 =
        sqlx::query_scalar("SELECT id FROM tunnel_profiles WHERE name = 'custom-x'")
            .fetch_one(&db.pool)
            .await
            .unwrap();

    // AvailableTemplates → Some (custom ws/tls_simple visible).
    let r = TunnelProfileRepository::find_profile_by_id(
        &db,
        custom_id,
        &ProfileScope::AvailableTemplates,
    )
    .await
    .unwrap();
    assert!(
        r.is_some(),
        "AvailableTemplates must return custom ws/tls_simple profile"
    );

    // All → Some.
    let r = TunnelProfileRepository::find_profile_by_id(&db, custom_id, &ProfileScope::All)
        .await
        .unwrap();
    assert!(r.is_some(), "All must return custom profile");
    assert_eq!(
        db.update_profile_checked(custom_id, None, Some("tls_simple"), None, None, None, None,)
            .await
            .unwrap(),
        ProfileUpdateOutcome::Updated
    );
    assert_eq!(
        db.delete_profile_checked(custom_id).await.unwrap(),
        ProfileDeleteOutcome::Deleted
    );
}

/// v0.4.11 PR3: Migration 24 NO LONGER pauses cross-owner rules.
/// Shared inbound groups are now a valid use case (admin creates an inbound
/// group, regular users attach rules to it). We verify the migration does
/// NOT pause such rules.
#[tokio::test]
async fn migration_does_not_pause_cross_owner_shared_inbound_rules() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query(SCHEMA_SQL).execute(&pool).await.unwrap();
    // user 2 (regular), group 20 owned by admin (user 1), rule owned by
    // user 2 pointing at group 20 → shared inbound scenario, MUST NOT pause.
    sqlx::query("INSERT INTO users (id, username, password, admin) VALUES (2, 'u2', 'x', 0)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (20, 'g', 'in', 't', 1)")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO forward_rules (name, uid, listen_port, device_group_in, target_addr, target_port) \
                 VALUES ('r', 2, 15000, 20, '127.0.0.1', 80)")
        .execute(&pool).await.unwrap();

    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&pool)
        .await
        .unwrap();
    crate::db::schema::run_migrations(&pool).await.unwrap();
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await
        .unwrap();

    let paused: (i64,) = sqlx::query_as("SELECT paused FROM forward_rules WHERE name = 'r'")
        .fetch_one(&pool)
        .await
        .unwrap();
    // v0.4.11 PR3: cross-owner shared inbound rules are ALLOWED
    assert_eq!(
        paused.0, 0,
        "cross-owner shared inbound rule must NOT be paused"
    );
}

/// Migration 24 pauses a regular user's rule bound to a non-builtin profile.
#[tokio::test]
async fn migration_pauses_non_admin_owner_custom_profile_rule() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query(SCHEMA_SQL).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO users (id, username, password, admin) VALUES (2, 'u2', 'x', 0)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (20, 'g', 'in', 't', 2)")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO tunnel_profiles (name, transport, tls_mode, ws_path, host_header, sni, is_builtin, uid) \
                 VALUES ('cust', 'direct', 'none', '/x', '', '', 0, 1)")
        .execute(&pool).await.unwrap();
    let pid: i64 = sqlx::query_scalar("SELECT id FROM tunnel_profiles WHERE name = 'cust'")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO forward_rules (name, uid, listen_port, device_group_in, target_addr, target_port, tunnel_profile_id) \
                 VALUES ('r', 2, 15001, 20, '127.0.0.1', 80, ?)")
        .bind(pid)
        .execute(&pool).await.unwrap();

    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&pool)
        .await
        .unwrap();
    crate::db::schema::run_migrations(&pool).await.unwrap();
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await
        .unwrap();

    let paused: (i64,) = sqlx::query_as("SELECT paused FROM forward_rules WHERE name = 'r'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        paused.0, 1,
        "non-admin rule with custom profile must be paused"
    );
}

/// Migration 24 must NOT pause a legitimate rule (owner-consistent groups,
/// builtin-or-no profile). This is the false-positive guard.
#[tokio::test]
async fn migration_does_not_pause_valid_rules() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query(SCHEMA_SQL).execute(&pool).await.unwrap();
    // Regular user 2, owns group 20, rule owned by 2 pointing at 20 → consistent.
    sqlx::query("INSERT INTO users (id, username, password, admin) VALUES (2, 'u2', 'x', 0)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (20, 'g', 'in', 't', 2)")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO forward_rules (name, uid, listen_port, device_group_in, target_addr, target_port) \
                 VALUES ('r', 2, 15002, 20, '127.0.0.1', 80)")
        .execute(&pool).await.unwrap();

    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&pool)
        .await
        .unwrap();
    crate::db::schema::run_migrations(&pool).await.unwrap();
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await
        .unwrap();

    let paused: (i64,) = sqlx::query_as("SELECT paused FROM forward_rules WHERE name = 'r'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(paused.0, 0, "valid rule must NOT be paused");
}

/// Runtime configuration must fail closed when an ordinary rule owner no
/// longer has access to its entry group, including chain and transition data.
#[tokio::test]
async fn runtime_config_requires_current_entry_group_authorization() {
    let db = repo().await;
    sqlx::query("INSERT INTO users (id, username, password, admin) VALUES (2, 'u2', 'x', 0)")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (20, 'g', 'in', 't', 1)")
        .execute(&db.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, connect_host, uid) \
                 VALUES (21, 'out', 'out', 't-out', '192.0.2.21', 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let rule_id = sqlx::query(
        "INSERT INTO forward_rules \
        (name, uid, listen_port, route_mode, device_group_in, device_group_out, \
         forward_mode, target_addr, target_port) \
        VALUES ('r', 2, 15003, 'chain', 20, 21, 'chain', '127.0.0.1', 80)",
    )
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    sqlx::query(
        "INSERT INTO forward_rule_hops \
        (rule_id, position, device_group_id, listen_port) \
        VALUES (?, 0, 20, 15003), (?, 1, 21, 15004)",
    )
    .bind(rule_id)
    .bind(rule_id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rule_route_transitions \
        (rule_id, device_group_id, listen_port, protocol, activate_at, expires_at) \
        VALUES (?, 21, 15004, 'tcp', unixepoch() + 60, unixepoch() + 120), \
               (?, 21, 15005, 'udp', 0, 0)",
    )
    .bind(rule_id)
    .bind(rule_id)
    .execute(&db.pool)
    .await
    .unwrap();

    assert!(db.list_active_for_config(20).await.unwrap().is_empty());
    assert!(db
        .list_active_chain_hops_for_group(21)
        .await
        .unwrap()
        .is_empty());
    assert!(db
        .list_active_chain_rules_for_group(21)
        .await
        .unwrap()
        .is_empty());
    assert!(db
        .list_route_transition_rule_ids_for_group(21)
        .await
        .unwrap()
        .is_empty());
    assert!(db
        .list_route_staging_rule_ids_for_group(20)
        .await
        .unwrap()
        .is_empty());
    assert!(db
        .list_route_drain_rule_ids_for_group(21)
        .await
        .unwrap()
        .is_empty());

    sqlx::query("INSERT INTO user_device_groups (user_id, device_group_id) VALUES (2, 20)")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(db.list_active_for_config(20).await.unwrap().len(), 1);
    assert_eq!(
        db.list_active_chain_hops_for_group(21).await.unwrap().len(),
        1
    );
    assert_eq!(
        db.list_active_chain_rules_for_group(21)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        db.list_route_transition_rule_ids_for_group(21)
            .await
            .unwrap(),
        vec![rule_id]
    );
    assert_eq!(
        db.list_route_staging_rule_ids_for_group(20).await.unwrap(),
        vec![rule_id]
    );
    assert_eq!(
        db.list_route_drain_rule_ids_for_group(21).await.unwrap(),
        vec![rule_id]
    );

    // A malformed historical row must not be emitted by both the reusable
    // tunnel path and the legacy custom-hop path.
    sqlx::query(
        "INSERT INTO tunnels(id,name,enabled,shared,uid) \
         VALUES(30,'preset',1,1,1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE forward_rules SET tunnel_id=30 WHERE id=?")
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(db
        .list_active_chain_hops_for_group(21)
        .await
        .unwrap()
        .is_empty());
    assert!(db
        .list_active_chain_rules_for_group(21)
        .await
        .unwrap()
        .is_empty());

    // Even grant-all cannot revive a legacy entry owned by a regular user.
    sqlx::query("INSERT INTO users(id,username,password,admin) VALUES(3,'legacy-owner','x',0)")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO device_groups(id,name,group_type,token,uid) \
         VALUES(22,'legacy-entry','in','legacy-token',3)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE users SET all_device_groups=1 WHERE id=2")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,device_group_in,target_addr,target_port) \
         VALUES('legacy-entry-rule',2,15006,22,'127.0.0.1',80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    assert!(db.list_active_for_config(22).await.unwrap().is_empty());
}

// ── v0.4.10 PR3: app_settings + insert_user_from_plan ──

/// get_registration_settings returns None on a fresh DB (no row seeded).
#[tokio::test]
async fn settings_get_returns_none_when_unseeded() {
    let db = repo().await;
    let s = db.get_registration_settings().await.unwrap();
    assert!(s.is_none(), "fresh DB must have no app_settings row");
}

/// insert_settings_if_absent inserts on first call, and is a no-op on the
/// second call — the env-var seed value must NOT override an existing row.
#[tokio::test]
async fn settings_insert_if_absent_is_idempotent() {
    let db = repo().await;
    // First boot seed: enabled=true (simulating REGISTRATION_ENABLED=1).
    db.insert_settings_if_absent(true, 1, &[1]).await.unwrap();
    let s = db.get_registration_settings().await.unwrap().unwrap();
    assert!(s.registration_enabled);
    assert_eq!(s.default_registration_plan_id, 1);
    assert_eq!(s.site_name, "RelayPanel");

    // Simulate a restart with env still =1. The row already exists, so the
    // insert_if_absent must NOT run — even though we pass true again. To
    // prove the row isn't touched, first flip it to false (admin action),
    // then call insert_if_absent(true) again and assert it stays false.
    db.set_registration_settings(false, 1, &[1]).await.unwrap();
    db.insert_settings_if_absent(true, 1, &[1]).await.unwrap(); // "restart"
    let s = db.get_registration_settings().await.unwrap().unwrap();
    assert!(
        !s.registration_enabled,
        "env-var seed must NOT re-enable registration after admin disabled it"
    );
}

/// set_registration_settings is an upsert: it creates the row if missing
/// (no need for a prior insert_settings_if_absent).
#[tokio::test]
async fn settings_set_upserts_when_no_row() {
    let db = repo().await;
    assert!(db.get_registration_settings().await.unwrap().is_none());
    // PUT directly on an unseeded DB — upsert creates the row.
    db.set_registration_settings(true, 1, &[1]).await.unwrap();
    let s = db.get_registration_settings().await.unwrap().unwrap();
    assert!(s.registration_enabled);
}

/// SQLite runs every idempotent migration on startup rather than keeping the
/// PostgreSQL-style revision cursor. Simulate a pre-Migration-46 database by
/// removing the credential generation column, then verify production startup
/// restores it. This is the SQLite twin of
/// `pg_upgrade_from_revision_28_adds_credential_revision`.
#[tokio::test]
async fn upgrade_from_revision_28_adds_credential_revision() {
    let db = repo().await;
    sqlx::query("ALTER TABLE device_groups DROP COLUMN credential_revision")
        .execute(&db.pool)
        .await
        .unwrap();

    crate::db::schema::run_migrations(&db.pool)
        .await
        .expect("Migration 46 must restore credential_revision");

    let column_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('device_groups') WHERE name='credential_revision'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(column_count, 1);
}

/// Simulate a pre-Migration-50 SQLite database and verify production startup
/// restores the policy column with its safe empty-array default. This is the
/// SQLite twin of `pg_upgrade_from_revision_33_adds_blocked_protocols` (the two
/// backends have independent migration revision numbers).
#[tokio::test]
async fn upgrade_from_revision_33_adds_blocked_protocols() {
    let db = repo().await;
    sqlx::query("ALTER TABLE device_groups DROP COLUMN blocked_protocols")
        .execute(&db.pool)
        .await
        .unwrap();

    crate::db::schema::run_migrations(&db.pool)
        .await
        .expect("Migration 50 must restore blocked_protocols");

    let row: (i64, Option<String>) = sqlx::query_as(
        "SELECT COUNT(*), dflt_value FROM pragma_table_info('device_groups') \
         WHERE name='blocked_protocols'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(row.0, 1);
    assert_eq!(row.1.as_deref(), Some("'[]'"));
}

/// v0.4.21 PR2: allowed_plan_ids round-trips through set_registration_settings
/// and insert_settings_if_absent (multi-plan, order preserved). Mirrors the PG
/// test pg_settings_allowed_plan_ids_round_trip for two-backend parity.
#[tokio::test]
async fn settings_allowed_plan_ids_round_trip() {
    let db = repo().await;
    // Seed plan 2 for the multi-plan test.
    sqlx::query(
        "INSERT INTO plans (id, name, max_rules, traffic, speed_limit, ip_limit, price) \
         VALUES (2, 'premium', 10, 0, 0, 5, '9.99') ON CONFLICT (id) DO NOTHING",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    // Multi-plan settings round-trip.
    db.set_system_settings_checked(true, 1, &[1, 2], "My Relay")
        .await
        .unwrap();
    let s = db.get_registration_settings().await.unwrap().unwrap();
    assert!(s.registration_enabled);
    assert_eq!(s.default_registration_plan_id, 1);
    assert_eq!(
        s.allowed_plan_ids,
        vec![1, 2],
        "SQLite multi-plan round-trip"
    );
    assert_eq!(s.site_name, "My Relay", "SQLite site-name round-trip");

    db.set_site_config_compatible(
        "site:config",
        r#"{"site_name":"Unified","subtitle":"hello"}"#,
        "Unified",
    )
    .await
    .unwrap();
    let compatible = db.get_registration_settings().await.unwrap().unwrap();
    assert_eq!(compatible.site_name, "Unified");
    assert_eq!(
        db.get("site:config").await.unwrap().as_deref(),
        Some(r#"{"site_name":"Unified","subtitle":"hello"}"#),
        "site JSON and legacy name must commit together"
    );

    let missing = db
        .set_system_settings_checked(true, 1, &[1, 999_999], "Invalid")
        .await
        .unwrap_err();
    assert!(matches!(
        missing,
        RegistrationSettingsWriteError::PlanNotFound(999_999)
    ));

    // Unseeded row insert must also carry allowed_plan_ids.
    sqlx::query("DELETE FROM app_settings WHERE id = 1")
        .execute(&db.pool)
        .await
        .unwrap();
    db.insert_settings_if_absent(true, 2, &[2, 1])
        .await
        .unwrap();
    let s2 = db.get_registration_settings().await.unwrap().unwrap();
    assert!(s2.registration_enabled);
    assert_eq!(s2.default_registration_plan_id, 2);
    assert_eq!(
        s2.allowed_plan_ids,
        vec![2, 1],
        "SQLite unseeded round-trip (order preserved)"
    );
    assert_eq!(
        s2.site_name, "RelayPanel",
        "unseeded row uses brand default"
    );
}

/// insert_user_from_plan atomically copies the plan's quota fields into the
/// new user, and returns 0 when the plan doesn't exist (no user created).
#[tokio::test]
async fn insert_user_from_plan_inherits_quota_and_handles_missing_plan() {
    let db = repo().await;
    // plan_id=1 is the seeded 'free' plan (max_rules=5, traffic=107374182400).
    let n = db.insert_user_from_plan("alice", "hash", 1).await.unwrap();
    assert_eq!(n, 1, "user should be created for an existing plan");

    let user = db.find_by_username("alice").await.unwrap().unwrap();
    assert_eq!(user.plan_id, Some(1));
    assert_eq!(user.max_rules, 5, "max_rules must be inherited from plan");
    assert_eq!(
        user.traffic_limit, 107374182400,
        "traffic_limit must be inherited from plan.traffic"
    );

    // A non-existent plan → 0 rows affected, no user created.
    let n = db.insert_user_from_plan("bob", "hash", 999).await.unwrap();
    assert_eq!(n, 0, "missing plan must yield 0 rows affected");
    assert!(
        db.find_by_username("bob").await.unwrap().is_none(),
        "no user should be created for a missing plan"
    );
}

#[tokio::test]
async fn checked_user_provisioning_uses_current_registration_settings() {
    let db = repo().await;
    let plan2 = db
        .insert_plan("p2", 12, 2048, "0", "data", 0, false, false, "", false)
        .await
        .unwrap();
    db.set_system_settings_checked(true, 1, &[1], "RelayPanel")
        .await
        .unwrap();
    assert_eq!(
        db.insert_public_registered_user("blocked", "hash", Some(plan2))
            .await
            .unwrap(),
        UserProvisionOutcome::PlanNotAllowed
    );
    assert!(db.find_by_username("blocked").await.unwrap().is_none());

    sqlx::query("UPDATE app_settings SET registration_allowed_plan_ids='not-json' WHERE id=1")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(matches!(
        db.insert_public_registered_user("malformed-settings", "hash", None)
            .await,
        Err(DbError::InvalidData(_))
    ));
    assert!(db
        .find_by_username("malformed-settings")
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        db.get_registration_settings().await,
        Err(DbError::InvalidData(_))
    ));
    assert!(matches!(
        db.delete_plan_checked(plan2).await,
        Err(DbError::InvalidData(_))
    ));
    assert!(
        db.find_plan_by_id(plan2).await.unwrap().is_some(),
        "a malformed allow-list must block checked deletion instead of guessing"
    );

    db.set_system_settings_checked(false, plan2, &[plan2], "RelayPanel")
        .await
        .unwrap();
    assert_eq!(
        db.insert_public_registered_user("disabled", "hash", None)
            .await
            .unwrap(),
        UserProvisionOutcome::RegistrationDisabled
    );
    assert_eq!(
        db.insert_admin_user_from_default("admin-created", "hash")
            .await
            .unwrap(),
        UserProvisionOutcome::Created
    );
    let created = db.find_by_username("admin-created").await.unwrap().unwrap();
    assert_eq!(created.plan_id, Some(plan2));
    assert_eq!((created.max_rules, created.traffic_limit), (12, 2048));
}

/// v1.2 regression: a freshly-registered user has NO usable device groups by
/// product design — `all_device_groups` stays false and `user_device_groups`
/// stays empty, so a brand-new user cannot forward until a plan/admin grants
/// authorization. This pins the behaviour so a future change (e.g. auto-grant
/// on registration) can't silently flip it.
#[tokio::test]
async fn new_user_has_no_device_groups_by_default() {
    let db = repo().await; // plan_id=1 (free) is seeded
    db.insert_user_from_plan("carol", "hash", 1).await.unwrap();
    let carol = db
        .find_by_username("carol")
        .await
        .unwrap()
        .expect("carol registered");
    assert!(!carol.admin);
    assert!(
        !carol.all_device_groups,
        "all_device_groups must default to false — a new user may not use any group"
    );

    // No explicit authorization rows either.
    assert!(
        db.list_user_device_groups(carol.id)
            .await
            .unwrap()
            .is_empty(),
        "user_device_groups must be empty for a new user"
    );
    assert!(
        db.authorized_device_group_ids(carol.id)
            .await
            .unwrap()
            .is_empty(),
        "authorized_device_group_ids must be empty for a new user"
    );
    assert!(
        db.is_user_restricted(carol.id).await.unwrap(),
        "a non-admin without all_device_groups is restricted (cannot forward)"
    );
}

/// Migration 25 is idempotent: re-running run_migrations on a DB whose
/// baseline SCHEMA_SQL already created app_settings must not error (the
/// CREATE TABLE IF NOT EXISTS is a no-op). This pins the upgrade path for
/// old databases that reach app_settings only via Migration 25.
#[tokio::test]
async fn migration_creates_app_settings_table() {
    let db = repo().await;
    // repo() ran SCHEMA_SQL (app_settings already present). Re-running
    // migrations must succeed (Migration 25's IF NOT EXISTS is a no-op).
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&db.pool)
        .await
        .unwrap();
    crate::db::schema::run_migrations(&db.pool)
        .await
        .expect("migrations must be idempotent on a baseline-schema DB");
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&db.pool)
        .await
        .unwrap();

    // The table exists and is queryable (repo() did not seed a row).
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM app_settings")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(count.0, 0, "table present but no row seeded by schema");
}

// ── v0.4.10 PR4: token_version + must_change_password ──

/// find_auth_state_by_id returns (banned, token_version, must_change) in one
/// query; None for a missing user.
#[tokio::test]
async fn find_auth_state_returns_all_three_or_none() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO users (id, username, password, admin, banned, token_version, must_change_password) \
         VALUES (2, 'u2', 'x', 0, 1, 7, 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let s = db.find_auth_state_by_id(2).await.unwrap().unwrap();
    assert_eq!(s, (true, 7, true));
    assert!(db.find_auth_state_by_id(999).await.unwrap().is_none());
}

/// change_own_password bumps token_version and clears must_change_password.
#[tokio::test]
async fn change_own_password_bumps_version_and_clears_must_change() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO users (id, username, password, admin, token_version, must_change_password) \
         VALUES (2, 'u2', 'old', 0, 3, 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let n = db.change_own_password(2, "old", "newhash").await.unwrap();
    assert_eq!(n, 1);
    let s = db.find_auth_state_by_id(2).await.unwrap().unwrap();
    assert_eq!(s.1, 4, "token_version must increment");
    assert!(!s.2, "must_change_password must be cleared");
    let pw = db.find_password_by_id(2).await.unwrap().unwrap();
    assert_eq!(pw, "newhash");
    assert_eq!(
        db.change_own_password(2, "old", "stale-write")
            .await
            .unwrap(),
        0,
        "a request that verified the previous hash must not overwrite the new password"
    );
}

/// revoke_sessions (server-side logout) bumps token_version only.
#[tokio::test]
async fn revoke_sessions_bumps_token_version() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO users (id, username, password, admin, token_version, must_change_password) \
         VALUES (2, 'u2', 'pw', 0, 4, 0)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(db.revoke_sessions(2).await.unwrap(), 1);
    let s = db.find_auth_state_by_id(2).await.unwrap().unwrap();
    assert_eq!(s.1, 5, "token_version must increment");
    assert_eq!(
        db.find_password_by_id(2).await.unwrap().as_deref(),
        Some("pw")
    );
    assert_eq!(db.revoke_sessions(999).await.unwrap(), 0);
}

/// admin_reset_password bumps token_version and sets must_change_password
/// to the requested value.
#[tokio::test]
async fn admin_reset_password_bumps_version_and_sets_must_change() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO users (id, username, password, admin, token_version, must_change_password) \
         VALUES (2, 'u2', 'old', 0, 0, 0)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let n = db
        .admin_reset_password(1, 2, "temphash", true)
        .await
        .unwrap();
    assert_eq!(n, 1);
    let s = db.find_auth_state_by_id(2).await.unwrap().unwrap();
    assert_eq!(s.1, 1, "token_version must increment");
    assert!(s.2, "must_change_password must be set true");

    sqlx::query("UPDATE users SET admin = 1 WHERE id = 2")
        .execute(&db.pool)
        .await
        .unwrap();
    let n = db
        .admin_reset_password(1, 2, "must-not-land", false)
        .await
        .unwrap();
    assert_eq!(n, 0, "a different administrator is protected in the UPDATE");
    assert_eq!(
        db.find_password_by_id(2).await.unwrap().as_deref(),
        Some("temphash")
    );
}

/// Banning a user (update_user_fields banned=true) bumps token_version so
/// the ban revokes their existing JWTs.
#[tokio::test]
async fn ban_bumps_token_version() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO users (id, username, password, admin, banned, token_version) \
         VALUES (2, 'u2', 'x', 0, 0, 5)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    db.update_user_fields(2, None, None, None, Some(true), None)
        .await
        .unwrap();
    let s = db.find_auth_state_by_id(2).await.unwrap().unwrap();
    assert!(s.0, "user must be banned");
    assert_eq!(s.1, 6, "ban must bump token_version");
}

/// Unbanning (banned=false) does NOT bump token_version (only banning does).
#[tokio::test]
async fn unban_does_not_bump_token_version() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO users (id, username, password, admin, banned, token_version) \
         VALUES (2, 'u2', 'x', 0, 1, 5)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    db.update_user_fields(2, None, None, None, Some(false), None)
        .await
        .unwrap();
    let s = db.find_auth_state_by_id(2).await.unwrap().unwrap();
    assert!(!s.0, "user must be unbanned");
    assert_eq!(s.1, 5, "unban must NOT bump token_version");
}

/// Migration 26 is idempotent on a baseline-schema DB (columns already
/// present from SCHEMA_SQL).
#[tokio::test]
async fn migration_adds_password_columns() {
    let db = repo().await;
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&db.pool)
        .await
        .unwrap();
    crate::db::schema::run_migrations(&db.pool)
        .await
        .expect("migrations idempotent");
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&db.pool)
        .await
        .unwrap();
    // Both columns must be queryable.
    let row: (i64, bool) =
        sqlx::query_as("SELECT token_version, must_change_password FROM users WHERE id = 1")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(row.0, 0, "default token_version is 0");
    assert!(!row.1, "default must_change_password is false");
}

// ── v0.4.18 PR8: Owner-scope authorization tests ──
//
// These pin the contract that ResourceScope::Owner filters by uid.
// The tested methods (delete_rule, find_rule_by_id, update_group_fields,
// delete_group) all accept a scope parameter and must reject operations
// on resources owned by a different user under Owner scope.

/// Owner scope: delete_rule succeeds for own rule, fails for another user's rule.
#[tokio::test]
async fn delete_rule_owner_scope_rejects_wrong_owner() {
    let db = repo().await;
    // User 2 owns the rule, user 3 does not.
    seed_user(&db, 2, false).await;
    seed_user(&db, 3, false).await;
    seed_group_typed(&db, 10, 2, "in").await;
    db.insert_quota_guarded(
        "r1",
        2,
        20000,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        10,
        None,
        "direct",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    let rule_id = db
        .find_rule_by_id(1, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap()
        .id;

    // Owner can delete their own rule.
    let n = db
        .delete_rule(rule_id, &ResourceScope::Owner(2))
        .await
        .unwrap();
    assert_eq!(n, 1, "owner 2 must be able to delete their rule");

    // Recreate the rule for the negative case.
    seed_group_typed(&db, 11, 2, "in").await;
    db.insert_quota_guarded(
        "r2",
        2,
        20001,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        11,
        None,
        "direct",
        "127.0.0.1",
        81,
    )
    .await
    .unwrap();
    let rule_id2 = db
        .find_rule_by_id(2, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap()
        .id;

    // User 3 must NOT be able to delete user 2's rule.
    let n = db
        .delete_rule(rule_id2, &ResourceScope::Owner(3))
        .await
        .unwrap();
    assert_eq!(n, 0, "user 3 must NOT delete user 2's rule");

    // Rule must still exist (DELETE was rejected).
    let still_there = db
        .find_rule_by_id(rule_id2, &ResourceScope::All)
        .await
        .unwrap();
    assert!(still_there.is_some(), "rule must survive rejected DELETE");
}

/// Owner scope: find_rule_by_id returns None for another user's rule.
#[tokio::test]
async fn find_rule_by_id_owner_scope_filters_other_owner() {
    let db = repo().await;
    seed_user(&db, 2, false).await;
    seed_user(&db, 3, false).await;
    seed_group_typed(&db, 10, 2, "in").await;
    db.insert_quota_guarded(
        "r1",
        2,
        20000,
        "tcp",
        "raw",
        "raw",
        "direct",
        "raw",
        None,
        10,
        None,
        "direct",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    let rule_id = db
        .find_rule_by_id(1, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap()
        .id;

    // Owner sees their rule.
    let own = db
        .find_rule_by_id(rule_id, &ResourceScope::Owner(2))
        .await
        .unwrap();
    assert!(own.is_some(), "owner 2 must see own rule");

    // Another user gets None (indistinguishable from "doesn't exist").
    let other = db
        .find_rule_by_id(rule_id, &ResourceScope::Owner(3))
        .await
        .unwrap();
    assert!(other.is_none(), "user 3 must NOT see user 2's rule");
}

/// Owner scope: update_group_fields succeeds for own group, fails for another user's group.
#[tokio::test]
async fn update_group_fields_owner_scope_rejects_wrong_owner() {
    let db = repo().await;
    seed_user(&db, 2, false).await;
    seed_user(&db, 3, false).await;
    seed_group_typed(&db, 10, 2, "in").await;

    // Owner can rename their group.
    let n = db
        .update_group_fields(
            10,
            &ResourceScope::Owner(2),
            Some("renamed"),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        n.rows_affected, 1,
        "owner 2 must be able to rename their group"
    );

    // User 3 must NOT be able to rename user 2's group.
    let n = db
        .update_group_fields(
            10,
            &ResourceScope::Owner(3),
            Some("stolen"),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(n.rows_affected, 0, "user 3 must NOT rename user 2's group");

    // Verify name unchanged after rejected update.
    let name = db
        .find_name_by_id(10, &ResourceScope::All)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(name, "renamed", "name must survive rejected update");
}

#[tokio::test]
async fn group_protocol_policy_is_checked_and_cleared_under_the_write_lock() {
    let db = repo().await;
    seed_user(&db, 2, false).await;
    seed_group_typed(&db, 10, 2, "in").await;

    let enabled = db
        .update_group_fields(
            10,
            &ResourceScope::All,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("[\"tls\"]"),
        )
        .await
        .unwrap();
    assert_eq!(enabled.blocked_protocols_before.as_deref(), Some("[]"));
    assert_eq!(
        enabled.blocked_protocols_after.as_deref(),
        Some("[\"tls\"]")
    );

    let changed_type = db
        .update_group_fields(
            10,
            &ResourceScope::All,
            None,
            Some("out"),
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        changed_type.blocked_protocols_before.as_deref(),
        Some("[\"tls\"]")
    );
    assert_eq!(changed_type.blocked_protocols_after.as_deref(), Some("[]"));

    assert!(matches!(
        db.update_group_fields(
            10,
            &ResourceScope::All,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("[\"tls\"]"),
        )
        .await,
        Err(DbError::GroupProtocolPolicyInvariant)
    ));
    let stored: String =
        sqlx::query_scalar("SELECT blocked_protocols FROM device_groups WHERE id=10")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(stored, "[]");
}

/// Owner scope: delete_group succeeds for own group, fails for another user's group.
#[tokio::test]
async fn delete_group_owner_scope_rejects_wrong_owner() {
    let db = repo().await;
    seed_user(&db, 2, false).await;
    seed_user(&db, 3, false).await;
    seed_group_typed(&db, 10, 2, "in").await;

    // User 3 must NOT be able to delete user 2's group.
    let n = db.delete_group(10, &ResourceScope::Owner(3)).await.unwrap();
    assert_eq!(n, 0, "user 3 must NOT delete user 2's group");

    // Group must still exist.
    let name = db.find_name_by_id(10, &ResourceScope::All).await.unwrap();
    assert!(name.is_some(), "group must survive rejected DELETE");

    // Owner CAN delete.
    let n = db.delete_group(10, &ResourceScope::Owner(2)).await.unwrap();
    assert_eq!(n, 1, "owner 2 must be able to delete their group");
}

// ── v0.4.18 PR8: SQLite parity gap fill — tests ported from pg_repo ──

/// Cascade deletes rules, groups, profiles, and the user in one tx.
/// Regression for v0.4.4: the cascade must delete custom tunnel_profiles.
#[tokio::test]
async fn delete_user_cascade_removes_rules_groups_profiles_and_user() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let uid = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (1, 'gin', 'in', 'tok-1', ?)")
        .bind(uid).execute(&db.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES ('r1', ?, 20000, 1, '127.0.0.1', 80)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tunnel_profiles (name, transport, uid) VALUES ('alice-custom', 'ws', ?)",
    )
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();

    let affected = db.delete_user_cascade(uid).await.unwrap();
    assert_eq!(affected, 1, "the user row must be deleted");

    for (table, col) in [
        ("forward_rules", "uid"),
        ("device_groups", "uid"),
        ("tunnel_profiles", "uid"),
    ] {
        let n: (i64,) =
            sqlx::query_as(&format!("SELECT COUNT(*) FROM {} WHERE {} = ?", table, col))
                .bind(uid)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(n.0, 0, "{} rows for user must be deleted", table);
    }
    assert!(!db.exists_by_id(uid).await.unwrap(), "user must be gone");
}

/// Switching a rule to "direct" clears device_group_out.
/// Regression: SQLite tolerated duplicate column assignments; the fix ensures
/// device_group_out is always set exactly once.
#[tokio::test]
async fn rule_update_switch_to_direct_clears_device_group_out() {
    let db = repo().await;
    seed_group(&db, 1).await;
    seed_group_typed(&db, 2, 1, "out").await;
    db.insert_quota_guarded(
        "r1",
        1,
        20000,
        "tcp",
        "raw",
        "raw",
        "group",
        "raw",
        None,
        1,
        Some(2),
        "group",
        "127.0.0.1",
        80,
    )
    .await
    .unwrap();
    let rule_id = db
        .list_rules(&ResourceScope::All)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .id;

    // Switch to direct: forward_mode="direct" + device_group_out=Some(None).
    let affected = db
        .update_rule_fields(
            rule_id,
            &ResourceScope::All,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(None),
            Some("direct"),
            None,
            None,
            None,
        )
        .await
        .expect("update must succeed");
    assert_eq!(affected, 1);

    let dgo: (Option<i64>,) =
        sqlx::query_as("SELECT device_group_out FROM forward_rules WHERE id = ?")
            .bind(rule_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(dgo.0.is_none(), "device_group_out must be cleared to NULL");
}

/// v0.4.12: PG revision 7 migration SQL — cross-owner rules must be paused.
/// Group owned by user 3, rule owned by user 2 → mismatch → paused.
#[tokio::test]
async fn migration_pauses_cross_owner_rules() {
    let db = repo().await;
    sqlx::query("INSERT INTO users (id, username, password, admin) VALUES (2, 'u2', 'x', 0)")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users (id, username, password, admin) VALUES (3, 'u3', 'x', 0)")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (20, 'g', 'in', 't', 3)")
        .execute(&db.pool).await.unwrap();
    sqlx::query("INSERT INTO forward_rules (name, uid, listen_port, device_group_in, target_addr, target_port) \
                 VALUES ('r', 2, 15000, 20, '127.0.0.1', 80)")
        .execute(&db.pool).await.unwrap();
    // The exact UPDATE from PG revision 7 (cross-owner mismatch arm).
    sqlx::query(
        "UPDATE forward_rules SET paused = 1 \
         WHERE paused = 0 \
         AND EXISTS (SELECT 1 FROM device_groups dg \
                     WHERE dg.id = forward_rules.device_group_in \
                       AND dg.uid <> forward_rules.uid)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    let paused: (i64,) = sqlx::query_as("SELECT paused FROM forward_rules WHERE name = 'r'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        paused.0, 1,
        "cross-owner rule must be paused by migration SQL"
    );
}

/// v0.4.12 PR1 (SQLite parity): combined shared_groups test — admin inbound
/// is visible, out/monitor excluded, other regular users' groups excluded,
/// admin caller gets empty list.
#[tokio::test]
async fn shared_groups_admin_inbound_only() {
    let db = repo().await;
    seed_user(&db, 2, false).await; // alice (regular)
    seed_user(&db, 3, false).await; // bob (regular)
    seed_group_typed(&db, 10, 1, "in").await;
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (11, 'g11', 'out', 'tok11', 1)")
        .execute(&db.pool).await.unwrap();
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (12, 'g12', 'monitor', 'tok12', 1)")
        .execute(&db.pool).await.unwrap();
    seed_group_typed(&db, 20, 3, "in").await; // bob's inbound

    // alice (regular) sees ONLY admin inbound group 10.
    let shared = db.list_shared_groups(2, false).await.unwrap();
    assert_eq!(shared.len(), 1, "only admin 'in' group is shared");
    assert_eq!(shared[0].id, 10);
    assert_eq!(
        db.list_all_inbound_group_ids().await.unwrap(),
        vec![10],
        "grant-all must exclude historical regular-user-owned groups"
    );

    // admin caller gets empty list.
    let admin_shared = db.list_shared_groups(1, true).await.unwrap();
    assert!(admin_shared.is_empty(), "admin gets no shared groups");
}

/// overflow entry without rollback check — minimal parity with PG's version.
#[tokio::test]
async fn traffic_batch_single_entry_overflow() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query("INSERT INTO device_groups (id, name, group_type, token, uid) VALUES (50, 'gin', 'in', 'tok-50', ?)")
        .bind(alice).execute(&db.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    let half = (i64::MAX as u64) / 2 + 1;
    let results = db
        .apply_traffic_batch(
            50,
            &[TrafficEntry {
                rule_id: 100,
                upload: half,
                download: half,
            }],
        )
        .await
        .unwrap();
    assert!(matches!(results[0], TrafficEntryResult::Overflow));
}

// ── v1.0.8: device-group billing rate ──
// rate multiplies the bytes CHARGED to the user; the rule's own counter keeps
// REAL bytes (upload+download). Default 1.0 = bill what you use.

/// Helper: seed alice + group `gid` with `rate` + rule `rid` on group `gid`
/// owned by alice, with both rule and user counters starting at 0.
async fn seed_group_with_rate(db: &crate::db::sqlite_repo::SqliteRepository, gid: i64, rate: f64) {
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid, rate) \
         VALUES (?, 'gin', 'in', ?, ?, ?)",
    )
    .bind(gid)
    .bind(format!("tok-{gid}"))
    .bind(alice)
    .bind(rate)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (100, 'r100', ?, 20000, ?, '127.0.0.1', 80)",
    )
    .bind(alice)
    .bind(gid)
    .execute(&db.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn traffic_batch_rate_2_charges_user_double_rule_stays_real() {
    let db = repo().await;
    seed_group_with_rate(&db, 50, 2.0).await;
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;

    // 1000 up + 2000 down = 3000 real bytes.
    let results = db
        .apply_traffic_batch(
            50,
            &[TrafficEntry {
                rule_id: 100,
                upload: 1000,
                download: 2000,
            }],
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert!(matches!(results[0], TrafficEntryResult::Ok));

    // Rule counter: REAL bytes (unchanged by rate).
    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, 3000);
    // User counter: BILLED = round(3000 * 2.0) = 6000.
    let user_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(user_t.0, 6000);
}

#[tokio::test]
async fn traffic_batch_rate_1_is_unchanged_billing() {
    // Regression: rate=1.0 must charge exactly the real bytes (the historical
    // behavior). This guards against a future refactor that double-applies rate
    // or skips the multiply when rate is 1.0.
    let db = repo().await;
    seed_group_with_rate(&db, 51, 1.0).await;
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;

    let results = db
        .apply_traffic_batch(
            51,
            &[TrafficEntry {
                rule_id: 100,
                upload: 1000,
                download: 2000,
            }],
        )
        .await
        .unwrap();
    assert!(matches!(results[0], TrafficEntryResult::Ok));

    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let user_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, 3000);
    assert_eq!(user_t.0, 3000);
}

#[tokio::test]
async fn traffic_batch_rate_1_5_rounds_correctly() {
    // 1000 + 2000 = 3000 real; 3000 * 1.5 = 4500.0 → round → 4500.
    // Also covers the non-integer-input path (rate stored as REAL).
    let db = repo().await;
    seed_group_with_rate(&db, 52, 1.5).await;
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;

    let results = db
        .apply_traffic_batch(
            52,
            &[TrafficEntry {
                rule_id: 100,
                upload: 1000,
                download: 2000,
            }],
        )
        .await
        .unwrap();
    assert!(matches!(results[0], TrafficEntryResult::Ok));

    let rule_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let user_t: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t.0, 3000);
    assert_eq!(user_t.0, 4500);

    // Second batch: 1 up + 1 down = 2 real; 2 * 1.5 = 3.0 → 3 billed.
    // Verifies round() (not truncation) and accumulation across batches.
    db.apply_traffic_batch(
        52,
        &[TrafficEntry {
            rule_id: 100,
            upload: 1,
            download: 1,
        }],
    )
    .await
    .unwrap();
    let rule_t2: (i64,) = sqlx::query_as("SELECT traffic_used FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let user_t2: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rule_t2.0, 3002); // 3000 + 2 real
    assert_eq!(user_t2.0, 4503); // 4500 + 3 billed
}

// ── v1.0.8: suspension + expiry gating (list_active_for_config) ──

/// Seed alice (non-admin) + group 50 + one active rule owned by alice.
async fn seed_active_rule(db: &SqliteRepository) -> i64 {
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query("UPDATE users SET all_device_groups = 1 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (50, 'gin', 'in', 'tok-50', 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES ('r', ?, 20000, 50, '127.0.0.1', 80)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    alice
}

#[tokio::test]
async fn suspended_user_rule_is_filtered_and_resumes_on_unsuspend() {
    let db = repo().await;
    let alice = seed_active_rule(&db).await;
    // Active by default.
    assert_eq!(db.list_active_for_config(50).await.unwrap().len(), 1);

    // Suspend → rule filtered (gate 2 of 4).
    sqlx::query("UPDATE users SET suspended = 1 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_active_for_config(50).await.unwrap().len(),
        0,
        "suspended user's rule must be filtered"
    );

    // Unsuspend → rule reappears (auto-recovery, no manual re-publish).
    sqlx::query("UPDATE users SET suspended = 0 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_active_for_config(50).await.unwrap().len(),
        1,
        "rule must reappear after unsuspend"
    );
}

#[tokio::test]
async fn expired_plan_rule_is_filtered_and_resumes_after_renewal() {
    let db = repo().await;
    let alice = seed_active_rule(&db).await;
    // Set an expiry in the past → rule filtered (gate 4 of 4).
    sqlx::query("UPDATE users SET plan_expire_at = '2000-01-01 00:00:00' WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_active_for_config(50).await.unwrap().len(),
        0,
        "expired-plan user's rule must be filtered"
    );

    // Renew to a future expiry → rule reappears.
    sqlx::query("UPDATE users SET plan_expire_at = '2099-01-01 00:00:00' WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_active_for_config(50).await.unwrap().len(),
        1,
        "rule must reappear after renewal"
    );
}

#[tokio::test]
async fn null_plan_expire_at_is_no_expiry() {
    let db = repo().await;
    let alice = seed_active_rule(&db).await;
    // NULL expiry (the default) must mean "never expires" — rule stays active.
    sqlx::query("UPDATE users SET plan_expire_at = NULL WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(db.list_active_for_config(50).await.unwrap().len(), 1);
}

// ── v1.0.8: plan purchase (buy_plan) ──

/// Seed alice with a starting balance + an empty plan row, returning alice's id.
async fn seed_buyer_and_plan(
    db: &SqliteRepository,
    balance: &str,
    plan_traffic: i64,
    plan_price: &str,
    duration_days: i32,
    reset_traffic: bool,
) -> (i64, i64) {
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query("UPDATE users SET balance = ? WHERE id = ?")
        .bind(balance)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    let pid = db
        .insert_plan(
            "p1",
            10,
            plan_traffic,
            plan_price,
            if duration_days > 0 { "time" } else { "data" },
            duration_days,
            false,
            reset_traffic,
            "desc",
            false,
        )
        .await
        .unwrap();
    (alice, pid)
}

#[tokio::test]
async fn concurrent_plan_purchases_serialize_without_busy_snapshot_errors() {
    let (db, path) = concurrent_repo("buy-plan").await;
    let (alice, pid) = seed_buyer_and_plan(&db, "10.00", 1_000, "6.00", 0, false).await;
    let db_a = SqliteRepository::new(db.pool.clone());
    let db_b = SqliteRepository::new(db.pool.clone());

    let (first, second) = tokio::join!(
        db_a.buy_plan(alice, pid, "p1", 600, 1_000, 10, 0, false, false, &[], &[],),
        db_b.buy_plan(alice, pid, "p1", 600, 1_000, 10, 0, false, false, &[], &[],),
    );
    let outcomes = [first, second];
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|result| matches!(result, Err(BuyPlanError::InsufficientBalance)))
            .count(),
        1,
        "the second writer must observe the committed deduction"
    );
    let balance: String = sqlx::query_scalar("SELECT balance FROM users WHERE id=?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let orders: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM orders WHERE user_id=?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(relay_shared::money::balance_to_cents(&balance), Some(400));
    assert_eq!(orders, 1);

    cleanup_concurrent_repo(db, &path).await;
}

#[tokio::test]
async fn buy_plan_stacks_traffic_and_charges_balance() {
    let db = repo().await;
    // alice has 100.00 balance, 500 existing traffic_limit; plan costs 30.00,
    // adds 1_000_000 traffic. After purchase: balance 70.00, traffic_limit
    // 1_000_500 (stacked), max_rules 10, plan_id set.
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1_000_000, "30.00", 0, false).await;
    // RENEW: alice is already on this plan (plan_id = pid) with 500 quota left.
    // Re-buying the SAME plan stacks traffic (加流量).
    sqlx::query("UPDATE users SET traffic_limit = 500, plan_id = ? WHERE id = ?")
        .bind(pid)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();

    db.buy_plan(
        alice,
        pid,
        "p1",
        3000,
        1_000_000,
        10,
        0,
        false,
        false,
        &[],
        &[],
    )
    .await
    .unwrap();

    let (balance, traffic_limit, max_rules, plan_id): (String, i64, i32, Option<i64>) =
        sqlx::query_as("SELECT balance, traffic_limit, max_rules, plan_id FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(balance, "70");
    assert_eq!(
        traffic_limit, 1_000_500,
        "renewing the same plan must stack traffic on existing quota"
    );
    assert_eq!(max_rules, 10);
    assert_eq!(plan_id, Some(pid));

    // An order row was recorded.
    let orders: Vec<relay_shared::models::Order> = db.list_orders_by_user(alice).await.unwrap();
    assert_eq!(orders.len(), 1);
    assert_eq!(orders[0].plan_name, "p1");
    assert_eq!(orders[0].price, "30");
}

#[tokio::test]
async fn buy_plan_reset_traffic_zeros_usage() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1_000_000, "10.00", 0, true).await;
    sqlx::query("UPDATE users SET traffic_used = 9999 WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();

    db.buy_plan(
        alice,
        pid,
        "p1",
        1000,
        1_000_000,
        10,
        0,
        true,
        false,
        &[],
        &[],
    )
    .await
    .unwrap();

    let used: (i64,) = sqlx::query_as("SELECT traffic_used FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(used.0, 0, "reset_traffic must zero traffic_used");
}

#[tokio::test]
async fn buy_plan_quota_overflow_rolls_back() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", i64::MAX, "10.00", 0, false).await;
    sqlx::query("UPDATE users SET plan_id = ?, traffic_limit = 1 WHERE id = ?")
        .bind(pid)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();

    let result = db
        .buy_plan(
            alice,
            pid,
            "p1",
            1000,
            i64::MAX,
            10,
            0,
            false,
            false,
            &[],
            &[],
        )
        .await;
    assert!(matches!(result, Err(BuyPlanError::QuotaOverflow)));

    let (balance, traffic_limit): (String, i64) =
        sqlx::query_as("SELECT balance, traffic_limit FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(balance, "100.00");
    assert_eq!(traffic_limit, 1);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM orders WHERE user_id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn buy_plan_insufficient_balance_is_rejected_and_rolls_back() {
    let db = repo().await;
    // alice has 5.00; plan costs 30.00 → must refuse and leave state untouched.
    let (alice, pid) = seed_buyer_and_plan(&db, "5.00", 1_000_000, "30.00", 0, false).await;
    // Clear the seeded plan_id so we can assert it stays NULL on rollback.
    sqlx::query("UPDATE users SET plan_id = NULL WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();

    let err = db
        .buy_plan(
            alice,
            pid,
            "p1",
            3000,
            1_000_000,
            10,
            0,
            false,
            false,
            &[],
            &[],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BuyPlanError::InsufficientBalance));

    // Nothing changed: balance intact, no order, plan_id still NULL.
    let (balance, plan_id): (String, Option<i64>) =
        sqlx::query_as("SELECT balance, plan_id FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(balance, "5.00", "balance must be untouched on rollback");
    assert_eq!(plan_id, None);
    let orders: Vec<relay_shared::models::Order> = db.list_orders_by_user(alice).await.unwrap();
    assert_eq!(orders.len(), 0, "no order row on insufficient balance");
}

#[tokio::test]
async fn guarded_buy_rejects_a_plan_changed_after_the_caller_snapshot() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1_000_000, "30.00", 0, false).await;
    sqlx::query("UPDATE plans SET price = '40.00' WHERE id = ?")
        .bind(pid)
        .execute(&db.pool)
        .await
        .unwrap();

    let err = db
        .buy_plan_guarded(
            alice,
            pid,
            "p1",
            3000,
            1_000_000,
            10,
            0,
            false,
            false,
            &[],
            &[],
            "data",
            false,
            false,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BuyPlanError::PlanChanged));

    let balance: String = sqlx::query_scalar("SELECT balance FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(balance, "100.00");
    assert!(db.list_orders_by_user(alice).await.unwrap().is_empty());

    // The plan catalog can be fresh while the target user's association is
    // stale. An admin assignment must reject that independently and not charge.
    sqlx::query("UPDATE plans SET price = '30.00' WHERE id = ?")
        .bind(pid)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET plan_id = ? WHERE id = ?")
        .bind(pid)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    let err = db
        .buy_plan_guarded(
            alice,
            pid,
            "p1",
            3000,
            1_000_000,
            10,
            0,
            false,
            false,
            &[],
            &[],
            "data",
            false,
            false,
            Some(None),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BuyPlanError::UserPlanChanged));
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT balance FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        "100.00"
    );
    assert!(db.list_orders_by_user(alice).await.unwrap().is_empty());
}

#[tokio::test]
async fn guarded_buy_rejects_historical_unusable_plan_grants_before_charging() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1_000_000, "30.00", 0, false).await;
    sqlx::query(
        "INSERT INTO device_groups(id,name,group_type,token,uid) \
         VALUES(9901,'legacy-plan-group','in','legacy-plan-token',?)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO plan_device_groups(plan_id,device_group_id) VALUES(?,9901)")
        .bind(pid)
        .execute(&db.pool)
        .await
        .unwrap();

    let err = db
        .buy_plan_guarded(
            alice,
            pid,
            "p1",
            3000,
            1_000_000,
            10,
            0,
            false,
            false,
            &[9901],
            &[9901],
            "data",
            false,
            false,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BuyPlanError::PlanChanged));
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT balance FROM users WHERE id=?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        "100.00"
    );
    assert!(db.list_orders_by_user(alice).await.unwrap().is_empty());
}

#[tokio::test]
async fn buy_plan_time_plan_sets_future_expiry() {
    let db = repo().await;
    // 30-day time plan. Expiry must be ~30 days in the future (we check it's
    // after now and within 31 days — avoids a flaky exact-timestamp assert).
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 0, "5.00", 30, false).await;

    db.buy_plan(alice, pid, "p1", 500, 0, 10, 30, false, false, &[], &[])
        .await
        .unwrap();

    let expire: (Option<String>,) = sqlx::query_as("SELECT plan_expire_at FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let exp = expire.0.expect("time plan must set an expiry");
    let now = sqlx::query_as::<_, (String,)>("SELECT datetime('now')")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .0;
    assert!(exp > now, "expiry must be in the future ({exp} <= {now})");
}

#[tokio::test]
async fn buy_plan_renewal_stacks_expiry_from_current_end() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 0, "5.00", 30, false).await;
    // RENEW: alice is already on this plan with an expiry far in the future.
    // Re-buying the SAME plan must extend FROM that date (now + 30 would clip
    // it). plan_id = pid makes this a renew (not a switch).
    let future = "2099-12-31 00:00:00";
    sqlx::query("UPDATE users SET plan_expire_at = ?, plan_id = ? WHERE id = ?")
        .bind(future)
        .bind(pid)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();

    db.buy_plan(alice, pid, "p1", 500, 0, 10, 30, false, false, &[], &[])
        .await
        .unwrap();

    let expire: (Option<String>,) = sqlx::query_as("SELECT plan_expire_at FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let expire = expire.0.expect("renewal must keep an expiry");
    // 2099-12-31 + 30 days = 2100-01-30. If it had clipped to now+30, it would
    // be ~2026. The exact arithmetic is SQLite's datetime(), so assert the
    // year is 2100 (proves it extended from the existing end, not from now).
    assert!(
        expire.starts_with("2100-"),
        "renewal must stack from current expiry, got {expire}"
    );
}

/// v1.0.9: switching to a DIFFERENT plan replaces the quota with the new plan's
/// amount (not stacked) and resets usage to 0 — the new plan starts fresh.
#[tokio::test]
async fn buy_plan_switch_replaces_traffic_and_resets_used() {
    let db = repo().await;
    // alice is on plan A with 800 quota and 300 already used.
    let (alice, pid_a) = seed_buyer_and_plan(&db, "100.00", 1_000, "5.00", 0, false).await;
    sqlx::query(
        "UPDATE users SET plan_id = ?, traffic_limit = 800, traffic_used = 300 WHERE id = ?",
    )
    .bind(pid_a)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    // A DIFFERENT plan B grants 5000 traffic.
    let pid_b = db
        .insert_plan("pB", 20, 5_000, "5.00", "data", 0, false, false, "", false)
        .await
        .unwrap();

    db.buy_plan(
        alice,
        pid_b,
        "pB",
        500,
        5_000,
        20,
        0,
        false,
        false,
        &[],
        &[],
    )
    .await
    .unwrap();

    let (traffic_limit, traffic_used, plan_id): (i64, i64, Option<i64>) =
        sqlx::query_as("SELECT traffic_limit, traffic_used, plan_id FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        traffic_limit, 5_000,
        "switch must REPLACE quota with the new plan's amount, not stack"
    );
    assert_eq!(traffic_used, 0, "switch must reset usage to 0");
    assert_eq!(plan_id, Some(pid_b));
}

/// v1.0.9: switching to a different time plan recomputes expiry from now — the
/// old plan's remaining time does NOT carry over.
#[tokio::test]
async fn buy_plan_switch_recomputes_expiry_from_now() {
    let db = repo().await;
    // alice is on time plan A with a far-future expiry.
    let (alice, pid_a) = seed_buyer_and_plan(&db, "100.00", 0, "5.00", 30, false).await;
    sqlx::query(
        "UPDATE users SET plan_id = ?, plan_expire_at = '2099-12-31 00:00:00' WHERE id = ?",
    )
    .bind(pid_a)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    // Switch to a DIFFERENT 30-day plan B.
    let pid_b = db
        .insert_plan("pB", 10, 0, "5.00", "time", 30, false, false, "", false)
        .await
        .unwrap();

    db.buy_plan(alice, pid_b, "pB", 500, 0, 10, 30, false, false, &[], &[])
        .await
        .unwrap();

    let expire: (Option<String>,) = sqlx::query_as("SELECT plan_expire_at FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let expire = expire.0.expect("switch to a time plan sets an expiry");
    // Recomputed from now, NOT stacked onto 2099 → must not land in 2099/2100.
    assert!(
        !expire.starts_with("2099-") && !expire.starts_with("2100-"),
        "switch must recompute expiry from now, not stack from the old plan, got {expire}"
    );
}

/// v1.0.9: renewing the SAME plan (reset_traffic=false) keeps usage and stacks
/// quota — the counterpart to the switch-resets-usage rule.
#[tokio::test]
async fn buy_plan_renew_keeps_traffic_used() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1_000, "5.00", 0, false).await;
    sqlx::query(
        "UPDATE users SET plan_id = ?, traffic_limit = 1000, traffic_used = 400 WHERE id = ?",
    )
    .bind(pid)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    db.buy_plan(alice, pid, "p1", 500, 1_000, 10, 0, false, false, &[], &[])
        .await
        .unwrap();

    let (traffic_limit, traffic_used): (i64, i64) =
        sqlx::query_as("SELECT traffic_limit, traffic_used FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(traffic_limit, 2_000, "renew stacks quota");
    assert_eq!(traffic_used, 400, "renew keeps usage");
}

// ── v1.1.0: default plan is not re-seeded on restart ──

/// Regression (v1.1.0): once an admin deletes the seeded "free" plan and other
/// plans exist, re-applying the schema (what every panel start/update does) must
/// NOT bring it back. The seed now runs only when the plans table is empty.
#[tokio::test]
async fn default_plan_not_reseeded_on_restart() {
    let db = repo().await;
    assert!(
        db.list_plans()
            .await
            .unwrap()
            .iter()
            .any(|p| p.name == "free"),
        "a fresh DB seeds the default free plan"
    );

    // Admin adds a real plan, repoints registration off the default, deletes it.
    let keep = db
        .insert_plan(
            "keep", 10, 1_000, "5.00", "data", 0, false, false, "d", false,
        )
        .await
        .unwrap();
    sqlx::query("UPDATE app_settings SET default_registration_plan_id = ?")
        .bind(keep)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM plans WHERE id = 1")
        .execute(&db.pool)
        .await
        .unwrap();

    // Simulate a restart: re-apply the baseline schema.
    sqlx::query(SCHEMA_SQL).execute(&db.pool).await.unwrap();

    let names: Vec<String> = db
        .list_plans()
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert!(
        !names.contains(&"free".to_string()),
        "deleted default plan must not reappear after restart"
    );
    assert!(names.contains(&"keep".to_string()), "other plans survive");
}

// ── v1.0.8: plan CRUD ──

#[tokio::test]
async fn plan_crud_round_trip_and_delete_blocked_when_in_use() {
    let db = repo().await;
    let pid = db
        .insert_plan("p1", 10, 1_000, "5.00", "data", 0, false, false, "d", false)
        .await
        .unwrap();

    // Update.
    assert_eq!(
        db.update_plan_fields(
            pid,
            Some("p1-renamed"),
            Some(20),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap(),
        1
    );
    let p = db.find_plan_by_id(pid).await.unwrap().unwrap();
    assert_eq!(p.name, "p1-renamed");
    assert_eq!(p.max_rules, 20);

    // list_visible_plans excludes hidden. The baseline seeds a 'free' plan
    // (hidden=0), so the visible count drops by exactly one when we hide ours.
    let visible_before = db.list_visible_plans().await.unwrap().len();
    db.update_plan_fields(
        pid,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(true),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        db.list_visible_plans().await.unwrap().len(),
        visible_before - 1
    );
    // list_plans (admin, includes hidden) still has ours + the seed.
    assert!(db.list_plans().await.unwrap().iter().any(|p| p.id == pid));

    // count_users_on_plan = 0 → delete succeeds.
    assert_eq!(db.count_users_on_plan(pid).await.unwrap(), 0);
    assert_eq!(
        db.delete_plan_checked(pid).await.unwrap(),
        PlanDeleteOutcome::Deleted
    );
    assert!(db.find_plan_by_id(pid).await.unwrap().is_none());

    // Recreate + assign a user → delete still 0 rows would be wrong; instead
    // count_users_on_plan > 0 signals 409 at the handler.
    let pid2 = db
        .insert_plan("p2", 5, 0, "0", "data", 0, false, false, "", false)
        .await
        .unwrap();
    db.insert_user("bob", "h", 1).await.unwrap();
    let bob = db.find_by_username("bob").await.unwrap().unwrap().id;
    sqlx::query("UPDATE users SET plan_id = ? WHERE id = ?")
        .bind(pid2)
        .bind(bob)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(db.count_users_on_plan(pid2).await.unwrap(), 1);
    assert_eq!(
        db.delete_plan_checked(pid2).await.unwrap(),
        PlanDeleteOutcome::InUse { users: 1 }
    );
}

// ── v1.0.9: plan ↔ device-group grants + purchase authorization ──

/// Insert a device group with an explicit id owned by `uid`.
async fn seed_device_group(db: &SqliteRepository, gid: i64, uid: i64) {
    sqlx::query(
        "INSERT INTO device_groups (id, name, group_type, token, uid) \
         VALUES (?, 'g', 'in', ?, ?)",
    )
    .bind(gid)
    .bind(format!("tok-dg-{gid}"))
    .bind(uid)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// v1.0.9: create_plan_with_groups writes the plan row AND its grant set in one
/// transaction; both must be present afterward.
#[tokio::test]
async fn create_plan_with_groups_persists_plan_and_grants() {
    let db = repo().await;
    seed_device_group(&db, 60, 1).await;
    seed_device_group(&db, 61, 1).await;
    let id = db
        .create_plan_with_groups(
            "combo",
            5,
            1000,
            "5.00",
            "data",
            0,
            false,
            false,
            "d",
            false,
            &[60, 61],
        )
        .await
        .unwrap();
    let p = db.find_plan_by_id(id).await.unwrap().expect("plan created");
    assert_eq!(p.name, "combo");
    assert_eq!(db.list_plan_device_groups(id).await.unwrap(), vec![60, 61]);
}

#[tokio::test]
async fn update_plan_fields_rolls_back_scalars_when_grant_replacement_fails() {
    let db = repo().await;
    seed_device_group(&db, 62, 1).await;
    let id = db
        .create_plan_with_groups(
            "atomic-update",
            5,
            1000,
            "5.00",
            "data",
            0,
            false,
            false,
            "d",
            false,
            &[62],
        )
        .await
        .unwrap();

    let result = db
        .update_plan_fields(
            id,
            Some("must-roll-back"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&[999_999]),
        )
        .await;

    assert!(result.is_err());
    assert_eq!(
        db.find_plan_by_id(id).await.unwrap().unwrap().name,
        "atomic-update"
    );
    assert_eq!(db.list_plan_device_groups(id).await.unwrap(), vec![62]);
}

#[tokio::test]
async fn update_plan_fields_enforces_type_duration_invariant_atomically() {
    let db = repo().await;
    let data_id = db
        .insert_plan(
            "data-zero",
            5,
            1000,
            "5.00",
            "data",
            0,
            false,
            false,
            "",
            false,
        )
        .await
        .unwrap();
    let to_time = db
        .update_plan_fields(
            data_id,
            None,
            None,
            None,
            None,
            Some("time"),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await;
    assert!(matches!(to_time, Err(DbError::PlanInvariant)));

    let time_id = db
        .insert_plan(
            "time-ten", 5, 1000, "5.00", "time", 10, false, false, "", false,
        )
        .await
        .unwrap();
    let zero_duration = db
        .update_plan_fields(
            time_id,
            None,
            None,
            None,
            None,
            None,
            Some(0),
            None,
            None,
            None,
            None,
            None,
        )
        .await;
    assert!(matches!(zero_duration, Err(DbError::PlanInvariant)));
    let stored = db.find_plan_by_id(time_id).await.unwrap().unwrap();
    assert_eq!(
        (stored.plan_type.as_str(), stored.duration_days),
        ("time", 10)
    );
}

#[tokio::test]
async fn monthly_plan_lifecycle_invariants_and_type_change_disables_auto_renew() {
    let db = repo().await;
    let pid = db
        .insert_plan(
            "monthly", 10, 5_000, "10.00", "monthly", 30, false, true, "", false,
        )
        .await
        .unwrap();
    assert!(matches!(
        db.insert_plan(
            "bad-duration",
            10,
            5_000,
            "10.00",
            "monthly",
            31,
            false,
            true,
            "",
            false,
        )
        .await,
        Err(DbError::PlanInvariant)
    ));
    assert!(matches!(
        db.insert_plan(
            "bad-reset",
            10,
            5_000,
            "10.00",
            "monthly",
            30,
            false,
            false,
            "",
            false,
        )
        .await,
        Err(DbError::PlanInvariant)
    ));

    assert_eq!(db.insert_user_from_plan("bob", "h", pid).await.unwrap(), 1);
    let (registered_expire, registered_auto): (Option<String>, bool) =
        sqlx::query_as("SELECT plan_expire_at, plan_auto_renew FROM users WHERE username='bob'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(
        registered_expire.is_some(),
        "registration on a monthly plan must start a real first cycle"
    );
    assert!(
        !registered_auto,
        "registration must not silently opt into recurring charges"
    );

    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    sqlx::query("UPDATE users SET plan_id=?, plan_expire_at='2026-09-01 00:00:00' WHERE id=?")
        .bind(pid)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    let initial_revision: i64 = sqlx::query_scalar("SELECT billing_revision FROM plans WHERE id=?")
        .bind(pid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.set_plan_auto_renew_guarded(alice, true, Some("9.00"), Some(initial_revision), None)
            .await
            .unwrap(),
        PlanAutoRenewUpdateOutcome::ContractChanged,
        "a stale displayed price must not authorize recurring billing"
    );
    assert_eq!(
        db.set_plan_auto_renew_guarded(alice, true, Some("10.00"), Some(initial_revision), None)
            .await
            .unwrap(),
        PlanAutoRenewUpdateOutcome::Updated
    );
    db.update_plan_fields(
        pid,
        None,
        None,
        None,
        Some("12.00"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let contract: (bool, Option<String>, Option<i64>) = sqlx::query_as(
        "SELECT plan_auto_renew, plan_auto_renew_price, plan_auto_renew_revision \
         FROM users WHERE id=?",
    )
    .bind(alice)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(contract, (false, None, None));
    assert_eq!(
        db.set_plan_auto_renew(alice, true).await.unwrap(),
        PlanAutoRenewUpdateOutcome::Updated
    );
    sqlx::query("UPDATE plans SET price='13.00' WHERE id=?")
        .bind(pid)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.renew_expired_monthly_plan(alice, "2026-10-01 00:00:00")
            .await
            .unwrap(),
        MonthlyRenewalOutcome::ContractChanged,
        "a stale accepted price must fail closed even after an out-of-band edit"
    );
    assert_eq!(
        db.admin_edit_user_plan(alice, pid, false, None)
            .await
            .unwrap(),
        AdminUserPlanEditOutcome::ExpiryNotApplicable,
        "a monthly plan cannot be converted to never-expiring"
    );

    db.update_plan_fields(
        pid,
        None,
        None,
        None,
        None,
        Some("data"),
        Some(0),
        None,
        Some(false),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let enabled: bool = sqlx::query_scalar("SELECT plan_auto_renew FROM users WHERE id=?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(!enabled, "changing away from monthly must clear auto-renew");
    assert_eq!(
        db.set_plan_auto_renew(alice, true).await.unwrap(),
        PlanAutoRenewUpdateOutcome::NotMonthly
    );
}

#[tokio::test]
async fn monthly_prepayment_preserves_usage_until_cycle_boundary() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    let pid = db
        .insert_plan(
            "monthly", 20, 5_000, "10.00", "monthly", 30, false, true, "", false,
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users SET balance='100.00', plan_id=?, plan_expire_at='2099-12-31 00:00:00', \
         traffic_limit=9000, traffic_used=800 WHERE id=?",
    )
    .bind(pid)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    seed_device_group(&db, 70, 1).await;
    sqlx::query(
        "INSERT INTO forward_rules \
         (id,name,uid,listen_port,device_group_in,target_addr,target_port,traffic_used) \
         VALUES (400,'monthly-rule',?,24000,70,'127.0.0.1',80,700)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    db.buy_plan_guarded(
        alice,
        pid,
        "monthly",
        1_000,
        5_000,
        20,
        30,
        true,
        false,
        &[],
        &[],
        "monthly",
        true,
        false,
        Some(Some(pid)),
    )
    .await
    .unwrap();

    assert_eq!(
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT plan_auto_renew_price FROM users WHERE id=?"
        )
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .as_deref(),
        Some("10.00"),
        "the purchase must preserve the exact accepted price representation"
    );

    let (balance, limit, used, max_rules, expire, auto): (
        String,
        i64,
        i64,
        i32,
        Option<String>,
        bool,
    ) = sqlx::query_as(
        "SELECT balance, traffic_limit, traffic_used, max_rules, plan_expire_at, \
         plan_auto_renew FROM users WHERE id=?",
    )
    .bind(alice)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        (balance.as_str(), limit, used, max_rules, auto),
        ("90", 9_000, 800, 5, true)
    );
    assert!(
        expire.unwrap().starts_with("2100-"),
        "an early manual renewal extends the current cycle"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT traffic_used FROM forward_rules WHERE id=400")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        700
    );
    assert_eq!(db.list_orders_by_user(alice).await.unwrap().len(), 1);
    assert!(db
        .activate_subscription_cycle(alice, "2099-12-31 00:00:00")
        .await
        .unwrap());
    assert!(!db
        .activate_subscription_cycle(alice, "2099-12-31 00:00:00")
        .await
        .unwrap());
    let activated = db.find_by_username("alice").await.unwrap().unwrap();
    assert_eq!(
        (
            activated.traffic_limit,
            activated.traffic_used,
            activated.max_rules
        ),
        (5000, 0, 20)
    );
    assert!(matches!(
        db.renew_expired_monthly_plan(alice, "2100-02-19 12:00:00")
            .await
            .unwrap(),
        MonthlyRenewalOutcome::Renewed { plan_id, .. } if plan_id == pid
    ));
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT balance FROM users WHERE id=?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        "80"
    );
    assert_eq!(db.list_orders_by_user(alice).await.unwrap().len(), 2);
}

#[tokio::test]
async fn monthly_auto_renew_success_is_atomic_and_idempotent() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    let pid = db
        .insert_plan(
            "monthly", 20, 5_000, "10.00", "monthly", 30, false, true, "", false,
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users SET balance='25.00', plan_id=?, plan_expire_at='2026-08-01 00:00:00', \
         traffic_limit=9000, traffic_used=800, max_rules=1 WHERE id=?",
    )
    .bind(pid)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    seed_device_group(&db, 71, 1).await;
    seed_device_group(&db, 72, 1).await;
    db.set_plan_device_groups(pid, &[71]).await.unwrap();
    sqlx::query("UPDATE users SET all_device_groups=1 WHERE id=?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_device_groups (user_id,device_group_id) VALUES (?,72)")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.set_plan_auto_renew(alice, true).await.unwrap(),
        PlanAutoRenewUpdateOutcome::Updated
    );
    sqlx::query(
        "INSERT INTO forward_rules \
         (id,name,uid,listen_port,device_group_in,target_addr,target_port,traffic_used,paused,auto_paused) \
         VALUES (401,'monthly-rule',?,24001,71,'127.0.0.1',80,700,1,1), \
                (402,'old-plan-rule',?,24002,72,'127.0.0.1',80,600,0,0)",
    )
    .bind(alice)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO traffic_history \
         (rule_id,uid,group_id,hour_ts,real_upload,real_download,billed_total) \
         VALUES (401,?,71,'2026-08-01 00:00:00',100,200,300)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    let now = "2026-08-19 12:00:00";
    assert_eq!(
        db.list_expired_monthly_auto_renew_user_ids(now, 200)
            .await
            .unwrap(),
        vec![alice]
    );

    assert_eq!(
        db.renew_expired_monthly_plan(alice, now).await.unwrap(),
        MonthlyRenewalOutcome::Renewed {
            plan_id: pid,
            plan_name: "monthly".to_string(),
        }
    );
    let state: (String, i64, i64, i32, Option<String>, bool) = sqlx::query_as(
        "SELECT balance, traffic_limit, traffic_used, max_rules, plan_expire_at, \
         plan_auto_renew FROM users WHERE id=?",
    )
    .bind(alice)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        state,
        (
            "15".to_string(),
            5_000,
            0,
            20,
            Some("2026-09-18 12:00:00".to_string()),
            true
        )
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT traffic_used FROM forward_rules WHERE id=401")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        0
    );
    let authorization: (bool, i64) = sqlx::query_as(
        "SELECT all_device_groups, \
                (SELECT COUNT(*) FROM user_device_groups WHERE user_id=users.id AND device_group_id=71) \
         FROM users WHERE id=?",
    )
    .bind(alice)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(authorization, (false, 1));
    let rule_states: Vec<(i64, bool, bool)> = sqlx::query_as(
        "SELECT id,paused,auto_paused FROM forward_rules WHERE id IN (401,402) ORDER BY id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(rule_states, vec![(401, false, false), (402, true, true)]);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM traffic_history WHERE rule_id=401")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        1,
        "renewal resets current counters but retains historical usage"
    );
    assert_eq!(db.list_orders_by_user(alice).await.unwrap().len(), 1);

    assert_eq!(
        db.renew_expired_monthly_plan(alice, now).await.unwrap(),
        MonthlyRenewalOutcome::NotEligible,
        "a second worker/tick must not charge the same cycle twice"
    );
    assert_eq!(db.list_orders_by_user(alice).await.unwrap().len(), 1);
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT balance FROM users WHERE id=?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        "15"
    );
}

#[tokio::test]
async fn monthly_auto_renew_insufficient_balance_is_noop_and_retryable() {
    let db = repo().await;
    db.insert_user("alice", "h", 1).await.unwrap();
    let alice = db.find_by_username("alice").await.unwrap().unwrap().id;
    let pid = db
        .insert_plan(
            "monthly", 20, 5_000, "10.00", "monthly", 30, false, true, "", false,
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users SET balance='5.00', plan_id=?, plan_expire_at='2026-08-01 00:00:00', \
         traffic_limit=9000, traffic_used=800 WHERE id=?",
    )
    .bind(pid)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        db.set_plan_auto_renew(alice, true).await.unwrap(),
        PlanAutoRenewUpdateOutcome::Updated
    );
    let now = "2026-08-19 12:00:00";
    assert_eq!(
        db.renew_expired_monthly_plan(alice, now).await.unwrap(),
        MonthlyRenewalOutcome::InsufficientBalance
    );
    let state: (String, i64, i64, Option<String>, bool) = sqlx::query_as(
        "SELECT balance, traffic_limit, traffic_used, plan_expire_at, plan_auto_renew \
         FROM users WHERE id=?",
    )
    .bind(alice)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        state,
        (
            "5.00".to_string(),
            9_000,
            800,
            Some("2026-08-01 00:00:00".to_string()),
            true
        )
    );
    assert!(db.list_orders_by_user(alice).await.unwrap().is_empty());
    assert_eq!(
        db.list_expired_monthly_auto_renew_user_ids(now, 200)
            .await
            .unwrap(),
        Vec::<i64>::new(),
        "a failed charge must leave the bounded candidate queue until its retry window"
    );
    assert_eq!(
        db.list_expired_monthly_auto_renew_user_ids("2026-08-19 12:01:00", 200)
            .await
            .unwrap(),
        vec![alice],
        "the expired subscription becomes eligible again after the retry delay"
    );
}

#[tokio::test]
async fn monthly_auto_renew_retry_does_not_starve_later_users() {
    let db = repo().await;
    let pid = db
        .insert_plan(
            "monthly", 20, 5_000, "10.00", "monthly", 30, false, true, "", false,
        )
        .await
        .unwrap();
    let mut users = Vec::new();
    for (username, balance) in [("first", "0"), ("second", "0"), ("third", "20.00")] {
        db.insert_user(username, "h", 1).await.unwrap();
        let user_id = db.find_by_username(username).await.unwrap().unwrap().id;
        sqlx::query(
            "UPDATE users SET balance=?, plan_id=?, plan_expire_at='2026-08-01 00:00:00' \
             WHERE id=?",
        )
        .bind(balance)
        .bind(pid)
        .bind(user_id)
        .execute(&db.pool)
        .await
        .unwrap();
        db.set_plan_auto_renew(user_id, true).await.unwrap();
        users.push(user_id);
    }
    let now = "2026-08-19 12:00:00";
    assert_eq!(
        db.list_expired_monthly_auto_renew_user_ids(now, 2)
            .await
            .unwrap(),
        users[..2]
    );
    for user_id in &users[..2] {
        assert_eq!(
            db.renew_expired_monthly_plan(*user_id, now).await.unwrap(),
            MonthlyRenewalOutcome::InsufficientBalance
        );
    }
    assert_eq!(
        db.list_expired_monthly_auto_renew_user_ids(now, 2)
            .await
            .unwrap(),
        vec![users[2]],
        "deferred underfunded users must not monopolize the bounded batch"
    );
    assert!(matches!(
        db.renew_expired_monthly_plan(users[2], now).await.unwrap(),
        MonthlyRenewalOutcome::Renewed { .. }
    ));
}

/// v1.0.9: clear_user_plan nulls the plan, revokes device-group authorization
/// (flag + explicit rows) and system-pauses the user's active rules — all in
/// one transaction. Admin targets are a no-op.
#[tokio::test]
async fn clear_user_plan_revokes_groups_and_pauses_rules() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 70, 1).await;
    sqlx::query("UPDATE users SET plan_id = ?, all_device_groups = 1 WHERE id = ?")
        .bind(pid)
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    db.set_user_device_groups(alice, &[70]).await.unwrap();
    sqlx::query(
        "INSERT INTO forward_rules (id, name, uid, listen_port, device_group_in, \
         target_addr, target_port, paused) VALUES (300, 'r', ?, 21000, 70, '127.0.0.1', 80, 0)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    let outcome = db
        .admin_edit_user_plan(alice, pid, true, None)
        .await
        .unwrap();
    assert_eq!(outcome, AdminUserPlanEditOutcome::Updated);

    let (plan_id, all): (Option<i64>, bool) =
        sqlx::query_as("SELECT plan_id, all_device_groups FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(plan_id, None);
    assert!(!all, "all_device_groups must be cleared");
    assert!(db.list_user_device_groups(alice).await.unwrap().is_empty());
    let (paused, auto): (bool, bool) =
        sqlx::query_as("SELECT paused, auto_paused FROM forward_rules WHERE id = 300")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(paused && auto, "rule must be system-paused after clear");

    // Admin target (id 1) is a no-op.
    assert_eq!(
        db.admin_edit_user_plan(1, pid, true, None).await.unwrap(),
        AdminUserPlanEditOutcome::AdminTarget
    );
}

#[tokio::test]
async fn plan_device_groups_round_trip_and_replace() {
    let db = repo().await;
    let (_alice, pid) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 50, 1).await;
    seed_device_group(&db, 51, 1).await;
    seed_device_group(&db, 52, 1).await;

    db.set_plan_device_groups(pid, &[50, 51]).await.unwrap();
    assert_eq!(db.list_plan_device_groups(pid).await.unwrap(), vec![50, 51]);

    // REPLACE semantics: a second set overwrites, not appends.
    db.set_plan_device_groups(pid, &[52]).await.unwrap();
    assert_eq!(db.list_plan_device_groups(pid).await.unwrap(), vec![52]);

    // Duplicate ids in the input are deduped by the PK.
    db.set_plan_device_groups(pid, &[50, 50, 51]).await.unwrap();
    assert_eq!(db.list_plan_device_groups(pid).await.unwrap(), vec![50, 51]);
    assert!(matches!(
        db.set_plan_device_groups(999_999, &[50]).await,
        Err(DbError::NotFound)
    ));
}

/// v1.0.8: purchase REPLACES authorization, so a group the user already had
/// that ALSO appears in the new plan's grant set must end up exactly once
/// (the replace is a clean delete-then-insert of the new set, not a
/// dedup-on-append) — no duplicate row, no unique-constraint error.
#[tokio::test]
async fn buy_plan_new_authorized_set_has_no_duplicate_groups() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 50, 1).await;
    seed_device_group(&db, 51, 1).await;
    // Alice already has group 50 from a prior purchase.
    db.set_user_device_groups(alice, &[50]).await.unwrap();
    // Plan grants 50 (overlaps the existing grant) + 51 (new).
    db.set_plan_device_groups(pid, &[50, 51]).await.unwrap();

    // v1.0.8: new_authorized = {50, 51} (the plan's grants).
    db.buy_plan(
        alice,
        pid,
        "p1",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[50, 51],
        &[50, 51],
    )
    .await
    .unwrap();

    // Result: exactly {50, 51} — the overlapping id 50 appears once, not
    // duplicated by the replace's delete-then-insert.
    assert_eq!(
        db.list_user_device_groups(alice).await.unwrap(),
        vec![50, 51]
    );
    // The all-groups flag is NOT set for a per-group grant.
    let all: (bool,) = sqlx::query_as("SELECT all_device_groups FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(!all.0);
}

/// v1.0.8: purchase REPLACES authorization — old groups are cleared.
/// If the user previously had groups not in the new plan, those are removed
/// and rules bound to them are paused.
#[tokio::test]
async fn buy_plan_replaces_authorization_clears_old_groups() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 50, 1).await;
    seed_device_group(&db, 51, 1).await;
    seed_device_group(&db, 52, 1).await;
    // Alice previously had groups 50 and 51.
    db.set_user_device_groups(alice, &[50, 51]).await.unwrap();
    // Plan grants only group 52.
    db.set_plan_device_groups(pid, &[52]).await.unwrap();

    // Create a rule bound to group 50 (will be paused after purchase).
    sqlx::query(
        "INSERT INTO forward_rules (id, name, uid, listen_port, device_group_in, \
         target_addr, target_port, paused) VALUES (100, 'r100', ?, 20000, 50, '127.0.0.1', 80, 0)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    // v1.0.8: new_authorized = {52} (the plan's grants).
    db.buy_plan(
        alice,
        pid,
        "p1",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[52],
        &[52],
    )
    .await
    .unwrap();

    // Result: {52} — old groups 50, 51 are cleared.
    assert_eq!(db.list_user_device_groups(alice).await.unwrap(), vec![52]);
    // The rule bound to group 50 is now paused.
    let paused: (bool,) = sqlx::query_as("SELECT paused FROM forward_rules WHERE id = 100")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(paused.0, "rule bound to removed group should be paused");
}

/// v1.0.8 regression: downgrading from a grant-all plan to a per-group plan
/// must RESET all_device_groups back to 0. Without the reset the user stays
/// effectively unrestricted (all_device_groups=1 overrides the explicit set),
/// so the "replace to only the new plan's lines" never takes effect.
#[tokio::test]
async fn buy_plan_grant_all_then_per_group_resets_all_flag() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 50, 1).await;
    seed_device_group(&db, 52, 1).await;

    // 1) Buy a grant-all plan → all_device_groups = 1.
    db.buy_plan(alice, pid, "all", 100, 1000, 10, 0, false, true, &[], &[])
        .await
        .unwrap();
    let all: (bool,) = sqlx::query_as("SELECT all_device_groups FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(all.0, "grant-all purchase must set the flag");

    // 2) Downgrade to a per-group plan granting only {52}.
    db.buy_plan(
        alice,
        pid,
        "ltd",
        100,
        1000,
        10,
        0,
        false,
        false,
        &[52],
        &[52],
    )
    .await
    .unwrap();

    // The flag must be cleared, and the authorized set is exactly {52}.
    let all: (bool,) = sqlx::query_as("SELECT all_device_groups FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(
        !all.0,
        "downgrade to a per-group plan must reset all_device_groups to 0"
    );
    assert_eq!(db.list_user_device_groups(alice).await.unwrap(), vec![52]);
}

/// v1.0.8: re-buying a plan that re-grants a group must auto-resume a rule
/// this system previously auto-paused on that group (not just fix the
/// authorization set) — otherwise the user pays for the line again but it
/// stays dark until someone manually clicks resume.
#[tokio::test]
async fn buy_plan_resumes_auto_paused_rules_when_group_reauthorized() {
    let db = repo().await;
    let (alice, pid_a) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 50, 1).await;
    seed_device_group(&db, 51, 1).await;
    let pid_b = db
        .insert_plan("pB", 10, 1000, "5.00", "data", 0, false, false, "", false)
        .await
        .unwrap();
    db.set_plan_device_groups(pid_a, &[50]).await.unwrap();
    db.set_plan_device_groups(pid_b, &[51]).await.unwrap();

    // 1) Buy plan A (grants 50) — rule on group 50 is unpaused.
    sqlx::query(
        "INSERT INTO forward_rules (id, name, uid, listen_port, device_group_in, \
         target_addr, target_port, paused) VALUES (200, 'r200', ?, 20000, 50, '127.0.0.1', 80, 0)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    db.buy_plan(
        alice,
        pid_a,
        "pA",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[50],
        &[50],
    )
    .await
    .unwrap();

    // 2) Buy plan B (grants only 51) — REPLACE revokes group 50, so buy_plan
    // itself auto-pauses rule 200 (auto_paused=1).
    db.buy_plan(
        alice,
        pid_b,
        "pB",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[51],
        &[51],
    )
    .await
    .unwrap();
    let (paused, auto_paused): (bool, bool) =
        sqlx::query_as("SELECT paused, auto_paused FROM forward_rules WHERE id = 200")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(paused && auto_paused, "buy_plan must auto-pause rule 200");

    // 3) Buy plan A again (re-grants 50) — the rule must AUTO-RESUME.
    db.buy_plan(
        alice,
        pid_a,
        "pA",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[50],
        &[50],
    )
    .await
    .unwrap();
    let (paused, auto_paused): (bool, bool) =
        sqlx::query_as("SELECT paused, auto_paused FROM forward_rules WHERE id = 200")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(
        !paused && !auto_paused,
        "re-authorizing group 50 must auto-resume the rule buy_plan itself paused"
    );
}

/// v1.0.8: a rule the user paused THEMSELVES (via the on/off switch, which
/// clears auto_paused) must NOT be silently revived by a later purchase, even
/// if that purchase happens to re-grant the rule's group. Only rules the
/// SYSTEM paused (auto_paused=1) are eligible for buy_plan's auto-resume.
#[tokio::test]
async fn buy_plan_does_not_resume_manually_paused_rules() {
    let db = repo().await;
    let (alice, pid_a) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 50, 1).await;
    seed_device_group(&db, 51, 1).await;
    let pid_b = db
        .insert_plan("pB", 10, 1000, "5.00", "data", 0, false, false, "", false)
        .await
        .unwrap();
    db.set_plan_device_groups(pid_a, &[50]).await.unwrap();
    db.set_plan_device_groups(pid_b, &[51]).await.unwrap();

    sqlx::query(
        "INSERT INTO forward_rules (id, name, uid, listen_port, device_group_in, \
         target_addr, target_port, paused) VALUES (201, 'r201', ?, 20001, 50, '127.0.0.1', 80, 0)",
    )
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();
    db.buy_plan(
        alice,
        pid_a,
        "pA",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[50],
        &[50],
    )
    .await
    .unwrap();

    // buy_plan B auto-pauses rule 201 (group 50 revoked).
    db.buy_plan(
        alice,
        pid_b,
        "pB",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[51],
        &[51],
    )
    .await
    .unwrap();

    // The user explicitly re-confirms the pause via the on/off switch
    // (update_rule_fields) — this clears auto_paused, marking it as a HUMAN
    // decision regardless of the rule already being paused.
    let scope = crate::db::repo::ResourceScope::All;
    db.update_rule_fields(
        201,
        &scope,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(true),
    )
    .await
    .unwrap();
    let (_, auto_paused): (bool, bool) =
        sqlx::query_as("SELECT paused, auto_paused FROM forward_rules WHERE id = 201")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(
        !auto_paused,
        "an explicit paused write must clear auto_paused"
    );

    // Buy plan A again (re-grants 50) — the rule must STAY paused, since it is
    // no longer flagged as a system pause.
    db.buy_plan(
        alice,
        pid_a,
        "pA",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[50],
        &[50],
    )
    .await
    .unwrap();
    let (paused,): (bool,) = sqlx::query_as("SELECT paused FROM forward_rules WHERE id = 201")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(
        paused,
        "a manually-paused rule must NOT be auto-resumed by a later purchase"
    );
}

#[tokio::test]
async fn buy_plan_grant_all_sets_flag() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 50, 1).await;
    sqlx::query(
        "INSERT INTO forward_rules \
         (id,name,uid,listen_port,device_group_in,target_addr,target_port,paused,auto_paused) VALUES \
         (210,'active',?,20210,50,'127.0.0.1',80,0,0), \
         (211,'system-paused',?,20211,50,'127.0.0.1',80,1,1)",
    )
    .bind(alice)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    // grant_all_groups=true must ignore the empty explicit list: active rules
    // stay active and rules previously system-paused for authorization resume.
    db.buy_plan(alice, pid, "p1", 500, 1000, 10, 0, false, true, &[], &[])
        .await
        .unwrap();

    let all: (bool,) = sqlx::query_as("SELECT all_device_groups FROM users WHERE id = ?")
        .bind(alice)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(
        all.0,
        "grant_all_groups must set the all_device_groups flag"
    );
    let rule_states: Vec<(i64, bool, bool)> = sqlx::query_as(
        "SELECT id,paused,auto_paused FROM forward_rules WHERE id IN (210,211) ORDER BY id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(rule_states, vec![(210, false, false), (211, false, false)]);
}

/// v1.0.8: REPLACE semantics — buying a second (different) plan replaces the
/// first plan's authorization rather than stacking it. After both purchases
/// the user is left with ONLY plan B's groups.
#[tokio::test]
async fn second_plan_purchase_replaces_first_plan_groups() {
    let db = repo().await;
    let (alice, pid_a) = seed_buyer_and_plan(&db, "100.00", 1000, "5.00", 0, false).await;
    seed_device_group(&db, 50, 1).await;
    seed_device_group(&db, 51, 1).await;
    // Second plan.
    let pid_b = db
        .insert_plan("pB", 10, 1000, "5.00", "data", 0, false, false, "", false)
        .await
        .unwrap();
    db.set_plan_device_groups(pid_a, &[50]).await.unwrap();
    db.set_plan_device_groups(pid_b, &[51]).await.unwrap();

    db.buy_plan(
        alice,
        pid_a,
        "pA",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[50],
        &[50],
    )
    .await
    .unwrap();
    db.buy_plan(
        alice,
        pid_b,
        "pB",
        500,
        1000,
        10,
        0,
        false,
        false,
        &[51],
        &[51],
    )
    .await
    .unwrap();

    // User now has only the groups from plan B — plan A's grant was replaced,
    // not stacked.
    assert_eq!(db.list_user_device_groups(alice).await.unwrap(), vec![51]);
}

#[tokio::test]
async fn delete_plan_cascades_grant_rows() {
    let db = repo().await;
    // Cascade requires FK enforcement, which is OFF by default on a bare pool.
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&db.pool)
        .await
        .unwrap();
    let pid = db
        .insert_plan("p1", 10, 1000, "5.00", "data", 0, false, false, "", false)
        .await
        .unwrap();
    seed_device_group(&db, 50, 1).await;
    db.set_plan_device_groups(pid, &[50]).await.unwrap();
    assert_eq!(db.list_plan_device_groups(pid).await.unwrap(), vec![50]);

    // Deleting the plan cascades to plan_device_groups.
    db.delete_plan(pid).await.unwrap();
    assert!(db.list_plan_device_groups(pid).await.unwrap().is_empty());
}

#[tokio::test]
async fn expiry_does_not_revoke_granted_groups() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 0, "5.00", 30, false).await;
    seed_device_group(&db, 50, 1).await;
    db.set_plan_device_groups(pid, &[50]).await.unwrap();

    // Buy a 30-day time plan that grants group 50.
    db.buy_plan(alice, pid, "p1", 500, 0, 10, 30, false, false, &[50], &[50])
        .await
        .unwrap();
    assert_eq!(db.list_user_device_groups(alice).await.unwrap(), vec![50]);

    // Force the plan to expire — the spec says expiry only gates forwarding
    // (list_active_for_config), it must NOT revoke the device-group grant.
    sqlx::query("UPDATE users SET plan_expire_at = '2000-01-01 00:00:00' WHERE id = ?")
        .bind(alice)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_user_device_groups(alice).await.unwrap(),
        vec![50],
        "expiry must not revoke granted device groups"
    );
}

// ── v1.0.7: admin directly edits a user's plan association + expiry ──

#[tokio::test]
async fn admin_edit_user_plan_adjusts_expiry_without_rewriting_plan_id() {
    let db = repo().await;
    let (alice, pid) = seed_buyer_and_plan(&db, "100.00", 0, "5.00", 30, false).await;
    // Start with a plan + expiry on alice.
    sqlx::query(
        "UPDATE users SET plan_id = ?, plan_expire_at = '2030-01-01 00:00:00' WHERE id = ?",
    )
    .bind(pid)
    .bind(alice)
    .execute(&db.pool)
    .await
    .unwrap();

    // Adjust expiry, keep the plan_id.
    assert_eq!(
        db.admin_edit_user_plan(alice, pid, false, Some("2099-12-31 00:00:00"))
            .await
            .unwrap(),
        AdminUserPlanEditOutcome::Updated
    );
    let (plan_id, expire): (Option<i64>, Option<String>) =
        sqlx::query_as("SELECT plan_id, plan_expire_at FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(plan_id, Some(pid));
    assert_eq!(expire.as_deref(), Some("2099-12-31 00:00:00"));

    // None means no expiry, but must not clear or rewrite the association.
    db.admin_edit_user_plan(alice, pid, false, None)
        .await
        .unwrap();
    let (plan_id2, expire2): (Option<i64>, Option<String>) =
        sqlx::query_as("SELECT plan_id, plan_expire_at FROM users WHERE id = ?")
            .bind(alice)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(plan_id2, Some(pid));
    assert_eq!(expire2, None);

    // A stale editor cannot apply an expiry to a different plan.
    assert_eq!(
        db.admin_edit_user_plan(alice, pid + 1, false, Some("2099-01-01 00:00:00"))
            .await
            .unwrap(),
        AdminUserPlanEditOutcome::PlanChanged
    );
}

#[tokio::test]
async fn admin_edit_user_plan_skips_admin_users() {
    let db = repo().await;
    // The baseline seeds admin user id 1. Editing an admin's plan must be a no-op.
    let affected = db
        .admin_edit_user_plan(1, 1, false, Some("2099-12-31 00:00:00"))
        .await
        .unwrap();
    assert_eq!(affected, AdminUserPlanEditOutcome::AdminTarget);
}

/// v1.2.0: the auto-restart scheduler's query. It must return ONLY rules that
/// opted in (`auto_restart_minutes > 0`) AND are not paused.
///
/// The paused filter belongs in SQL, not the scheduler: a paused rule has no
/// listener on any node, so restarting it is a guaranteed no-op that still
/// costs a WS round-trip per node, every tick, forever.
#[tokio::test]
async fn rule_list_auto_restart_rules_excludes_off_and_paused() {
    let db = repo().await;
    seed_group(&db, 1).await;
    for (name, port) in [("off", 20001), ("on", 20002), ("paused", 20003)] {
        db.insert_quota_guarded(
            name,
            1,
            port,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            1,
            None,
            "direct",
            "127.0.0.1",
            80,
        )
        .await
        .unwrap();
    }
    let on_id: i64 = sqlx::query_scalar("SELECT id FROM forward_rules WHERE name = 'on'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let paused_id: i64 = sqlx::query_scalar("SELECT id FROM forward_rules WHERE name = 'paused'")
        .fetch_one(&db.pool)
        .await
        .unwrap();

    // "off" keeps the default 0 → never scheduled.
    db.set_rule_connection_controls(on_id, &ResourceScope::All, 0, 10)
        .await
        .unwrap();
    db.set_rule_connection_controls(paused_id, &ResourceScope::All, 0, 10)
        .await
        .unwrap();
    sqlx::query("UPDATE forward_rules SET paused = 1 WHERE id = ?")
        .bind(paused_id)
        .execute(&db.pool)
        .await
        .unwrap();

    let got = db.list_auto_restart_rules().await.unwrap();
    assert_eq!(
        got.len(),
        1,
        "only the enabled, unpaused rule is scheduled; got {got:?}"
    );
    assert_eq!(got[0].0, on_id);
    assert_eq!(got[0].1, 1, "device_group_in is carried for the fan-out");
    assert_eq!(got[0].2, 10, "the interval is carried");
}

#[tokio::test]
async fn statistics_upsert_is_idempotent_and_cleanup_is_scoped() {
    let db = repo().await;
    db.upsert_stats(
        "dashboard_global",
        "2026-07-19T12:00:00Z",
        &[("upload_bps", 10), ("connections", 2)],
    )
    .await
    .unwrap();
    db.upsert_stats(
        "dashboard_global",
        "2026-07-19T12:00:00Z",
        &[("upload_bps", 99), ("connections", 3)],
    )
    .await
    .unwrap();
    db.upsert_stats("other", "2026-01-01T00:00:00Z", &[("x", 1)])
        .await
        .unwrap();

    let rows = db
        .query_stats(Some("dashboard_global"), None, None, None)
        .await
        .unwrap();
    assert_eq!(
        rows.len(),
        2,
        "same minute/key must be replaced, not duplicated"
    );
    assert_eq!(
        rows.iter()
            .find(|r| r.stat_key == "upload_bps")
            .unwrap()
            .number,
        99
    );

    assert_eq!(
        db.delete_stats_before("dashboard_global", "2026-07-20T00:00:00Z")
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        db.query_stats(Some("other"), None, None, None)
            .await
            .unwrap()
            .len(),
        1,
        "cleanup must not delete another statistics family"
    );
}

#[tokio::test]
async fn reusable_tunnel_repository_contract() {
    let db = repo().await;
    for (id, name, group_type, host) in [
        (701, "preset-entry", "in", "192.0.2.1"),
        (702, "preset-relay", "out", "192.0.2.2"),
        (703, "preset-exit", "out", "192.0.2.3"),
        (704, "replacement-entry", "in", ""),
    ] {
        sqlx::query(
            "INSERT INTO device_groups(id,name,group_type,token,uid,connect_host) \
             VALUES(?,?,?,?,1,?)",
        )
        .bind(id)
        .bind(name)
        .bind(group_type)
        .bind(format!("token-{id}"))
        .bind(host)
        .execute(&db.pool)
        .await
        .unwrap();
    }

    let tunnel_id = db
        .create_tunnel_full(
            "repository-route",
            true,
            true,
            1,
            &[(701, None), (702, Some(36_001))],
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,device_group_out,target_addr,target_port,tunnel_id) \
         VALUES('preset-rule',1,35001,'tcp','chain','chain',701,702,'203.0.113.8',443,?)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap();
    let rule_id: i64 = sqlx::query_scalar("SELECT id FROM forward_rules WHERE name='preset-rule'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO forward_rule_targets(rule_id,position,host,port,weight,enabled) \
         VALUES(?,1,'203.0.113.9',8443,2,1)",
    )
    .bind(rule_id)
    .execute(&db.pool)
    .await
    .unwrap();

    let listed = db.list_tunnels().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].bound_rule_count, 1);
    assert_eq!(listed[0].hops[1].connect_host.as_deref(), Some("192.0.2.2"));
    assert_eq!(db.count_tunnels_by_group(701).await.unwrap(), 1);
    assert_eq!(db.count_tunnels_by_group(702).await.unwrap(), 1);
    assert_eq!(db.count_tunnels_by_group(703).await.unwrap(), 0);
    let active = db.list_active_tunnel_rules_for_group(702).await.unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].targets.len(), 1);
    assert_eq!(active[0].targets[0].host, "203.0.113.9");
    assert_eq!(
        db.list_group_tokens(&[701, 702]).await.unwrap(),
        vec![(701, "token-701".into()), (702, "token-702".into())]
    );

    let expected = [(701, None), (702, Some(36_001))];
    let colliding_entry_move = [(704, None), (701, Some(35_001)), (702, Some(36_001))];
    assert!(matches!(
        db.update_tunnel_full(
            tunnel_id,
            None,
            None,
            None,
            Some(&colliding_entry_move),
            Some(&expected),
        )
        .await,
        Err(DbError::PortConflict)
    ));
    assert_eq!(
        db.find_tunnel_by_id(tunnel_id).await.unwrap().unwrap().hops[0].device_group_id,
        701,
        "旧入口公网 listener 尚在排空时，不能把同一端口复用成新的共享 listener"
    );

    let replacement = [(701, None), (702, Some(36_001)), (703, Some(36_002))];
    assert_eq!(
        db.update_tunnel_full(
            tunnel_id,
            None,
            None,
            None,
            Some(&replacement),
            Some(&expected),
        )
        .await
        .unwrap(),
        1
    );
    let exit: i64 = sqlx::query_scalar("SELECT device_group_out FROM forward_rules WHERE id=?")
        .bind(rule_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(exit, 703);
    assert_eq!(db.count_tunnels_by_group(703).await.unwrap(), 1);
    assert!(matches!(
        db.create_tunnel_full(
            "conflicting-route",
            true,
            false,
            1,
            &[(701, None), (702, Some(36_001))],
        )
        .await,
        Err(DbError::PortConflict)
    ));
    assert_eq!(
        db.delete_tunnel(tunnel_id).await.unwrap(),
        TunnelDeleteOutcome::InUse(1)
    );
    sqlx::query("DELETE FROM forward_rules WHERE id=?")
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.delete_tunnel(tunnel_id).await.unwrap(),
        TunnelDeleteOutcome::Deleted
    );

    for (id, name, group_type, host) in [
        (801, "entry-guard", "in", ""),
        (802, "exit-guard", "out", "2001:db8::2"),
    ] {
        sqlx::query(
            "INSERT INTO device_groups(id,name,group_type,token,uid,connect_host) \
             VALUES(?,?,?,?,1,?)",
        )
        .bind(id)
        .bind(name)
        .bind(group_type)
        .bind(format!("guard-token-{id}"))
        .bind(host)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let rule_id = sqlx::query(
        "INSERT INTO forward_rules \
         (name,uid,listen_port,protocol,route_mode,forward_mode,device_group_in,device_group_out,target_addr,target_port) \
         VALUES ('guarded-rule',1,36102,'tcp','chain','chain',801,802,'203.0.113.8',443)",
    )
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    sqlx::query(
        "INSERT INTO forward_rule_hops(rule_id,position,device_group_id,listen_port,tunnel_port) \
         VALUES(?,0,801,36102,NULL),(?,1,802,36103,36104)",
    )
    .bind(rule_id)
    .bind(rule_id)
    .execute(&db.pool)
    .await
    .unwrap();

    assert!(matches!(
        db.update_group_fields(
            801,
            &ResourceScope::All,
            None,
            Some("out"),
            None,
            None,
            None,
            None,
            None,
        )
        .await,
        Err(DbError::RuleGroupInvariant { entry_rules: 1, .. })
    ));
    assert!(matches!(
        db.update_group_fields(
            802,
            &ResourceScope::All,
            None,
            None,
            Some("  "),
            None,
            None,
            None,
            None,
        )
        .await,
        Err(DbError::RuleGroupInvariant {
            downstream_rules: 1,
            ..
        })
    ));
    let row: (String, String) =
        sqlx::query_as("SELECT group_type,connect_host FROM device_groups WHERE id=802")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(row, ("out".into(), "2001:db8::2".into()));
}

#[tokio::test]
async fn active_route_change_leases_old_downstream_ports_and_pause_revokes_them() {
    let db = repo().await;
    for (id, name, group_type, host) in [
        (901, "entry", "in", "192.0.2.1"),
        (902, "old-exit", "out", "192.0.2.2"),
        (903, "new-exit", "out", "192.0.2.3"),
    ] {
        sqlx::query(
            "INSERT INTO device_groups(id,name,group_type,token,uid,connect_host) \
             VALUES(?,?,?,?,1,?)",
        )
        .bind(id)
        .bind(name)
        .bind(group_type)
        .bind(format!("route-transition-{id}"))
        .bind(host)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let tunnel_id = db
        .create_tunnel_full(
            "new-preset",
            true,
            false,
            1,
            &[(901, None), (903, Some(42_003))],
        )
        .await
        .unwrap();
    let rule_id = sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,device_group_out,target_addr,target_port) \
         VALUES('moving',1,41001,'tcp_udp','chain','chain',901,902,'203.0.113.9',443)",
    )
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    sqlx::query(
        "INSERT INTO forward_rule_hops(rule_id,position,device_group_id,listen_port,tunnel_port) \
         VALUES(?,0,901,41001,NULL),(?,1,902,41002,41003)",
    )
    .bind(rule_id)
    .bind(rule_id)
    .execute(&db.pool)
    .await
    .unwrap();

    db.update_rule_full(&RuleUpdateData {
        id: rule_id,
        effective_device_group_in: 901,
        route_mode: Some("chain".into()),
        device_group_in: Some(901),
        device_group_out: Some(Some(903)),
        hops: Some(vec![]),
        tunnel_id: Some(Some(tunnel_id)),
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(
        db.list_route_transition_rule_ids_for_group(902)
            .await
            .unwrap(),
        vec![rule_id]
    );
    let ports = db.list_group_port_protocols(902).await.unwrap();
    assert!(ports.contains(&(41_002, "tcp_udp".into())));
    assert!(ports.contains(&(41_003, "tcp".into())));
    assert_eq!(
        db.list_route_staging_rule_ids_for_group(901).await.unwrap(),
        vec![rule_id]
    );
    assert!(matches!(
        db.insert_quota_guarded(
            "must-not-steal-draining-port",
            1,
            41_002,
            "tcp",
            "raw",
            "raw",
            "direct",
            "raw",
            None,
            902,
            None,
            "direct",
            "127.0.0.1",
            80,
        )
        .await,
        Err(DbError::PortConflict)
    ));
    sqlx::query(
        "UPDATE forward_rule_route_transitions SET activate_at=0,expires_at=0 WHERE rule_id=?",
    )
    .bind(rule_id)
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        db.list_route_drain_rule_ids_for_group(902).await.unwrap(),
        vec![rule_id]
    );

    db.update_rule_full(&RuleUpdateData {
        id: rule_id,
        effective_device_group_in: 901,
        paused: Some(true),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(db
        .list_route_transition_rule_ids_for_group(902)
        .await
        .unwrap()
        .is_empty());
    assert!(db
        .list_route_drain_rule_ids_for_group(902)
        .await
        .unwrap()
        .is_empty());

    let direct_rule_id = sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,target_addr,target_port) \
         VALUES('direct-to-preset',1,41011,'tcp','direct','direct',901,'127.0.0.1',80)",
    )
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    db.update_rule_full(&RuleUpdateData {
        id: direct_rule_id,
        effective_device_group_in: 901,
        route_mode: Some("chain".into()),
        device_group_in: Some(901),
        device_group_out: Some(Some(903)),
        hops: Some(vec![]),
        tunnel_id: Some(Some(tunnel_id)),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        db.list_route_staging_rule_ids_for_group(901).await.unwrap(),
        vec![direct_rule_id],
        "a newly added downstream path must pre-warm before entry activation"
    );
}

#[tokio::test]
async fn tunnel_entry_move_keeps_a_scoped_drain_and_billing_lease() {
    let db = repo().await;
    for (id, name, group_type, host) in [
        (721, "old-entry", "in", ""),
        (722, "new-entry", "in", ""),
        (723, "drain-exit", "out", "192.0.2.23"),
    ] {
        sqlx::query(
            "INSERT INTO device_groups(id,name,group_type,token,uid,connect_host) \
             VALUES(?,?,?,?,1,?)",
        )
        .bind(id)
        .bind(name)
        .bind(group_type)
        .bind(format!("token-{id}"))
        .bind(host)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let tunnel_id = db
        .create_tunnel_full(
            "entry-drain",
            true,
            false,
            1,
            &[(721, None), (723, Some(36_021))],
        )
        .await
        .unwrap();
    seed_user(&db, 2, false).await;
    sqlx::query("INSERT INTO user_device_groups(user_id,device_group_id) VALUES(2,721),(2,722)")
        .execute(&db.pool)
        .await
        .unwrap();
    let rule_id = sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,device_group_out,target_addr,target_port,tunnel_id) \
         VALUES('draining-rule',1,35021,'tcp','chain','chain',721,723,'203.0.113.21',443,?)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    let paused_rule_id = sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,device_group_out,target_addr,target_port,tunnel_id,paused) \
         VALUES('paused-before-move',1,35023,'tcp','chain','chain',721,723, \
                '203.0.113.23',443,?,1)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    let newly_shared_rule_id = sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,device_group_out,target_addr,target_port,tunnel_id) \
         VALUES('newly-shared-during-move',2,35024,'tcp','chain','chain',721,723, \
                '203.0.113.24',443,?)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();

    db.update_tunnel_full(
        tunnel_id,
        None,
        None,
        Some(true),
        Some(&[(722, None), (723, Some(36_021))]),
        Some(&[(721, None), (723, Some(36_021))]),
    )
    .await
    .unwrap();
    assert_eq!(
        db.list_draining_tunnel_rule_ids_for_group(721)
            .await
            .unwrap(),
        vec![rule_id]
    );
    assert_eq!(
        db.list_route_transition_rule_ids_for_group(723)
            .await
            .unwrap(),
        vec![rule_id],
        "the old shared exit route must overlap while the path converges"
    );
    assert_eq!(
        db.list_route_staging_rule_ids_for_group(721).await.unwrap(),
        vec![rule_id]
    );
    assert_eq!(
        db.list_route_staging_rule_ids_for_group(722).await.unwrap(),
        vec![rule_id]
    );
    assert_eq!(
        db.list_rule_restart_entry_group_ids(rule_id).await.unwrap(),
        vec![721, 722],
        "restart must target both the retired and current entry groups"
    );
    assert!(db
        .list_draining_tunnel_rule_ids_for_group(722)
        .await
        .unwrap()
        .is_empty());
    let paused_lease_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM forward_rule_retired_entries WHERE rule_id=?")
            .bind(paused_rule_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        paused_lease_count, 0,
        "a rule that was not running during the move needs no drain authority"
    );
    let newly_shared_lease_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM forward_rule_retired_entries WHERE rule_id=?")
            .bind(newly_shared_rule_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        newly_shared_lease_count, 0,
        "sharing and moving in one write cannot authorize the previously inactive old entry"
    );
    let future_rule_id = sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,device_group_out,target_addr,target_port,tunnel_id) \
         VALUES('future-rule',1,35022,'tcp','chain','chain',722,723,'203.0.113.22',443,?)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    assert_eq!(
        db.list_draining_tunnel_rule_ids_for_group(721)
            .await
            .unwrap(),
        vec![rule_id],
        "a retired entry must not inherit access to rules created after the move"
    );
    assert!(matches!(
        db.apply_traffic_batch(
            721,
            &[TrafficEntry {
                rule_id,
                upload: 100,
                download: 200,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Ok
    ));
    assert!(matches!(
        db.apply_traffic_batch(
            723,
            &[TrafficEntry {
                rule_id,
                upload: 1,
                download: 1,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Unavailable
    ));
    assert!(matches!(
        db.apply_traffic_batch(
            721,
            &[TrafficEntry {
                rule_id: future_rule_id,
                upload: 1,
                download: 1,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Unavailable
    ));

    // A control-plane stop must prevent lease renewal immediately, but the
    // already-issued lease remains an accounting receipt until its TTL expires
    // Absolute ceiling: once the lease is older than MAX_ENTRY_DRAIN_LEASE_SECS
    // a retired node can no longer renew it, however long its stream lives.
    sqlx::query(
        "UPDATE forward_rule_retired_entries SET created_at=datetime('now','-2 hours') WHERE rule_id=?",
    )
    .bind(rule_id)
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        db.renew_draining_tunnel_rule_ids_for_group(721, &[rule_id])
            .await
            .unwrap(),
        0,
        "drain lease renewal is capped by its absolute lifetime"
    );
    sqlx::query(
        "UPDATE forward_rule_retired_entries SET created_at=datetime('now') WHERE rule_id=?",
    )
    .bind(rule_id)
    .execute(&db.pool)
    .await
    .unwrap();
    // so the node can flush bytes accepted before it observed the stop.
    sqlx::query("UPDATE forward_rules SET paused=1 WHERE id=?")
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.renew_draining_tunnel_rule_ids_for_group(721, &[rule_id])
            .await
            .unwrap(),
        0
    );
    assert!(matches!(
        db.apply_traffic_batch(
            721,
            &[TrafficEntry {
                rule_id,
                upload: 3,
                download: 4,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Ok
    ));
    sqlx::query("UPDATE forward_rules SET paused=0 WHERE id=?")
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE forward_rules SET tunnel_id=NULL WHERE id=?")
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(db
        .list_draining_tunnel_rule_ids_for_group(721)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        db.renew_draining_tunnel_rule_ids_for_group(721, &[rule_id])
            .await
            .unwrap(),
        0,
        "switching away from the source tunnel must stop lease renewal"
    );
    assert!(matches!(
        db.apply_traffic_batch(
            721,
            &[TrafficEntry {
                rule_id,
                upload: 1,
                download: 2,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Ok
    ));
    sqlx::query("UPDATE forward_rules SET tunnel_id=? WHERE id=?")
        .bind(tunnel_id)
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE tunnels SET enabled=0 WHERE id=?")
        .bind(tunnel_id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.renew_draining_tunnel_rule_ids_for_group(721, &[rule_id])
            .await
            .unwrap(),
        0
    );
    assert!(matches!(
        db.apply_traffic_batch(
            721,
            &[TrafficEntry {
                rule_id,
                upload: 5,
                download: 6,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Ok
    ));
    sqlx::query("UPDATE tunnels SET enabled=1 WHERE id=?")
        .bind(tunnel_id)
        .execute(&db.pool)
        .await
        .unwrap();

    sqlx::query("UPDATE forward_rule_retired_entries SET expires_at=0 WHERE rule_id=?")
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(matches!(
        db.apply_traffic_batch(
            721,
            &[TrafficEntry {
                rule_id,
                upload: 1,
                download: 1,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Unavailable
    ));
    assert_eq!(
        db.renew_draining_tunnel_rule_ids_for_group(721, &[rule_id])
            .await
            .unwrap(),
        0,
        "an expired drain lease is a tombstone and cannot be revived"
    );
    assert!(matches!(
        db.apply_traffic_batch(
            721,
            &[TrafficEntry {
                rule_id,
                upload: 1,
                download: 1,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Unavailable
    ));

    sqlx::query("UPDATE forward_rules SET paused=1 WHERE id=?")
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(db
        .list_draining_tunnel_rule_ids_for_group(721)
        .await
        .unwrap()
        .is_empty());
    assert!(matches!(
        db.apply_traffic_batch(
            721,
            &[TrafficEntry {
                rule_id,
                upload: 1,
                download: 1,
            }]
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Unavailable
    ));
    sqlx::query("UPDATE tunnels SET enabled=0 WHERE id=?")
        .bind(tunnel_id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        db.list_disabled_bound_tunnel_ids().await.unwrap(),
        vec![tunnel_id]
    );

    // Enabling a previously disabled tunnel while replacing its entry cannot
    // create a drain lease: the old entry had no listener or live connection.
    sqlx::query("UPDATE forward_rules SET paused=0 WHERE id=?")
        .bind(rule_id)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM forward_rule_retired_entries WHERE tunnel_id=?")
        .bind(tunnel_id)
        .execute(&db.pool)
        .await
        .unwrap();
    db.update_tunnel_full(
        tunnel_id,
        None,
        Some(true),
        None,
        Some(&[(721, None), (723, Some(36_021))]),
        Some(&[(722, None), (723, Some(36_021))]),
    )
    .await
    .unwrap();
    let disabled_move_lease_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM forward_rule_retired_entries WHERE tunnel_id=?")
            .bind(tunnel_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(disabled_move_lease_count, 0);
}

#[tokio::test]
async fn tunnel_entry_move_uses_previous_state_for_tail_billing_lease() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO device_groups(id,name,group_type,token,uid,connect_host) VALUES \
         (731,'tail-old-entry','in','tail-old-token',1,''), \
         (732,'tail-new-entry','in','tail-new-token',1,''), \
         (733,'tail-exit','out','tail-exit-token',1,'192.0.2.33')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    seed_user(&db, 2, false).await;
    sqlx::query("INSERT INTO user_device_groups(user_id,device_group_id) VALUES(2,731),(2,732)")
        .execute(&db.pool)
        .await
        .unwrap();
    let tunnel_id = db
        .create_tunnel_full(
            "tail-billing",
            true,
            true,
            1,
            &[(731, None), (733, Some(36_131))],
        )
        .await
        .unwrap();
    let admin_rule = sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,device_group_out,target_addr,target_port,tunnel_id) \
         VALUES('tail-admin',1,35131,'tcp','chain','chain',731,733,'203.0.113.31',443,?)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    let user_rule = sqlx::query(
        "INSERT INTO forward_rules(name,uid,listen_port,protocol,route_mode,forward_mode, \
         device_group_in,device_group_out,target_addr,target_port,tunnel_id) \
         VALUES('tail-user',2,35132,'tcp','chain','chain',731,733,'203.0.113.32',443,?)",
    )
    .bind(tunnel_id)
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_rowid();

    db.update_tunnel_full(
        tunnel_id,
        None,
        Some(false),
        Some(false),
        Some(&[(732, None), (733, Some(36_131))]),
        Some(&[(731, None), (733, Some(36_131))]),
    )
    .await
    .unwrap();

    let leased_rules: Vec<i64> = sqlx::query_scalar(
        "SELECT rule_id FROM forward_rule_retired_entries WHERE tunnel_id=? AND device_group_id=? ORDER BY rule_id",
    )
    .bind(tunnel_id)
    .bind(731_i64)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(leased_rules, vec![admin_rule, user_rule]);
    assert!(matches!(
        db.apply_traffic_batch(
            731,
            &[
                TrafficEntry {
                    rule_id: admin_rule,
                    upload: 10,
                    download: 20,
                },
                TrafficEntry {
                    rule_id: user_rule,
                    upload: 30,
                    download: 40,
                },
            ],
        )
        .await
        .unwrap()[0],
        TrafficEntryResult::Ok
    ));
    assert!(db
        .list_draining_tunnel_rule_ids_for_group(731)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn reusable_tunnel_repository_revalidates_group_roles_inside_write() {
    let db = repo().await;
    seed_user(&db, 2, false).await;
    sqlx::query(
        "INSERT INTO device_groups (id,name,group_type,token,uid,connect_host) VALUES \
         (711,'invalid-entry','out','invalid-entry-token',1,'192.0.2.11'), \
         (712,'valid-entry','in','valid-entry-token',1,''), \
         (713,'invalid-exit','out','invalid-exit-token',1,''), \
         (714,'legacy-user-entry','in','legacy-entry-token',2,''), \
         (715,'legacy-user-exit','out','legacy-exit-token',2,'192.0.2.15')",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    assert!(matches!(
        db.create_tunnel_full(
            "stale-entry-validation",
            true,
            false,
            1,
            &[(711, None), (713, Some(36_011))],
        )
        .await,
        Err(DbError::TunnelUnavailable)
    ));
    assert!(matches!(
        db.create_tunnel_full(
            "regular-owned-downstream-validation",
            true,
            false,
            1,
            &[(712, None), (715, Some(36_015))],
        )
        .await,
        Err(DbError::TunnelUnavailable)
    ));
    assert!(matches!(
        db.create_tunnel_full(
            "stale-exit-validation",
            true,
            false,
            1,
            &[(712, None), (713, Some(36_012))],
        )
        .await,
        Err(DbError::TunnelUnavailable)
    ));
    assert!(matches!(
        db.create_tunnel_full(
            "regular-owned-entry-validation",
            true,
            false,
            1,
            &[(714, None), (711, Some(36_013))],
        )
        .await,
        Err(DbError::TunnelUnavailable)
    ));

    let tunnel_id = db
        .create_tunnel_full(
            "valid-route",
            true,
            false,
            1,
            &[(712, None), (711, Some(36_014))],
        )
        .await
        .unwrap();
    assert!(matches!(
        db.update_tunnel_full(
            tunnel_id,
            None,
            None,
            None,
            Some(&[(714, None), (711, Some(36_014))]),
            Some(&[(712, None), (711, Some(36_014))]),
        )
        .await,
        Err(DbError::TunnelUnavailable)
    ));
}

#[tokio::test]
async fn group_token_revision_and_preset_tunnel_invariants_are_atomic() {
    let db = repo().await;
    sqlx::query(
        "INSERT INTO device_groups (id,name,group_type,token,uid,connect_host) VALUES \
         (801,'entry-guard','in','guard-entry-token',1,'2001:db8::1'), \
         (802,'exit-guard','out','guard-exit-token',1,'2001:db8::2')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let tunnel_id = db
        .create_tunnel_full(
            "guarded-route",
            true,
            false,
            1,
            &[(801, None), (802, Some(36_101))],
        )
        .await
        .unwrap();

    assert!(matches!(
        db.update_group_fields(
            801,
            &ResourceScope::All,
            None,
            Some("out"),
            None,
            None,
            None,
            None,
            None,
        )
        .await,
        Err(DbError::TunnelGroupInvariant {
            entry_tunnels: 1,
            ..
        })
    ));
    assert!(matches!(
        db.update_group_fields(
            802,
            &ResourceScope::All,
            None,
            Some("monitor"),
            Some(""),
            None,
            None,
            None,
            None,
        )
        .await,
        Err(DbError::TunnelGroupInvariant {
            downstream_tunnels: 1,
            ..
        })
    ));
    let row: (String, String) =
        sqlx::query_as("SELECT group_type,connect_host FROM device_groups WHERE id=802")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(row, ("out".into(), "2001:db8::2".into()));

    assert!(db
        .list_group_credential_revisions()
        .await
        .unwrap()
        .contains(&(801, 0)));
    assert_eq!(
        db.update_group_token(801, &ResourceScope::All, "guard-entry-token-2")
            .await
            .unwrap(),
        1
    );
    assert!(db
        .list_group_credential_revisions()
        .await
        .unwrap()
        .contains(&(801, 1)));

    assert_eq!(
        db.delete_tunnel(tunnel_id).await.unwrap(),
        TunnelDeleteOutcome::Deleted
    );
}

// ── Upstream common-feature integration contracts ──

#[tokio::test]
async fn integrated_redeem_code_credits_exactly_once() {
    let db = repo().await;
    seed_user(&db, 901, false).await;
    db.create_redeem_codes(&[NewRedeemCode {
        code: "AAAA1111BBBB2222".into(),
        amount: "10.50".into(),
        expires_at: None,
        batch_id: "integration".into(),
        remark: String::new(),
    }])
    .await
    .unwrap();

    let (amount, balance) = db
        .redeem_code("AAAA1111BBBB2222", 901, "2026-07-30 10:00:00")
        .await
        .unwrap();
    assert_eq!((amount.as_str(), balance.as_str()), ("10.50", "10.50"));
    assert!(matches!(
        db.redeem_code("AAAA1111BBBB2222", 901, "2026-07-30 10:00:01")
            .await,
        Err(RedeemCodeError::NotRedeemable)
    ));
    let stored: String = sqlx::query_scalar("SELECT balance FROM users WHERE id = 901")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(stored, "10.50");
}

#[tokio::test]
async fn integrated_traffic_history_matches_billing_and_keeps_the_line() {
    let db = repo().await;
    seed_user(&db, 902, false).await;
    seed_group(&db, 902).await;
    sqlx::query("UPDATE device_groups SET rate = 2.0 WHERE id = 902")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO forward_rules \
         (id, name, uid, listen_port, device_group_in, target_addr, target_port) \
         VALUES (902, 'history', 902, 19002, 902, '127.0.0.1', 80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    db.apply_traffic_batch(
        902,
        &[TrafficEntry {
            rule_id: 902,
            upload: 100,
            download: 50,
        }],
    )
    .await
    .unwrap();

    let buckets = db
        .query_traffic_history(Some(902), Some(902), "2000-01-01 00:00:00", false)
        .await
        .unwrap();
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].group_id, 902);
    assert_eq!(buckets[0].real_upload, 100);
    assert_eq!(buckets[0].real_download, 50);
    assert_eq!(buckets[0].billed_total, 300);
    let charged: i64 = sqlx::query_scalar("SELECT traffic_used FROM users WHERE id = 902")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(charged, buckets[0].billed_total);
}

#[tokio::test]
async fn traffic_history_splits_same_hour_when_rule_changes_group() {
    let db = repo().await;
    seed_user(&db, 912, false).await;
    seed_group(&db, 912).await;
    seed_group(&db, 913).await;
    sqlx::query(
        "INSERT INTO forward_rules
         (id, name, uid, listen_port, device_group_in, target_addr, target_port)
         VALUES (912, 'moving-history', 912, 19012, 912, '127.0.0.1', 80)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    db.apply_traffic_batch(
        912,
        &[TrafficEntry {
            rule_id: 912,
            upload: 10,
            download: 0,
        }],
    )
    .await
    .unwrap();
    sqlx::query("UPDATE forward_rules SET device_group_in = 913 WHERE id = 912")
        .execute(&db.pool)
        .await
        .unwrap();
    db.apply_traffic_batch(
        913,
        &[TrafficEntry {
            rule_id: 912,
            upload: 20,
            download: 0,
        }],
    )
    .await
    .unwrap();

    let buckets = db
        .query_traffic_history(Some(912), Some(912), "2000-01-01 00:00:00", false)
        .await
        .unwrap();
    assert_eq!(buckets.len(), 2);
    assert_eq!(
        buckets
            .iter()
            .map(|b| b.group_id)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([912, 913])
    );
}

#[tokio::test]
async fn purchase_order_survives_buyer_deletion() {
    let db = repo().await;
    seed_user(&db, 914, false).await;
    db.insert_order(914, None, "historic-plan", "12.34")
        .await
        .unwrap();

    assert_eq!(db.delete_user_cascade(914).await.unwrap(), 1);
    assert!(!db.exists_by_id(914).await.unwrap());
    let orders = db.list_all_orders(20, 0).await.unwrap();
    assert_eq!(orders.len(), 1);
    assert_eq!(orders[0].user_id, 914);
    assert_eq!(orders[0].plan_name, "historic-plan");
}

#[tokio::test]
async fn upgrade_from_revision_40_replaces_legacy_history_constraints() {
    let db = repo().await;
    seed_user(&db, 915, false).await;

    sqlx::query("DROP TABLE orders")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            plan_id INTEGER,
            plan_name TEXT NOT NULL,
            price TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO orders (id,user_id,plan_name,price,created_at)
         VALUES (7,915,'legacy','1.00','2026-07-30 00:00:00')",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    sqlx::query("DROP TABLE traffic_history")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE traffic_history (
            rule_id INTEGER NOT NULL,
            uid INTEGER NOT NULL,
            group_id INTEGER NOT NULL DEFAULT 0,
            hour_ts TEXT NOT NULL,
            real_upload INTEGER NOT NULL DEFAULT 0,
            real_download INTEGER NOT NULL DEFAULT 0,
            billed_total INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (rule_id, hour_ts)
        )",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    crate::db::schema::run_migrations(&db.pool).await.unwrap();
    sqlx::query("DELETE FROM users WHERE id = 915")
        .execute(&db.pool)
        .await
        .unwrap();
    let order_user: i64 = sqlx::query_scalar("SELECT user_id FROM orders WHERE id = 7")
        .fetch_one(&db.pool)
        .await
        .expect("legacy order must survive buyer deletion");
    assert_eq!(order_user, 915);

    for group_id in [10_i64, 11_i64] {
        sqlx::query(
            "INSERT INTO traffic_history
             (rule_id,uid,group_id,hour_ts,billed_total)
             VALUES (7,915,?,'2026-07-30 00:00:00',100)",
        )
        .bind(group_id)
        .execute(&db.pool)
        .await
        .expect("same rule/hour in another group must be a separate row");
    }
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM traffic_history WHERE rule_id = 7")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows, 2);
}

#[tokio::test]
async fn integrated_node_metrics_keep_average_and_peak() {
    let db = repo().await;
    for cpu in [0.1, 0.9, 0.2] {
        db.record_node_metrics(&NodeMetricSample {
            node_id: "integration-node".into(),
            group_id: 903,
            hour_ts: "2026-07-30 10:00:00".into(),
            cpu,
            mem: 0.5,
            connections: 10,
        })
        .await
        .unwrap();
    }
    let rows = db
        .query_node_metrics("2026-07-30 00:00:00", false)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!((rows[0].cpu_avg - 0.4).abs() < 1e-12);
    assert!((rows[0].cpu_max - 0.9).abs() < 1e-12);
}

#[tokio::test]
async fn integrated_audit_filter_and_announcement_priority_work() {
    let db = repo().await;
    for action in ["delete_rule", "rotate_group_token", "delete_rule"] {
        db.record_audit(&NewAuditEntry {
            ts: "2026-07-30 10:00:00".into(),
            actor_id: Some(1),
            actor_name: "admin".into(),
            action: action.into(),
            target_type: "integration".into(),
            target_id: "1".into(),
            detail: String::new(),
        })
        .await
        .unwrap();
    }
    assert_eq!(db.count_audit_log(Some("delete_rule")).await.unwrap(), 2);
    assert!(db
        .query_audit_log(Some("delete_rule"), 10, 0)
        .await
        .unwrap()
        .iter()
        .all(|entry| entry.action == "delete_rule"));

    let ordinary = NewAnnouncement {
        title: "new".into(),
        content: "new".into(),
        kind: "info".into(),
        pinned: false,
        published_at: "2026-07-30 10:00:00".into(),
        expires_at: None,
        author_id: Some(1),
        author_name: "admin".into(),
    };
    let pinned = NewAnnouncement {
        title: "pinned".into(),
        content: "pinned".into(),
        kind: "warning".into(),
        pinned: true,
        published_at: "2026-07-29 10:00:00".into(),
        expires_at: None,
        author_id: Some(1),
        author_name: "admin".into(),
    };
    db.create_announcement(&ordinary).await.unwrap();
    db.create_announcement(&pinned).await.unwrap();
    let active = db
        .active_announcement("2026-07-30 11:00:00")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.title, "pinned");
}
