use crate::api::AppState;
use crate::service::password::{
    hash_password_async, validate_password, verify_password_async, PasswordValidationError,
    PasswordWorkError,
};
use crate::service::users::validate_username;
use axum::{
    extract::{ConnectInfo, State},
    http::HeaderMap,
    Json,
};
use jsonwebtoken::{encode, EncodingKey, Header};
use once_cell::sync::Lazy;
use relay_shared::models::User;
use relay_shared::protocol::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// In-memory login rate-limit state. Counters are partitioned by the
/// resolved client IP (see [`crate::api::client_ip`]):
///
/// * `(client_ip, username)` bounds password guessing against one account
///   from one source, without letting an unrelated source lock that account;
/// * `client_ip` alone bounds one source spraying many usernames.
///
/// There is deliberately no process-wide counter: a single global budget let
/// any unauthenticated client lock every user out of the panel. State resets
/// on process restart, which is acceptable for this single-process
/// deployment model.
struct LoginAttempt {
    count: u32,
    window_start: Instant,
}

type LimiterMap = Lazy<Mutex<HashMap<String, LoginAttempt>>>;

static LOGIN_LIMITER: LimiterMap = Lazy::new(|| Mutex::new(HashMap::new()));
static LOGIN_IP_LIMITER: LimiterMap = Lazy::new(|| Mutex::new(HashMap::new()));
static REGISTRATION_IP_LIMITER: LimiterMap = Lazy::new(|| Mutex::new(HashMap::new()));

const MAX_LOGIN_ATTEMPTS: u32 = 5;
const MAX_LOGIN_ATTEMPTS_PER_IP: u32 = 30;
const MAX_REGISTRATIONS_PER_IP: u32 = 10;
const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_LIMITER_CAP: usize = 10_000;

/// Returns true if the attempt keyed by `key` should be blocked. Resets the
/// window if it has elapsed. Before reaching capacity, expired entries are
/// pruned; if the map is still full, new keys are rejected.
fn check_keyed_rate_limit(map: &LimiterMap, key: &str, max: u32) -> bool {
    let now = Instant::now();
    let mut map = map.lock().unwrap();
    match map.get_mut(key) {
        Some(entry) if now.duration_since(entry.window_start) < LOGIN_WINDOW => {
            entry.count += 1;
            entry.count > max
        }
        _ => {
            // Prune before inserting and enforce a real hard cap. Merely
            // retaining unexpired entries after insertion does not cap a burst
            // of distinct keys inside the active window.
            if map.len() >= LOGIN_LIMITER_CAP {
                map.retain(|_, v| now.duration_since(v.window_start) < LOGIN_WINDOW);
                if map.len() >= LOGIN_LIMITER_CAP {
                    return true;
                }
            }
            map.insert(
                key.to_string(),
                LoginAttempt {
                    count: 1,
                    window_start: now,
                },
            );
            false
        }
    }
}

fn account_key(client_ip: IpAddr, username: &str) -> String {
    format!("{client_ip}|{username}")
}

fn check_login_rate_limit(client_ip: IpAddr, username: &str) -> bool {
    // Evaluate the per-source budget first so a blocked source does not keep
    // creating per-account entries.
    check_keyed_rate_limit(
        &LOGIN_IP_LIMITER,
        &client_ip.to_string(),
        MAX_LOGIN_ATTEMPTS_PER_IP,
    ) || check_keyed_rate_limit(
        &LOGIN_LIMITER,
        &account_key(client_ip, username),
        MAX_LOGIN_ATTEMPTS,
    )
}

fn check_registration_rate_limit(client_ip: IpAddr) -> bool {
    check_keyed_rate_limit(
        &REGISTRATION_IP_LIMITER,
        &client_ip.to_string(),
        MAX_REGISTRATIONS_PER_IP,
    )
}

/// Clear the per-account counter for this source on successful login.
fn clear_rate_limit(client_ip: IpAddr, username: &str) {
    LOGIN_LIMITER
        .lock()
        .unwrap()
        .remove(&account_key(client_ip, username));
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: i64, // user id
    admin: bool,
    // v0.4.10 PR4: session-version counter copied from users.token_version at
    // sign time. The auth middleware rejects a token whose token_version != the
    // current DB value, so bumping the DB column instantly revokes this token.
    token_version: i64,
    exp: usize,
}

/// Pre-computed dummy bcrypt hash used when the username does not exist.
/// Verifying against this eliminates the timing side-channel that would
/// otherwise reveal whether a username is registered (~300 ms bcrypt vs ~1 ms
/// early return).
static DUMMY_HASH: &str = "$2b$12$b2yij0LEgBIlrZgHD6kPMuL3Z.r79R/ESlIjVwRaHayc3zPzo1uzi";

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Json<ApiResponse<LoginResponse>> {
    // Reject malformed/unbounded identifiers before they can become limiter
    // keys or reach the database.
    if !validate_username(&req.username) {
        return Json(ApiResponse {
            code: 400,
            message: "Username must be 1-64 chars, ASCII letters/digits/underscore only".into(),
            data: None,
        });
    }

    // Per-(source, account) and per-source budgets. Neither is shared across
    // sources, so one client cannot lock other users (or the whole panel) out.
    let client_ip = crate::api::client_ip::resolve_client_ip(&headers, peer);
    if check_login_rate_limit(client_ip, &req.username) {
        return Json(ApiResponse {
            code: 429,
            message: "Too many login attempts. Please wait a minute and try again.".into(),
            data: None,
        });
    }

    let (user, lookup_failed): (Option<User>, bool) =
        match state.db.find_by_username_not_banned(&req.username).await {
            Ok(u) => (u, false),
            Err(e) => {
                tracing::error!("login: db lookup failed for {:?}: {}", req.username, e);
                // Still run the dummy bcrypt check below so a transient database
                // failure does not create a cheap username-enumeration oracle.
                (None, true)
            }
        };

    // Always perform a bcrypt verification to prevent timing attacks that
    // reveal whether a username exists. Run it on the blocking pool and cap
    // concurrency so public requests cannot occupy every async runtime worker
    // or enqueue an unbounded number of expensive jobs.
    let verified = match verify_password_async(
        &req.password,
        user.as_ref()
            .map(|u| u.password.as_str())
            .unwrap_or(DUMMY_HASH),
    )
    .await
    {
        Ok(value) => value && user.is_some(),
        Err(PasswordWorkError::Busy) => {
            return Json(ApiResponse {
                code: 429,
                message: "Too many login attempts. Please try again shortly.".into(),
                data: None,
            });
        }
        Err(e) => {
            tracing::error!("login: bcrypt worker failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "Password service failed. Please try again later.".into(),
                data: None,
            });
        }
    };

    if lookup_failed {
        return Json(ApiResponse {
            code: 500,
            message: "database error".into(),
            data: None,
        });
    }

    if verified {
        if let Some(user) = user {
            clear_rate_limit(client_ip, &req.username);
            let claims = Claims {
                sub: user.id,
                admin: user.admin,
                token_version: user.token_version,
                exp: chrono::Utc::now().timestamp_millis() as usize / 1000 + 86400,
            };
            let token = match encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret(state.config.jwt_secret.as_bytes()),
            ) {
                Ok(token) => token,
                Err(e) => {
                    tracing::error!("login: JWT encoding failed: {}", e);
                    return Json(ApiResponse {
                        code: 500,
                        message: "token service failed".into(),
                        data: None,
                    });
                }
            };

            return Json(ApiResponse::success(LoginResponse {
                token,
                admin: user.admin,
            }));
        }
    }

    Json(ApiResponse {
        code: 401,
        message: "Invalid credentials".into(),
        data: None,
    })
}

pub async fn register(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Json<ApiResponse<()>> {
    // v0.4.10 PR3: registration toggle now lives in app_settings (admin-managed),
    // NOT the REGISTRATION_ENABLED env var. The env var only seeds the row on
    // first boot; afterwards only the admin PUT can change it. A missing row
    // (unseeded) is treated as "disabled" (safe default).
    let settings =
        match crate::service::settings::get_registration_settings(state.db.as_ref()).await {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("register: registration settings lookup failed: {}", e);
                return Json(ApiResponse {
                    code: 500,
                    message: "database error".into(),
                    data: None,
                });
            }
        };
    let enabled = settings.registration_enabled;
    if !enabled {
        return Json(ApiResponse {
            code: 403,
            message: "Registration is disabled. Ask an admin to create your account.".into(),
            data: None,
        });
    }

    // v0.4.21 PR2: resolve plan_id from request, falling back to the default.
    // Validate it is in the allowed list.
    let selected_plan_id = req.plan_id.unwrap_or(settings.default_registration_plan_id);
    if !settings.allowed_plan_ids.contains(&selected_plan_id) {
        return Json(ApiResponse {
            code: 400,
            message: "Selected plan is not available for registration.".into(),
            data: None,
        });
    }

    // Validate username: non-empty, ≤64 chars, ASCII alphanumeric + underscore.
    // Prevents table rendering breakage and DB bloat from absurd inputs.
    if !validate_username(&req.username) {
        return Json(ApiResponse {
            code: 400,
            message: "Username must be 1-64 chars, ASCII letters/digits/underscore only".into(),
            data: None,
        });
    }

    // v0.4.10 PR3: password length validation. bcrypt truncates at 72 bytes,
    // so anything longer is silently weakened; anything shorter than 8 is
    // trivially brute-forced. len() is UTF-8 bytes (matches bcrypt's boundary).
    if let Err(e) = validate_password(&req.password) {
        return Json(ApiResponse {
            code: 400,
            message: match e {
                PasswordValidationError::TooShort => "Password must be at least 8 characters",
                PasswordValidationError::TooLong => {
                    "Password must be at most 72 bytes (bcrypt limit)"
                }
            }
            .into(),
            data: None,
        });
    }

    // Count only requests that passed all cheap validation.  Invalid input must
    // not be able to consume the legitimate registration budget, while every
    // request that is about to schedule bcrypt is globally bounded.
    if check_registration_rate_limit(crate::api::client_ip::resolve_client_ip(&headers, peer)) {
        return Json(ApiResponse {
            code: 429,
            message: "Too many registration attempts. Please wait a minute and try again.".into(),
            data: None,
        });
    }

    let hashed = match hash_password_async(&req.password).await {
        Ok(h) => h,
        Err(PasswordWorkError::Busy) => {
            return Json(ApiResponse {
                code: 429,
                message: "Password service is busy. Please try again shortly.".into(),
                data: None,
            });
        }
        Err(e) => {
            tracing::error!("register: password hashing failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "Password service failed. Please try again later.".into(),
                data: None,
            });
        }
    };

    // Re-check the registration switch, current default/allowed list and plan
    // existence in the same transaction that copies quotas and inserts the
    // user. `req.plan_id=None` intentionally resolves the default again here,
    // so a default changed during bcrypt cannot provision the stale plan.
    match state
        .db
        .insert_public_registered_user(&req.username, &hashed, req.plan_id)
        .await
    {
        Ok(crate::db::repo::UserProvisionOutcome::Created) => Json(ApiResponse::success(())),
        Ok(crate::db::repo::UserProvisionOutcome::RegistrationDisabled) => Json(ApiResponse {
            code: 403,
            message: "Registration is disabled. Ask an admin to create your account.".into(),
            data: None,
        }),
        Ok(crate::db::repo::UserProvisionOutcome::PlanNotAllowed) => Json(ApiResponse {
            code: 400,
            message: "Selected plan is not available for registration.".into(),
            data: None,
        }),
        Ok(crate::db::repo::UserProvisionOutcome::PlanMissing(plan_id)) => {
            tracing::error!(
                "register: selected/default plan {} is missing; no user created",
                plan_id
            );
            Json(ApiResponse {
                code: 500,
                message: "Registration is misconfigured (default plan missing). \
                          Contact an administrator."
                    .into(),
                data: None,
            })
        }
        Err(crate::db::error::DbError::UniqueViolation) => Json(ApiResponse {
            code: 409,
            message: "Username already exists".into(),
            data: None,
        }),
        Err(e) => {
            tracing::error!("register: insert failed for {:?}: {}", req.username, e);
            Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            })
        }
    }
}

/// v0.4.10 PR3 / v0.4.21 PR2: public registration-status probe.
/// Unauthenticated (used by the login page to decide whether to show
/// the "create account" link and the registration page to render a plan
/// selector). Returns enabled flag, default_plan_id, and the list of
/// allowed plans (filtered from the full plans table).
///
/// A DB error is surfaced as 500 (NOT masqueraded as "disabled"), so a panel
/// outage doesn't make users think registration is closed.
/// Server-side logout. Revokes every session of the caller (token_version
/// bump), so a captured bearer token stops working as soon as the user logs
/// out instead of staying valid until its 24-hour expiry.
pub async fn logout(
    user: crate::api::middleware::AuthUser,
    State(state): State<AppState>,
) -> Json<ApiResponse<()>> {
    match state.db.revoke_sessions(user.user_id).await {
        Ok(_) => Json(ApiResponse {
            code: 0,
            message: "ok".into(),
            data: None,
        }),
        Err(e) => {
            tracing::error!("logout {}: revoke_sessions failed: {}", user.user_id, e);
            Json(ApiResponse {
                code: 500,
                message: "数据库错误".into(),
                data: None,
            })
        }
    }
}

pub async fn registration_status(
    State(state): State<AppState>,
) -> Json<ApiResponse<RegistrationStatus>> {
    let settings =
        match crate::service::settings::get_registration_settings(state.db.as_ref()).await {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("registration_status: settings lookup failed: {}", e);
                return Json(ApiResponse {
                    code: 500,
                    message: "database error".into(),
                    data: None,
                });
            }
        };

    let allowed_set: std::collections::HashSet<i64> =
        settings.allowed_plan_ids.iter().copied().collect();

    let all_plans: Vec<relay_shared::models::Plan> = match state.db.list_plans().await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("registration_status: list_plans failed: {}", e);
            return Json(ApiResponse {
                code: 500,
                message: "database error".into(),
                data: None,
            });
        }
    };

    let plans: Vec<relay_shared::models::Plan> = all_plans
        .into_iter()
        .filter(|p| allowed_set.contains(&p.id))
        .collect();

    Json(ApiResponse::success(RegistrationStatus {
        enabled: settings.registration_enabled,
        default_plan_id: settings.default_registration_plan_id,
        plans,
        site_name: settings.site_name,
        default_password_change_required: default_password_change_required(state.db.as_ref()).await,
    }))
}

/// v0.4.22: check whether the default admin (id=1) still has
/// must_change_password set. Used by the login page to decide whether
/// to show the security reminder banner.
async fn default_password_change_required(db: &dyn crate::db::repo::Repository) -> bool {
    match db.find_auth_state_by_id(1).await {
        Ok(Some((_banned, _version, must_change))) => must_change,
        // User doesn't exist (fresh DB before seed) or DB error → no banner.
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dummy_hash_is_a_valid_bcrypt_hash() {
        // A malformed dummy hash makes unknown/banned usernames fail fast
        // with a 500, which is both a timing and a status-code oracle.
        assert_eq!(DUMMY_HASH.len(), 60);
        assert!(matches!(bcrypt::verify("probe", DUMMY_HASH), Ok(false)));
    }

    #[test]
    fn limiter_has_a_real_hard_capacity() {
        static MAP: LimiterMap = Lazy::new(|| Mutex::new(HashMap::new()));
        for index in 0..LOGIN_LIMITER_CAP {
            assert!(!check_keyed_rate_limit(&MAP, &format!("k_{index}"), 5));
        }
        assert!(check_keyed_rate_limit(&MAP, "one_key_too_many", 5));
        assert_eq!(MAP.lock().unwrap().len(), LOGIN_LIMITER_CAP);
    }

    #[test]
    fn one_source_cannot_lock_an_account_for_other_sources() {
        let attacker: IpAddr = "198.51.100.66".parse().unwrap();
        let victim: IpAddr = "203.0.113.10".parse().unwrap();
        for _ in 0..MAX_LOGIN_ATTEMPTS {
            assert!(!check_login_rate_limit(attacker, "lockout_target"));
        }
        assert!(check_login_rate_limit(attacker, "lockout_target"));
        // The legitimate user from another source is unaffected.
        assert!(!check_login_rate_limit(victim, "lockout_target"));
    }

    #[test]
    fn per_source_budget_stops_username_spray() {
        let sprayer: IpAddr = "198.51.100.77".parse().unwrap();
        for index in 0..MAX_LOGIN_ATTEMPTS_PER_IP {
            assert!(!check_login_rate_limit(sprayer, &format!("spray_{index}")));
        }
        assert!(check_login_rate_limit(sprayer, "spray_next"));
        assert!(!check_login_rate_limit(
            "198.51.100.78".parse().unwrap(),
            "spray_next"
        ));
    }
}
