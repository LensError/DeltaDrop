use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use deltadrop_common::{decode_hex_32, derive_auth_and_vault_keys, encode_hex, UserRole};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};

use crate::storage::now_ms;
use crate::AppState;

const MAX_RATE_LIMIT_ENTRIES: usize = 10_000;

#[derive(Clone, Debug)]
pub struct AuthUser {
    pub user_id: String,
    #[allow(dead_code)]
    pub username: String,
    pub role: UserRole,
    pub device_id: String,
}

impl AuthUser {
    pub fn require_admin(&self) -> Result<(), StatusCode> {
        if self.role != UserRole::Admin {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct RateLimitEntry {
    pub failures: u32,
    pub blocked_until: Option<Instant>,
    pub window_start: Instant,
    pub requests_in_window: u32,
}

pub fn pinned_argon2() -> Argon2<'static> {
    // Pinned Argon2id v1.3 (19 MiB, 2 iterations, 1 lane, 32-byte output).
    let params = Params::new(19 * 1024, 2, 1, Some(32)).expect("valid Argon2id params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_session_token(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

pub fn hash_auth_key(auth_key_bytes: &[u8]) -> anyhow::Result<String> {
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| anyhow::anyhow!("Salt encode failed: {e}"))?;
    let hash = pinned_argon2()
        .hash_password(auth_key_bytes, &salt)
        .map_err(|e| anyhow::anyhow!("Argon2id hash failed: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_auth_key(auth_key_bytes: &[u8], phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    pinned_argon2()
        .verify_password(auth_key_bytes, &parsed)
        .is_ok()
}

pub fn derive_auth_key_for_cli(password: &str, salt_hex: &str) -> anyhow::Result<[u8; 32]> {
    let salt =
        decode_hex_32(salt_hex).ok_or_else(|| anyhow::anyhow!("Invalid 32-byte salt hex"))?;
    let mut master = [0u8; 32];
    pinned_argon2()
        .hash_password_into(password.as_bytes(), &salt[..16], &mut master)
        .map_err(|e| anyhow::anyhow!("Argon2id derivation failed: {e}"))?;
    let (auth_key, _) = derive_auth_and_vault_keys(&master);
    Ok(auth_key)
}

pub fn generate_random_hex_32() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    encode_hex(&bytes)
}

pub fn extract_client_ip(
    headers: &HeaderMap,
    req_ext: &axum::http::Extensions,
    trust_proxy: bool,
) -> IpAddr {
    if trust_proxy {
        if let Some(fwd) = headers
            .get("cf-connecting-ip")
            .or_else(|| headers.get("x-forwarded-for"))
            .and_then(|v| v.to_str().ok())
        {
            if let Some(first) = fwd.split(',').next() {
                if let Ok(ip) = first.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
    }
    req_ext
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(IpAddr::from([127, 0, 0, 1]))
}

pub async fn auth_rate_limit_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let ip = extract_client_ip(req.headers(), req.extensions(), state.trust_proxy);
    let is_login_post =
        req.method() == Method::POST && req.uri().path().ends_with("/auth/login");
    let now = Instant::now();
    {
        let mut map = state
            .auth_rate_limits
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_RATE_LIMIT_ENTRIES {
            map.retain(|_, e| {
                e.blocked_until.is_some_and(|u| u > now)
                    || now.duration_since(e.window_start) < Duration::from_secs(300)
            });
            if map.len() >= MAX_RATE_LIMIT_ENTRIES {
                map.clear();
            }
        }
        let entry = map.entry(ip).or_insert(RateLimitEntry {
            failures: 0,
            blocked_until: None,
            window_start: now,
            requests_in_window: 0,
        });
        if let Some(until) = entry.blocked_until {
            if now < until {
                let retry_secs = (until - now).as_secs().max(1);
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [("Retry-After", retry_secs.to_string())],
                    "Too many auth attempts",
                )
                    .into_response();
            }
        }
        if now.duration_since(entry.window_start) >= Duration::from_secs(60) {
            entry.window_start = now;
            entry.requests_in_window = 0;
        }
        entry.requests_in_window += 1;
        if entry.requests_in_window > 30 {
            entry.blocked_until = Some(now + Duration::from_secs(60));
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("Retry-After", "60".to_string())],
                "Rate limit exceeded",
            )
                .into_response();
        }
    }

    let resp = next.run(req).await;
    if resp.status() == StatusCode::UNAUTHORIZED || resp.status() == StatusCode::FORBIDDEN {
        let mut map = state
            .auth_rate_limits
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&ip) {
            entry.failures = entry.failures.saturating_add(1);
            if entry.failures >= 3 {
                let shift = (entry.failures - 3).min(8);
                let backoff_secs = (2u64 << shift).min(300);
                entry.blocked_until = Some(Instant::now() + Duration::from_secs(backoff_secs));
            }
        }
    } else if is_login_post && resp.status().is_success() {
        let mut map = state
            .auth_rate_limits
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&ip);
    }
    resp
}

pub fn lookup_session_user(state: &AppState, token: &str) -> Result<Option<AuthUser>, StatusCode> {
    let token_hash = hash_session_token(token);
    let now = now_ms();
    let db = state
        .db
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let row = db
        .query_row(
            "SELECT u.id, u.username, u.role, u.disabled, s.expires_at_ms, s.device_id
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ?1",
            params![token_hash],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let Some((user_id, username, role_str, disabled, expires_at_ms, device_id)) = row else {
        return Ok(None);
    };
    if disabled != 0 || expires_at_ms <= now {
        return Ok(None);
    }
    Ok(Some(AuthUser {
        user_id,
        username,
        role: UserRole::from_db(&role_str),
        device_id,
    }))
}

pub async fn session_auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let header = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let token = header
        .strip_prefix("Bearer ")
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let Some(auth_user) = lookup_session_user(&state, token)? else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    req.extensions_mut().insert(auth_user);
    Ok(next.run(req).await)
}
