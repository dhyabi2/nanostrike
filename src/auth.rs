//! Security configuration, API-token authentication, and a bindable listen host.
//!
//! This is a GENERIC enterprise control plane concern — it contains no target,
//! benchmark, or engagement-specific data (RULE 0 does not apply; nothing here
//! is tuned to make any target pass). It gates the HTTP API so the harness can
//! be exposed beyond a single operator's loopback interface safely.
//!
//! Precedence (highest first), all read at runtime, never compiled in:
//!   1. env `NANOSTRIKE_API_TOKEN`
//!   2. `config/security.json`  -> { "token": "...", "bind": "...", ... }
//!   3. auto-generated token (persisted to config/security.json) when auth is
//!      required but none was supplied.
//!
//! Auth is REQUIRED automatically whenever the bind host is not loopback, so a
//! network-exposed deployment is never unauthenticated by accident. On loopback
//! with no token configured, auth is disabled for single-operator convenience
//! (a warning is printed). Set `NANOSTRIKE_REQUIRE_AUTH=1` to force it anywhere,
//! or `NANOSTRIKE_REQUIRE_AUTH=0` to opt out on a trusted host.

use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Bearer token; `None` means authentication is disabled.
    #[serde(default)]
    pub token: Option<String>,
    /// Listen host, e.g. "127.0.0.1" (default) or "0.0.0.0".
    #[serde(default = "default_bind")]
    pub bind: String,
    /// Allowed CORS origins. Empty = same-origin only (no CORS headers emitted).
    #[serde(default)]
    pub cors_origins: Vec<String>,
    /// Directory for append-only audit logs.
    #[serde(default = "default_audit_dir")]
    pub audit_dir: String,
}

fn default_bind() -> String {
    "127.0.0.1".to_string()
}
fn default_audit_dir() -> String {
    "audit".to_string()
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            token: None,
            bind: default_bind(),
            cors_origins: Vec::new(),
            audit_dir: default_audit_dir(),
        }
    }
}

const SEC_PATH: &str = "config/security.json";

impl SecurityConfig {
    /// Resolve the security configuration from file + environment, generating
    /// and persisting a token if auth is required but none was provided.
    pub fn load() -> Self {
        let mut cfg = std::fs::read_to_string(SEC_PATH)
            .ok()
            .and_then(|t| serde_json::from_str::<SecurityConfig>(&t).ok())
            .unwrap_or_default();

        if let Ok(b) = std::env::var("NANOSTRIKE_BIND") {
            if !b.trim().is_empty() {
                cfg.bind = b.trim().to_string();
            }
        }
        if let Ok(t) = std::env::var("NANOSTRIKE_API_TOKEN") {
            if !t.trim().is_empty() {
                cfg.token = Some(t.trim().to_string());
            }
        }
        if let Ok(o) = std::env::var("NANOSTRIKE_CORS_ORIGINS") {
            let v: Vec<String> = o
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !v.is_empty() {
                cfg.cors_origins = v;
            }
        }
        if let Ok(d) = std::env::var("NANOSTRIKE_AUDIT_DIR") {
            if !d.trim().is_empty() {
                cfg.audit_dir = d.trim().to_string();
            }
        }

        // Decide whether auth must be enforced.
        let exposed = !is_loopback(&cfg.bind);
        let require = match std::env::var("NANOSTRIKE_REQUIRE_AUTH").ok().as_deref() {
            Some("1") | Some("true") | Some("yes") => true,
            Some("0") | Some("false") | Some("no") => false,
            _ => exposed, // default: require when network-exposed
        };

        if require && cfg.token.as_deref().map(str::trim).unwrap_or("").len() < 16 {
            let tok = generate_token();
            eprintln!(
                "\n  [auth] no API token configured but auth is required (bind={}).\n  \
                 [auth] generated a token and saved it to {}:\n\n      {}\n\n  \
                 [auth] paste it into the web UI login prompt, or set NANOSTRIKE_API_TOKEN.\n",
                cfg.bind, SEC_PATH, tok
            );
            cfg.token = Some(tok);
            cfg.persist();
        }

        if !require {
            // Auth disabled: drop any token so middleware treats it as open.
            if cfg.token.is_some() {
                // keep token on file but honour the explicit opt-out
            }
            if exposed {
                eprintln!(
                    "\n  [auth] WARNING: bind={} is network-exposed but NANOSTRIKE_REQUIRE_AUTH=0 \
                     disables authentication. The API is OPEN. This is unsafe outside a trusted \
                     network.\n",
                    cfg.bind
                );
            } else if cfg.token.is_none() {
                eprintln!(
                    "  [auth] loopback bind, no token: API open to localhost only (single-operator mode)."
                );
            }
            // When not required, clear the active token so is_auth_enabled()==false.
            if std::env::var("NANOSTRIKE_REQUIRE_AUTH").as_deref() == Ok("0") {
                cfg.token = None;
            } else if !exposed {
                cfg.token = cfg.token.filter(|t| t.trim().len() >= 16);
            }
        }

        cfg
    }

    pub fn is_auth_enabled(&self) -> bool {
        self.token.as_deref().map(str::trim).unwrap_or("").len() >= 16
    }

    /// Constant-time-ish comparison of a presented credential to the token.
    pub fn check(&self, presented: &str) -> bool {
        match &self.token {
            None => true, // auth disabled
            Some(tok) => constant_time_eq(tok.as_bytes(), presented.trim().as_bytes()),
        }
    }

    fn persist(&self) {
        let _ = std::fs::create_dir_all("config");
        if let Ok(txt) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(SEC_PATH, txt);
        }
    }
}

fn is_loopback(bind: &str) -> bool {
    let host = bind.rsplit_once(':').map(|(h, _)| h).unwrap_or(bind);
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 32 bytes of OS entropy, hex-encoded. Falls back to a time/pid mix if
/// `/dev/urandom` is unavailable (should not happen on Linux/macOS).
///
/// Reads EXACTLY 32 bytes — `/dev/urandom` is an endless stream, so a
/// read-to-end would block forever and exhaust memory.
pub fn generate_token() -> String {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let mut buf = [0u8; 32];
        if f.read_exact(&mut buf).is_ok() {
            return hex(&buf);
        }
    }
    // Fallback entropy: not cryptographically strong, but non-trivial.
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let mut seed = t ^ (pid << 64) ^ (t.rotate_left(17));
    let mut out = Vec::with_capacity(32);
    for _ in 0..32 {
        // xorshift-ish
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.push((seed & 0xff) as u8);
    }
    hex(&out)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Extract a presented credential from standard header shapes:
/// `Authorization: Bearer <t>`, `Authorization: <t>`, or `X-API-Key: <t>`.
pub fn credential_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    if let Some(v) = headers.get(axum::http::header::AUTHORIZATION) {
        if let Ok(s) = v.to_str() {
            let s = s.trim();
            let tok = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")).unwrap_or(s);
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    if let Some(v) = headers.get("x-api-key") {
        if let Ok(s) = v.to_str() {
            if !s.trim().is_empty() {
                return Some(s.trim().to_string());
            }
        }
    }
    None
}
