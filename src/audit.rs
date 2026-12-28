//! Append-only audit trail for the control-plane API.
//!
//! Every API request (mutating or not) is recorded as one JSON line in a daily
//! file under the configured audit directory. This is a generic enterprise
//! requirement — "who did what, against whom, when, and was it allowed" — and
//! contains no target-specific logic.
//!
//! Format (JSONL, one object per line):
//!   {"ts":"2026-12-25T11:13:02Z","remote":"10.0.0.5","principal":"authed|anon|denied",
//!    "method":"POST","path":"/api/exec","status":200,"latency_ms":1234}
//!
//! The log is intentionally never rotated/deleted by the process; operators ship
//! it to their SIEM. It records the PRESENCE of a credential, never its value.

use std::io::Write;
use std::sync::Mutex;

pub struct Audit {
    dir: String,
    lock: Mutex<()>,
}

impl Audit {
    pub fn new(dir: &str) -> Self {
        let _ = std::fs::create_dir_all(dir);
        Audit {
            dir: dir.to_string(),
            lock: Mutex::new(()),
        }
    }

    pub fn record(&self, entry: Entry) {
        let line = entry.to_json_line();
        let path = format!("{}/audit-{}.log", self.dir, entry.date_utc());
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{}", line);
        }
    }
}

pub struct Entry {
    pub epoch_secs: u64,
    pub remote: String,
    pub principal: &'static str,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: u128,
}

impl Entry {
    fn date_utc(&self) -> String {
        let days = self.epoch_secs / 86_400;
        let (y, m, d) = civil_from_days(days as i64);
        format!("{:04}{:02}{:02}", y, m, d)
    }

    fn iso(&self) -> String {
        let secs = self.epoch_secs;
        let days = secs / 86_400;
        let rem = secs % 86_400;
        let (y, m, d) = civil_from_days(days as i64);
        let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
        format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, hh, mm, ss)
    }

    fn to_json_line(&self) -> String {
        // Hand-built to avoid pulling serde into the hot path; all fields are
        // numeric or path/host strings we escape defensively.
        format!(
            "{{\"ts\":\"{}\",\"remote\":\"{}\",\"principal\":\"{}\",\"method\":\"{}\",\"path\":\"{}\",\"status\":{},\"latency_ms\":{}}}",
            self.iso(),
            esc(&self.remote),
            self.principal,
            esc(&self.method),
            esc(&self.path),
            self.status,
            self.latency_ms,
        )
    }
}

fn esc(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            '\n' | '\r' | '\t' => vec![' '],
            c => vec![c],
        })
        .collect()
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format an epoch-seconds instant as an ISO-8601 UTC string (shared with the
/// LLM ledger so timestamps are consistent across logs).
pub fn iso_utc(epoch_secs: u64) -> String {
    let days = epoch_secs / 86_400;
    let rem = epoch_secs % 86_400;
    let (y, m, d) = civil_from_days(days as i64);
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, hh, mm, ss)
}

/// Days-since-epoch -> (year, month, day), proleptic Gregorian.
/// Howard Hinnant's algorithm. Avoids a chrono dependency.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
