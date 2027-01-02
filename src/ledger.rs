//! Append-only, hash-chained ledger of RAW LLM traffic — one file per scan.
//!
//! One JSONL line per request→response round-trip, written at the single HTTP
//! chokepoint in `llm.rs`, so EVERY model call — the plain `complete()` and the
//! tool-calling `chat_with_tools()` — lands here in order.
//!
//! **One ledger file per scan.** Each `POST /api/launch` rolls the ledger over
//! to a fresh file `history/scan-<UTC>-<n>.jsonl` and resets the hash chain to
//! genesis, so every scan's RAW traffic is isolated and self-verifying. Calls
//! made before the first launch (e.g. the `/api/llm` probe) land in a boot file
//! opened on first write. All scan files stay on disk for later review.
//!
//! What is stored is deliberately RAW and un-interpreted:
//!   - `raw_request`  : the exact JSON body we POST to the provider.
//!   - `raw_response` : the exact response body we got back (success body, or
//!                      the provider's error body, or the transport error text).
//! Nothing is parsed, extracted or summarised here. The engine's interpretation
//! (plan, suggestion, tool-call) is NOT in this file — that is the whole point:
//! when a run misbehaves you read the bytes that actually crossed the wire.
//!
//! The `Authorization` header (the API key) is NEVER recorded — only the body.
//!
//! Sequence integrity: within a scan file each entry has a monotonic `seq` and a
//! `prev_hash` that links it to the entry before it; `hash` = SHA-256 over the
//! ordered, length-delimited fields including `prev_hash`. Any reorder, gap,
//! edit or deletion breaks the chain and is reported by `verify()`. The current
//! scan's chain is recovered from disk on startup so it continues unbroken
//! across restarts that happen mid-scan.

use crate::{audit, sha256};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

const LEDGER_DIR: &str = "history";
pub const GENESIS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Process-lifetime counter that disambiguates scan files started in the same
/// second (the UTC stamp alone is not unique enough under rapid relaunches).
static SCAN_SEQ: AtomicU64 = AtomicU64::new(1);

struct State {
    seq: u64,
    prev: String,
    /// Relative path of the ledger file the CURRENT scan is writing to.
    path: String,
}

fn cell() -> &'static Mutex<State> {
    static C: OnceLock<Mutex<State>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(recover()))
}

/// Build a scan-file name from a UTC instant and a disambiguating counter.
/// e.g. `scan-20261228T123456Z-4321-3.jsonl`. Only [A-Za-z0-9-] so it is a safe
/// basename (no path separators, no traversal).
///
/// The counter `n` is process-local, which disambiguates same-second launches
/// within ONE engine, but NOT across concurrent engines that share `history/`
/// (a multi-instance deployment): two processes at the same UTC second whose
/// local counters happen to coincide would otherwise pick the identical name and
/// fork a single hash-chained ledger file. The process id makes the basename
/// globally unique, so one scan is always exactly one file regardless of how
/// many engines write to the same directory. Generic robustness: no target data,
/// justified for any deployment.
fn scan_filename(epoch: u64, n: u64) -> String {
    let compact: String = audit::iso_utc(epoch)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let pid = std::process::id();
    format!("scan-{compact}-{pid}-{n}.jsonl")
}

fn path_for(name: &str) -> String {
    format!("{LEDGER_DIR}/{name}")
}

/// On startup, continue the most-recently-written scan file (so a restart that
/// happens mid-scan does not fork the chain). If none exists yet, pick a fresh
/// boot-file name; the file itself is created lazily on the first record.
fn recover() -> State {
    match latest_scan_file() {
        Some(name) => {
            let (seq, prev) = tail_of(&path_for(&name));
            State { seq, prev, path: path_for(&name) }
        }
        None => {
            let name = scan_filename(audit::now_secs(), SCAN_SEQ.fetch_add(1, Ordering::SeqCst));
            State { seq: 0, prev: GENESIS.to_string(), path: path_for(&name) }
        }
    }
}

/// (seq, hash) of the last entry in a ledger file, or (0, GENESIS) if empty.
fn tail_of(path: &str) -> (u64, String) {
    if let Ok(txt) = std::fs::read_to_string(path) {
        for line in txt.lines().rev() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                let seq = v["seq"].as_u64().unwrap_or(0);
                let hash = v["hash"].as_str().unwrap_or("").to_string();
                if seq > 0 && hash.len() == 64 {
                    return (seq, hash);
                }
            }
            break;
        }
    }
    (0, GENESIS.to_string())
}

/// All scan files present, sorted oldest-first by modified time.
fn scan_files_sorted() -> Vec<String> {
    let mut v: Vec<(std::time::SystemTime, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(LEDGER_DIR) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with("scan-") && name.ends_with(".jsonl") {
                let mt = ent
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                v.push((mt, name));
            }
        }
    }
    v.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    v.into_iter().map(|(_, n)| n).collect()
}

fn latest_scan_file() -> Option<String> {
    scan_files_sorted().into_iter().last()
}

/// Begin a NEW scan: roll the ledger to a fresh file and reset the hash chain to
/// genesis. Called at launch. Returns the new scan file's basename.
pub fn start_scan() -> String {
    let name = scan_filename(audit::now_secs(), SCAN_SEQ.fetch_add(1, Ordering::SeqCst));
    let mut st = cell().lock().unwrap_or_else(|e| e.into_inner());
    st.seq = 0;
    st.prev = GENESIS.to_string();
    st.path = path_for(&name);
    name
}

/// Basename of the scan file currently being written.
pub fn current_scan() -> String {
    let st = cell().lock().unwrap_or_else(|e| e.into_inner());
    st.path
        .rsplit('/')
        .next()
        .unwrap_or(&st.path)
        .to_string()
}

/// The exact preimage hashed for an entry. Shared by `record` and `verify` so
/// verification is byte-for-byte identical to what was written.
fn preimage(
    seq: u64,
    ts_epoch: u64,
    prev: &str,
    site: &str,
    endpoint: &str,
    status: Option<u16>,
    ok: bool,
    req: &str,
    resp: &str,
) -> String {
    let status_s = status.map(|c| c.to_string()).unwrap_or_else(|| "none".into());
    format!(
        "{seq}\n{ts_epoch}\n{prev}\n{site}\n{endpoint}\n{status_s}\n{ok}\n{}:{req}\n{}:{resp}",
        req.len(),
        resp.len(),
    )
}

/// Append one RAW request/response round-trip to the current scan's ledger.
/// Best-effort and infallible from the caller's view: a storage failure is
/// swallowed (it must never break a live run), but in that case the in-memory
/// chain is NOT advanced so the next entry re-uses the same slot without a gap.
pub fn record(
    site: &str,
    endpoint: &str,
    raw_request: &str,
    raw_response: &str,
    http_status: Option<u16>,
    ok: bool,
) {
    let mut st = cell().lock().unwrap_or_else(|e| e.into_inner());
    let seq = st.seq + 1;
    let ts_epoch = audit::now_secs();
    let hash = sha256::hex(
        preimage(seq, ts_epoch, &st.prev, site, endpoint, http_status, ok, raw_request, raw_response)
            .as_bytes(),
    );
    let entry = json!({
        "seq": seq,
        "ts": audit::iso_utc(ts_epoch),
        "ts_epoch": ts_epoch,
        "site": site,
        "endpoint": endpoint,
        "http_status": http_status,
        "ok": ok,
        "raw_request": raw_request,
        "raw_response": raw_response,
        "prev_hash": st.prev,
        "hash": hash,
    });
    let line = match serde_json::to_string(&entry) {
        Ok(l) => l,
        Err(_) => return, // cannot serialise → do not advance the chain
    };
    if std::fs::create_dir_all(LEDGER_DIR).is_err() {
        return;
    }
    let written = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&st.path)
        .and_then(|mut f| writeln!(f, "{line}"))
        .is_ok();
    if written {
        st.seq = seq;
        st.prev = hash;
    }
}

/// Validate a caller-supplied scan name to an existing basename, or fall back to
/// the current scan's basename. Only an exact match of an existing `scan-*.jsonl`
/// file is accepted — this rejects path traversal and any unknown name.
pub fn resolve_name(name: Option<&str>) -> String {
    match name {
        Some(n) if scan_files_sorted().iter().any(|f| f == n) => n.to_string(),
        _ => current_scan(),
    }
}

/// Resolve a caller-supplied scan name to a safe on-disk path (see `resolve_name`).
fn resolve_scan(name: Option<&str>) -> String {
    path_for(&resolve_name(name))
}

/// Return the most recent `limit` entries (0 = all) of a scan (current if None),
/// oldest-first.
pub fn entries(scan: Option<&str>, limit: usize) -> Vec<Value> {
    let path = resolve_scan(scan);
    let txt = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut all: Vec<Value> = txt
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    if limit > 0 && all.len() > limit {
        all = all.split_off(all.len() - limit);
    }
    all
}

/// Re-walk a scan's chain from genesis and report integrity. `broken_at` is the
/// `seq` of the first entry whose sequence, prev-link or recomputed hash does not
/// match — `None` means the chain is intact.
pub fn verify(scan: Option<&str>) -> Value {
    let path = resolve_scan(scan);
    let txt = std::fs::read_to_string(&path).unwrap_or_default();
    verify_text(&txt)
}

fn verify_text(txt: &str) -> Value {
    let mut prev = GENESIS.to_string();
    let mut expect_seq: u64 = 1;
    let mut count: u64 = 0;
    let mut broken_at: Option<u64> = None;
    let mut reason = String::new();

    for line in txt.lines().filter(|l| !l.trim().is_empty()) {
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                broken_at = Some(expect_seq);
                reason = "unparseable line".into();
                break;
            }
        };
        let seq = v["seq"].as_u64().unwrap_or(0);
        let ts_epoch = v["ts_epoch"].as_u64().unwrap_or(0);
        let site = v["site"].as_str().unwrap_or("");
        let endpoint = v["endpoint"].as_str().unwrap_or("");
        let status = v["http_status"].as_u64().map(|c| c as u16);
        let ok = v["ok"].as_bool().unwrap_or(false);
        let req = v["raw_request"].as_str().unwrap_or("");
        let resp = v["raw_response"].as_str().unwrap_or("");
        let stored_prev = v["prev_hash"].as_str().unwrap_or("");
        let stored_hash = v["hash"].as_str().unwrap_or("");

        if seq != expect_seq {
            broken_at = Some(seq.max(expect_seq));
            reason = format!("sequence gap: expected {expect_seq}, found {seq}");
            break;
        }
        if stored_prev != prev {
            broken_at = Some(seq);
            reason = "prev_hash does not link to the previous entry".into();
            break;
        }
        let recomputed = sha256::hex(
            preimage(seq, ts_epoch, stored_prev, site, endpoint, status, ok, req, resp).as_bytes(),
        );
        if recomputed != stored_hash {
            broken_at = Some(seq);
            reason = "hash mismatch (entry was edited)".into();
            break;
        }
        prev = stored_hash.to_string();
        expect_seq += 1;
        count += 1;
    }

    json!({
        "ok": broken_at.is_none(),
        "entries": count,
        "broken_at": broken_at,
        "reason": if broken_at.is_some() { reason } else { String::new() },
        "head_hash": prev,
    })
}

/// List every scan file with a one-line summary, oldest-first. `current` marks
/// the file the next LLM call will be written to.
pub fn scans() -> Vec<Value> {
    let cur = current_scan();
    scan_files_sorted()
        .into_iter()
        .map(|name| {
            // Cheap catalog: filesystem metadata only — NO content read, NO
            // per-file verify. Reading and re-SHA-verifying every historical file
            // here (as this once did) makes every /api/ledger request
            // O(total bytes of all history): pathological once a long engagement,
            // or a multi-instance fan-out, accumulates hundreds of scan files
            // (observed: 959 files / 137 MB -> 12-25 s per request, timeouts).
            // The entry count and chain verification for the single scan the
            // caller is actually viewing are computed on demand in the handler
            // (entries()/verify() over one file), which is what the UI shows.
            let bytes = std::fs::metadata(path_for(&name)).map(|m| m.len()).unwrap_or(0);
            json!({
                "scan": name,
                "current": name == cur,
                "bytes": bytes,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Build an entry object exactly as `record` would, for a synthetic file.
    fn mk(seq: u64, prev: &str, req: &str, resp: &str) -> (Value, String) {
        let ts_epoch = 1_700_000_000 + seq;
        let hash = sha256::hex(
            preimage(seq, ts_epoch, prev, "test", "http://x", Some(200), true, req, resp).as_bytes(),
        );
        let v = json!({
            "seq": seq, "ts": audit::iso_utc(ts_epoch), "ts_epoch": ts_epoch,
            "site": "test", "endpoint": "http://x", "http_status": 200, "ok": true,
            "raw_request": req, "raw_response": resp, "prev_hash": prev, "hash": hash,
        });
        (v, hash)
    }

    fn as_jsonl(lines: &[Value]) -> String {
        lines.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn intact_chain_verifies() {
        let (e1, h1) = mk(1, GENESIS, "{\"m\":\"a\"}", "resp-1");
        let (e2, h2) = mk(2, &h1, "{\"m\":\"b\"}", "resp-2");
        let (e3, _) = mk(3, &h2, "{\"m\":\"c\"}", "resp-3");
        let r = verify_text(&as_jsonl(&[e1, e2, e3]));
        assert_eq!(r["ok"], json!(true));
        assert_eq!(r["entries"], json!(3));
    }

    #[test]
    fn edited_raw_body_breaks_the_hash() {
        let (e1, h1) = mk(1, GENESIS, "{\"m\":\"a\"}", "resp-1");
        let (mut e2, _) = mk(2, &h1, "{\"m\":\"b\"}", "resp-2");
        e2["raw_response"] = json!("resp-2-TAMPERED");
        let r = verify_text(&as_jsonl(&[e1, e2]));
        assert_eq!(r["ok"], json!(false));
        assert_eq!(r["broken_at"], json!(2));
    }

    #[test]
    fn reordered_or_dropped_entry_breaks_sequence() {
        let (e1, h1) = mk(1, GENESIS, "a", "1");
        let (_e2, h2) = mk(2, &h1, "b", "2");
        let (e3, _) = mk(3, &h2, "c", "3");
        let r = verify_text(&as_jsonl(&[e1, e3]));
        assert_eq!(r["ok"], json!(false));
        assert_eq!(r["broken_at"], json!(3));
    }

    #[test]
    fn each_scan_file_is_an_independent_chain_from_genesis() {
        // A second scan starts its own chain at seq 1 / prev = GENESIS, so the
        // two files verify independently and neither links to the other.
        let (a1, ah1) = mk(1, GENESIS, "scanA-1", "ra1");
        let (a2, _) = mk(2, &ah1, "scanA-2", "ra2");
        let (b1, bh1) = mk(1, GENESIS, "scanB-1", "rb1");
        let (b2, _) = mk(2, &bh1, "scanB-2", "rb2");
        assert_eq!(verify_text(&as_jsonl(&[a1, a2]))["ok"], json!(true));
        assert_eq!(verify_text(&as_jsonl(&[b1, b2]))["ok"], json!(true));
    }

    #[test]
    fn scan_filename_is_a_safe_basename() {
        let n = scan_filename(1_700_000_000, 7);
        assert!(n.starts_with("scan-") && n.ends_with(".jsonl"));
        assert!(!n.contains('/') && !n.contains("..") && !n.contains(':'));
    }
}
