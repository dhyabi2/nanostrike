//! Append-only, hash-chained ledger of RAW LLM traffic.
//!
//! One JSONL line per request→response round-trip, written at the single HTTP
//! chokepoint in `llm.rs`, so EVERY model call — the plain `complete()` and the
//! tool-calling `chat_with_tools()` — lands here in order.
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
//! Sequence integrity: each entry has a monotonic `seq` and a `prev_hash` that
//! links it to the entry before it; `hash` = SHA-256 over the ordered,
//! length-delimited fields including `prev_hash`. Any reorder, gap, edit or
//! deletion breaks the chain and is reported by `verify()`. The chain is
//! recovered from disk on startup so it continues unbroken across restarts.

use crate::{audit, sha256};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::{Mutex, OnceLock};

const LEDGER_PATH: &str = "ledger/llm-ledger.jsonl";
pub const GENESIS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

struct State {
    seq: u64,
    prev: String,
}

fn cell() -> &'static Mutex<State> {
    static C: OnceLock<Mutex<State>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(recover()))
}

/// Rebuild (seq, prev_hash) from the last line already on disk so a restart
/// continues the same chain instead of forking a new one.
fn recover() -> State {
    let mut st = State { seq: 0, prev: GENESIS.to_string() };
    if let Ok(txt) = std::fs::read_to_string(LEDGER_PATH) {
        for line in txt.lines().rev() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                let seq = v["seq"].as_u64().unwrap_or(0);
                let hash = v["hash"].as_str().unwrap_or("").to_string();
                if seq > 0 && hash.len() == 64 {
                    st = State { seq, prev: hash };
                }
            }
            break; // only the last non-empty line matters
        }
    }
    st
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

/// Append one RAW request/response round-trip to the ledger. Best-effort and
/// infallible from the caller's view: a storage failure is swallowed (it must
/// never break a live run), but in that case the in-memory chain is NOT advanced
/// so the next entry re-uses the same slot rather than leaving a gap.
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
    if std::fs::create_dir_all("ledger").is_err() {
        return;
    }
    let written = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(LEDGER_PATH)
        .and_then(|mut f| writeln!(f, "{line}"))
        .is_ok();
    if written {
        st.seq = seq;
        st.prev = hash;
    }
}

/// Return the most recent `limit` entries (0 = all), oldest-first.
pub fn entries(limit: usize) -> Vec<Value> {
    let txt = match std::fs::read_to_string(LEDGER_PATH) {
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

/// Re-walk the whole chain from genesis and report integrity. `broken_at` is the
/// `seq` of the first entry whose sequence, prev-link or recomputed hash does not
/// match — `None` means the chain is intact.
pub fn verify() -> Value {
    let txt = std::fs::read_to_string(LEDGER_PATH).unwrap_or_default();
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

    fn verify_lines(lines: &[Value]) -> Value {
        // Mirror of `verify()` but over an in-memory slice (no file / globals),
        // so the test is hermetic and does not touch the real ledger.
        let mut prev = GENESIS.to_string();
        let mut expect = 1u64;
        for v in lines {
            let seq = v["seq"].as_u64().unwrap();
            if seq != expect {
                return json!({"ok": false, "broken_at": seq});
            }
            if v["prev_hash"].as_str().unwrap() != prev {
                return json!({"ok": false, "broken_at": seq});
            }
            let rc = sha256::hex(
                preimage(
                    seq,
                    v["ts_epoch"].as_u64().unwrap(),
                    prev.as_str(),
                    v["site"].as_str().unwrap(),
                    v["endpoint"].as_str().unwrap(),
                    v["http_status"].as_u64().map(|c| c as u16),
                    v["ok"].as_bool().unwrap(),
                    v["raw_request"].as_str().unwrap(),
                    v["raw_response"].as_str().unwrap(),
                )
                .as_bytes(),
            );
            if rc != v["hash"].as_str().unwrap() {
                return json!({"ok": false, "broken_at": seq});
            }
            prev = v["hash"].as_str().unwrap().to_string();
            expect += 1;
        }
        json!({"ok": true, "broken_at": Value::Null})
    }

    #[test]
    fn intact_chain_verifies() {
        let (e1, h1) = mk(1, GENESIS, "{\"m\":\"a\"}", "resp-1");
        let (e2, h2) = mk(2, &h1, "{\"m\":\"b\"}", "resp-2");
        let (e3, _) = mk(3, &h2, "{\"m\":\"c\"}", "resp-3");
        let r = verify_lines(&[e1, e2, e3]);
        assert_eq!(r["ok"], json!(true));
    }

    #[test]
    fn edited_raw_body_breaks_the_hash() {
        let (e1, h1) = mk(1, GENESIS, "{\"m\":\"a\"}", "resp-1");
        let (mut e2, _) = mk(2, &h1, "{\"m\":\"b\"}", "resp-2");
        // Tamper with the stored raw response without recomputing the hash.
        e2["raw_response"] = json!("resp-2-TAMPERED");
        let r = verify_lines(&[e1, e2]);
        assert_eq!(r["ok"], json!(false));
        assert_eq!(r["broken_at"], json!(2));
    }

    #[test]
    fn reordered_or_dropped_entry_breaks_sequence() {
        let (e1, h1) = mk(1, GENESIS, "a", "1");
        let (_e2, h2) = mk(2, &h1, "b", "2");
        let (e3, _) = mk(3, &h2, "c", "3");
        // Drop seq 2 → seq jumps 1,3.
        let r = verify_lines(&[e1, e3]);
        assert_eq!(r["ok"], json!(false));
        assert_eq!(r["broken_at"], json!(3));
    }
}
