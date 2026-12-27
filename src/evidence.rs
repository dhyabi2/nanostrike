//! Evidence gate — the first rung of real confirmation.
//!
//! The old pipeline promoted *every* candidate to "Proven" with no check, and
//! set `poc_live`/`refuter_pass` from flags that verified nothing. This gate
//! replaces that credibility hole with two concrete requirements a finding must
//! meet before it can climb any further:
//!
//!   1. **Locus** — the finding must cite a specific place: an http(s) URL, a
//!      path, or a named parameter/field/endpoint. A finding that cannot say
//!      *where* it is cannot be reproduced and is not actionable.
//!   2. **Artifact integrity** — when the finding records an on-disk artifact,
//!      that file must still exist and hash to the recorded SHA-256. This proves
//!      the evidence the finding cites is exactly the bytes the tool produced and
//!      has not been lost or altered.
//!
//! All checks are generic and target-agnostic (RULE 0): they inspect the shape
//! of the evidence, never a specific host, path or payload.

use crate::model::Finding;
use crate::sha256;

pub struct GateResult {
    /// Diagnostic breakdown (consumed by tests and available to the UI); the
    /// pipeline branches on `passed`.
    #[allow(dead_code)]
    pub locus_ok: bool,
    #[allow(dead_code)]
    pub artifact_ok: bool,
    pub passed: bool,
    pub reason: String,
}

/// Does the evidence/title point at a concrete, reproducible locus?
fn has_locus(f: &Finding) -> bool {
    let hay = format!("{} {}", f.title, f.evidence).to_lowercase();
    let url = hay.contains("http://") || hay.contains("https://");
    // A path segment like `/api/x` or `/etc/passwd`.
    let path = f
        .evidence
        .split_whitespace()
        .any(|t| t.starts_with('/') && t.len() > 1);
    let named = ["param", "parameter", "field", "endpoint", "header", "cookie", "token"]
        .iter()
        .any(|k| hay.contains(k));
    url || path || named
}

/// Verify the recorded artifact is present and unmodified. Returns
/// (ok, reason). When the finding claims no artifact path, integrity is
/// considered unestablished (ok = false) — a confirmed finding must be backed
/// by a persisted artifact.
fn artifact_intact(f: &Finding) -> (bool, String) {
    if f.evidence_path.trim().is_empty() {
        return (false, "no artifact persisted".into());
    }
    let bytes = match std::fs::read(&f.evidence_path) {
        Ok(b) => b,
        Err(_) => return (false, "artifact missing on disk".into()),
    };
    let digest = sha256::hex(&bytes);
    if f.evidence_sha256.is_empty() {
        return (false, "no recorded digest".into());
    }
    if digest == f.evidence_sha256 {
        (true, "artifact sha-256 verified".into())
    } else {
        (false, "artifact sha-256 MISMATCH (altered/truncated)".into())
    }
}

/// Run the gate. `passed` is true only when the finding cites a locus and its
/// artifact verifies.
pub fn gate(f: &Finding) -> GateResult {
    let locus_ok = has_locus(f);
    let (artifact_ok, art_reason) = artifact_intact(f);
    let passed = locus_ok && artifact_ok;
    let reason = if passed {
        format!("locus cited · {art_reason}")
    } else if !locus_ok {
        format!("no concrete URL/param locus in evidence · {art_reason}")
    } else {
        art_reason
    };
    GateResult {
        locus_ok,
        artifact_ok,
        passed,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Finding, FindingKind, FindingState, ProofLevel, Severity};

    fn finding(evidence: &str, path: &str, sha: &str) -> Finding {
        Finding {
            id: 1,
            title: "t".into(),
            host: "h".into(),
            operator: "OP",
            tool: "x",
            category: "Injection".into(),
            severity: Severity::High,
            cvss: 0.0,
            state: FindingState::Candidate,
            kind: FindingKind::Vulnerability,
            proof: ProofLevel::Unverified,
            gate_reason: String::new(),
            novel: false,
            poc_live: false,
            refuter_pass: false,
            structured: true,
            evidence: evidence.into(),
            evidence_path: path.into(),
            evidence_sha256: sha.into(),
            tick: 0,
        }
    }

    #[test]
    fn no_locus_fails() {
        let f = finding("something happened", "", "");
        assert!(!gate(&f).locus_ok);
        assert!(!gate(&f).passed);
    }

    #[test]
    fn locus_without_artifact_is_not_confirmed() {
        let f = finding("GET param 'id' at http://t/?id=1 disclosed", "", "");
        let g = gate(&f);
        assert!(g.locus_ok);
        assert!(!g.artifact_ok);
        assert!(!g.passed);
    }

    #[test]
    fn verified_artifact_passes() {
        let dir = std::env::temp_dir().join("ns-evtest");
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("art.txt");
        let body = b"GET param 'id' at http://t/?id=1 disclosed /etc/passwd";
        std::fs::write(&p, body).unwrap();
        let sha = sha256::hex(body);
        let f = finding(
            "GET param 'id' at http://t/?id=1 disclosed",
            p.to_str().unwrap(),
            &sha,
        );
        let g = gate(&f);
        assert!(g.passed, "reason: {}", g.reason);
    }

    #[test]
    fn tampered_artifact_fails() {
        let dir = std::env::temp_dir().join("ns-evtest2");
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("art.txt");
        std::fs::write(&p, b"real bytes http://t/?id=1").unwrap();
        let f = finding(
            "param 'id' at http://t/?id=1",
            p.to_str().unwrap(),
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(!gate(&f).artifact_ok);
    }
}
