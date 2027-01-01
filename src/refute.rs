//! Deterministic refuter — the second and third rungs of real confirmation.
//!
//! A finding that passes the evidence gate still has to prove it *reproduces*
//! and then survive an adversarial review before it may be called "Confirmed".
//! This module does both deterministically, by inspecting the differential proof
//! the detectors/probes actually emit — no model required, so it works in the
//! no-key path too.
//!
//! The NanoStrike probes already self-verify: they re-request with and without
//! the payload and print the differential (e.g. "baseline 401 -> injected 200",
//! "reflected UNESCAPED", "/etc/passwd disclosed", "widened results 0 -> 42").
//! The refuter requires that differential to be present for the finding's class
//! and rejects the tell-tale shapes of a false positive (reflected-but-not-
//! executed XSS, soft-404/WAF blocks, a weak keyword-only signal).
//!
//! Every rule is generic and keyword-shaped (RULE 0): it keys off the *class of
//! proof*, never a specific target, host, path or payload.

use crate::model::Finding;

pub struct Verdict {
    /// The evidence carries a class-appropriate differential (baseline vs
    /// payload, negative control, rendered sink, verified secret, …).
    pub reproduced: bool,
    /// Passed reproduction AND was not rejected by any refutation rule.
    pub confirmed: bool,
    pub reason: String,
}

/// A generic differential marker: the evidence shows a before/after or a
/// positive exploitation result, not a bare assertion.
fn has_differential(ev: &str) -> bool {
    let e = ev.to_lowercase();
    e.contains("->")
        || e.contains("baseline")
        || e.contains("unescaped")
        || e.contains("granted a token")
        || e.contains("widened results")
        || e.contains("returned another principal")
        || e.contains("disclosed")
        || e.contains("executed")
        || e.contains("accepted")
        || e.contains("leaked")
        || e.contains("bypass")
        || e.contains("echoed")
}

/// Shapes that betray a false positive regardless of class.
fn looks_like_false_positive(ev: &str) -> Option<&'static str> {
    let e = ev.to_lowercase();
    // Reflected but never executed → not an XSS proof.
    if (e.contains("reflected") || e.contains("echo"))
        && !e.contains("unescaped")
        && !e.contains("executed")
        && !e.contains("[poc]")
        && !e.contains("triggered")
        && !e.contains("alert(")
    {
        // Allow it through only if some other strong differential is present.
        if !(e.contains("->") || e.contains("granted") || e.contains("disclosed")) {
            return Some("reflected/echoed only — no execution proof");
        }
    }
    // Soft-404 / WAF block with no positive result.
    if (e.contains("page not found")
        || e.contains("not found")
        || e.contains("403 forbidden")
        || e.contains("406 not acceptable")
        || e.contains("blocked by"))
        && !has_differential(&e)
    {
        return Some("soft-404 / WAF block without a positive differential");
    }
    None
}

/// Class-specific proof requirement. Returns (reproduced, why).
fn class_proof(f: &Finding) -> (bool, String) {
    let cat = f.category.to_lowercase();
    let title = f.title.to_lowercase();
    let ev = f.evidence.to_lowercase();

    // A generic keyword-only signal (structured == false) is never reproducible
    // on its own — it is at best a weakness to investigate.
    if !f.structured {
        return (false, "generic keyword signal — not a reproducible proof".into());
    }

    // SSTI: the engine must see the arithmetic render (e.g. 7*7 -> 49).
    if cat.contains("inject") && (title.contains("ssti") || ev.contains("ssti") || ev.contains("template")) {
        let ok = ev.contains("49") || ev.contains("rendered") || has_differential(&ev);
        return (ok, "SSTI: template evaluation / render differential".into());
    }
    // Secrets: only a verified secret reproduces; an unverified hit is a weakness.
    if title.contains("secret") || cat.contains("whitebox") && title.contains("secret") {
        let ok = ev.contains("\"verified\":true") || ev.contains("(verified)");
        return (ok, "secret: detector reported Verified:true".into());
    }
    // Vulnerable dependency: a CVE/GHSA id is cited (OSV corroboration is handled
    // by novelty.rs; absent network we gate on a real advisory id only).
    if title.contains("dependency") || cat.contains("whitebox") && (ev.contains("cve-") || ev.contains("ghsa")) {
        let ok = ev.contains("cve-") || ev.contains("ghsa");
        return (ok, "dependency: advisory id (CVE/GHSA) cited".into());
    }
    // Everything else proven by the probes/scanners: require a differential.
    (has_differential(&ev), "class differential (baseline vs payload / negative control)".into())
}

/// Adjudicate a finding that already passed the evidence gate.
pub fn review(f: &Finding) -> Verdict {
    if let Some(why) = looks_like_false_positive(&f.evidence) {
        return Verdict {
            reproduced: false,
            confirmed: false,
            reason: format!("refuted: {why}"),
        };
    }
    let (reproduced, why) = class_proof(f);
    if !reproduced {
        return Verdict {
            reproduced: false,
            confirmed: false,
            reason: format!("not reproduced: {why}"),
        };
    }
    Verdict {
        reproduced: true,
        confirmed: true,
        reason: format!("reproduced + refuter clean ({why})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Finding, FindingKind, FindingState, ProofLevel, Severity};

    fn f(cat: &str, title: &str, ev: &str, structured: bool) -> Finding {
        Finding {
            id: 1,
            title: title.into(),
            host: "h".into(),
            operator: "OP",
            tool: "x",
            category: cat.into(),
            severity: Severity::High,
            cvss: 0.0,
            state: FindingState::Candidate,
            kind: FindingKind::Vulnerability,
            proof: ProofLevel::Unverified,
            gate_reason: String::new(),
            novel: false,
            poc_live: false,
            refuter_pass: false,
            structured,
            evidence: ev.into(),
            evidence_path: String::new(),
            evidence_sha256: String::new(),
            tick: 0,
        }
    }

    #[test]
    fn differential_sqli_confirms() {
        let v = review(&f(
            "Auth",
            "api-auth-inject",
            "SQLi auth-bypass: payload granted a token (baseline 401 -> injected 200)",
            true,
        ));
        assert!(v.reproduced && v.confirmed, "{}", v.reason);
    }

    #[test]
    fn reflected_only_is_refuted() {
        let v = review(&f(
            "Injection",
            "xss-reflect",
            "payload reflected in response body at http://t/?q=x",
            true,
        ));
        assert!(!v.confirmed, "{}", v.reason);
    }

    #[test]
    fn executed_xss_confirms() {
        let v = review(&f(
            "Injection",
            "dom-xss",
            "DOM XSS: JS executed (onerror rewrote document.title) at http://t/#/s",
            true,
        ));
        assert!(v.confirmed, "{}", v.reason);
    }

    #[test]
    fn keyword_only_never_confirms() {
        let v = review(&f("Injection", "generic", "possible vulnerability detected", false));
        assert!(!v.reproduced && !v.confirmed);
    }

    #[test]
    fn unverified_secret_not_reproduced() {
        let v = review(&f(
            "Whitebox",
            "secret detected — Generic",
            r#"{"DetectorName":"Generic","Verified":false}"#,
            true,
        ));
        assert!(!v.reproduced, "{}", v.reason);
    }

    #[test]
    fn disclosed_public_asset_credential_confirms() {
        // A secret-format credential served in a public JS bundle is a real,
        // reproducible exposure: the "disclosed" differential confirms it, and the
        // label deliberately avoids the word "secret" so it is not shunted to the
        // live-verification branch (disclosure, not liveness, is what is proven).
        let v = review(&f(
            "Config",
            "exposed-js-credential: Stripe sk_live key disclosed in a publicly-served asset at https://t/app.js — sk_liv…aaaa",
            "[PROVEN] Stripe sk_live key disclosed in a publicly-served asset at https://t/app.js — sk_liv…aaaa",
            true,
        ));
        assert!(v.reproduced && v.confirmed, "{}", v.reason);
    }

    #[test]
    fn soft_404_refuted() {
        let v = review(&f(
            "Injection",
            "sqli",
            "parameter tested at http://t/?id=1 — page not found",
            true,
        ));
        assert!(!v.confirmed, "{}", v.reason);
    }
}
