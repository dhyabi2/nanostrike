//! Real novelty check (P1).
//!
//! `MIGRATION_PLAN.md` promised OSV-backed novelty, but the engine only checked
//! "same (category, host) seen before" — a dedupe, not a novelty claim. This
//! module corroborates a cited advisory id (CVE/GHSA) against OSV.dev so a
//! dependency finding can be labelled Known (public advisory exists) rather than
//! silently treated as novel. It is network-bound and best-effort: offline or on
//! any error it returns `Unknown`, and a web finding on a custom app is NEVER
//! auto-labelled novel — at most `Unknown`. Call from `spawn_blocking`.

// `advisory_id` is used live in the Disclosure node; `osv_lookup`/`corroborate`
// are the network corroboration path, meant to run OFF the engine lock — a
// retained, unit-tested surface the server can schedule out-of-band.
#![allow(dead_code)]

use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Novelty {
    /// A matching public advisory exists → the issue is known, not novel.
    Known,
    /// No cited advisory / not corroborated — we make no novelty claim.
    Unknown,
}

impl Novelty {
    pub fn label(self) -> &'static str {
        match self {
            Novelty::Known => "KNOWN",
            Novelty::Unknown => "UNKNOWN",
        }
    }
}

/// Extract the first CVE/GHSA identifier from a free-text evidence string.
pub fn advisory_id(evidence: &str) -> Option<String> {
    let up = evidence.to_uppercase();
    for (marker, take_upper) in [("CVE-", true), ("GHSA-", false)] {
        if let Some(i) = up.find(marker) {
            // Re-slice the original so GHSA's lowercase body is preserved.
            let start = i;
            let src = if take_upper { &up } else { evidence };
            let tail: String = src[start..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            if tail.len() > marker.len() {
                return Some(tail);
            }
        }
    }
    None
}

/// Query OSV.dev for a single advisory id. `Known` if OSV returns it, else
/// `Unknown` (including every network/parse failure — we never guess "novel").
pub fn osv_lookup(id: &str) -> Novelty {
    if id.is_empty() {
        return Novelty::Unknown;
    }
    let url = format!("https://api.osv.dev/v1/vulns/{id}");
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(8))
        .build();
    match agent.get(&url).call() {
        Ok(resp) => {
            // OSV returns the advisory object (with an "id") on a hit.
            match resp.into_string() {
                Ok(body) => {
                    if body.contains("\"id\"") && body.to_uppercase().contains(&id.to_uppercase()) {
                        Novelty::Known
                    } else {
                        Novelty::Unknown
                    }
                }
                Err(_) => Novelty::Unknown,
            }
        }
        // 404 ⇒ not a published advisory; still "Unknown", not "novel".
        Err(_) => Novelty::Unknown,
    }
}

/// Convenience: corroborate a finding's evidence. Returns the advisory id (if
/// any) and the OSV verdict. Web findings with no advisory id get `Unknown`.
pub fn corroborate(evidence: &str) -> (Option<String>, Novelty) {
    match advisory_id(evidence) {
        Some(id) => {
            let v = osv_lookup(&id);
            (Some(id), v)
        }
        None => (None, Novelty::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cve() {
        assert_eq!(
            advisory_id("lodash 4.17.0 CVE-2021-23337 High"),
            Some("CVE-2021-23337".to_string())
        );
    }

    #[test]
    fn extracts_ghsa() {
        let id = advisory_id("pkg GHSA-abcd-1234-wxyz advisory").unwrap();
        assert!(id.starts_with("GHSA-"));
    }

    #[test]
    fn no_id_is_unknown() {
        let (id, v) = corroborate("reflected XSS at http://t/?q=1");
        assert!(id.is_none());
        assert_eq!(v, Novelty::Unknown);
    }
}
