//! Real `verify-claims` grader.
//!
//! Replaces the previous hardcoded `passed = cases` ("deterministic green")
//! with an actual oracle. Each case feeds a known tool-output fixture through
//! the SAME `engine::parse_tool_output` the live loop uses (and the same
//! `cvss::base_score`), then checks the result against the known answer. A case
//! passes only if the real detection/scoring code produces the expected output,
//! so a regression in that code turns the corpus red.

use crate::cvss;
use crate::engine::parse_tool_output;
use crate::model::Severity;

pub struct CorpusResult {
    pub name: &'static str,
    pub cases: u32,
    pub passed: u32,
}

fn sev(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// (binary, output, expected_count, expected_top_severity_or_None)
type ParseCase = (&'static str, &'static str, usize, Option<Severity>);

fn grade_parser(name: &'static str, cases: &[ParseCase]) -> CorpusResult {
    let mut passed = 0;
    for (binary, output, want_n, want_sev) in cases {
        let found = parse_tool_output(binary, binary, "Injection", output);
        let count_ok = found.len() == *want_n;
        let sev_ok = match want_sev {
            None => true,
            Some(s) => found.iter().map(|f| sev(f.severity)).max() == Some(sev(*s)),
        };
        if count_ok && sev_ok {
            passed += 1;
        }
    }
    CorpusResult { name, cases: cases.len() as u32, passed }
}

fn grade_nuclei() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("nuclei", "[CVE-2021-44228] [http] [critical] https://t/path", 1, Some(Severity::Critical)),
        ("nuclei", "[exposed-panel] [http] [high] https://t/admin", 1, Some(Severity::High)),
        ("nuclei", "[missing-header] [http] [medium] https://t", 1, Some(Severity::Medium)),
        ("nuclei", "[tech-detect:nginx] [http] [info] https://t", 1, Some(Severity::Info)),
        ("nuclei", "no templates matched on this target", 0, None),
        (
            "nuclei",
            "[cve-a] [http] [high] https://t/a\n[cve-b] [http] [critical] https://t/b",
            2,
            Some(Severity::Critical),
        ),
    ];
    grade_parser("nuclei-detect", cases)
}

fn grade_nmap() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("nmap", "PORT     STATE SERVICE\n80/tcp   open  http\n443/tcp  open  https", 2, Some(Severity::Info)),
        ("nmap", "22/tcp closed ssh", 0, None),
        ("nmap", "Nmap scan report for example.com\nHost is up.", 0, None),
    ];
    grade_parser("nmap-ports", cases)
}

fn grade_sslscan() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("sslscan", "SSLv3    enabled\nTLSv1.2  enabled", 1, Some(Severity::Medium)),
        ("sslscan", "TLSv1.0  enabled\nTLSv1.3  enabled", 1, Some(Severity::Medium)),
        ("sslscan", "TLSv1.2  enabled\nTLSv1.3  enabled", 0, None),
        // Realistic sslscan listing: legacy protocols present but DISABLED, only
        // 1.2/1.3 enabled. Must NOT flag — the bare protocol name appears on the
        // "disabled" lines. This is the real-world case that false-positived.
        (
            "sslscan",
            "SSLv2     disabled\nSSLv3     disabled\nTLSv1.0   disabled\nTLSv1.1   disabled\nTLSv1.2   enabled\nTLSv1.3   enabled",
            0,
            None,
        ),
        // Legacy protocol genuinely enabled amid a full listing -> one finding.
        (
            "sslscan",
            "SSLv2     disabled\nSSLv3     disabled\nTLSv1.0   enabled\nTLSv1.1   disabled\nTLSv1.2   enabled\nTLSv1.3   enabled",
            1,
            Some(Severity::Medium),
        ),
    ];
    grade_parser("sslscan-tls", cases)
}

fn grade_sqlmap() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("sqlmap", "GET parameter 'id' is vulnerable. Do you want to keep testing?", 1, Some(Severity::High)),
        ("sqlmap", "all tested parameters do not appear to be injectable", 0, None),
    ];
    grade_parser("sqlmap-inject", cases)
}

fn grade_trufflehog() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("trufflehog", r#"{"DetectorName":"AWS","Raw":"AKIAIOSFODNN7EXAMPLE","Verified":true}"#, 1, Some(Severity::High)),
        ("trufflehog", r#"{"DetectorName":"Generic","Raw":"maybe-secret","Verified":false}"#, 1, Some(Severity::Medium)),
        ("trufflehog", "no secrets found in scan", 0, None),
    ];
    grade_parser("trufflehog-secrets", cases)
}

fn grade_semgrep() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("semgrep", r#"{"results":[{"check_id":"py.sqli","path":"app.py","start":{"line":12},"extra":{"severity":"ERROR","message":"tainted sink"}}]}"#, 1, Some(Severity::High)),
        ("semgrep", r#"{"results":[{"check_id":"js.weak","path":"a.js","start":{"line":3},"extra":{"severity":"WARNING","message":"weak"}}]}"#, 1, Some(Severity::Medium)),
        ("semgrep", r#"{"results":[]}"#, 0, None),
    ];
    grade_parser("semgrep-taint", cases)
}

fn grade_grype() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("grype", "NAME     INSTALLED  FIXED-IN   VULNERABILITY   SEVERITY\nlodash   4.17.0     4.17.21    CVE-2021-23337  High", 1, Some(Severity::High)),
        ("grype", "No vulnerabilities found", 0, None),
    ];
    grade_parser("grype-deps", cases)
}

fn grade_commix() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("commix", "POST parameter 'ip' is vulnerable. Do you want to keep testing the others?", 1, Some(Severity::Critical)),
        ("commix", "POST parameter 'ip' appears to be injectable via results-based classic command injection technique.", 1, Some(Severity::Critical)),
        ("commix", "Heuristic (basic) test shows that GET parameter 'q' might not be injectable.", 0, None),
    ];
    grade_parser("commix-cmdi", cases)
}

fn grade_dalfox() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("dalfox", "[POC][V][GET][inHTML] http://t/?name=<svg onload=alert(1)>", 1, Some(Severity::High)),
        ("dalfox", "[PROVEN] Stored XSS: injected <script> marker nssx reflected UNESCAPED at http://t/g", 1, Some(Severity::High)),
        ("dalfox", "[I] Found 0 testing points in DOM-based parameter mining", 0, None),
    ];
    grade_parser("dalfox-xss", cases)
}

fn grade_lfi() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("lfi-probe", "[PROVEN] LFI: /etc/passwd disclosed | GET param 'page' | http://t/?page=../../etc/passwd", 1, Some(Severity::High)),
        ("lfi-probe", "[lfi-probe] no file-inclusion found on the given parameters", 0, None),
    ];
    grade_parser("lfi-traversal", cases)
}

fn grade_upload() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("upload-probe", "[PROVEN] Upload RCE: 'ns_x.php' executed at http://t/uploads/ns_x.php", 1, Some(Severity::Critical)),
        ("upload-probe", "[upload-probe] no exploitable file upload found", 0, None),
    ];
    grade_parser("upload-rce", cases)
}

fn grade_domxss() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("domxss-probe", "[PROVEN] DOM XSS: #/search?q — JS executed (onerror/onload rewrote document.title)", 1, Some(Severity::High)),
        ("domxss-probe", "[domxss] 22 test render(s), 0 proven DOM-XSS sink(s)", 0, None),
    ];
    grade_parser("dom-xss", cases)
}

fn grade_api_inject() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("api-inject-probe", "[PROVEN] SQLi auth-bypass: POST /rest/user/login | payload \"' OR 1=1--\" granted a token (baseline 401 -> injected 200)", 1, Some(Severity::Critical)),
        ("api-inject-probe", "[api-inject] 3 endpoint(s) tested, 0 injectable", 0, None),
    ];
    grade_parser("api-auth-inject", cases)
}

fn grade_nosqli() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("nosqli-probe", "[PROVEN] NoSQLi auth-bypass: POST /rest/user/login | operator {\"$ne\": null} granted a token (baseline 401 -> injected 200)", 1, Some(Severity::Critical)),
        ("nosqli-probe", "[PROVEN] NoSQLi query-broadening: GET /rest/products/search | param 'q' operator [$ne] widened results 0 -> 42 rows", 1, Some(Severity::Critical)),
        ("nosqli-probe", "[nosqli] 0 NoSQL-injectable point(s)", 0, None),
    ];
    grade_parser("nosql-inject", cases)
}

fn grade_jwt() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("jwt-tamper", "[PROVEN] JWT alg:none: forged token accepted on /api/Users/6 (valid->200, no-token->401, forged->200) + privilege-escalated claim accepted | unsigned token accepted", 1, Some(Severity::Critical)),
        ("jwt-tamper", "[PROVEN] JWT key-confusion(RS->HS): forged token accepted on /me (valid->200, no-token->401, forged->200) | RS256 public key accepted as HMAC secret", 1, Some(Severity::Critical)),
        ("jwt-tamper", "[jwt-tamper] 0 JWT signature-bypass(es) proven", 0, None),
    ];
    grade_parser("jwt-tamper", cases)
}

fn grade_idor() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("idor-probe", "[PROVEN] IDOR/BOLA: GET /api/Users/35 returned another principal's object (email=victim@example.com; caller id=36)", 1, Some(Severity::High)),
        ("idor-probe", "[PROVEN] IDOR/BOLA: GET /api/Users/1 returned another principal's object (email=admin@juice-sh.op; caller id=36) [vertical: role=admin]", 1, Some(Severity::High)),
        ("idor-probe", "[idor] 0 IDOR/BOLA endpoint(s) proven", 0, None),
    ];
    grade_parser("idor-bola", cases)
}

fn grade_filter_bypass() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("filter-bypass", "[PROVEN] File-filter bypass: GET /ftp/package.json.bak%2500.md (plain 403 -> bypass 200) leaked restricted file 'package.json.bak' (4261 bytes)", 1, Some(Severity::High)),
        ("filter-bypass", "[filter-bypass] 19 blocked file(s) probed, 0 filter bypass(es) proven", 0, None),
    ];
    grade_parser("file-filter-bypass", cases)
}

fn grade_graphql() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("graphql-probe", "[PROVEN] GraphQL OS command injection: field systemDebug(arg:) ran an injected shell command (marker echoed via ';echo')", 1, Some(Severity::Critical)),
        ("graphql-probe", "[PROVEN] GraphQL introspection enabled: /graphql exposes full schema (29 types) — entire API surface disclosed", 1, Some(Severity::Medium)),
        ("graphql-probe", "[PROVEN] GraphQL field suggestion enabled: /graphql returns \"Did you mean\" hints — leaks valid field names even with introspection off", 1, Some(Severity::Medium)),
        ("graphql-probe", "[graphql] 8 field/arg(s) injection-tested, 0 issue(s) proven total", 0, None),
    ];
    grade_parser("graphql-audit", cases)
}

fn grade_exposure() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("api-exposure-probe", "[PROVEN] Excessive data exposure: GET /users/v1/_debug returned a secret field 'password' (value) to an UNAUTHENTICATED request", 1, Some(Severity::High)),
        ("api-exposure-probe", "[exposure] 8 endpoint(s) checked, 0 exposure(s) proven", 0, None),
    ];
    grade_parser("api-data-exposure", cases)
}

fn grade_csrf() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("csrf-audit", "[PROVEN] CSRF: GET form with no anti-CSRF token | http://t/pw | fields: password_new,Change", 1, Some(Severity::Medium)),
        ("csrf-audit", "[csrf-audit] no unprotected state-changing forms found", 0, None),
    ];
    grade_parser("csrf-token", cases)
}

fn grade_session() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("session-audit", "[PROVEN] Weak session token 'sid' (POST): sequential/predictable (step 1, values ['1','2','3']) | http://t/", 1, Some(Severity::Medium)),
        ("session-audit", "[session-audit] no weak session tokens observed", 0, None),
    ];
    grade_parser("weak-session", cases)
}

fn grade_brute() -> CorpusResult {
    let cases: &[ParseCase] = &[
        ("brute-probe", "[PROVEN] Brute force: valid credential admin:password | http://t/login | (similarity 0.98 vs failure)", 1, Some(Severity::High)),
        ("brute-probe", "[brute-probe] no valid credentials found with the generic list", 0, None),
    ];
    grade_parser("login-brute", cases)
}

/// Grade real CVSS v3.1 scoring against published reference vectors.
fn grade_cvss() -> CorpusResult {
    // (vector, expected base score) — from the FIRST.org calculator.
    let cases: [(cvss::Vector, f64); 3] = [
        // AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8 (full network RCE)
        (
            cvss::Vector { av: 0.85, ac: 0.77, pr: 0.85, ui: 0.85, scope_changed: false, c: 0.56, i: 0.56, a: 0.56 },
            9.8,
        ),
        // AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N = 2.6
        (
            cvss::Vector { av: 0.85, ac: 0.44, pr: 0.62, ui: 0.62, scope_changed: false, c: 0.22, i: 0.0, a: 0.0 },
            2.6,
        ),
        // AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H = 10.0 (scope-changed, full impact)
        (
            cvss::Vector { av: 0.85, ac: 0.77, pr: 0.85, ui: 0.85, scope_changed: true, c: 0.56, i: 0.56, a: 0.56 },
            10.0,
        ),
    ];
    let mut passed = 0;
    for (v, want) in &cases {
        if (cvss::base_score(v) - want).abs() < 1e-9 {
            passed += 1;
        }
    }
    CorpusResult { name: "cvss-scoring", cases: cases.len() as u32, passed }
}

/// Run every corpus. Returns one result per corpus; the engine sums them.
pub fn grade_all() -> Vec<CorpusResult> {
    vec![
        grade_nuclei(),
        grade_nmap(),
        grade_sslscan(),
        grade_sqlmap(),
        grade_commix(),
        grade_dalfox(),
        grade_domxss(),
        grade_api_inject(),
        grade_nosqli(),
        grade_jwt(),
        grade_idor(),
        grade_filter_bypass(),
        grade_graphql(),
        grade_exposure(),
        grade_lfi(),
        grade_upload(),
        grade_csrf(),
        grade_session(),
        grade_brute(),
        grade_trufflehog(),
        grade_semgrep(),
        grade_grype(),
        grade_cvss(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_corpora_green() {
        for r in grade_all() {
            assert_eq!(r.passed, r.cases, "corpus {} not green: {}/{}", r.name, r.passed, r.cases);
        }
    }
}
