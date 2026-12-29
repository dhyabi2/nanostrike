//! Docker arsenal driver — the BPMN `ExecTool` seam
//! (tools/Dockerfile + proxy + rate limit).
//!
//! The harness dispatches selected tools directly; this module governs *how*
//! they run: inside a disposable container with the Linux
//! capabilities real offensive tooling needs (NET_RAW/NET_ADMIN for raw-socket
//! scanners), resource ceilings, a timeout, and truncated output capture.
//!
//! Capability model:
//!   default   → --cap-add NET_RAW --cap-add NET_ADMIN (every arsenal tool runs)
//!   NANOSTRIKE_ARSENAL_PRIVILEGED=1 → also --privileged (full host capabilities)
//! The default already lets the entire 111-tool arsenal operate; privileged is
//! offered for environments that demand it but is not required.

use crate::sha256;
use std::time::{Duration, Instant};
use tokio::process::Command;

/// Upper bound on the text we keep in memory for parsing/preview. The FULL,
/// untruncated output is always written to disk first (see `ToolOutput`), so
/// nothing is lost — this only bounds RAM for a pathological multi-GB scan. It
/// is 512× the old hard 8 KB cut that silently dropped findings.
const MAX_INMEM_BYTES: usize = 4 * 1024 * 1024;

/// A completed arsenal run. Unlike the old `Result<String, _>` (which truncated
/// to 8 KB before anything parsed it), this carries the full captured output,
/// the process exit status, how long it took, and the on-disk artifact the
/// evidence gate verifies by SHA-256.
#[derive(Clone)]
pub struct ToolOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub success: bool,
    pub duration_ms: u128,
    /// Absolute-ish path (repo-relative) of the complete artifact on disk.
    pub full_path: String,
    /// SHA-256 of the stored artifact bytes.
    pub sha256: String,
    /// True when the in-memory text was capped (the file on disk is still full).
    pub truncated: bool,
}

impl ToolOutput {
    /// Combined stdout+stderr as the parsers/preview consume it.
    pub fn text(&self) -> String {
        if self.stderr.trim().is_empty() {
            self.stdout.clone()
        } else {
            format!("{}\n[stderr]\n{}", self.stdout, self.stderr)
        }
    }
}

fn image() -> String {
    std::env::var("NANOSTRIKE_ARSENAL_IMAGE").unwrap_or_else(|_| "nanostrike/arsenal:latest".into())
}

/// Generic, operator-controlled scope enforcement (OFF by default to preserve
/// the project's "direct execution" model). When `NANOSTRIKE_SCOPE_HOSTS` is set
/// (comma-separated bare hosts/IPs or URLs), `run_tool` refuses any target whose
/// bare host is not a suffix match of a listed scope entry. This contains an
/// authorized engagement to its agreed Rules-of-Engagement without hardcoding
/// any specific target. Returns Err(reason) when the target is out of scope.
fn scope_check(host: &str) -> Result<(), String> {
    let raw = match std::env::var("NANOSTRIKE_SCOPE_HOSTS") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return Ok(()), // no scope configured → unchanged behaviour
    };
    let bare = |h: &str| -> String {
        h.trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("")
            .split('@')
            .next_back()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let target = bare(host);
    if target.is_empty() {
        return Err("empty target host".into());
    }
    for entry in raw.split(',') {
        let s = bare(entry);
        if s.is_empty() {
            continue;
        }
        // Exact or subdomain (suffix) match on a dotted boundary.
        if target == s || target.ends_with(&format!(".{s}")) {
            return Ok(());
        }
    }
    Err(format!(
        "target '{target}' is not within NANOSTRIKE_SCOPE_HOSTS — refused by scope guard"
    ))
}

/// Whether the arsenal image exists locally (gates live execution).
pub fn image_present() -> bool {
    let img = image();
    std::process::Command::new("docker")
        .args(["image", "inspect", &img])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// One-line status for the startup banner (best-effort, non-fatal).
pub fn status_line() -> String {
    let img = image();
    let present = image_present();
    if present {
        format!("image '{img}' ready")
    } else {
        format!("image '{img}' not built — run ./tools/build.sh (exec runs in fallback until then)")
    }
}

/// Arguments the AI agent (or an operator) supplies to aim a tool at a specific
/// part of the attack surface, instead of only a bare scope host. Every field is
/// validated before it can reach the container (`validate`). The container is
/// invoked via an argv array (never a shell), so these values can never be
/// interpreted as shell commands; validation is defence-in-depth and keeps the
/// adapter contract clean. Entirely generic — carries no target-specific data.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct ToolArgs {
    /// A concrete URL/endpoint (e.g. `https://h/api/x?id=1`) to test instead of
    /// the bare scope host. The web adapters already test a parameterised URL
    /// passed as the target, so this is the agent's main targeting lever.
    pub target: Option<String>,
    pub method: Option<String>,
    pub param: Option<String>,
    pub data: Option<String>,
    pub depth: Option<u32>,
}

impl ToolArgs {
    /// Reject anything that could escape the argv contract or carry injected
    /// control bytes. No shell is ever spawned, so this is strict-but-safe.
    pub fn validate(&self) -> Result<(), String> {
        fn no_ctrl(s: &str, field: &str) -> Result<(), String> {
            if s.chars().any(|c| c.is_control()) {
                return Err(format!("{field}: control characters are not allowed"));
            }
            Ok(())
        }
        if let Some(t) = &self.target {
            no_ctrl(t, "target")?;
            if t.chars().any(|c| c.is_whitespace()) {
                return Err("target: must not contain whitespace".into());
            }
            let ok = t.starts_with("http://")
                || t.starts_with("https://")
                || (!t.contains(' ') && t.contains('.'));
            if !ok {
                return Err("target: must be an http(s) URL or a dotted host".into());
            }
            // Block shell metacharacters outright in the target token.
            if t.chars().any(|c| matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\\' | '"' | '\'')) {
                // '&' is legal in a query string; allow it only after a '?'.
                let q = t.find('?').unwrap_or(t.len());
                let head = &t[..q];
                if head.chars().any(|c| matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\\' | '"' | '\'')) {
                    return Err("target: shell metacharacter in host/path".into());
                }
            }
        }
        for (v, name) in [
            (&self.method, "method"),
            (&self.param, "param"),
            (&self.data, "data"),
        ] {
            if let Some(s) = v {
                no_ctrl(s, name)?;
            }
        }
        if let Some(m) = &self.method {
            if !matches!(
                m.to_ascii_uppercase().as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
                return Err(format!("method: unsupported HTTP method '{m}'"));
            }
        }
        if let Some(d) = self.depth {
            if d > 10 {
                return Err("depth: must be 0..=10".into());
            }
        }
        Ok(())
    }

    /// The host string actually dispatched to the container (target override or
    /// the scope host).
    fn effective<'a>(&'a self, host: &'a str) -> &'a str {
        self.target.as_deref().unwrap_or(host)
    }
}

/// True when a tool's own output carries a hard-crash signature — a language or
/// runtime abort that means the check did not complete and must not be scored as
/// a clean pass, even if the adapter masked the crash exit code (`|| true`).
/// Generic: these are Go/Python/native crash markers, not target-specific. (#80)
pub fn output_shows_crash(combined: &str) -> bool {
    combined.contains("panic: ")
        || (combined.contains("goroutine ") && combined.contains("[running]:"))
        || combined.contains("Traceback (most recent call last)")
        || combined.contains("Segmentation fault")
        || combined.contains("fatal error: runtime:")
}

/// Name prefix of every arsenal container this process launches
/// (`nanostrike-<pid>-<n>`, see `run_tool`). Scoped by pid so one process never
/// touches another's containers.
pub fn container_name_prefix() -> String {
    format!("nanostrike-{}-", std::process::id())
}

/// Snapshot the ids of this process's currently-running arsenal containers.
///
/// Call this synchronously, just BEFORE a relaunch replaces the engine. At that
/// instant every running arsenal container belongs to the scan about to be
/// superseded (the new engine is not installed yet, so it cannot have launched
/// one), so the set is exactly the superseded scan's in-flight container(s).
/// Pair it with `kill_container_ids`.
pub fn inflight_container_ids() -> Vec<String> {
    match std::process::Command::new("docker")
        .args(["ps", "-q", "--filter", &format!("name={}", container_name_prefix())])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// docker-kill the given container ids (best-effort, async).
///
/// Pairs with `inflight_container_ids` snapshotted before a relaunch. Killing
/// ONLY the snapshotted ids is what makes this safe: a container the NEW scan
/// starts afterwards gets a fresh id that is not in the set, so it is never
/// touched. The point is purely to reclaim wall-clock — without it the single
/// stepping driver stays blocked in `run_tool().await` on the previous scan's
/// tool for its full budget, so the new target idles at tick 0 until it drains
/// (observed ~4 min after a rollover). The drained result is dropped by the
/// generation fence, so this changes no result; it is cleanup of a superseded
/// scan, NOT a gate on the new scan's dispatch. (#85)
pub async fn kill_container_ids(ids: Vec<String>) {
    for id in ids {
        let _ = tokio::process::Command::new("docker")
            .args(["kill", &id])
            .output()
            .await;
    }
}

/// Run a single arsenal tool against `host` inside a disposable container.
/// `args` lets the caller aim the tool at a specific endpoint (validated).
pub async fn run_tool(
    binary: &str,
    tool: &str,
    host: &str,
    args: &ToolArgs,
) -> Result<ToolOutput, String> {
    args.validate()?;
    let target = args.effective(host).to_string();
    scope_check(&target)?;
    let started = Instant::now();
    let img = image();
    let mut cmd = Command::new("docker");
    cmd.arg("run").arg("--rm").arg("--network").arg(net_mode());
    // Give the container a stable name so a timeout can actually STOP it.
    // kill_on_drop only kills the `docker run` CLI client — the container keeps
    // running in the daemon, so a long tool (sqlmap, commix) leaks as an orphan
    // that runs for ages after the harness has moved on. On timeout we
    // docker-kill this name (and --rm removes it). Root-cause fix for the whole
    // family of leaked long-running tool containers.
    static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let cname = format!(
        "nanostrike-{}-{}",
        std::process::id(),
        CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    cmd.arg("--name").arg(&cname);
    // Capabilities the arsenal needs.
    cmd.arg("--cap-add").arg("NET_RAW").arg("--cap-add").arg("NET_ADMIN");
    if std::env::var("NANOSTRIKE_ARSENAL_PRIVILEGED").map(|v| v == "1").unwrap_or(false) {
        cmd.arg("--privileged");
    }
    // Resource ceilings (rate-limit / blast-radius control).
    cmd.arg("--memory").arg("2g").arg("--cpus").arg("2").arg("--pids-limit").arg("512");
    // Larger /dev/shm so headless Chromium (katana's JS/XHR discovery pass) does
    // not hang/crash on the 64 MB default — without this the SPA's fetch()-only
    // API routes are never discovered. Generic; override via env.
    let shm = std::env::var("NANOSTRIKE_ARSENAL_SHM").unwrap_or_else(|_| "1g".into());
    cmd.arg("--shm-size").arg(shm);
    // White-box source tree, mounted read-only at /src for trufflehog/semgrep/grype.
    if let Ok(src) = std::env::var("NANOSTRIKE_SOURCE_DIR") {
        if !src.trim().is_empty() && std::path::Path::new(&src).is_dir() {
            cmd.arg("-v").arg(format!("{}:/src:ro", src.trim()));
        }
    }
    // Egress proxy if configured (proxy.ts equivalent).
    if let Ok(proxy) = std::env::var("NANOSTRIKE_EGRESS_PROXY") {
        if !proxy.is_empty() {
            cmd.arg("-e").arg(format!("HTTP_PROXY={proxy}"));
            cmd.arg("-e").arg(format!("HTTPS_PROXY={proxy}"));
        }
    }
    // Forward generic adapter-tuning env vars (auth cookie, user-agent, crawl
    // depth, headless toggle, sqlmap knobs) into the container so an operator can
    // configure an engagement without any target-specific code. Whitelisted by
    // prefix; values are passed through only when actually set.
    for key in [
        "NANOSTRIKE_COOKIE",
        "NANOSTRIKE_USER_AGENT",
        "NANOSTRIKE_CRAWL_DEPTH",
        "NANOSTRIKE_HEADLESS",
        "NANOSTRIKE_HEADLESS_CONC",
        "NANOSTRIKE_SQLMAP_LEVEL",
        "NANOSTRIKE_SQLMAP_RISK",
        "NANOSTRIKE_SQLMAP_IGNORE_CODE",
        "NANOSTRIKE_SQLMAP_DATA",
        "NANOSTRIKE_SQLMAP_COOKIE",
        "NANOSTRIKE_FORM_FILLER",
        "NANOSTRIKE_SESSION_SAMPLES",
        "NANOSTRIKE_BRUTE_USERS",
        "NANOSTRIKE_BRUTE_PASSWORDS",
        // Operator-supplied parameters for the param-needing exploitation tools
        // (see run-tool.sh). Present only enables direct dispatch of that tool;
        // absent, the adapter honestly reports it needs params. Not a gate.
        "NANOSTRIKE_HYDRA_ARGS",
        "NANOSTRIKE_YSOSERIAL_ARGS",
        "NANOSTRIKE_METASPLOIT_ARGS",
        "NANOSTRIKE_LINPEAS_ARGS",
        "NANOSTRIKE_CHISEL_ARGS",
        "NANOSTRIKE_SLIVER_ARGS",
    ] {
        if let Ok(val) = std::env::var(key) {
            if !val.is_empty() {
                cmd.arg("-e").arg(format!("{key}={val}"));
            }
        }
    }
    // Agent-chosen crawl depth, forwarded via the generic env the adapters
    // already honour (NANOSTRIKE_CRAWL_DEPTH). Per-call arg wins over the
    // process env; absent, the adapter default stands.
    if let Some(d) = args.depth {
        cmd.arg("-e").arg(format!("NANOSTRIKE_CRAWL_DEPTH={d}"));
    }
    // A POST body the agent wants injection adapters to test, forwarded via the
    // generic sqlmap-data env already whitelisted above when not already set.
    if let Some(data) = &args.data {
        if std::env::var("NANOSTRIKE_SQLMAP_DATA").is_err() {
            cmd.arg("-e").arg(format!("NANOSTRIKE_SQLMAP_DATA={data}"));
        }
    }
    // image + adapter args: args are passed as an argv array (no shell) so a
    // host value can never be interpreted as a shell command. The image's
    // ENTRYPOINT is already `run-tool`, so we pass only (binary, adapter,
    // target). `target` is the agent's chosen endpoint when supplied, else the
    // bare scope host — the adapters already test a parameterised URL directly.
    cmd.arg(&img).arg(binary).arg(tool).arg(&target);
    cmd.kill_on_drop(true);

    // Live remote scans (nuclei template runs, nmap service probes) routinely
    // need more than two minutes; allow an operator override via env.
    let timeout_secs: u64 = std::env::var("NANOSTRIKE_TOOL_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&s| s > 0)
        .unwrap_or(300);
    let fut = cmd.output();
    let out = match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(format!("docker spawn failed: {e} (is Docker running?)")),
        Err(_) => {
            // Stop the container itself — not just the CLI client that kill_on_drop
            // reaps — so a timed-out tool cannot keep running as an orphan.
            let _ = tokio::process::Command::new("docker")
                .arg("kill")
                .arg(&cname)
                .output()
                .await;
            return Err(format!("tool timed out after {timeout_secs}s"));
        }
    };
    let duration_ms = started.elapsed().as_millis();

    // Capture the FULL output (the old code cut everything to 8 KB *before*
    // parsing, so any finding past that boundary was lost and the saved evidence
    // was incomplete). We strip ANSI, keep the whole thing, and persist it.
    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));

    // Persist the complete artifact first, then hash it. The gate later re-reads
    // this file and checks the digest, so a finding can only be "confirmed"
    // against evidence that provably still exists byte-for-byte.
    let combined = if stderr.trim().is_empty() {
        stdout.clone()
    } else {
        format!("{stdout}\n[stderr]\n{stderr}")
    };
    let sha = sha256::hex(combined.as_bytes());
    let full_path = persist_full(binary, tool, &target, &combined);

    // Bound only the in-memory copy (the file keeps everything).
    let truncated = combined.len() > MAX_INMEM_BYTES;
    let keep = |s: String| -> String {
        if s.len() > MAX_INMEM_BYTES {
            s.chars().take(MAX_INMEM_BYTES).collect()
        } else {
            s
        }
    };

    // A tool that CRASHED did not complete its check, so it must never be
    // reported as a clean pass — even when the adapter masked the crash exit
    // code. The adapters run sub-tools under `_bt() { timeout .. "$@" || true; }`
    // (run-tool.sh) so that one failed invocation in a sweep loop does not abort
    // the whole adapter; the side effect is that a panicking/segfaulting tool
    // lets the adapter still exit 0, which `status.success()` would read as a
    // success. Detect hard-crash signatures in the tool's own output and force
    // failure. Generic and target-agnostic: these are language/runtime crash
    // markers, not anything about a specific target. The output is still kept
    // and surfaced as a visible [FAIL] (same honesty family as the HTTP-000 and
    // container-launch-failure signals). (#80)
    let success = out.status.success() && !output_shows_crash(&combined);
    // Infra failure only (no output at all on a non-zero exit) is an Err; a
    // scanner that exits non-zero but produced output is a normal result.
    if !success && combined.trim().is_empty() {
        return Err(format!(
            "exit {:?} with no output (image '{img}' present?)",
            out.status.code()
        ));
    }
    Ok(ToolOutput {
        stdout: keep(stdout),
        stderr: keep(stderr),
        exit_code: out.status.code(),
        success,
        duration_ms,
        full_path,
        sha256: sha,
        truncated,
    })
}

/// Write the complete (untruncated) artifact to `evidence/raw/` and return its
/// repo-relative path. Non-fatal: a write failure returns an empty path and the
/// run still proceeds (the gate then simply cannot verify an artifact).
fn persist_full(binary: &str, tool: &str, target: &str, text: &str) -> String {
    let dir = std::path::Path::new("evidence").join("raw");
    if std::fs::create_dir_all(&dir).is_err() {
        return String::new();
    }
    let safe: String = target
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .take(80)
        .collect();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = dir.join(format!("{tool}-{binary}-{safe}-{nanos}.txt"));
    if std::fs::write(&path, text).is_err() {
        return String::new();
    }
    path.to_string_lossy().to_string()
}

/// Strip ANSI/VT100 escape sequences so captured evidence is plain text
/// (many scanners colourise output even with -silent).
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // ESC — consume an optional '[' then up to a final byte (@..~).
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if ('\u{40}'..='\u{7e}').contains(&n) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn net_mode() -> String {
    // host networking is often needed to reach internal/localhost targets.
    std::env::var("NANOSTRIKE_ARSENAL_NET").unwrap_or_else(|_| "bridge".into())
}

#[cfg(test)]
mod crash_detection_tests {
    use super::output_shows_crash;

    #[test]
    fn crash_signatures_are_detected() {
        // The exact dalfox/chromedp panic observed live (#80).
        let go_panic = "[stderr] | panic: close of closed channel | goroutine 823 [running]: | github.com/chromedp/chromedp.(*ExecAllocator).Allocate.func2()";
        assert!(output_shows_crash(go_panic), "Go panic must be flagged as a crash");
        assert!(output_shows_crash("Traceback (most recent call last):\n  File \"x.py\""));
        assert!(output_shows_crash("Segmentation fault (core dumped)"));
        assert!(output_shows_crash("fatal error: runtime: out of memory"));
    }

    #[test]
    fn normal_output_is_not_a_crash() {
        // A tool that exits non-zero with a real finding or an honest no-result
        // must NOT be mistaken for a crash.
        assert!(!output_shows_crash("[200] [Some Site]\n[found] reflected param id"));
        assert!(!output_shows_crash("[filter-bypass] 8 candidate director(ies): [...]"));
        assert!(!output_shows_crash("no vulnerabilities confirmed"));
        assert!(!output_shows_crash(""));
        // The word "panic" in prose (no "panic: " marker) is not a crash.
        assert!(!output_shows_crash("the scanner did not panic and finished cleanly"));
    }
}

#[cfg(test)]
mod container_reclaim_tests {
    use super::container_name_prefix;

    #[test]
    fn prefix_is_pid_scoped_and_bounded() {
        let p = container_name_prefix();
        // Scoped to this process and ending in '-' so the docker name filter
        // only matches this process's own `nanostrike-<pid>-<n>` containers and
        // cannot be a substring of another pid's names (e.g. pid 123 vs 1234:
        // "nanostrike-123-" is not a substring of "nanostrike-1234-0").
        assert_eq!(p, format!("nanostrike-{}-", std::process::id()));
        assert!(p.starts_with("nanostrike-"));
        assert!(p.ends_with('-'));
    }
}
