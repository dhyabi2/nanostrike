//! Docker arsenal driver — the BPMN `ExecTool` seam
//! (tools/Dockerfile + proxy + rate limit).
//!
//! The harness governs *whether* a tool may run (scope, tier, approval); this
//! module governs *how* it runs: inside a disposable container with the Linux
//! capabilities real offensive tooling needs (NET_RAW/NET_ADMIN for raw-socket
//! scanners), resource ceilings, a timeout, and truncated output capture.
//!
//! Capability model:
//!   default   → --cap-add NET_RAW --cap-add NET_ADMIN (every arsenal tool runs)
//!   NANOSTRIKE_ARSENAL_PRIVILEGED=1 → also --privileged (full host capabilities)
//! The default already lets the entire 111-tool arsenal operate; privileged is
//! offered for environments that demand it but is not required.

use std::time::Duration;
use tokio::process::Command;

fn image() -> String {
    std::env::var("NANOSTRIKE_ARSENAL_IMAGE").unwrap_or_else(|_| "nanostrike/arsenal:latest".into())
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

/// Run a single arsenal tool against `host` inside a disposable container.
pub async fn run_tool(binary: &str, tool: &str, host: &str) -> Result<String, String> {
    let img = image();
    let mut cmd = Command::new("docker");
    cmd.arg("run").arg("--rm").arg("--network").arg(net_mode());
    // Capabilities the arsenal needs.
    cmd.arg("--cap-add").arg("NET_RAW").arg("--cap-add").arg("NET_ADMIN");
    if std::env::var("NANOSTRIKE_ARSENAL_PRIVILEGED").map(|v| v == "1").unwrap_or(false) {
        cmd.arg("--privileged");
    }
    // Resource ceilings (rate-limit / blast-radius control).
    cmd.arg("--memory").arg("2g").arg("--cpus").arg("2").arg("--pids-limit").arg("512");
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
    ] {
        if let Ok(val) = std::env::var(key) {
            if !val.is_empty() {
                cmd.arg("-e").arg(format!("{key}={val}"));
            }
        }
    }
    // image + adapter args: args are passed as an argv array (no shell) so a
    // host value can never be interpreted as a shell command. The image's
    // ENTRYPOINT is already `run-tool`, so we pass only (binary, adapter, host).
    cmd.arg(&img).arg(binary).arg(tool).arg(host);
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
        Err(_) => return Err(format!("tool timed out after {timeout_secs}s")),
    };

    let mut text = String::new();
    text.push_str(&String::from_utf8_lossy(&out.stdout));
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        text.push_str("\n[stderr]\n");
        text.push_str(&err);
    }
    let text = strip_ansi(&text);
    let trimmed: String = text.chars().take(8000).collect();
    if out.status.success() {
        Ok(if trimmed.trim().is_empty() { "(no output)".into() } else { trimmed })
    } else {
        // Non-zero exit is common for scanners; surface output rather than fail hard.
        if trimmed.trim().is_empty() {
            Err(format!("exit {:?} with no output (image '{img}' present?)", out.status.code()))
        } else {
            Ok(trimmed)
        }
    }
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
