//! Real recon — replaces the `rng.gen_range(...)` attack-surface / graph /
//! language numbers with facts gathered from the actual targets and source.
//!
//! Runs OFF the engine lock (the server calls it from `spawn_blocking`) and
//! feeds results back into the engine via `Engine::set_recon`. It is a light,
//! polite pass: one HTTP GET per in-scope URL host plus a shallow, same-host
//! link/param crawl (page- and depth-capped). CIDR / bare socket targets are
//! left to the container scanners (nmap et al.) — they are not HTTP-probed here.

use std::collections::BTreeSet;
use std::time::Duration;

#[derive(Clone, Default)]
pub struct HostProbe {
    pub host: String,
    pub reachable: bool,
    pub status: u16,
    pub server: String,
    pub title: String,
    pub tech: Vec<String>,
}

#[derive(Clone, Default)]
pub struct ReconFacts {
    pub probes: Vec<HostProbe>,
    pub langs: Vec<String>,
    pub attack_surface: u32,
    pub graph_nodes: u32,
    pub graph_edges: u32,
    pub param_splits: u32,
    pub ready: bool,
}

const MAX_PAGES_PER_HOST: usize = 10;
const HTTP_TIMEOUT: Duration = Duration::from_secs(6);

fn is_http_url(h: &str) -> bool {
    h.starts_with("http://") || h.starts_with("https://")
}

/// Promote a bare hostname (no scheme, no CIDR) to an https URL for probing.
fn as_probe_url(h: &str) -> Option<String> {
    let h = h.trim();
    if is_http_url(h) {
        Some(h.to_string())
    } else if h.contains('/') || h.parse::<std::net::IpAddr>().is_ok() {
        // CIDR ranges and bare IPs: leave to the socket scanners.
        None
    } else if h.contains('.') {
        Some(format!("https://{h}"))
    } else {
        None
    }
}

fn host_of(url: &str) -> String {
    url.trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

fn extract_title(body: &str) -> String {
    let lower = body.to_lowercase();
    if let Some(a) = lower.find("<title") {
        if let Some(gt) = body[a..].find('>') {
            let start = a + gt + 1;
            if let Some(end) = body[start..].to_lowercase().find("</title>") {
                return body[start..start + end].trim().chars().take(120).collect();
            }
        }
    }
    String::new()
}

/// Pull href/src/action URLs and form field names out of an HTML body.
fn extract_links_and_params(body: &str) -> (Vec<String>, BTreeSet<String>) {
    let mut links = Vec::new();
    let mut params = BTreeSet::new();
    let bytes = body.as_bytes();
    for attr in ["href=\"", "src=\"", "action=\""] {
        let mut i = 0;
        while let Some(p) = body[i..].find(attr) {
            let s = i + p + attr.len();
            if let Some(e) = body[s..].find('"') {
                let v = &body[s..s + e];
                if !v.is_empty() && !v.starts_with("data:") && !v.starts_with("javascript:") && !v.starts_with('#') {
                    links.push(v.to_string());
                }
                i = s + e;
            } else {
                break;
            }
        }
    }
    // Query params on any discovered URL.
    for l in &links {
        if let Some(q) = l.split('?').nth(1) {
            for kv in q.split('&') {
                if let Some(k) = kv.split('=').next() {
                    if !k.is_empty() {
                        params.insert(k.to_string());
                    }
                }
            }
        }
    }
    // <input name="..."> / <select name="..."> form fields.
    let mut i = 0;
    while let Some(p) = body[i..].find("name=\"") {
        let s = i + p + 6;
        if let Some(e) = body[s..].find('"') {
            let v = &body[s..s + e];
            if !v.is_empty() {
                params.insert(v.to_string());
            }
            i = s + e;
        } else {
            break;
        }
    }
    let _ = bytes;
    (links, params)
}

fn resolve(base: &str, link: &str) -> Option<String> {
    if is_http_url(link) {
        Some(link.split('#').next().unwrap_or(link).to_string())
    } else if let Some(rest) = link.strip_prefix("//") {
        Some(format!("https://{rest}"))
    } else if link.starts_with('/') {
        let scheme = if base.starts_with("http://") { "http" } else { "https" };
        let host = host_of(base);
        Some(format!("{scheme}://{host}{}", link.split('#').next().unwrap_or(link)))
    } else {
        None // skip relative-to-path links to keep the crawl shallow and simple
    }
}

fn probe_host(agent: &ureq::Agent, url: &str) -> (HostProbe, Vec<String>, BTreeSet<String>) {
    let mut probe = HostProbe { host: host_of(url), ..Default::default() };
    match agent.get(url).call() {
        Ok(resp) => {
            probe.reachable = true;
            probe.status = resp.status();
            probe.server = resp.header("server").unwrap_or("").chars().take(60).collect();
            if let Some(x) = resp.header("x-powered-by") {
                probe.tech.push(x.chars().take(40).collect());
            }
            let body = resp.into_string().unwrap_or_default();
            probe.title = extract_title(&body);
            let (links, params) = extract_links_and_params(&body);
            (probe, links, params)
        }
        Err(ureq::Error::Status(code, _)) => {
            probe.reachable = true;
            probe.status = code;
            (probe, vec![], BTreeSet::new())
        }
        Err(_) => (probe, vec![], BTreeSet::new()),
    }
}

/// Shallow same-host crawl: probe the root, then up to a few same-host links.
fn crawl_host(agent: &ureq::Agent, root: &str, facts: &mut ReconFacts) {
    let root_host = host_of(root);
    let (root_probe, links, mut params) = probe_host(agent, root);
    let reachable = root_probe.reachable;
    facts.probes.push(root_probe);
    if !reachable {
        return;
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    seen.insert(root.trim_end_matches('/').to_string());
    let mut edges = links.len() as u32;
    // Same-host targets to visit (depth 1).
    let mut queue: Vec<String> = Vec::new();
    for l in &links {
        if let Some(abs) = resolve(root, l) {
            if host_of(&abs) == root_host {
                let key = abs.trim_end_matches('/').to_string();
                if seen.insert(key.clone()) && queue.len() < MAX_PAGES_PER_HOST {
                    queue.push(abs);
                }
            }
        }
    }
    for u in queue {
        let (_p, l2, p2) = probe_host(agent, &u);
        edges += l2.len() as u32;
        for k in p2 {
            params.insert(k);
        }
        for l in &l2 {
            if let Some(abs) = resolve(&u, l) {
                if host_of(&abs) == root_host {
                    seen.insert(abs.trim_end_matches('/').to_string());
                }
            }
        }
    }
    facts.graph_nodes += seen.len() as u32;
    facts.graph_edges += edges;
    facts.param_splits += params.len() as u32;
    facts.attack_surface += seen.len() as u32 + params.len() as u32;
}

/// Detect source languages by scanning a checkout directory (whitebox input).
fn scan_source_langs(dir: &str) -> Vec<String> {
    use std::collections::BTreeMap;
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    let mapping = [
        ("py", "py"), ("js", "js"), ("mjs", "js"), ("ts", "ts"), ("tsx", "ts"),
        ("go", "go"), ("java", "java"), ("c", "c"), ("h", "c"),
        ("cc", "c++"), ("cpp", "c++"), ("hpp", "c++"), ("rs", "rust"), ("rb", "ruby"), ("php", "php"),
    ];
    fn walk(dir: &std::path::Path, depth: u32, counts: &mut std::collections::BTreeMap<&'static str, u32>, mapping: &[(&str, &'static str)]) {
        if depth > 6 {
            return;
        }
        let rd = match std::fs::read_dir(dir) {
            Ok(r) => r,
            Err(_) => return,
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') || name == "node_modules" || name == "target" || name == "vendor" {
                continue;
            }
            if p.is_dir() {
                walk(&p, depth + 1, counts, mapping);
            } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if let Some((_, lang)) = mapping.iter().find(|(e, _)| *e == ext) {
                    *counts.entry(*lang).or_insert(0) += 1;
                }
            }
        }
    }
    walk(std::path::Path::new(dir), 0, &mut counts, &mapping);
    let mut langs: Vec<(&str, u32)> = counts.into_iter().collect();
    langs.sort_by(|a, b| b.1.cmp(&a.1));
    langs.into_iter().map(|(l, _)| l.to_string()).collect()
}

/// Full real recon pass. Blocking — call inside `tokio::task::spawn_blocking`.
pub fn run_recon(scope_hosts: &[String], source_dir: Option<String>) -> ReconFacts {
    let mut facts = ReconFacts::default();
    let agent = ureq::AgentBuilder::new()
        .timeout(HTTP_TIMEOUT)
        .user_agent("nanostrike-recon/1.0")
        .build();
    for h in scope_hosts {
        if let Some(url) = as_probe_url(h) {
            crawl_host(&agent, &url, &mut facts);
        }
    }
    if let Some(dir) = source_dir {
        if !dir.trim().is_empty() {
            facts.langs = scan_source_langs(&dir);
        }
    }
    facts.ready = true;
    facts
}
