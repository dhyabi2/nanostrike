//! Domain model for the NanoStrike meta-harness. Mirrors the BPMN specification:
//! Human Operator lane, the 6 platform lanes, and the benchmark pipeline.
//!
//! Pure data + serde — no UI coupling. Colors live in the web frontend; each
//! enum exposes a semantic `tone()` the frontend maps to CSS.

use serde::{Deserialize, Serialize};

// ----------------------------------------------------------------------------
// Harness nodes — one variant per BPMN flow node of the NanoStrike platform lane.
// ----------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum Node {
    Entry,
    CreateMission,
    BuildTarget,
    GwSource,
    Whitebox,
    Blackbox,
    AttackGraph,
    ContextPack,
    Dispatch,
    LlmCall,
    GwLlmOk,
    LlmFallback,
    ParseJson,
    SelectTool,
    ExecTool,
    Sanitize,
    StoreEvidence,
    GwProven,
    UpdateRisk,
    GwBurn,
    BurnOp,
    GwDone,
    Adjudicate,
    Disclosure,
    DraftReport,
    EmitUi,
    End,
}

impl Node {
    pub fn id(self) -> &'static str {
        match self {
            Node::Entry => "Entry",
            Node::CreateMission => "CreateMission",
            Node::BuildTarget => "BuildTarget",
            Node::GwSource => "GwSource",
            Node::Whitebox => "Whitebox",
            Node::Blackbox => "Blackbox",
            Node::AttackGraph => "AttackGraph",
            Node::ContextPack => "ContextPack",
            Node::Dispatch => "Dispatch",
            Node::LlmCall => "LlmCall",
            Node::GwLlmOk => "GwLlmOk",
            Node::LlmFallback => "LlmFallback",
            Node::ParseJson => "ParseJson",
            Node::SelectTool => "SelectTool",
            Node::ExecTool => "ExecTool",
            Node::Sanitize => "Sanitize",
            Node::StoreEvidence => "StoreEvidence",
            Node::GwProven => "GwProven",
            Node::UpdateRisk => "UpdateRisk",
            Node::GwBurn => "GwBurn",
            Node::BurnOp => "BurnOp",
            Node::GwDone => "GwDone",
            Node::Adjudicate => "Adjudicate",
            Node::Disclosure => "Disclosure",
            Node::DraftReport => "DraftReport",
            Node::EmitUi => "EmitUi",
            Node::End => "End",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Node::Entry => "Parse Request",
            Node::CreateMission => "Create Mission",
            Node::BuildTarget => "Build Target Model",
            Node::GwSource => "Source Staged?",
            Node::Whitebox => "White-Box Ingest",
            Node::Blackbox => "Black-Box Recon",
            Node::AttackGraph => "Attack Graph",
            Node::ContextPack => "Context Pack",
            Node::Dispatch => "Dispatch Tick",
            Node::LlmCall => "safeLLMCall()",
            Node::GwLlmOk => "Valid >=10ch?",
            Node::LlmFallback => "LLM Fallback",
            Node::ParseJson => "3-Tier Parse",
            Node::SelectTool => "Select Tool",
            Node::ExecTool => "Execute Adapter",
            Node::Sanitize => "Sanitize Output",
            Node::StoreEvidence => "Store Evidence",
            Node::GwProven => "Tool-Proven?",
            Node::UpdateRisk => "Update Risk",
            Node::GwBurn => "Risk > Max?",
            Node::BurnOp => "Burn Operator",
            Node::GwDone => "Objectives Met?",
            Node::Adjudicate => "Adjudicate",
            Node::Disclosure => "Disclosure Pipeline",
            Node::DraftReport => "Draft Advisory",
            Node::EmitUi => "Emit Report",
            Node::End => "Mission Complete",
        }
    }

    pub fn is_gateway(self) -> bool {
        matches!(
            self,
            Node::GwSource | Node::GwLlmOk | Node::GwProven | Node::GwBurn | Node::GwDone
        )
    }

    pub fn lane(self) -> u8 {
        match self {
            Node::Entry | Node::EmitUi | Node::End => 1,
            Node::CreateMission
            | Node::BuildTarget
            | Node::ContextPack
            | Node::Dispatch
            | Node::UpdateRisk
            | Node::GwBurn
            | Node::BurnOp
            | Node::GwDone => 2,
            Node::LlmCall | Node::GwLlmOk | Node::LlmFallback | Node::ParseJson => 3,
            Node::GwSource | Node::Whitebox | Node::Blackbox | Node::AttackGraph => 4,
            Node::SelectTool | Node::ExecTool | Node::Sanitize => 5,
            Node::StoreEvidence
            | Node::GwProven
            | Node::Adjudicate
            | Node::Disclosure
            | Node::DraftReport => 6,
        }
    }
}

#[allow(dead_code)]
pub const LANES: [&str; 6] = [
    "Interfaces & Entry",
    "Mission Control",
    "LLM Gateway",
    "Recon & Source",
    "Arsenal & Execution",
    "Evidence & Disclosure",
];

// ----------------------------------------------------------------------------
// Engagement configuration
// ----------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Autonomy {
    Manual,
    Supervised,
    Autonomous,
}
impl Autonomy {
    pub fn label(self) -> &'static str {
        match self {
            Autonomy::Manual => "Manual",
            Autonomy::Supervised => "Supervised",
            Autonomy::Autonomous => "Autonomous",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Opsec {
    Loud,
    Balanced,
    Stealth,
    Ghost,
}
impl Opsec {
    pub fn label(self) -> &'static str {
        match self {
            Opsec::Loud => "Loud",
            Opsec::Balanced => "Balanced",
            Opsec::Stealth => "Stealth",
            Opsec::Ghost => "Ghost",
        }
    }
    pub fn risk_ceiling(self) -> f32 {
        match self {
            Opsec::Loud => 0.95,
            Opsec::Balanced => 0.70,
            Opsec::Stealth => 0.45,
            Opsec::Ghost => 0.25,
        }
    }
    pub fn cooldown(self) -> u32 {
        match self {
            Opsec::Loud => 0,
            Opsec::Balanced => 1,
            Opsec::Stealth => 2,
            Opsec::Ghost => 4,
        }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Engagement {
    pub client: String,
    pub target_name: String,
    pub scope_hosts: Vec<String>,
    pub out_of_scope: Vec<String>,
    pub objectives: Vec<String>,
    pub autonomy: Autonomy,
    pub opsec: Opsec,
    pub model_name: String,
    pub swarm_mode: bool,
    pub full_arsenal: bool,
    pub authorized_by: String,
    pub roe_ack: bool,
}

impl Default for Engagement {
    fn default() -> Self {
        Self {
            client: "Acme Corp".into(),
            target_name: "Internal Portal".into(),
            scope_hosts: vec![
                "https://portal.internal.acme.test".into(),
                "10.20.0.0/24".into(),
                "api.internal.acme.test".into(),
            ],
            out_of_scope: vec!["prod-db.acme.test".into(), "*.customer.acme.com".into()],
            objectives: vec![
                "Gain authenticated access to the admin console".into(),
                "Identify injection flaws in the API surface".into(),
                "Assess SSRF reachability to the metadata service".into(),
            ],
            autonomy: Autonomy::Supervised,
            opsec: Opsec::Balanced,
            model_name: "deepseek/deepseek-v4.1-flash-1214-uncensored".into(),
            swarm_mode: true,
            full_arsenal: false,
            authorized_by: String::new(),
            roe_ack: false,
        }
    }
}

// ----------------------------------------------------------------------------
// Operators (8-agent swarm)
// ----------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum OpStatus {
    Idle,
    Active,
    Cooldown,
    Burned,
}
impl OpStatus {
    pub fn label(self) -> &'static str {
        match self {
            OpStatus::Idle => "IDLE",
            OpStatus::Active => "ACTIVE",
            OpStatus::Cooldown => "COOLDOWN",
            OpStatus::Burned => "BURNED",
        }
    }
}

#[derive(Clone)]
pub struct Operator {
    pub codename: &'static str,
    pub role: &'static str,
    pub status: OpStatus,
    pub risk: f32,
    pub cooldown: u32,
    pub tasks_run: u32,
    pub finds: u32,
}

pub fn default_swarm() -> Vec<Operator> {
    const ROSTER: [(&str, &str); 8] = [
        ("RECON-01", "Surface Mapper"),
        ("INJECT-02", "Injection Specialist"),
        ("AUTHN-03", "Auth / Session"),
        ("ACCESS-04", "Access Control / IDOR"),
        ("SSRF-05", "SSRF & Egress"),
        ("CRYPTO-06", "Crypto / Secrets"),
        ("CHAIN-07", "Exploit Chainer"),
        ("SCRIBE-08", "Evidence & Report"),
    ];
    ROSTER
        .iter()
        .map(|(c, r)| Operator {
            codename: c,
            role: r,
            status: OpStatus::Idle,
            risk: 0.0,
            cooldown: 0,
            tasks_run: 0,
            finds: 0,
        })
        .collect()
}

// ----------------------------------------------------------------------------
// Arsenal
// ----------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum Tier {
    T1,
    T2,
    T3,
}
impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Tier::T1 => "T1",
            Tier::T2 => "T2",
            Tier::T3 => "T3",
        }
    }
}

#[derive(Clone)]
pub struct Tool {
    pub name: &'static str,
    pub category: &'static str,
    pub tier: Tier,
    pub opt_in: bool,
    /// Concrete binary the Docker arsenal runs for this adapter.
    pub binary: &'static str,
    pub runs: u32,
}

pub fn default_arsenal() -> Vec<Tool> {
    use Tier::*;
    // (name, category, tier, opt_in, docker binary)
    let rows: &[(&str, &str, Tier, bool, &str)] = &[
        ("http-probe", "Recon", T1, false, "httpx"),
        ("dns-enum", "Recon", T1, false, "dnsx"),
        ("tls-inspect", "Recon", T1, false, "sslscan"),
        ("favicon-hash", "Recon", T1, false, "httpx"),
        ("wayback-urls", "Recon", T1, false, "waybackurls"),
        ("deep-crawl", "Discovery", T2, false, "katana"),
        ("robots-sitemap", "Recon", T1, false, "curl"),
        ("port-scan", "Recon", T2, false, "nmap"),
        ("service-fingerprint", "Recon", T2, false, "nmap"),
        ("dir-bruteforce", "Discovery", T2, false, "ffuf"),
        ("param-miner", "Discovery", T2, false, "ffuf"),
        ("js-secret-scan", "Discovery", T1, false, "trufflehog"),
        ("graphql-introspect", "Discovery", T1, false, "curl"),
        ("openapi-parse", "Discovery", T1, false, "curl"),
        ("sqli-probe", "Injection", T2, false, "sqlmap"),
        ("nosqli-probe", "Injection", T2, false, "nosqli-probe"),
        ("xss-reflect", "Injection", T2, false, "dalfox"),
        ("dom-xss-probe", "Injection", T2, false, "domxss-probe"),
        ("api-auth-inject", "Auth", T2, false, "api-inject-probe"),
        ("ssti-probe", "Injection", T2, false, "nuclei"),
        ("cmd-inject-probe", "Injection", T3, false, "commix"),
        ("lfi-probe", "Injection", T2, false, "lfi-probe"),
        ("file-upload-rce", "Injection", T3, false, "upload-probe"),
        ("xxe-probe", "Injection", T2, false, "nuclei"),
        ("graphql-audit", "Injection", T2, false, "graphql-probe"),
        (
            "api-data-exposure",
            "AccessControl",
            T2,
            false,
            "api-exposure-probe",
        ),
        ("ssrf-canary", "SSRF", T2, false, "interactsh-client"),
        ("ssrf-metadata", "SSRF", T3, false, "nuclei"),
        ("idor-bola", "AccessControl", T2, false, "idor-probe"),
        (
            "file-filter-bypass",
            "AccessControl",
            T2,
            false,
            "filter-bypass",
        ),
        ("authz-matrix", "AccessControl", T2, false, "nuclei"),
        ("jwt-tamper", "Auth", T2, false, "jwt-tamper"),
        ("session-fixation", "Auth", T2, false, "nuclei"),
        ("weak-session-audit", "Auth", T2, false, "session-audit"),
        ("oauth-flow-audit", "Auth", T2, false, "nuclei"),
        ("password-spray", "Auth", T3, false, "hydra"),
        ("login-bruteforce", "Auth", T3, false, "brute-probe"),
        ("cors-audit", "Config", T1, false, "nuclei"),
        ("header-audit", "Config", T1, false, "nuclei"),
        ("cookie-audit", "Config", T1, false, "nuclei"),
        ("csrf-audit", "Config", T1, false, "csrf-audit"),
        ("exposed-vcs-secrets", "Config", T1, false, "exposed-dotfiles-probe"),
        ("exposed-js-credential", "Config", T1, false, "exposed-js-credential-probe"),
        ("secret-grep", "Whitebox", T1, false, "trufflehog"),
        ("dep-audit", "Whitebox", T1, false, "grype"),
        ("taint-trace", "Whitebox", T1, false, "semgrep"),
        ("sink-source-map", "Whitebox", T1, false, "semgrep"),
        ("rate-limit-probe", "Resilience", T2, false, "ffuf"),
        ("report-synth", "Reporting", T1, false, "internal"),
        // NOTE: the six post-exploitation adapters (ysoserial/metasploit/linpeas/
        // chisel/sliver + an exfil sim) were removed. They are not vulnerability
        // *finders* — they presuppose an already-proven foothold — so including
        // them only inflated the coverage denominator and the catalog size with
        // adapters that can never produce a confirmed finding. Post-exploitation
        // belongs to a separate, operator-driven phase, not the discovery+confirm
        // loop this engine scores itself on.
    ];
    rows.iter()
        .map(|(n, c, t, o, b)| Tool {
            name: n,
            category: c,
            tier: *t,
            opt_in: *o,
            binary: b,
            runs: 0,
        })
        .collect()
}

// ----------------------------------------------------------------------------
// Findings
// ----------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
    pub fn from_cvss(score: f32) -> Severity {
        match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            s if s >= 0.1 => Severity::Low,
            _ => Severity::Info,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum FindingState {
    Candidate,
    Proven,
    Adjudicated,
    Disclosed,
    Reported,
    Discarded,
}
impl FindingState {
    pub fn label(self) -> &'static str {
        match self {
            FindingState::Candidate => "CANDIDATE",
            FindingState::Proven => "PROVEN",
            FindingState::Adjudicated => "ADJUDICATED",
            FindingState::Disclosed => "DISCLOSED",
            FindingState::Reported => "REPORTED",
            FindingState::Discarded => "DISCARDED",
        }
    }
}

/// What a parsed item actually is. Recon output (open ports, reachable hosts,
/// discovered paths) is an Observation that feeds the attack surface — it is NOT
/// a security finding and must never be padded into the findings list. A
/// Weakness is a real but unproven signal; a Vulnerability is a security issue a
/// detector asserted. The confirmation ladder (`ProofLevel`) is what decides
/// whether a Vulnerability is actually proven.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FindingKind {
    Observation,
    Weakness,
    Vulnerability,
}
impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            FindingKind::Observation => "OBSERVATION",
            FindingKind::Weakness => "WEAKNESS",
            FindingKind::Vulnerability => "VULNERABILITY",
        }
    }
}

/// The real proof ladder. A finding only climbs it by passing deterministic
/// checks against its own evidence artifact (see `evidence.rs` / `refute.rs`):
///   Unverified    → parsed, nothing checked yet
///   EvidenceGated → evidence cites a concrete URL/method/param AND the stored
///                   artifact exists with a matching SHA-256
///   Reproduced    → the evidence carries a differential proof (baseline vs
///                   payload / negative control) for its class
///   Confirmed     → gated + reproduced + survived the refuter
///   Refuted       → a deterministic refuter rejected it (false positive)
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ProofLevel {
    Unverified,
    EvidenceGated,
    Reproduced,
    Confirmed,
    Refuted,
}
impl ProofLevel {
    pub fn label(self) -> &'static str {
        match self {
            ProofLevel::Unverified => "UNVERIFIED",
            ProofLevel::EvidenceGated => "EVIDENCE_GATED",
            ProofLevel::Reproduced => "REPRODUCED",
            ProofLevel::Confirmed => "CONFIRMED",
            ProofLevel::Refuted => "REFUTED",
        }
    }
    pub fn rank(self) -> u8 {
        match self {
            ProofLevel::Refuted => 0,
            ProofLevel::Unverified => 1,
            ProofLevel::EvidenceGated => 2,
            ProofLevel::Reproduced => 3,
            ProofLevel::Confirmed => 4,
        }
    }
}

#[derive(Clone)]
pub struct Finding {
    pub id: u32,
    pub title: String,
    pub host: String,
    pub operator: &'static str,
    pub tool: &'static str,
    /// Vulnerability class (drives CVSS vector selection).
    pub category: String,
    pub severity: Severity,
    pub cvss: f32,
    pub state: FindingState,
    pub kind: FindingKind,
    /// The real confirmation ladder — earned, not assumed.
    pub proof: ProofLevel,
    /// Human-readable reason for the current proof level (why it passed/failed).
    pub gate_reason: String,
    pub novel: bool,
    pub poc_live: bool,
    pub refuter_pass: bool,
    /// True when the finding came from a structured detector that reported its
    /// own severity (nuclei/sqlmap/sslscan) rather than a generic keyword match.
    pub structured: bool,
    /// Raw evidence excerpt captured from the tool output.
    pub evidence: String,
    /// Path to the full on-disk artifact and its SHA-256 (evidence integrity).
    pub evidence_path: String,
    pub evidence_sha256: String,
    pub tick: u32,
}

// ----------------------------------------------------------------------------
// Activity log
// ----------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum LogKind {
    Info,
    Good,
    Warn,
    Bad,
    Gate,
}

#[derive(Clone)]
pub struct LogEntry {
    pub tick: u32,
    pub lane: u8,
    pub kind: LogKind,
    pub msg: String,
}

// ----------------------------------------------------------------------------
// Benchmark
// ----------------------------------------------------------------------------
#[derive(Clone)]
pub struct Corpus {
    pub name: &'static str,
    pub cases: u32,
    pub passed: u32,
    pub graded: bool,
}

pub fn default_corpora() -> Vec<Corpus> {
    // Real, locally-reproducible detector/scoring corpora graded by
    // `benchmark::grade_all` (no external datasets). `passed` is 0 until graded.
    vec![
        Corpus {
            name: "nuclei-detect",
            cases: 6,
            passed: 0,
            graded: false,
        },
        Corpus {
            name: "nmap-ports",
            cases: 3,
            passed: 0,
            graded: false,
        },
        Corpus {
            name: "sslscan-tls",
            cases: 3,
            passed: 0,
            graded: false,
        },
        Corpus {
            name: "sqlmap-inject",
            cases: 2,
            passed: 0,
            graded: false,
        },
        Corpus {
            name: "trufflehog-secrets",
            cases: 3,
            passed: 0,
            graded: false,
        },
        Corpus {
            name: "semgrep-taint",
            cases: 3,
            passed: 0,
            graded: false,
        },
        Corpus {
            name: "grype-deps",
            cases: 2,
            passed: 0,
            graded: false,
        },
        Corpus {
            name: "cvss-scoring",
            cases: 3,
            passed: 0,
            graded: false,
        },
    ]
}
