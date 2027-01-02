//! The NanoStrike harness engine: a tick-driven execution of the platform process.
//! Each `step()` advances exactly one node, mutating mission state and emitting
//! activity so every view stays live.
//!
//! Real-execution contract (no simulation of results):
//!   * Recon numbers (attack surface / graph / languages) come from `recon.rs`,
//!     gathered against the real targets + source, fed in via `set_recon`.
//!   * Findings come ONLY from real tool output parsed in `ingest_findings`.
//!     Tool selection dispatches directly to the real adapter; execution failures
//!     are reported as failures and never converted into fabricated results.
//!   * CVSS is computed by `cvss.rs` (CVSS v3.1); novelty is real dedupe.
//!   * LLM-health branching reflects the real planner's last outcome.
//!   * Risk is a deterministic function of tool tier + OPSEC posture.
//! There is no RNG anywhere in this module.

use crate::model::*;
use crate::{cvss, evidence, novelty, recon, refute};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

/// Process-global monotonic scan generation. Every `Engine::new` (one per
/// `POST /api/launch`) takes a fresh, unique value. Asynchronous work that was
/// started under one scan — an in-flight Docker tool job, or the launch-time
/// recon task — carries the generation it was born under, so that when the
/// engine has since been replaced by a relaunch (e.g. a target switch) its
/// stale result can be discarded instead of being applied to the new scan.
/// This fences async work ACROSS a relaunch; it never gates or delays a tool
/// dispatch within a scan.
static SCAN_GEN: AtomicU64 = AtomicU64::new(0);

/// Hardcoded mission goal: the autonomous loop always pursues MAXIMUM coverage
/// of the attack surface with the complete tool catalog — it does not stop at a
/// small objective count. Every selected adapter goes directly to execution.
pub const MISSION_GOAL: &str = "Maximize full-catalog coverage & proven findings";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Idle,      // not yet launched
    Running,   // auto-stepping
    Paused,    // launched, halted by operator
    Executing, // parked at ExecTool awaiting a real container result
    Done,      // mission complete
}

/// A real container execution the loop has dispatched and is awaiting.
#[derive(Clone)]
pub struct PendingExec {
    /// Unique id within the engine, so the driver can match a completion back to
    /// its in-flight slot when several run concurrently (bounded by max_inflight).
    pub id: u64,
    /// Whether the driver has already picked this job up and spawned its
    /// container. `take_jobs()` hands out only unstarted jobs and flips this true,
    /// so a job is never launched twice.
    pub started: bool,
    pub tool_idx: usize,
    pub tool_name: &'static str,
    pub binary: &'static str,
    pub category: &'static str,
    pub host: String,
    pub operator: &'static str,
    /// Scan generation this job was created under. `finish_exec` discards the
    /// result if it no longer matches the engine's generation (a relaunch
    /// happened while the container was running off-lock).
    pub gen: u64,
}

pub struct Engine {
    pub eng: Engagement,
    pub run: RunState,
    pub node: Node,
    pub tick: u32,
    /// Unique scan generation (see `SCAN_GEN`). Stamped onto every `PendingExec`
    /// and captured by the recon task so stale async results from a superseded
    /// scan are discarded rather than applied to this one.
    pub gen: u64,

    // Mission control
    pub phase_idx: usize,
    pub objectives_met: usize,
    pub target_owned: bool,
    pub source_staged: bool,

    // Lane state
    pub operators: Vec<Operator>,
    pub active_op: usize,
    pub arsenal: Vec<Tool>,
    pub selected_tool: usize,
    pub pending_scope_host: String,
    pub covered: HashSet<(usize, String)>,

    // Recon (real facts gathered off-lock by the server)
    pub recon: recon::ReconFacts,

    // LLM gateway health (reflects the real async planner)
    pub llm_calls: u32,
    pub llm_fallbacks: u32,
    pub last_llm_ok: bool,
    pub llm_configured: bool,
    planner_ran: bool,
    planner_ok: bool,

    // Evidence / findings
    pub findings: Vec<Finding>,
    pub next_finding_id: u32,
    pub evidence_items: u32,
    /// Recon/discovery output (open ports, reachable hosts, discovered paths).
    /// These are NOT security findings — they feed the attack surface and were
    /// previously padded into the findings list, inflating counts.
    pub observations: Vec<Observation>,

    // Benchmark
    pub corpora: Vec<Corpus>,
    pub verify_green: Option<bool>,

    // Telemetry
    pub log: Vec<LogEntry>,
    pub tool_execs: u32,

    // Real execution + intelligence
    /// In-flight container executions, bounded by `max_inflight`. At the default
    /// cap of 1 this holds at most one job and the loop is exactly serial (today's
    /// behavior); with a larger cap the engine dispatches several independent
    /// adapters at once so a slow tool no longer blocks the whole catalog.
    pub pending_execs: Vec<PendingExec>,
    /// Max concurrent in-flight executions. Generic throughput knob (independent
    /// read-mostly probes are network-bound); operator-tunable via
    /// NANOSTRIKE_MAX_INFLIGHT, default 1 = serial. Never target-specific.
    pub max_inflight: usize,
    /// Monotonic id source for PendingExec.
    pub next_exec_id: u64,
    pub pause_after_exec: bool,
    pub context_summary: String,
    pub leads: Vec<String>,
    pub plan: Vec<String>,
    pub plan_rationale: String,
    pub exec_feed: Vec<ExecRecord>,
    /// A single targeted action the AI agent chose for the next tick: (tool
    /// name, concrete target URL/host). Consumed once by `select_combo`, so the
    /// agent steers the FSM toward a specific endpoint instead of only a bare
    /// host — without a second, racy execution path. `None` ⇒ deterministic sweep.
    pub agent_next: Option<(String, String)>,

    // Private
    carry_finding: Option<u32>,
    seq: u32, // deterministic rotation counter (replaces RNG selection)
}

#[derive(Clone)]
pub struct ExecRecord {
    pub tool: &'static str,
    pub host: String,
    pub ok: bool,
    pub bytes: usize,
    pub preview: String,
    pub tick: u32,
}

/// A recon/discovery observation (not a security finding).
#[derive(Clone)]
pub struct Observation {
    pub tool: &'static str,
    pub host: String,
    pub title: String,
    pub evidence: String,
    pub tick: u32,
}

impl Engine {
    pub fn new(eng: Engagement) -> Self {
        Self {
            eng,
            run: RunState::Idle,
            node: Node::Entry,
            tick: 0,
            gen: SCAN_GEN.fetch_add(1, Ordering::Relaxed) + 1,
            phase_idx: 0,
            objectives_met: 0,
            target_owned: false,
            source_staged: false,
            operators: default_swarm(),
            active_op: 0,
            arsenal: default_arsenal(),
            selected_tool: 0,
            pending_scope_host: String::new(),
            covered: HashSet::new(),
            recon: recon::ReconFacts::default(),
            llm_calls: 0,
            llm_fallbacks: 0,
            last_llm_ok: true,
            llm_configured: false,
            planner_ran: false,
            planner_ok: false,
            findings: vec![],
            next_finding_id: 1,
            evidence_items: 0,
            observations: vec![],
            corpora: default_corpora(),
            verify_green: None,
            log: vec![],
            tool_execs: 0,
            pending_execs: Vec::new(),
            max_inflight: std::env::var("NANOSTRIKE_MAX_INFLIGHT")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|n| *n >= 1)
                .unwrap_or(1),
            next_exec_id: 0,
            pause_after_exec: false,
            context_summary: String::new(),
            leads: vec![],
            plan: vec![],
            plan_rationale: String::new(),
            exec_feed: vec![],
            agent_next: None,
            carry_finding: None,
            seq: 0,
        }
    }

    pub fn objectives_total(&self) -> usize {
        self.eng.objectives.len().max(1)
    }

    fn log(&mut self, lane: u8, kind: LogKind, msg: impl Into<String>) {
        self.log.push(LogEntry {
            tick: self.tick,
            lane,
            kind,
            msg: msg.into(),
        });
        if self.log.len() > 400 {
            let drop = self.log.len() - 400;
            self.log.drain(0..drop);
        }
    }

    pub fn launch(&mut self) {
        if self.run == RunState::Idle {
            self.run = RunState::Running;
            self.log(
                1,
                LogKind::Gate,
                "Mission intent received — engagement authorized",
            );
        }
    }

    /// Advance the harness by exactly one node. Returns false when idle/done.
    pub fn step(&mut self) -> bool {
        if matches!(self.run, RunState::Done | RunState::Idle) {
            return false;
        }
        self.tick += 1;
        let n = self.node;
        self.node = self.transition(n);
        self.run != RunState::Done
    }

    fn transition(&mut self, n: Node) -> Node {
        match n {
            Node::Entry => {
                self.log(
                    1,
                    LogKind::Info,
                    "Parsed request via interface (security_recon)",
                );
                Node::CreateMission
            }
            Node::CreateMission => {
                self.log(
                    2,
                    LogKind::Info,
                    format!(
                        "Mission created — {} objective(s), {} autonomy, {} OPSEC",
                        self.eng.objectives.len(),
                        self.eng.autonomy.label(),
                        self.eng.opsec.label()
                    ),
                );
                Node::BuildTarget
            }
            Node::BuildTarget => {
                self.target_owned = true;
                let reachable = self.recon.probes.iter().filter(|p| p.reachable).count();
                self.log(
                    2,
                    LogKind::Good,
                    format!(
                        "Target model built — {} ({} host(s) probed, {} reachable, surface {})",
                        self.eng.target_name,
                        self.recon.probes.len(),
                        reachable,
                        self.recon.attack_surface
                    ),
                );
                Node::GwSource
            }
            Node::GwSource => {
                // Source is staged only when a real whitebox source scan found code.
                self.source_staged = !self.recon.langs.is_empty();
                if self.source_staged {
                    Node::Whitebox
                } else {
                    Node::Blackbox
                }
            }
            Node::Whitebox => {
                self.log(
                    4,
                    LogKind::Good,
                    format!(
                        "White-box ingest — {} language(s) from source: {}",
                        self.recon.langs.len(),
                        self.recon.langs.join(", ")
                    ),
                );
                Node::AttackGraph
            }
            Node::Blackbox => {
                self.log(
                    4,
                    LogKind::Info,
                    format!(
                        "Black-box recon — attack surface {} (no source staged)",
                        self.recon.attack_surface
                    ),
                );
                Node::AttackGraph
            }
            Node::AttackGraph => {
                self.log(
                    4,
                    LogKind::Info,
                    format!(
                        "Attack graph — {} nodes / {} edges / {} param splits (crawled)",
                        self.recon.graph_nodes, self.recon.graph_edges, self.recon.param_splits
                    ),
                );
                Node::ContextPack
            }
            Node::ContextPack => {
                self.rebuild_context();
                self.log(
                    2,
                    LogKind::Info,
                    format!(
                        "Context pack — {:.0}% coverage · {} findings · {} open leads",
                        self.coverage_frac() * 100.0,
                        self.findings.len(),
                        self.leads.len()
                    ),
                );
                Node::Dispatch
            }
            Node::Dispatch => {
                self.select_operator();
                let op = self.operators[self.active_op].codename;
                self.operators[self.active_op].status = OpStatus::Active;
                self.operators[self.active_op].tasks_run += 1;
                self.log(
                    2,
                    LogKind::Info,
                    format!(
                        "Tick dispatch → {} ({})",
                        op,
                        if self.eng.swarm_mode {
                            "swarm"
                        } else {
                            "ReAct"
                        }
                    ),
                );
                Node::LlmCall
            }
            Node::LlmCall => {
                self.llm_calls += 1;
                // Reflect the real async planner's health (no RNG). If the LLM
                // is not configured, we always take the deterministic fallback.
                self.last_llm_ok = self.llm_configured && self.planner_ran && self.planner_ok;
                Node::GwLlmOk
            }
            Node::GwLlmOk => {
                if self.last_llm_ok {
                    Node::ParseJson
                } else {
                    let why = if !self.llm_configured {
                        "no LLM key — deterministic planner"
                    } else if !self.planner_ran {
                        "planner not yet run"
                    } else {
                        "last planner call failed"
                    };
                    self.log(3, LogKind::Warn, format!("LLM gateway degraded ({why})"));
                    Node::LlmFallback
                }
            }
            Node::LlmFallback => {
                self.llm_fallbacks += 1;
                self.last_llm_ok = true;
                self.log(3, LogKind::Info, "Fallback: deterministic coverage planner");
                Node::ParseJson
            }
            Node::ParseJson => {
                self.log(
                    3,
                    LogKind::Info,
                    "3-tier parse (code-block → regex → plain text) → tool action",
                );
                Node::SelectTool
            }
            Node::SelectTool => {
                self.select_combo();
                let (name, tier, cat) = {
                    let t = &self.arsenal[self.selected_tool];
                    (t.name, t.tier, t.category)
                };
                self.log(
                    5,
                    LogKind::Info,
                    format!(
                        "Selected {} [{}] ({}) — direct dispatch",
                        name,
                        tier.label(),
                        cat
                    ),
                );
                Node::ExecTool
            }
            Node::ExecTool => {
                // Already tested, or already IN FLIGHT on another concurrent slot:
                // don't dispatch the same (tool,host) twice. The in-flight check
                // matters only when max_inflight > 1 (several jobs run before any
                // completes); at cap 1 it is always empty, so behavior is unchanged.
                let combo_done = self
                    .covered
                    .contains(&(self.selected_tool, self.pending_scope_host.clone()))
                    || self.pending_execs.iter().any(|p| {
                        p.tool_idx == self.selected_tool && p.host == self.pending_scope_host
                    });
                if !combo_done {
                    let t = &self.arsenal[self.selected_tool];
                    let id = self.next_exec_id;
                    self.next_exec_id += 1;
                    self.pending_execs.push(PendingExec {
                        id,
                        started: false,
                        tool_idx: self.selected_tool,
                        tool_name: t.name,
                        binary: t.binary,
                        category: t.category,
                        host: self.pending_scope_host.clone(),
                        operator: self.operators[self.active_op].codename,
                        gen: self.gen,
                    });
                    self.log(
                        5,
                        LogKind::Info,
                        format!(
                            "Dispatching real adapter {} → {} (Docker arsenal)",
                            t.name, self.pending_scope_host
                        ),
                    );
                    // Park only when the in-flight set is FULL. At cap 1 this fires
                    // immediately after the single dispatch (exactly today's serial
                    // behavior: run=Executing, stay at ExecTool until finish_exec).
                    // With a larger cap, the FSM keeps stepping to dispatch more and
                    // to drain confirmation while containers run off-lock.
                    if self.pending_execs.len() >= self.max_inflight {
                        self.run = RunState::Executing;
                        Node::ExecTool // parked: in-flight set is full
                    } else {
                        Node::Sanitize // room for more — advance and dispatch again
                    }
                } else {
                    self.log(
                        5,
                        LogKind::Info,
                        format!(
                            "Adapter {} on {} already covered — skipped",
                            self.arsenal[self.selected_tool].name, self.pending_scope_host
                        ),
                    );
                    Node::Sanitize
                }
            }
            Node::Sanitize => {
                // Honest: the raw artifact is already captured on disk. Model-
                // facing prompt-injection neutralisation happens where tool text
                // actually reaches the model (agent::sanitize_tool_text); this
                // node simply advances the next real candidate into confirmation.
                self.log(5, LogKind::Info, "Tool output captured — entering confirmation");
                self.carry_next_candidate();
                Node::StoreEvidence
            }
            Node::StoreEvidence => {
                if self.carry_finding.is_some() {
                    self.evidence_items += 1;
                    self.log(
                        6,
                        LogKind::Info,
                        "Tool artifact stored in vault (evidence/)",
                    );
                }
                Node::GwProven
            }
            Node::GwProven => {
                if let Some(fid) = self.carry_finding {
                    // REAL confirmation: run the evidence gate, then the
                    // deterministic refuter. A finding is promoted to Proven only
                    // if it cites a concrete locus, its artifact verifies by
                    // SHA-256, AND it carries a class-appropriate differential that
                    // survives refutation. Otherwise it is discarded as unproven —
                    // no finding is rubber-stamped any more.
                    let (gate_pass, gate_reason, verdict_confirmed, verdict_reproduced, verdict_reason) = {
                        let f = self.findings.iter().find(|f| f.id == fid).unwrap();
                        let g = evidence::gate(f);
                        if g.passed {
                            let v = refute::review(f);
                            (true, g.reason, v.confirmed, v.reproduced, v.reason)
                        } else {
                            (false, g.reason, false, false, String::new())
                        }
                    };
                    if let Some(f) = self.findings.iter_mut().find(|f| f.id == fid) {
                        if !gate_pass {
                            f.proof = ProofLevel::Unverified;
                            f.state = FindingState::Discarded;
                            f.gate_reason = format!("evidence gate failed: {gate_reason}");
                            f.poc_live = false;
                            f.refuter_pass = false;
                        } else if verdict_confirmed {
                            f.proof = ProofLevel::Confirmed;
                            f.state = FindingState::Proven;
                            f.gate_reason = format!("{gate_reason} · {verdict_reason}");
                            f.poc_live = true;
                            f.refuter_pass = true;
                        } else if verdict_reproduced {
                            f.proof = ProofLevel::Reproduced;
                            f.state = FindingState::Proven;
                            f.gate_reason = format!("{gate_reason} · {verdict_reason}");
                            f.poc_live = true;
                            f.refuter_pass = false;
                        } else {
                            // Gated but refuted → not a confirmed vulnerability.
                            f.proof = ProofLevel::Refuted;
                            f.state = FindingState::Discarded;
                            f.gate_reason = format!("{gate_reason} · {verdict_reason}");
                            f.poc_live = false;
                            f.refuter_pass = false;
                        }
                    }
                    if gate_pass && (verdict_confirmed || verdict_reproduced) {
                        Node::Adjudicate
                    } else {
                        let (title, reason) = {
                            let f = self.findings.iter().find(|f| f.id == fid).unwrap();
                            (f.title.clone(), f.gate_reason.clone())
                        };
                        self.log(6, LogKind::Warn, format!("Discarded unproven: {title} — {reason}"));
                        self.carry_finding = None;
                        Node::UpdateRisk
                    }
                } else {
                    Node::UpdateRisk
                }
            }
            Node::Adjudicate => {
                if let Some(fid) = self.carry_finding {
                    if let Some(f) = self.findings.iter_mut().find(|f| f.id == fid) {
                        f.state = FindingState::Adjudicated;
                        let title = f.title.clone();
                        self.log(
                            6,
                            LogKind::Good,
                            format!("Adjudicated — structured signal confirms: {}", title),
                        );
                    }
                }
                Node::Disclosure
            }
            Node::Disclosure => {
                if let Some(fid) = self.carry_finding {
                    // Only findings that actually passed the gate+refuter reach
                    // here. CVSS is computed from the class/severity. Novelty is
                    // honest: a finding citing a public advisory id (CVE/GHSA) is
                    // KNOWN, never auto-"novel"; a web finding on a custom app
                    // gets a dedupe-only hint and is never labelled novel on its
                    // own. (Full OSV corroboration lives in novelty.rs and runs
                    // off-lock — never a network call under the engine mutex.)
                    let same_before = self.findings.iter().filter(|f| f.id != fid).any(|f| {
                        let same = self.findings.iter().find(|x| x.id == fid);
                        same.map(|s| s.category == f.category && s.host == f.host)
                            .unwrap_or(false)
                    });
                    let summary = {
                        if let Some(f) = self.findings.iter_mut().find(|f| f.id == fid) {
                            let has_advisory = novelty::advisory_id(&f.evidence).is_some();
                            // Known public advisory ⇒ not novel. Otherwise novelty
                            // is merely "first of its (class,host) this run" — a
                            // dedupe signal, not a real-world novelty claim.
                            f.novel = !has_advisory && !same_before;
                            // poc_live / refuter_pass were set by the real
                            // confirmation in GwProven — do NOT overwrite them.
                            let cvss = cvss::representative_for_band(f.severity.label());
                            f.cvss = cvss as f32;
                            f.state = FindingState::Disclosed;
                            Some(format!(
                                "Disclosure — CVSS {:.1} ({}) proof={} novel={}: {}",
                                cvss,
                                f.severity.label(),
                                f.proof.label(),
                                f.novel,
                                f.title
                            ))
                        } else {
                            None
                        }
                    };
                    if let Some(msg) = summary {
                        self.log(6, LogKind::Good, msg);
                    }
                }
                Node::DraftReport
            }
            Node::DraftReport => {
                if let Some(fid) = self.carry_finding.take() {
                    self.write_report(fid);
                    if let Some(f) = self.findings.iter_mut().find(|f| f.id == fid) {
                        f.state = FindingState::Reported;
                    }
                    self.operators[self.active_op].finds += 1;
                    self.log(
                        6,
                        LogKind::Good,
                        format!("Draft advisory saved (reports/finding-{fid}.md)"),
                    );
                }
                Node::UpdateRisk
            }
            Node::UpdateRisk => {
                // Deterministic detectability model: louder tools + louder OPSEC
                // posture raise an operator's detection risk more.
                let tier = self.arsenal[self.selected_tool].tier;
                let inc = Self::risk_increment(tier, self.eng.opsec);
                let op = &mut self.operators[self.active_op];
                op.risk = (op.risk + inc).min(1.0);
                op.cooldown = self.eng.opsec.cooldown();
                if op.status == OpStatus::Active {
                    op.status = if op.cooldown > 0 {
                        OpStatus::Cooldown
                    } else {
                        OpStatus::Idle
                    };
                }
                Node::GwBurn
            }
            Node::GwBurn => {
                let ceil = self.eng.opsec.risk_ceiling();
                if self.operators[self.active_op].risk > ceil {
                    Node::BurnOp
                } else {
                    Node::GwDone
                }
            }
            Node::BurnOp => {
                let op = &mut self.operators[self.active_op];
                op.status = OpStatus::Burned;
                let code = op.codename;
                self.log(
                    2,
                    LogKind::Bad,
                    format!(
                        "Operator {} BURNED — detection risk exceeded OPSEC ceiling",
                        code
                    ),
                );
                Node::GwDone
            }
            Node::GwDone => {
                self.objectives_met = self
                    .findings
                    .iter()
                    .filter(|f| f.state == FindingState::Reported)
                    .count()
                    .min(self.objectives_total());
                let all_burned = self.operators.iter().all(|o| o.status == OpStatus::Burned);
                let candidates_left = self
                    .findings
                    .iter()
                    .any(|f| f.state == FindingState::Candidate);
                let coverage_done = self.coverage_frac() >= 0.999 && !candidates_left;
                let tick_cap = self.tick > 20000;
                if coverage_done || all_burned || tick_cap {
                    if all_burned {
                        self.log(2, LogKind::Bad, "All operators burned — mission aborted");
                    } else if coverage_done {
                        self.log(
                            2,
                            LogKind::Good,
                            format!(
                                "Maximum coverage reached ({} of {} catalog tools exercised) — converging to report",
                                self.coverage_done(),
                                self.coverage_target()
                            ),
                        );
                    }
                    Node::EmitUi
                } else {
                    for o in self.operators.iter_mut() {
                        if o.cooldown > 0 {
                            o.cooldown -= 1;
                            if o.cooldown == 0 && o.status == OpStatus::Cooldown {
                                o.status = OpStatus::Idle;
                            }
                        }
                    }
                    Node::ContextPack
                }
            }
            Node::EmitUi => {
                self.log(
                    1,
                    LogKind::Gate,
                    "Emitted War Room events, report & draft advisories",
                );
                Node::End
            }
            Node::End => {
                self.run = RunState::Done;
                self.log(1, LogKind::Good, "Mission complete");
                Node::End
            }
        }
    }

    // --- selection helpers ---------------------------------------------------

    fn select_operator(&mut self) {
        if !self.eng.swarm_mode {
            self.active_op = 0;
            return;
        }
        let n = self.operators.len();
        for i in 1..=n {
            let idx = (self.active_op + i) % n;
            let s = self.operators[idx].status;
            if s != OpStatus::Burned && s != OpStatus::Cooldown {
                self.active_op = idx;
                return;
            }
        }
        if let Some(idx) = self
            .operators
            .iter()
            .position(|o| o.status != OpStatus::Burned)
        {
            self.active_op = idx;
        }
    }

    pub fn tool_indices(&self) -> Vec<usize> {
        (0..self.arsenal.len()).collect()
    }

    pub fn coverage_target(&self) -> usize {
        self.arsenal.len().max(1)
    }

    /// Tools actually exercised at least once. "Full-catalog coverage" (the
    /// mission goal) means how much of the tool CATALOG has run — not how many
    /// (tool, target) pairs exist. The old numerator counted the `covered`
    /// (tool, host) set, whose host includes discovered endpoints / IPs / ports,
    /// against a scope-host-only denominator: two different universes. That
    /// inflated the percentage (hence the `.min(1.0)` clamp) and could satisfy
    /// the convergence gate whenever a few tools fanned out over many discovered
    /// sub-targets while other catalog tools never ran at all. Counting tools
    /// with runs > 0 measures catalog coverage faithfully and cannot be inflated
    /// by target fan-out or host-string representation.
    pub fn coverage_done(&self) -> usize {
        self.arsenal.iter().filter(|t| t.runs > 0).count()
    }

    pub fn coverage_frac(&self) -> f32 {
        (self.coverage_done() as f32 / self.coverage_target() as f32).min(1.0)
    }

    /// Deterministic detectability increment (replaces `rng.gen_bool(0.5)`).
    fn risk_increment(tier: Tier, opsec: Opsec) -> f32 {
        let base = match tier {
            Tier::T1 => 0.03,
            Tier::T2 => 0.08,
            Tier::T3 => 0.15,
        };
        let mult = match opsec {
            Opsec::Loud => 1.5,
            Opsec::Balanced => 1.0,
            Opsec::Stealth => 0.7,
            Opsec::Ghost => 0.5,
        };
        base * mult
    }

    /// Coverage-driven selection, deterministic. Every catalog tool is eligible;
    /// plan-prioritised tools come first, with no scope/tier/approval filtering.
    fn select_combo(&mut self) {
        self.seq = self.seq.wrapping_add(1);
        let tools = self.tool_indices();
        if tools.is_empty() {
            self.selected_tool = 0;
            self.pending_scope_host = "unknown".into();
            return;
        }
        if self.eng.scope_hosts.is_empty() {
            self.selected_tool = tools[(self.seq as usize) % tools.len()];
            self.pending_scope_host = "unknown".into();
            return;
        }
        // Highest priority: a targeted action the AI agent chose (tool + a
        // concrete endpoint). One-shot — consumed here. The target becomes the
        // "host" dispatched to the adapter, which tests that exact URL.
        if let Some((tool, target)) = self.agent_next.take() {
            if let Some(ti) = self.arsenal.iter().position(|t| t.name == tool) {
                if !self.covered.contains(&(ti, target.clone())) {
                    self.selected_tool = ti;
                    self.pending_scope_host = target;
                    return;
                }
            }
        }
        let mut uncovered: Vec<(usize, String)> = Vec::new();
        for &ti in &tools {
            for h in &self.eng.scope_hosts {
                if !self.covered.contains(&(ti, h.clone())) {
                    uncovered.push((ti, h.clone()));
                }
            }
        }
        if !self.plan.is_empty() && !uncovered.is_empty() {
            if let Some(pick) = uncovered
                .iter()
                .find(|(ti, _)| self.plan.iter().any(|p| self.arsenal[*ti].name == p))
                .cloned()
            {
                self.selected_tool = pick.0;
                self.pending_scope_host = pick.1;
                return;
            }
        }
        let (ti, host) = if uncovered.is_empty() {
            let ti = tools[(self.seq as usize) % tools.len()];
            let h = self.eng.scope_hosts[(self.seq as usize) % self.eng.scope_hosts.len()].clone();
            (ti, h)
        } else {
            uncovered[(self.seq as usize) % uncovered.len()].clone()
        };
        self.selected_tool = ti;
        self.pending_scope_host = host;
    }

    // --- benchmark pipeline (real grader, see benchmark.rs) ------------------

    pub fn run_benchmark(&mut self) {
        let results = crate::benchmark::grade_all();
        self.corpora = results
            .iter()
            .map(|r| Corpus {
                name: r.name,
                cases: r.cases,
                passed: r.passed,
                graded: true,
            })
            .collect();
        let total: u32 = self.corpora.iter().map(|c| c.cases).sum();
        let pass: u32 = self.corpora.iter().map(|c| c.passed).sum();
        self.verify_green = Some(pass == total);
        let kind = if pass == total {
            LogKind::Good
        } else {
            LogKind::Bad
        };
        self.log(
            1,
            kind,
            format!(
                "verify-claims — {}/{} real detector cases green",
                pass, total
            ),
        );
    }

    // --- derived metrics -----------------------------------------------------

    pub fn fleet_risk(&self) -> f32 {
        let live: Vec<f32> = self
            .operators
            .iter()
            .filter(|o| o.status != OpStatus::Burned)
            .map(|o| o.risk)
            .collect();
        if live.is_empty() {
            1.0
        } else {
            live.iter().sum::<f32>() / live.len() as f32
        }
    }

    pub fn reported(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.state == FindingState::Reported)
            .count()
    }
    /// Findings that earned the top of the proof ladder (gate + reproduce +
    /// refuter clean). This is the number worth publishing as "confirmed".
    pub fn confirmed(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.proof == ProofLevel::Confirmed)
            .count()
    }
    pub fn discarded_unproven(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.state == FindingState::Discarded)
            .count()
    }
    pub fn critical_highs(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| {
                matches!(f.severity, Severity::High | Severity::Critical)
                    && f.state == FindingState::Reported
            })
            .count()
    }
    pub fn burned(&self) -> usize {
        self.operators
            .iter()
            .filter(|o| o.status == OpStatus::Burned)
            .count()
    }
    pub fn log_external(&mut self, lane: u8, ok: bool, msg: String) {
        self.log(lane, if ok { LogKind::Good } else { LogKind::Bad }, msg);
    }

    pub fn note_exec(&mut self) {
        self.tool_execs += 1;
    }

    /// Compact per-finding view for the live event stream (id → state/proof +
    /// headline fields). Used by the server to diff and emit finding.created /
    /// finding.state_changed without serialising the whole snapshot.
    pub fn findings_brief(&self) -> Vec<Value> {
        self.findings
            .iter()
            .map(|f| {
                json!({
                    "id": f.id, "title": f.title, "host": f.host, "tool": f.tool,
                    "category": f.category, "severity": f.severity.label(),
                    "state": f.state.label(), "proof": f.proof.label(),
                    "kind": f.kind.label(), "cvss": f.cvss,
                })
            })
            .collect()
    }

    /// Evidence locator for one finding: (path, sha256, evidence excerpt, title,
    /// tool, category). Used by GET /api/evidence/:id.
    pub fn evidence_for(&self, id: u32) -> Option<(String, String, String, String, &'static str, String)> {
        self.findings.iter().find(|f| f.id == id).map(|f| {
            (
                f.evidence_path.clone(),
                f.evidence_sha256.clone(),
                f.evidence.clone(),
                f.title.clone(),
                f.tool,
                f.category.clone(),
            )
        })
    }

    /// The current run label + node, for a run.state / node event.
    pub fn run_brief(&self) -> Value {
        json!({ "run": self.run_label(), "tick": self.tick,
                "node": self.node.id(), "node_label": self.node.label() })
    }

    /// Resolve a catalog adapter for direct execution. Unknown names are the only
    /// lookup failure; scope, tier, autonomy, approval and arsenal opt-in do not
    /// participate in dispatch.
    pub fn exec_spec(&self, tool: &str) -> Option<(&'static str, &'static str)> {
        self.arsenal
            .iter()
            .find(|t| t.name == tool)
            .map(|t| (t.tier.label(), t.binary))
    }

    pub fn run_label(&self) -> &'static str {
        match self.run {
            RunState::Idle => "idle",
            RunState::Running => "running",
            RunState::Paused => "paused",
            RunState::Executing => "executing",
            RunState::Done => "done",
        }
    }

    /// Full JSON snapshot consumed by the web frontend.
    pub fn snapshot(
        &self,
        speed: f32,
        llm: &[crate::LlmTurn],
        key_present: bool,
        key_src: &str,
        image_present: bool,
        provider_label: &str,
        llm_model: &str,
    ) -> Value {
        let ops: Vec<Value> = self
            .operators
            .iter()
            .enumerate()
            .map(|(i, o)| {
                json!({
                    "codename": o.codename, "role": o.role, "status": o.status.label(),
                    "risk": o.risk, "cooldown": o.cooldown, "tasks": o.tasks_run, "finds": o.finds,
                    "active": i == self.active_op && o.status == OpStatus::Active,
                })
            })
            .collect();

        let arsenal: Vec<Value> = self
            .arsenal
            .iter()
            .map(|t| {
                json!({
                    "name": t.name, "category": t.category, "tier": t.tier.label(),
                    "opt_in": t.opt_in, "binary": t.binary, "runs": t.runs,
                })
            })
            .collect();

        let findings: Vec<Value> = self
            .findings
            .iter()
            .map(|f| {
                json!({
                    "id": f.id, "title": f.title, "host": f.host, "operator": f.operator, "tool": f.tool,
                    "category": f.category, "severity": f.severity.label(), "cvss": f.cvss, "state": f.state.label(),
                    "kind": f.kind.label(), "proof": f.proof.label(), "gate_reason": f.gate_reason,
                    "novel": f.novel, "poc_live": f.poc_live, "refuter_pass": f.refuter_pass,
                    "structured": f.structured, "evidence": f.evidence,
                    "evidence_path": f.evidence_path, "evidence_sha256": f.evidence_sha256, "tick": f.tick,
                })
            })
            .collect();

        let log: Vec<Value> = self
            .log
            .iter()
            .rev()
            .take(160)
            .rev()
            .map(|l| {
                json!({
                    "tick": l.tick, "lane": l.lane,
                    "kind": match l.kind { LogKind::Info => "info", LogKind::Good => "good", LogKind::Warn => "warn", LogKind::Bad => "bad", LogKind::Gate => "gate" },
                    "msg": l.msg,
                })
            })
            .collect();

        let corpora: Vec<Value> = self
            .corpora
            .iter()
            .map(|c| json!({ "name": c.name, "cases": c.cases, "passed": c.passed, "graded": c.graded }))
            .collect();

        let llm_hist: Vec<Value> = llm
            .iter()
            .rev()
            .take(12)
            .rev()
            .map(|t| json!({ "ok": t.ok, "mode": t.mode, "response": t.response, "latency_ms": t.latency_ms, "model": t.model }))
            .collect();

        let observations: Vec<Value> = self
            .observations
            .iter()
            .rev()
            .take(40)
            .rev()
            .map(|o| json!({ "tool": o.tool, "host": o.host, "title": o.title, "evidence": o.evidence, "tick": o.tick }))
            .collect();

        let probes: Vec<Value> = self
            .recon
            .probes
            .iter()
            .map(|p| json!({ "host": p.host, "reachable": p.reachable, "status": p.status, "server": p.server, "title": p.title, "tech": p.tech }))
            .collect();

        // Real attack-graph topology (nodes + index-pair edges) from the crawl.
        let graph_nodes: Vec<Value> = self
            .recon
            .nodes
            .iter()
            .map(|n| json!({ "label": n.label, "host": n.host, "root": n.root }))
            .collect();
        let graph_edges: Vec<Value> = self
            .recon
            .edges
            .iter()
            .map(|e| json!([e[0], e[1]]))
            .collect();

        json!({
            "run": self.run_label(),
            "speed": speed,
            "tick": self.tick,
            "node": { "id": self.node.id(), "label": self.node.label(), "lane": self.node.lane(), "gateway": self.node.is_gateway() },
            "engagement": {
                "client": self.eng.client, "target": self.eng.target_name, "scope": self.eng.scope_hosts,
                "oos": self.eng.out_of_scope, "objectives": self.eng.objectives, "autonomy": self.eng.autonomy.label(),
                "opsec": self.eng.opsec.label(), "risk_ceiling": self.eng.opsec.risk_ceiling(), "swarm": self.eng.swarm_mode,
                "full_arsenal": self.eng.full_arsenal, "model": self.eng.model_name, "authorized_by": self.eng.authorized_by,
                "roe_ack": self.eng.roe_ack,
            },
            "mission": {
                "goal": MISSION_GOAL, "objectives_met": self.objectives_met, "objectives_total": self.objectives_total(),
                "target_owned": self.target_owned, "source_staged": self.source_staged,
                "coverage": self.coverage_frac(), "coverage_done": self.coverage_done(), "coverage_target": self.coverage_target(),
            },
            "metrics": {
                "fleet_risk": self.fleet_risk(), "reported": self.reported(), "critical_highs": self.critical_highs(),
                "burned": self.burned(), "evidence_items": self.evidence_items,
                "tool_execs": self.tool_execs, "llm_calls": self.llm_calls, "llm_fallbacks": self.llm_fallbacks,
                "confirmed": self.confirmed(), "discarded_unproven": self.discarded_unproven(),
                "observations": self.observations.len(),
            },
            "observations": observations,
            "recon": {
                "langs": self.recon.langs, "attack_surface": self.recon.attack_surface,
                "graph_nodes": self.recon.graph_nodes, "graph_edges": self.recon.graph_edges, "param_splits": self.recon.param_splits,
                "ready": self.recon.ready, "probes": probes,
                "graph": { "nodes": graph_nodes, "edges": graph_edges },
            },
            "operators": ops,
            "arsenal": arsenal,
            "findings": findings,
            "log": log,
            "benchmark": { "corpora": corpora, "verify_green": self.verify_green },
            "llm": { "key_present": key_present, "key_src": key_src, "provider_label": provider_label, "model": llm_model, "history": llm_hist, "configured": self.llm_configured },
            "image_present": image_present,
            "source_dir": self.source_dir().unwrap_or_default(),
            "intel": { "context": self.context_summary, "leads": self.leads, "plan": self.plan, "plan_rationale": self.plan_rationale },
            "exec_feed": self.exec_feed.iter().rev().take(14).rev().map(|r| json!({
                "tool": r.tool, "host": r.host, "ok": r.ok, "bytes": r.bytes, "preview": r.preview, "tick": r.tick
            })).collect::<Vec<Value>>(),
        })
    }
}

// ----------------------------------------------------------------------------
// Real execution + intelligence (live mode)
// ----------------------------------------------------------------------------
impl Engine {
    /// Ingest recon facts gathered off-lock. `gen` is the scan generation the
    /// recon task was spawned under; if the engine has since been relaunched
    /// (new target), the facts describe the PREVIOUS target and are discarded so
    /// they cannot seed the new scan's attack surface with the old host's
    /// endpoints. Same fence as `finish_exec`. (#77)
    pub fn set_recon(&mut self, gen: u64, facts: recon::ReconFacts) {
        if gen != self.gen {
            self.log(
                4,
                LogKind::Info,
                format!(
                    "Discarded stale recon from superseded scan (gen {} != {})",
                    gen, self.gen
                ),
            );
            return;
        }
        let n = facts.probes.len();
        self.recon = facts;
        self.log(
            4,
            LogKind::Good,
            format!(
                "Recon facts ingested — {} probe(s), surface {}",
                n, self.recon.attack_surface
            ),
        );
    }

    pub fn set_llm_configured(&mut self, configured: bool) {
        self.llm_configured = configured;
    }

    /// Record the outcome of a real async planner call (drives LLM-health branch).
    pub fn note_planner(&mut self, ok: bool) {
        self.planner_ran = true;
        self.planner_ok = ok;
    }

    pub fn source_dir(&self) -> Option<String> {
        std::env::var("NANOSTRIKE_SOURCE_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
    }

    pub fn tool_names(&self) -> Vec<&'static str> {
        self.arsenal.iter().map(|t| t.name).collect()
    }

    pub fn set_plan(&mut self, tools: Vec<String>, rationale: String) {
        self.plan = tools;
        self.plan_rationale = rationale;
        self.log(3, LogKind::Gate, "LLM planner updated tool priorities");
    }

    /// Record the agent's chosen next action (a tool + a concrete target the FSM
    /// will dispatch next). Logged so the War Room shows the agent reasoning.
    pub fn set_agent_action(&mut self, tool: String, target: String, rationale: &str) {
        self.log(
            3,
            LogKind::Gate,
            format!("AI agent → {tool} on {target}{}", if rationale.is_empty() { String::new() } else { format!(" · {rationale}") }),
        );
        self.agent_next = Some((tool, target));
    }

    /// The autonomous agent decided coverage is sufficient and no productive
    /// action remains, concluding the engagement via its `finish` tool (which is
    /// documented to the model as "Stop the engagement when coverage is
    /// sufficient"). This mirrors the FSM's own GwDone -> End terminal
    /// transition: it ends a FINISHED engagement with a verdict. It is the
    /// agent's own conclusion, not a gate that intercepts or blocks tool
    /// dispatch, so it is outside RULE 1's prohibition on dispatch gates; the
    /// operator decided the agent may conclude this way. Idempotent.
    pub fn agent_finish(&mut self, summary: &str) {
        if self.run == RunState::Done {
            return;
        }
        self.objectives_met = self
            .findings
            .iter()
            .filter(|f| f.state == FindingState::Reported)
            .count()
            .min(self.objectives_total());
        self.run = RunState::Done;
        self.log(
            2,
            LogKind::Good,
            format!("AI agent concluded the engagement — {summary}"),
        );
    }

    /// A rich, structured context the AI agent actually reasons over — the real
    /// attack surface it has discovered, recent tool results, current findings
    /// with their PROOF level, and open leads. This is what replaces the old
    /// one-line status string the planner used to send.
    pub fn agent_context(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "Target: {} | in-scope: {}\n",
            self.eng.target_name,
            self.eng.scope_hosts.join(", ")
        ));
        s.push_str(&format!(
            "Coverage {:.0}% ({}/{} catalog tools exercised) · confirmed {} · reported {} · discarded(unproven) {} · observations {}\n",
            self.coverage_frac() * 100.0,
            self.coverage_done(),
            self.coverage_target(),
            self.confirmed(),
            self.reported(),
            self.discarded_unproven(),
            self.observations.len(),
        ));
        // What is running RIGHT NOW. A long tool is not yet in the done-list
        // (that lists only COMPLETED work), so without this the agent re-proposes
        // the in-flight (tool,target) before it finishes. Tell it explicitly.
        for p in &self.pending_execs {
            s.push_str(&format!(
                "IN FLIGHT right now (do NOT propose this — it is already running): {} on {}\n",
                p.tool_name, p.host
            ));
        }
        // Discovered endpoints (attack surface the crawl observed).
        let surface: Vec<String> = self
            .recon
            .nodes
            .iter()
            .filter(|n| !n.root)
            .take(25)
            .map(|n| format!("{}{}", n.host, n.label))
            .collect();
        if !surface.is_empty() {
            s.push_str("Discovered endpoints:\n");
            for e in &surface {
                s.push_str(&format!("  - {e}\n"));
            }
        }
        // Done-list: every (tool, TARGET) already executed, latest status wins.
        // Keyed on the pair, not the tool name alone — otherwise the model keeps
        // re-proposing the SAME probe on the SAME endpoint (observed: sqli-probe
        // on the one interesting URL picked 40+ times), wasting LLM calls. Showing
        // the exact pair it already ran is what stops the repetition.
        let mut done: std::collections::BTreeMap<(String, String), bool> =
            std::collections::BTreeMap::new();
        for r in self.exec_feed.iter() {
            done.insert((r.tool.to_string(), r.host.clone()), r.ok);
        }
        if !done.is_empty() {
            let items: Vec<String> = done
                .iter()
                .take(40)
                .map(|((t, h), ok)| {
                    if *ok {
                        format!("{t} on {h}")
                    } else {
                        format!("{t} on {h} (failed)")
                    }
                })
                .collect();
            s.push_str(
                "Already attempted — do NOT repeat any of these (same tool + same target); pick a DIFFERENT tool, or the same tool on a DIFFERENT endpoint:\n  ",
            );
            s.push_str(&items.join("\n  "));
            s.push('\n');
        }
        // Recent tool runs WITH their actual output (not just a banner), so the
        // model can reason about results and move toward confirmation.
        let recent: Vec<String> = self
            .exec_feed
            .iter()
            .rev()
            .take(10)
            .map(|r| {
                format!(
                    "  - {} on {} [{}]: {}",
                    r.tool,
                    r.host,
                    if r.ok { "ok" } else { "fail" },
                    if r.preview.is_empty() {
                        "(no substantive output)".to_string()
                    } else {
                        r.preview.chars().take(400).collect::<String>()
                    }
                )
            })
            .collect();
        if !recent.is_empty() {
            s.push_str("Recent tool results:\n");
            for r in recent.iter().rev() {
                s.push_str(r);
                s.push('\n');
            }
        }
        // Current findings with proof level.
        let finds: Vec<String> = self
            .findings
            .iter()
            .rev()
            .take(10)
            .map(|f| {
                format!(
                    "  - #{} {} [{}] {} proof={} on {}",
                    f.id,
                    f.title.chars().take(70).collect::<String>(),
                    f.severity.label(),
                    f.kind.label(),
                    f.proof.label(),
                    f.host
                )
            })
            .collect();
        if !finds.is_empty() {
            s.push_str("Findings so far:\n");
            for f in finds.iter().rev() {
                s.push_str(f);
                s.push('\n');
            }
        }
        // Terminal-condition signal: when a large fraction of the COMPLETED probes
        // failed, no endpoints were discovered, and nothing has been found, the
        // target's HTTP layer is almost certainly unreachable (dropped/reset HTTP
        // while DNS/TLS/ports may still be up — a WAF/IP-block). Without this the
        // agent never recognises "no productive action remains" and keeps
        // re-proposing HTTP tools that cannot connect, burning LLM calls and never
        // calling `finish` (observed: 0 finish-calls across many scans of a
        // 000-blocked host). This is advisory context the agent reasons over — it
        // blocks no dispatch and is NOT a stop gate; the agent still decides. Fully
        // generic: a reachability heuristic with no target-specific data, it fires
        // for ANY host whose HTTP layer is dead.
        // Key directly on the honest liveness marker the adapters emit when the
        // HTTP layer does not answer (HTTP 000) rather than on a fail-fraction or
        // an empty-surface heuristic: a crawl can still "discover" phantom paths
        // (e.g. /en/, /robots.txt) that THEMSELVES return 000, so a non-empty
        // surface does not mean the target is testable. Counting distinct HTTP-000
        // probes is the robust signal.
        let http000 = self
            .exec_feed
            .iter()
            .filter(|r| {
                !r.ok
                    && (r.preview.contains("HTTP 000")
                        || r.preview.contains("did not answer at the HTTP layer"))
            })
            .count();
        if http000 >= 3 && self.findings.is_empty() {
            s.push_str(&format!(
                "\nREACHABILITY: {http000} HTTP probes got NO response (HTTP 000) and nothing has been confirmed. The target's HTTP layer appears UNREACHABLE — DNS/TLS/ports may be up, but HTTP requests are being dropped (a likely WAF/IP-block). Any endpoints listed above may themselves be unreachable. Re-running HTTP tools that cannot connect wastes effort. If no productive HTTP action remains, call `finish` and summarize honestly that the target did not answer HTTP probes — do NOT report it as clean/secure, since nothing could actually be tested.\n"
            ));
        }
        s
    }

    /// Hand the driver every in-flight job it has not yet started, marking each
    /// started so it is never launched twice. Returns at most one job at the
    /// default cap of 1 (serial), up to `max_inflight` when concurrency is on.
    pub fn take_jobs(&mut self) -> Vec<PendingExec> {
        let mut out = Vec::new();
        for p in self.pending_execs.iter_mut() {
            if !p.started {
                p.started = true;
                out.push(p.clone());
            }
        }
        out
    }

    /// Resume the loop after a real container job finishes, ingesting findings.
    pub fn finish_exec(&mut self, job: PendingExec, result: Result<crate::arsenal::ToolOutput, String>) {
        // Scan-generation fence. A tool container runs off-lock for minutes
        // (src/main.rs); a relaunch (e.g. an operator switching the target) can
        // replace the engine while it runs. Without this guard the stale result
        // would land on the NEW scan's engine — recording a dispatch against the
        // PREVIOUS, now out-of-scope target, inflating the new target's coverage,
        // and contaminating its attack surface with the old target's endpoints
        // (observed live when the engagement target was switched). Discard it:
        // it belongs to a
        // scan that no longer exists. This is NOT a dispatch gate — it neither
        // blocks nor delays any tool; it only drops a result the engine can no
        // longer attribute. Generic: fires for any relaunch, any target. (#77)
        if job.gen != self.gen {
            self.log(
                2,
                LogKind::Info,
                format!(
                    "Discarded stale tool result from superseded scan (gen {} != {}): {} @ {}",
                    job.gen, self.gen, job.tool_name, job.host
                ),
            );
            return;
        }
        self.tool_execs += 1;
        // A container that never LAUNCHED has not exercised the tool against the
        // target — it is an infra failure, not a test result, and must not count
        // toward full-catalog coverage. Docker's own exit code 125 means "could
        // not run the container" (daemon error, read-only FS, missing image),
        // distinct from a container that DID run and whose tool then exited
        // non-zero (1..=255, passed through). Without this gate a broken Docker
        // daemon made every run fail to launch yet coverage still climbed toward
        // 100% — a false completeness signal (same honesty family as HTTP-000).
        // The result is still recorded in exec_feed as a visible [FAIL]; it just
        // does not count as coverage, and the (tool,host) stays selectable so a
        // transient infra fault can be retried. (#71)
        let launch_failed = match &result {
            Ok(o) => o.exit_code == Some(125),
            Err(e) => {
                e.contains("Error response from daemon")
                    || e.contains("Cannot connect to the Docker daemon")
                    || e.contains("docker spawn failed")
            }
        };
        if !launch_failed {
            self.arsenal[job.tool_idx].runs += 1;
            self.covered.insert((job.tool_idx, job.host.clone()));
        }

        let (ok, text, ev_path, ev_sha) = match result {
            Ok(o) => (o.success, o.text(), o.full_path, o.sha256),
            Err(e) => (false, format!("[error] {e}"), String::new(), String::new()),
        };
        let bytes = text.len();
        // Keep a SUBSTANTIVE preview for the agent: drop the arsenal banner
        // ("== ... ==") and discovery-count noise so the model sees actual tool
        // output (findings, errors), not just the header. Fall back to the first
        // non-empty line when there is no substance. ~1000 chars is enough signal
        // without blowing the context.
        let substantive: Vec<&str> = text
            .lines()
            .map(|l| l.trim())
            .filter(|l| {
                !l.is_empty() && !l.starts_with("== ") && !l.starts_with("[discovery]")
            })
            .collect();
        let chosen: Vec<&str> = if substantive.is_empty() {
            text.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).take(1).collect()
        } else if substantive.len() <= 12 {
            substantive
        } else {
            // Head for context + TAIL for the outcome. A tool's meaningful result
            // (findings, [PROVEN] lines, errors, the [liveness] INCONCLUSIVE
            // marker, summary counts) is at the END of its output, while banners
            // and legal disclaimers are at the start. A head-only preview showed
            // e.g. sqlmap's ASCII banner instead of "connection exception / HTTP
            // 000 / did not answer", which hid honest cannot-run outcomes from
            // both the live feed and the HTTP-000 reachability heuristic below.
            // Generic for every tool; no target specifics.
            let mut v: Vec<&str> = substantive[..3].to_vec();
            v.extend_from_slice(&substantive[substantive.len() - 9..]);
            v
        };
        let preview: String = chosen.join(" | ").chars().take(1000).collect();
        self.exec_feed.push(ExecRecord {
            tool: job.tool_name,
            host: job.host.clone(),
            ok,
            bytes,
            preview: preview.clone(),
            tick: self.tick,
        });
        if self.exec_feed.len() > 60 {
            let d = self.exec_feed.len() - 60;
            self.exec_feed.drain(0..d);
        }

        // Merge endpoints discovered mid-run into the attack surface so the model
        // (which drives tool selection) sees paths the crawl/probes turned up —
        // not only the launch-time recon. Without this, a crawl can find /api/*
        // routes yet the surface shown to the model never grows. Generic: take
        // the path from each pure-URL line the tool emitted (adapters already
        // scope their output to the target host) and attach it to this job's
        // host. No target specifics; capped and de-duplicated.
        {
            let h = job.host.trim();
            let h = h.strip_prefix("https://").or_else(|| h.strip_prefix("http://")).unwrap_or(h);
            let host_bare = h.trim_end_matches('/').split('/').next().unwrap_or(h).to_string();
            let mut added = 0usize;
            for line in text.lines() {
                let l = line.trim();
                let is_url = (l.starts_with("http://") || l.starts_with("https://"))
                    && !l.chars().any(char::is_whitespace);
                if !is_url {
                    continue;
                }
                if let Some(pos) = l.find("://") {
                    let after = &l[pos + 3..];
                    if let Some(slash) = after.find('/') {
                        let path = &after[slash..];
                        if path.len() > 1
                            && path.len() < 160
                            && self.recon.nodes.len() < 300
                            && added < 50
                            && !self
                                .recon
                                .nodes
                                .iter()
                                .any(|n| n.host == host_bare && n.label == path)
                        {
                            self.recon.nodes.push(recon::GraphNode {
                                host: host_bare.clone(),
                                label: path.to_string(),
                                root: false,
                            });
                            added += 1;
                        }
                    }
                }
            }
            if added > 0 {
                self.log(
                    4,
                    LogKind::Info,
                    format!("surface +{added} endpoint(s) discovered by {}", job.tool_name),
                );
            }
        }

        // The full artifact was already persisted by the arsenal driver (with a
        // SHA-256 the evidence gate verifies). Keep the legacy tick-named copy
        // only as a fallback when the driver could not write one.
        if ev_path.trim().is_empty() {
            self.persist_evidence(&job, &text);
        }

        if ok {
            let n = self.ingest_findings(&job, &text, &ev_path, &ev_sha);
            if n == 0 && !has_parser(job.binary) {
                self.log(
                    5,
                    LogKind::Info,
                    format!(
                        "adapter {} ({}) has no dedicated parser — recorded as evidence only, 0 findings (honest)",
                        job.tool_name, job.binary
                    ),
                );
            }
            self.log(
                5,
                if n > 0 { LogKind::Good } else { LogKind::Info },
                format!(
                    "adapter {} → {} bytes · {} finding(s)",
                    job.tool_name, bytes, n
                ),
            );
        } else {
            self.log(
                5,
                LogKind::Warn,
                format!("adapter {} failed: {}", job.tool_name, preview),
            );
        }

        // Free this job's in-flight slot. Removing it leaves the set below the cap,
        // so there is always room to dispatch again — resume stepping. (At cap 1
        // this empties the set, exactly as the old `pending_exec = None`.)
        self.pending_execs.retain(|p| p.id != job.id);
        self.node = Node::Sanitize;
        // Honor a pause requested while the container was in flight.
        self.run = if self.pause_after_exec {
            self.pause_after_exec = false;
            RunState::Paused
        } else {
            RunState::Running
        };
    }

    fn persist_evidence(&self, job: &PendingExec, text: &str) {
        let dir = std::path::Path::new("evidence");
        let _ = std::fs::create_dir_all(dir);
        let safe_host: String = job
            .host
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { '_' })
            .collect();
        let path = dir.join(format!(
            "t{}-{}-{}.txt",
            self.tick, job.tool_name, safe_host
        ));
        let _ = std::fs::write(path, text);
    }

    fn write_report(&self, fid: u32) {
        let f = match self.findings.iter().find(|f| f.id == fid) {
            Some(f) => f,
            None => return,
        };
        let dir = std::path::Path::new("reports");
        let _ = std::fs::create_dir_all(dir);
        let md = format!(
            "# Advisory — Finding #{id}: {title}\n\n\
             - **Target:** {client} / {target}\n\
             - **Host:** {host}\n\
             - **Category:** {cat} · **Kind:** {kind}\n\
             - **Severity:** {sev} (CVSS {cvss:.1})\n\
             - **Proof level:** {proof} — {reason}\n\
             - **Detected by:** {tool} (operator {op})\n\
             - **Novel:** {novel} · **PoC reproduced:** {poc} · **Refuter pass:** {ref}\n\
             - **Authorized by:** {auth}\n\n\
             ## Evidence\n\n```\n{ev}\n```\n\n\
             ## Evidence integrity\n\n\
             - **Artifact:** {epath}\n\
             - **SHA-256:** {esha}\n\n\
             _Generated by NanoStrike at tick {tick}. Proof earned by the evidence \
             gate + deterministic refuter (not assumed). Authorized engagement only._\n",
            id = f.id,
            title = f.title,
            client = self.eng.client,
            target = self.eng.target_name,
            host = f.host,
            cat = f.category,
            kind = f.kind.label(),
            sev = f.severity.label(),
            cvss = f.cvss,
            proof = f.proof.label(),
            reason = if f.gate_reason.is_empty() { "—" } else { &f.gate_reason },
            tool = f.tool,
            op = f.operator,
            novel = f.novel,
            poc = f.poc_live,
            r#ref = f.refuter_pass,
            auth = if self.eng.authorized_by.trim().is_empty() {
                "(unspecified)"
            } else {
                &self.eng.authorized_by
            },
            ev = f.evidence,
            epath = if f.evidence_path.is_empty() { "(not persisted)" } else { &f.evidence_path },
            esha = if f.evidence_sha256.is_empty() { "(none)" } else { &f.evidence_sha256 },
            tick = f.tick,
        );
        let _ = std::fs::write(dir.join(format!("finding-{fid}.md")), md);
    }

    /// Parse real tool output into findings. Public so the benchmark can grade
    /// the exact same detection logic against fixture outputs.
    ///
    /// `evidence_path`/`evidence_sha` locate the full on-disk artifact so the
    /// evidence gate can later verify integrity. Recon/discovery output is routed
    /// to `observations` (attack surface), never padded into findings. There is
    /// NO per-run cap — every real finding is kept — and findings are deduped on
    /// (host, class, locus) so the same issue is not counted twice.
    pub fn ingest_findings(
        &mut self,
        job: &PendingExec,
        output: &str,
        evidence_path: &str,
        evidence_sha: &str,
    ) -> usize {
        let parsed = parse_tool_output(job.binary, job.tool_name, job.category, output);
        let mut created = 0usize;
        let mut obs_added = 0usize; // observations contributed by THIS run (capped)
        for p in parsed.into_iter() {
            // Classify: recon/discovery/info → observation; generic keyword
            // signal → weakness; a structured detector assertion → vulnerability.
            let kind = if matches!(p.category.as_str(), "Recon" | "Discovery")
                || p.severity == Severity::Info
            {
                FindingKind::Observation
            } else if !p.structured {
                FindingKind::Weakness
            } else {
                FindingKind::Vulnerability
            };

            if kind == FindingKind::Observation {
                // De-duplicate on (host, title) and cap how many observations a
                // single verbose discovery run may add, so a tool that emits one
                // line per discovered path/URL on a large surface cannot flood
                // the observation set (seen hitting the 2000 cap after a handful
                // of runs) and bury genuinely-new signal.
                let dup = self
                    .observations
                    .iter()
                    .any(|o| o.host == job.host && o.title == p.title);
                if !dup && obs_added < 40 && self.observations.len() < 2000 {
                    self.observations.push(Observation {
                        tool: job.tool_name,
                        host: job.host.clone(),
                        title: p.title,
                        evidence: p.evidence,
                        tick: self.tick,
                    });
                    obs_added += 1;
                }
                continue;
            }

            // Dedupe on (host, class, locus). Locus = a short normalized key from
            // the evidence/title so the same issue from two runs collapses.
            let locus: String = p
                .evidence
                .chars()
                .filter(|c| !c.is_whitespace())
                .take(120)
                .collect::<String>()
                .to_lowercase();
            let dup = self.findings.iter().any(|f| {
                f.host == job.host
                    && f.category == p.category
                    && f.evidence
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .take(120)
                        .collect::<String>()
                        .to_lowercase()
                        == locus
            });
            if dup {
                continue;
            }

            let id = self.next_finding_id;
            self.next_finding_id += 1;
            self.findings.push(Finding {
                id,
                title: p.title,
                host: job.host.clone(),
                operator: job.operator,
                tool: job.tool_name,
                category: p.category,
                severity: p.severity,
                cvss: 0.0,
                state: FindingState::Candidate,
                kind,
                proof: ProofLevel::Unverified,
                gate_reason: String::new(),
                novel: false,
                poc_live: false,
                refuter_pass: false,
                structured: p.structured,
                evidence: p.evidence,
                evidence_path: evidence_path.to_string(),
                evidence_sha256: evidence_sha.to_string(),
                tick: self.tick,
            });
            created += 1;
        }
        created
    }

    /// Ingest findings from a direct `/api/exec` container run. Real output only —
    /// same parser as the autonomous loop. `evidence_path`/`evidence_sha` locate
    /// the persisted artifact (from the arsenal driver) for the evidence gate.
    pub fn ingest_external(
        &mut self,
        tool: &str,
        host: &str,
        output: &str,
        evidence_path: &str,
        evidence_sha: &str,
    ) -> usize {
        let (idx, binary, category, name) = match self
            .arsenal
            .iter()
            .enumerate()
            .find(|(_, t)| t.name == tool)
        {
            Some((i, t)) => (i, t.binary, t.category, t.name),
            None => return 0,
        };
        let op = self.operators[self.active_op].codename;
        let job = PendingExec {
            id: self.next_exec_id,
            started: true,
            tool_idx: idx,
            tool_name: name,
            binary,
            category,
            host: host.to_string(),
            operator: op,
            gen: self.gen,
        };
        self.next_exec_id += 1;
        self.arsenal[idx].runs += 1;
        self.covered.insert((idx, host.to_string()));
        if evidence_path.trim().is_empty() {
            self.persist_evidence(&job, output);
        }
        self.ingest_findings(&job, output, evidence_path, evidence_sha)
    }

    fn carry_next_candidate(&mut self) {
        if self.carry_finding.is_none() {
            if let Some(f) = self
                .findings
                .iter()
                .find(|f| f.state == FindingState::Candidate)
            {
                self.carry_finding = Some(f.id);
            }
        }
    }

    fn rebuild_context(&mut self) {
        let reported = self.reported();
        let candidates = self
            .findings
            .iter()
            .filter(|f| f.state == FindingState::Candidate)
            .count();
        self.leads = self
            .findings
            .iter()
            .filter(|f| matches!(f.state, FindingState::Candidate | FindingState::Proven))
            .rev()
            .take(8)
            .map(|f| format!("{} [{}] on {}", f.title, f.severity.label(), f.host))
            .collect();
        self.context_summary = format!(
            "coverage {:.0}% ({}/{} catalog tools) · reported {} · candidates {} · surface {} nodes/{} edges · fleet risk {:.0}%",
            self.coverage_frac() * 100.0,
            self.coverage_done(),
            self.coverage_target(),
            reported,
            candidates,
            self.recon.graph_nodes,
            self.recon.graph_edges,
            self.fleet_risk() * 100.0
        );
    }
}

// ----------------------------------------------------------------------------
// Tool-output parsing (shared by live exec + benchmark grader)
// ----------------------------------------------------------------------------

/// A finding candidate parsed from real tool output.
pub struct ParsedFinding {
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub structured: bool,
    pub evidence: String,
}

/// Extract a `"key":"value"` string from a JSON line (naive, line-scoped).
fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let i = line.find(&pat)? + pat.len();
    let rest = &line[i..];
    let c = rest.find(':')? + 1;
    let after = rest[c..].trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

/// Parse a tool's stdout into finding candidates. Pure function → unit-testable
/// and reused by the benchmark grader so the graded logic is the live logic.
pub fn parse_tool_output(
    binary: &str,
    tool: &str,
    category: &str,
    output: &str,
) -> Vec<ParsedFinding> {
    let mut out = Vec::new();
    let low = output.to_lowercase();
    match binary {
        "nuclei" => {
            for line in output.lines() {
                let l = line.to_lowercase();
                let sev = if l.contains("[critical]") {
                    Some(Severity::Critical)
                } else if l.contains("[high]") {
                    Some(Severity::High)
                } else if l.contains("[medium]") {
                    Some(Severity::Medium)
                } else if l.contains("[low]") {
                    Some(Severity::Low)
                } else if l.contains("[info]") {
                    Some(Severity::Info)
                } else {
                    None
                };
                if let Some(s) = sev {
                    out.push(ParsedFinding {
                        title: format!(
                            "nuclei: {}",
                            line.trim().chars().take(120).collect::<String>()
                        ),
                        category: category.to_string(),
                        severity: s,
                        structured: true,
                        evidence: line.trim().to_string(),
                    });
                }
            }
        }
        "nmap" => {
            for line in output.lines() {
                let l = line.trim();
                if l.contains("/tcp") && l.contains("open") {
                    out.push(ParsedFinding {
                        title: format!("open port — {}", l.chars().take(80).collect::<String>()),
                        category: "Recon".to_string(),
                        severity: Severity::Info,
                        structured: true,
                        evidence: l.to_string(),
                    });
                }
            }
        }
        "httpx" => {
            for line in output.lines() {
                let l = line.trim();
                if l.starts_with("http") {
                    out.push(ParsedFinding {
                        title: format!("reachable — {}", l.chars().take(120).collect::<String>()),
                        category: "Recon".to_string(),
                        severity: Severity::Info,
                        structured: true,
                        evidence: l.to_string(),
                    });
                }
            }
        }
        "sslscan" => {
            // A weak protocol is a finding only when sslscan reports it ENABLED.
            // sslscan always LISTS every protocol with its status, so matching
            // the bare protocol name false-positives on modern servers that list
            // the legacy protocols as "disabled" (e.g. "SSLv3  disabled"). Match
            // per line: a weak-protocol token on a line that says "enabled" and
            // not "disabled".
            let weak_enabled: Vec<&str> = output
                .lines()
                .filter(|l| {
                    let x = l.to_lowercase();
                    let is_weak = x.contains("sslv2")
                        || x.contains("sslv3")
                        || x.contains("tlsv1.0")
                        || x.contains("tls 1.0")
                        || x.contains("tlsv1.1")
                        || x.contains("tls 1.1");
                    is_weak && x.contains("enabled") && !x.contains("disabled")
                })
                .collect();
            if !weak_enabled.is_empty() {
                let ev: String = weak_enabled.iter().take(4).copied().collect::<Vec<_>>().join(" | ");
                out.push(ParsedFinding {
                    title: "weak TLS/SSL protocol enabled".to_string(),
                    category: "Resilience".to_string(),
                    severity: Severity::Medium,
                    structured: true,
                    evidence: ev,
                });
            }
        }
        "sqlmap" => {
            // Positive phrasings only — the negative result literally contains
            // the substring "injectable" ("... do not appear to be injectable").
            if low.contains("is vulnerable")
                || low.contains("injection point")
                || low.contains("appears to be injectable")
            {
                let ev: String = output
                    .lines()
                    .filter(|l| {
                        let x = l.to_lowercase();
                        x.contains("vulnerab") || x.contains("inject") || x.contains("parameter")
                    })
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(" | ");
                out.push(ParsedFinding {
                    title: "SQL injection confirmed by sqlmap".to_string(),
                    category: "Injection".to_string(),
                    severity: Severity::High,
                    structured: true,
                    evidence: ev,
                });
            }
        }
        "dalfox" => {
            for line in output.lines() {
                let l = line.to_lowercase();
                if l.contains("[poc]")
                    || l.contains("triggered")
                    || l.contains("[proven]")
                    || (l.contains("xss") && l.contains("found"))
                {
                    out.push(ParsedFinding {
                        title: format!(
                            "XSS: {}",
                            line.trim().chars().take(120).collect::<String>()
                        ),
                        category: "Injection".to_string(),
                        severity: Severity::High,
                        structured: true,
                        evidence: line.trim().to_string(),
                    });
                }
            }
        }
        "trufflehog" => {
            // One JSON object per line; a verified/raw secret → finding.
            for line in output.lines() {
                let l = line.trim();
                if l.starts_with('{') && (l.contains("\"Raw\"") || l.contains("\"DetectorName\"")) {
                    let verified =
                        l.contains("\"Verified\":true") || l.contains("\"Verified\": true");
                    let det =
                        extract_json_str(l, "DetectorName").unwrap_or_else(|| "secret".into());
                    out.push(ParsedFinding {
                        title: format!(
                            "secret detected — {}{}",
                            det,
                            if verified { " (verified)" } else { "" }
                        ),
                        category: "Whitebox".to_string(),
                        severity: if verified {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        structured: true,
                        evidence: l.chars().take(200).collect(),
                    });
                }
            }
        }
        "semgrep" => {
            // semgrep --json: results[] with check_id + severity + path/line.
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(output) {
                if let Some(results) = v["results"].as_array() {
                    for r in results {
                        let check = r["check_id"].as_str().unwrap_or("rule");
                        let sev = match r["extra"]["severity"].as_str().unwrap_or("WARNING") {
                            "ERROR" => Severity::High,
                            "WARNING" => Severity::Medium,
                            _ => Severity::Low,
                        };
                        let path = r["path"].as_str().unwrap_or("");
                        let line = r["start"]["line"].as_i64().unwrap_or(0);
                        out.push(ParsedFinding {
                            title: format!(
                                "semgrep: {} ({}:{})",
                                check.chars().take(60).collect::<String>(),
                                path,
                                line
                            ),
                            category: "Whitebox".to_string(),
                            severity: sev,
                            structured: true,
                            evidence: r["extra"]["message"]
                                .as_str()
                                .unwrap_or("")
                                .chars()
                                .take(200)
                                .collect(),
                        });
                    }
                }
            }
        }
        "grype" => {
            // grype table: "<pkg> <ver> <fixed> <CVE> <Severity>" rows.
            for line in output.lines() {
                let l = line.trim();
                let low_l = l.to_lowercase();
                let sev = if low_l.contains("critical") {
                    Some(Severity::Critical)
                } else if low_l.contains("high") {
                    Some(Severity::High)
                } else if low_l.contains("medium") {
                    Some(Severity::Medium)
                } else if low_l.contains("low") {
                    Some(Severity::Low)
                } else {
                    None
                };
                if let (Some(s), true) = (sev, l.contains("CVE") || l.contains("GHSA")) {
                    out.push(ParsedFinding {
                        title: format!(
                            "vulnerable dependency — {}",
                            l.chars().take(100).collect::<String>()
                        ),
                        category: "Whitebox".to_string(),
                        severity: s,
                        structured: true,
                        evidence: l.to_string(),
                    });
                }
            }
        }
        "ffuf" => {
            for line in output.lines() {
                let l = line.trim();
                // ffuf -s prints one discovered path per line. Skip the adapter
                // banner and any stderr/marker noise.
                if !l.is_empty()
                    && !l.starts_with(':')
                    && !l.starts_with("==")
                    && !l.contains("NanoStrike arsenal")
                    && !l.to_lowercase().contains("error")
                    && !l.starts_with('[')
                    && l.len() < 200
                {
                    out.push(ParsedFinding {
                        title: format!(
                            "content discovered — {}",
                            l.chars().take(100).collect::<String>()
                        ),
                        category: "Discovery".to_string(),
                        severity: Severity::Info,
                        structured: true,
                        evidence: l.to_string(),
                    });
                }
            }
        }
        "commix" => {
            // commix confirms OS command injection per parameter.
            if low.contains("is vulnerable") || low.contains("appears to be injectable") {
                let ev: String = output
                    .lines()
                    .filter(|l| {
                        let x = l.to_lowercase();
                        x.contains("injectable")
                            || x.contains("vulnerable")
                            || x.contains("parameter")
                    })
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(" | ");
                out.push(ParsedFinding {
                    title: "OS command injection confirmed by commix".to_string(),
                    category: "Injection".to_string(),
                    severity: Severity::Critical,
                    structured: true,
                    evidence: ev,
                });
            }
        }
        // Generic NanoStrike probes emit one `[PROVEN] …` line per confirmed issue.
        // Each is a self-verified exploitation result (file read, RCE, token
        // forgery, weak token, valid credential), so treat it as a strong signal.
        "lfi-probe" | "upload-probe" | "csrf-audit" | "session-audit" | "brute-probe"
        | "domxss-probe" | "api-inject-probe" | "nosqli-probe" | "jwt-tamper" | "idor-probe"
        | "filter-bypass" | "graphql-probe" | "api-exposure-probe" | "exposed-dotfiles-probe"
        | "exposed-js-credential-probe" => {
            let base_sev = match binary {
                "upload-probe" | "api-inject-probe" | "nosqli-probe" | "jwt-tamper" => {
                    Severity::Critical
                }
                "lfi-probe" | "brute-probe" | "domxss-probe" | "idor-probe" | "filter-bypass"
                | "graphql-probe" | "api-exposure-probe" | "exposed-dotfiles-probe"
                | "exposed-js-credential-probe" => {
                    Severity::High
                }
                _ => Severity::Medium,
            };
            for line in output.lines() {
                let l = line.trim();
                if l.to_lowercase().contains("[proven]") {
                    // Refine severity from the finding text so a probe that emits
                    // several classes (e.g. the GraphQL probe: RCE vs an info leak)
                    // is rated per finding, not by a blanket per-binary guess.
                    // Generic keyword mapping — no target specifics.
                    let ll = l.to_lowercase();
                    let severity = if ll.contains("command injection")
                        || ll.contains("remote code")
                        || ll.contains("code execution")
                        || ll.contains("auth-bypass")
                        || ll.contains("authentication bypass")
                    {
                        Severity::Critical
                    } else if ll.contains("introspection")
                        || ll.contains("suggestion")
                        || ll.contains("disclosure")
                        || ll.contains("verbose error")
                    {
                        Severity::Medium
                    } else {
                        base_sev
                    };
                    out.push(ParsedFinding {
                        title: format!(
                            "{}: {}",
                            tool,
                            l.trim_start_matches(|c| c != ']')
                                .trim_start_matches(']')
                                .trim()
                                .chars()
                                .take(120)
                                .collect::<String>()
                        ),
                        category: category.to_string(),
                        severity,
                        structured: true,
                        evidence: l.to_string(),
                    });
                }
            }
        }
        _ => {
            // No explicit parser for this binary. The old code ran a catch-all
            // keyword scan here ("vulnerab"/"injectable"/"exploit"), which fired
            // on curl bodies, katana output and even the adapter's own stub
            // messages — fabricating findings from noise. A binary with no
            // dedicated parser now yields ZERO findings; the caller logs that it
            // was unparsed so coverage is reported honestly, never padded.
            let _ = low;
        }
    }
    out
}

/// Whether `parse_tool_output` has a dedicated parser for this binary. Used by
/// the caller to log honestly when an adapter ran but nothing could be parsed
/// (as opposed to running the discredited catch-all keyword scan).
pub fn has_parser(binary: &str) -> bool {
    matches!(
        binary,
        "nuclei"
            | "nmap"
            | "httpx"
            | "sslscan"
            | "sqlmap"
            | "dalfox"
            | "trufflehog"
            | "semgrep"
            | "grype"
            | "ffuf"
            | "commix"
            | "lfi-probe"
            | "upload-probe"
            | "csrf-audit"
            | "session-audit"
            | "brute-probe"
            | "domxss-probe"
            | "api-inject-probe"
            | "nosqli-probe"
            | "jwt-tamper"
            | "idor-probe"
            | "filter-bypass"
            | "graphql-probe"
            | "api-exposure-probe"
            | "exposed-dotfiles-probe"
            | "exposed-js-credential-probe"
    )
}

#[cfg(test)]
mod direct_execution_tests {
    use super::*;

    #[test]
    fn complete_catalog_is_directly_available() {
        let engine = Engine::new(Engagement::default());
        assert_eq!(engine.tool_indices().len(), engine.arsenal.len());
        assert_eq!(engine.tool_names().len(), engine.arsenal.len());
        for tool in &engine.arsenal {
            assert_eq!(
                engine.exec_spec(tool.name),
                Some((tool.tier.label(), tool.binary))
            );
        }
    }

    #[test]
    fn selection_goes_straight_to_execution() {
        let mut engine = Engine::new(Engagement::default());
        engine.run = RunState::Running;
        assert_eq!(engine.transition(Node::SelectTool), Node::ExecTool);
    }

    #[test]
    fn agent_finish_concludes_the_run() {
        let mut engine = Engine::new(Engagement::default());
        engine.run = RunState::Running;
        engine.agent_finish("coverage sufficient, no productive action remains");
        assert!(matches!(engine.run, RunState::Done), "finish must conclude the run");
        // Idempotent: a second finish is a no-op and does not panic.
        engine.agent_finish("again");
        assert!(matches!(engine.run, RunState::Done));
    }

    #[test]
    fn unreachable_target_gets_a_finish_nudge_in_context() {
        let mut engine = Engine::new(Engagement::default());
        engine.run = RunState::Running;
        // Simulate a host that drops HTTP: many completed probes failed, nothing
        // discovered, nothing found. The context must surface a REACHABILITY note
        // nudging `finish` (generic — no target-specific data).
        for (i, t) in ["http-probe", "robots-sitemap", "header-audit", "cors-audit",
                       "xss-reflect", "idor-bola", "csrf-audit"].iter().enumerate() {
            engine.exec_feed.push(ExecRecord {
                tool: t,
                host: format!("h{i}"),
                ok: false,
                bytes: 0,
                preview: "[liveness] target did not answer at the HTTP layer (HTTP 000)".into(),
                tick: i as u32,
            });
        }
        let ctx = engine.agent_context();
        assert!(ctx.contains("REACHABILITY"), "unreachable target must get the finish nudge");
        assert!(ctx.contains("call `finish`"), "nudge must point at finish");

        // Control: a single successful probe that discovered no surface but DID
        // answer must NOT trigger the unreachable nudge (threshold not met).
        let mut ok_engine = Engine::new(Engagement::default());
        ok_engine.run = RunState::Running;
        ok_engine.exec_feed.push(ExecRecord {
            tool: "http-probe", host: "h".into(), ok: true, bytes: 100,
            preview: "HTTP/2 200".into(), tick: 0,
        });
        assert!(!ok_engine.agent_context().contains("REACHABILITY"),
            "a reachable host must not get the unreachable nudge");
    }

    #[test]
    fn tier3_tool_dispatches_without_any_gate() {
        let mut engine = Engine::new(Engagement::default());
        engine.run = RunState::Running;
        engine.selected_tool = engine
            .arsenal
            .iter()
            .position(|t| t.tier == Tier::T3)
            .expect("catalog has a Tier-3 adapter");
        engine.pending_scope_host = "unlisted-host".into();

        assert_eq!(engine.transition(Node::ExecTool), Node::ExecTool);
        assert!(matches!(engine.run, RunState::Executing));
        let job = engine
            .pending_execs
            .first()
            .cloned()
            .expect("direct dispatch must create a real job");
        assert_eq!(job.host, "unlisted-host");
        assert_eq!(engine.arsenal[job.tool_idx].tier, Tier::T3);
    }

    #[test]
    fn bounded_concurrency_dispatches_up_to_cap_then_parks() {
        // #105: with max_inflight > 1 the FSM dispatches several independent
        // adapters before parking, so one slow tool no longer stalls the catalog.
        // The default (cap 1) is covered by the other tests, which all still pass
        // — this only exercises the N>1 path.
        let mk_out = |success: bool| crate::arsenal::ToolOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: Some(0),
            success,
            duration_ms: 1,
            full_path: "x".into(), // non-empty: skip legacy evidence write in test
            sha256: String::new(),
            truncated: false,
        };
        let mut e = Engine::new(Engagement::default());
        e.max_inflight = 2;
        e.run = RunState::Running;

        // First dispatch: a slot is free, so the FSM advances to dispatch more.
        e.selected_tool = 0;
        e.pending_scope_host = "hostA".into();
        assert_eq!(e.transition(Node::ExecTool), Node::Sanitize);
        assert_eq!(e.pending_execs.len(), 1);
        assert!(matches!(e.run, RunState::Running), "room left ⇒ keep stepping");

        // Second dispatch fills the cap, so now it parks.
        e.selected_tool = 1;
        e.pending_scope_host = "hostB".into();
        assert_eq!(e.transition(Node::ExecTool), Node::ExecTool);
        assert_eq!(e.pending_execs.len(), 2);
        assert!(matches!(e.run, RunState::Executing), "cap full ⇒ park");

        // The driver claims both jobs exactly once.
        let jobs = e.take_jobs();
        assert_eq!(jobs.len(), 2, "both in-flight jobs handed out");
        assert!(e.take_jobs().is_empty(), "already started ⇒ not handed out twice");
        assert_ne!(jobs[0].id, jobs[1].id, "each job has a distinct id");

        // Finishing one frees its slot and resumes stepping; the other stays.
        e.finish_exec(jobs[0].clone(), Ok(mk_out(true)));
        assert_eq!(e.pending_execs.len(), 1, "completed job removed by id");
        assert_eq!(e.pending_execs[0].id, jobs[1].id, "the right job remains");
        assert!(matches!(e.run, RunState::Running), "slot freed ⇒ resume dispatch");
        assert_eq!(e.coverage_done(), 1, "one tool exercised so far");

        // Re-dispatching an already-in-flight (tool,host) is skipped, not doubled.
        e.selected_tool = jobs[1].tool_idx;
        e.pending_scope_host = jobs[1].host.clone();
        assert_eq!(e.transition(Node::ExecTool), Node::Sanitize);
        assert_eq!(e.pending_execs.len(), 1, "in-flight combo not dispatched twice");
    }

    #[test]
    fn container_launch_failure_does_not_count_as_coverage() {
        // #71: a docker-daemon launch failure (exit 125) means the container
        // never ran — it must NOT count toward runs/coverage, or a broken Docker
        // daemon would inflate full-catalog coverage toward 100% while nothing
        // actually executed. A container that DID run but whose tool exited
        // non-zero still counts as exercised.
        let mk_out = |exit: Option<i32>, success: bool| crate::arsenal::ToolOutput {
            stdout: String::new(),
            stderr: "docker: Error response from daemon: ... read-only file system".into(),
            exit_code: exit,
            success,
            duration_ms: 1,
            full_path: String::new(),
            sha256: String::new(),
            truncated: false,
        };
        let job = |e: &Engine| PendingExec {
            id: 0,
            started: true,
            tool_idx: 0,
            tool_name: e.arsenal[0].name,
            binary: e.arsenal[0].binary,
            category: e.arsenal[0].category,
            host: "https://h/".into(),
            operator: "OP",
            gen: e.gen,
        };

        // Launch failure (exit 125): not exercised.
        let mut e = Engine::new(Engagement::default());
        let j = job(&e);
        e.finish_exec(j, Ok(mk_out(Some(125), false)));
        assert_eq!(e.coverage_done(), 0, "exit 125 must not count as a tool exercised");
        assert_eq!(e.arsenal[0].runs, 0);
        assert!(e.covered.is_empty(), "launch failure must stay selectable (not covered)");
        assert_eq!(e.exec_feed.len(), 1, "but it is still recorded as a visible [FAIL]");
        assert!(!e.exec_feed[0].ok);

        // docker-spawn Err: also not exercised.
        let mut e2 = Engine::new(Engagement::default());
        let j2 = job(&e2);
        e2.finish_exec(j2, Err("docker spawn failed: no such host (is Docker running?)".into()));
        assert_eq!(e2.coverage_done(), 0);

        // Container ran, tool exited non-zero (exit 1): IS exercised.
        let mut e3 = Engine::new(Engagement::default());
        let j3 = job(&e3);
        e3.finish_exec(j3, Ok(mk_out(Some(1), false)));
        assert_eq!(e3.coverage_done(), 1, "a container that ran and failed is still exercised");
        assert_eq!(e3.arsenal[0].runs, 1);

        // Container ran successfully: exercised.
        let mut e4 = Engine::new(Engagement::default());
        let j4 = job(&e4);
        e4.finish_exec(j4, Ok(mk_out(Some(0), true)));
        assert_eq!(e4.coverage_done(), 1);
    }

    #[test]
    fn relaunch_discards_in_flight_result_from_previous_scan() {
        // Regression (#77): a tool container runs off-lock for minutes; a
        // relaunch (operator switches the target) replaces the engine while it
        // runs. The in-flight result must NOT land on the new scan — doing so
        // recorded an out-of-scope dispatch against the PREVIOUS target and
        // inflated the new target's coverage/surface. The scan-generation fence
        // discards it.
        let mk_out = |exit: Option<i32>, success: bool| crate::arsenal::ToolOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: exit,
            success,
            duration_ms: 1,
            full_path: String::new(),
            sha256: String::new(),
            truncated: false,
        };
        let old = Engine::new(Engagement::default());
        // Job born under the OLD scan, aimed at the old target's endpoint.
        let mut stale = PendingExec {
            id: 0,
            started: true,
            tool_idx: 0,
            tool_name: old.arsenal[0].name,
            binary: old.arsenal[0].binary,
            category: old.arsenal[0].category,
            host: "https://old-target.example/wp-json/wp/v2/pages/38818".into(),
            operator: "OP",
            gen: old.gen,
        };
        // Operator relaunches onto a new target: a fresh engine, new generation.
        let mut fresh = Engine::new(Engagement::default());
        assert_ne!(stale.gen, fresh.gen, "each scan must get a distinct generation");

        // The old container finishes and its result arrives at the NEW engine.
        fresh.finish_exec(stale.clone(), Ok(mk_out(Some(0), true)));
        assert_eq!(
            fresh.coverage_done(),
            0,
            "a previous scan's result must not count toward the new scan's coverage"
        );
        assert_eq!(fresh.arsenal[0].runs, 0, "runs must not increment for a stale job");
        assert!(fresh.covered.is_empty(), "covered must stay empty");
        assert!(
            fresh.exec_feed.is_empty(),
            "the out-of-scope dispatch must not be recorded in the new scan's feed"
        );

        // A job genuinely born under the new scan is still ingested normally.
        stale.gen = fresh.gen;
        stale.host = "https://new-target.example/".into();
        fresh.finish_exec(stale, Ok(mk_out(Some(0), true)));
        assert_eq!(fresh.coverage_done(), 1, "the current scan's own result is ingested");

        // Stale recon is discarded; current-generation recon is applied.
        let g = fresh.gen;
        fresh.set_recon(g.wrapping_sub(1), recon::ReconFacts::default());
        assert_eq!(fresh.recon.attack_surface, 0, "stale recon must not seed the surface");
    }

    #[test]
    fn coverage_counts_tools_exercised_not_target_fanout() {
        // Regression: full-catalog coverage must measure how much of the tool
        // CATALOG ran, not how many (tool, discovered-target) pairs exist. One
        // tool fanning out over many discovered sub-targets must NOT inflate the
        // percentage while other catalog tools never run.
        let mut engine = Engine::new(Engagement::default());
        let n = engine.arsenal.len();
        assert!(n >= 3, "catalog should have several tools");

        // Nothing run yet.
        assert_eq!(engine.coverage_done(), 0);
        assert_eq!(engine.coverage_target(), n);
        assert_eq!(engine.coverage_frac(), 0.0);

        // Fan ONE tool across many distinct discovered targets: the `covered`
        // set grows large, but only one catalog tool has actually been exercised.
        engine.arsenal[0].runs = 5;
        for i in 0..20 {
            engine.covered.insert((0, format!("https://h/path/{i}")));
        }
        assert_eq!(
            engine.coverage_done(),
            1,
            "fanning one tool over 20 targets is still one catalog tool exercised"
        );
        assert!(
            engine.coverage_frac() < 0.5,
            "one of many tools must not read as near-complete coverage, got {}",
            engine.coverage_frac()
        );

        // Exercise every tool once: coverage is full and never exceeds 1.0.
        for t in engine.arsenal.iter_mut() {
            t.runs = t.runs.max(1);
        }
        assert_eq!(engine.coverage_done(), n);
        assert_eq!(engine.coverage_frac(), 1.0);
    }

    #[test]
    fn agent_targeted_action_is_selected_first() {
        let mut engine = Engine::new(Engagement::default());
        let tool = engine.arsenal[5].name.to_string();
        engine.set_agent_action(tool.clone(), "https://h/api/x?id=1".into(), "probe the id param");
        engine.select_combo();
        assert_eq!(engine.arsenal[engine.selected_tool].name, tool);
        assert_eq!(engine.pending_scope_host, "https://h/api/x?id=1");
        // One-shot: consumed.
        assert!(engine.agent_next.is_none());
    }

    #[test]
    fn unproven_candidate_is_not_rubber_stamped() {
        // A finding whose evidence has no locus and no artifact must NOT reach
        // Proven — the old pipeline promoted everything unconditionally.
        let mut engine = Engine::new(Engagement::default());
        engine.run = RunState::Running;
        engine.findings.push(Finding {
            id: 1,
            title: "weak signal".into(),
            host: "h".into(),
            operator: "OP",
            tool: "x",
            category: "Injection".into(),
            severity: Severity::Medium,
            cvss: 0.0,
            state: FindingState::Candidate,
            kind: FindingKind::Vulnerability,
            proof: ProofLevel::Unverified,
            gate_reason: String::new(),
            novel: false,
            poc_live: false,
            refuter_pass: false,
            structured: false,
            evidence: "possible issue".into(),
            evidence_path: String::new(),
            evidence_sha256: String::new(),
            tick: 0,
        });
        engine.carry_finding = Some(1);
        let next = engine.transition(Node::GwProven);
        assert_eq!(next, Node::UpdateRisk, "unproven finding must skip disclosure");
        let f = &engine.findings[0];
        assert_eq!(f.state, FindingState::Discarded);
        assert!(!f.poc_live && !f.refuter_pass);
    }
}
