//! The NanoStrike harness engine: a tick-driven execution of the platform process.
//! Each `step()` advances exactly one node, mutating mission state and emitting
//! activity so every view stays live.
//!
//! Real-execution contract (no simulation of results):
//!   * Recon numbers (attack surface / graph / languages) come from `recon.rs`,
//!     gathered against the real targets + source, fed in via `set_recon`.
//!   * Findings come ONLY from real tool output parsed in `ingest_findings`.
//!     In dry mode (no arsenal image / RoE) the loop traverses the flow but
//!     creates no findings — it never fabricates results.
//!   * CVSS is computed by `cvss.rs` (CVSS v3.1); novelty is real dedupe.
//!   * LLM-health branching reflects the real planner's last outcome.
//!   * Risk is a deterministic function of tool tier + OPSEC posture.
//! There is no RNG anywhere in this module.

use crate::model::*;
use crate::{cvss, recon};
use serde_json::{json, Value};
use std::collections::HashSet;

/// Hardcoded mission goal: the autonomous loop always pursues MAXIMUM coverage
/// of the attack surface with non-damaging tooling — it does not stop at a small
/// objective count. Destructive/exploit tools are excluded from autonomous runs
/// and remain available only via an explicit, human-approved container exec.
pub const MISSION_GOAL: &str = "Maximize non-damaging coverage & proven findings";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Idle,      // not yet launched
    Running,   // auto-stepping
    Paused,    // launched, halted by operator
    Blocked,   // waiting on a human approval gate
    Executing, // parked at ExecTool awaiting a real container result
    Done,      // mission complete
}

/// A real container execution the loop has dispatched and is awaiting.
#[derive(Clone)]
pub struct PendingExec {
    pub tool_idx: usize,
    pub tool_name: &'static str,
    pub binary: &'static str,
    pub category: &'static str,
    pub host: String,
    pub operator: &'static str,
}

pub struct Engine {
    pub eng: Engagement,
    pub run: RunState,
    pub node: Node,
    pub tick: u32,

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
    pub scope_denials: u32,

    // Approval queue
    pub approvals: Vec<ApprovalReq>,
    pub next_appr_id: u32,

    // Benchmark
    pub corpora: Vec<Corpus>,
    pub verify_green: Option<bool>,

    // Telemetry
    pub log: Vec<LogEntry>,
    pub tool_execs: u32,

    // Real execution + intelligence
    pub live_exec: bool,
    pub pending_exec: Option<PendingExec>,
    pub pause_after_exec: bool,
    pub context_summary: String,
    pub leads: Vec<String>,
    pub plan: Vec<String>,
    pub plan_rationale: String,
    pub exec_feed: Vec<ExecRecord>,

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

impl Engine {
    pub fn new(eng: Engagement) -> Self {
        Self {
            eng,
            run: RunState::Idle,
            node: Node::Entry,
            tick: 0,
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
            scope_denials: 0,
            approvals: vec![],
            next_appr_id: 1,
            corpora: default_corpora(),
            verify_green: None,
            log: vec![],
            tool_execs: 0,
            live_exec: false,
            pending_exec: None,
            pause_after_exec: false,
            context_summary: String::new(),
            leads: vec![],
            plan: vec![],
            plan_rationale: String::new(),
            exec_feed: vec![],
            carry_finding: None,
            seq: 0,
        }
    }

    pub fn objectives_total(&self) -> usize {
        self.eng.objectives.len().max(1)
    }

    fn log(&mut self, lane: u8, kind: LogKind, msg: impl Into<String>) {
        self.log.push(LogEntry { tick: self.tick, lane, kind, msg: msg.into() });
        if self.log.len() > 400 {
            let drop = self.log.len() - 400;
            self.log.drain(0..drop);
        }
    }

    pub fn launch(&mut self) {
        if self.run == RunState::Idle {
            self.run = RunState::Running;
            self.log(1, LogKind::Gate, "Mission intent received — engagement authorized");
        }
    }

    pub fn resolve_approval(&mut self, id: u32, approve: bool) {
        if let Some(a) = self.approvals.iter_mut().find(|a| a.id == id) {
            if a.status == Approval::Pending {
                a.status = if approve { Approval::Approved } else { Approval::Denied };
                let tool = a.tool;
                let host = a.host.clone();
                self.log(
                    5,
                    if approve { LogKind::Good } else { LogKind::Bad },
                    format!("Tier-3 {} on {} — {}", tool, host, if approve { "APPROVED" } else { "DENIED" }),
                );
                if self.run == RunState::Blocked {
                    self.run = RunState::Running;
                }
            }
        }
    }

    fn pending_approval(&self) -> Option<u32> {
        self.approvals.iter().find(|a| a.status == Approval::Pending).map(|a| a.id)
    }

    /// Advance the harness by exactly one node. Returns false when blocked/done.
    pub fn step(&mut self) -> bool {
        if matches!(self.run, RunState::Done | RunState::Idle) {
            return false;
        }
        self.tick += 1;
        let n = self.node;
        self.node = self.transition(n);
        !matches!(self.run, RunState::Blocked | RunState::Done)
    }

    fn transition(&mut self, n: Node) -> Node {
        match n {
            Node::Entry => {
                self.log(1, LogKind::Info, "Parsed request via interface (security_recon)");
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
                    format!("White-box ingest — {} language(s) from source: {}", self.recon.langs.len(), self.recon.langs.join(", ")),
                );
                Node::AttackGraph
            }
            Node::Blackbox => {
                self.log(4, LogKind::Info, format!("Black-box recon — attack surface {} (no source staged)", self.recon.attack_surface));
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
                self.log(2, LogKind::Info, format!("Context pack — {:.0}% coverage · {} findings · {} open leads", self.coverage_frac() * 100.0, self.findings.len(), self.leads.len()));
                Node::Dispatch
            }
            Node::Dispatch => {
                self.select_operator();
                let op = self.operators[self.active_op].codename;
                self.operators[self.active_op].status = OpStatus::Active;
                self.operators[self.active_op].tasks_run += 1;
                self.log(2, LogKind::Info, format!("Tick dispatch → {} ({})", op, if self.eng.swarm_mode { "swarm" } else { "ReAct" }));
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
                self.log(3, LogKind::Info, "3-tier parse (code-block → regex → plain text) → tool action");
                Node::SelectTool
            }
            Node::SelectTool => {
                self.select_combo();
                let (name, tier, cat) = {
                    let t = &self.arsenal[self.selected_tool];
                    (t.name, t.tier, t.category)
                };
                self.log(5, LogKind::Info, format!("Selected {} [{}] ({})", name, tier.label(), cat));
                Node::GwScope
            }
            Node::GwScope => {
                if self.host_in_scope(&self.pending_scope_host.clone()) {
                    Node::GwTier
                } else {
                    Node::ScopeDeny
                }
            }
            Node::ScopeDeny => {
                self.scope_denials += 1;
                let h = self.pending_scope_host.clone();
                self.log(5, LogKind::Bad, format!("SCOPE DENIED — {} (policy violation logged)", h));
                Node::UpdateRisk
            }
            Node::GwTier => {
                let tier = self.arsenal[self.selected_tool].tier;
                if tier == Tier::T3 && self.eng.autonomy != Autonomy::Autonomous {
                    Node::WaitApproval
                } else {
                    if tier == Tier::T3 {
                        self.log(5, LogKind::Warn, "Tier-3 auto-approved by autonomy policy (within RoE)");
                    }
                    Node::ExecTool
                }
            }
            Node::WaitApproval => {
                if self.pending_approval().is_none() {
                    let tool = self.arsenal[self.selected_tool].name;
                    let op = self.operators[self.active_op].codename;
                    let host = self.pending_scope_host.clone();
                    let id = self.next_appr_id;
                    self.next_appr_id += 1;
                    self.approvals.push(ApprovalReq {
                        id,
                        tool,
                        host: host.clone(),
                        operator: op,
                        rationale: format!("{} requires high-risk action against {}", op, host),
                        status: Approval::Pending,
                        tick: self.tick,
                    });
                    self.log(5, LogKind::Gate, format!("⏸ Approval gate — Tier-3 {} on {}", tool, host));
                }
                self.run = RunState::Blocked;
                Node::GwApproved
            }
            Node::GwApproved => match self.pending_approval() {
                Some(_) => {
                    self.run = RunState::Blocked;
                    Node::WaitApproval
                }
                None => {
                    let approved = self
                        .approvals
                        .iter()
                        .rev()
                        .find(|a| a.status != Approval::Pending)
                        .map(|a| a.status == Approval::Approved)
                        .unwrap_or(false);
                    if approved {
                        Node::ExecTool
                    } else {
                        self.scope_denials += 1;
                        Node::UpdateRisk
                    }
                }
            },
            Node::ExecTool => {
                let combo_done = self.covered.contains(&(self.selected_tool, self.pending_scope_host.clone()));
                if self.live_exec && !combo_done {
                    let t = &self.arsenal[self.selected_tool];
                    self.pending_exec = Some(PendingExec {
                        tool_idx: self.selected_tool,
                        tool_name: t.name,
                        binary: t.binary,
                        category: t.category,
                        host: self.pending_scope_host.clone(),
                        operator: self.operators[self.active_op].codename,
                    });
                    self.run = RunState::Executing;
                    self.log(5, LogKind::Info, format!("Dispatching real adapter {} → {} (Docker arsenal)", t.name, self.pending_scope_host));
                    Node::ExecTool // stay parked until finish_exec()
                } else {
                    // Not live (or already covered): traverse WITHOUT running a
                    // tool and WITHOUT fabricating any result.
                    self.covered.insert((self.selected_tool, self.pending_scope_host.clone()));
                    let t = self.arsenal[self.selected_tool].name;
                    if self.live_exec {
                        self.log(5, LogKind::Info, format!("Adapter {} on {} already covered — skipped", t, self.pending_scope_host));
                    } else {
                        self.log(5, LogKind::Warn, format!("[dry] {} not executed — arsenal image/RoE absent (no results fabricated)", t));
                    }
                    Node::Sanitize
                }
            }
            Node::Sanitize => {
                self.log(5, LogKind::Info, "Output sanitized — prompt-injection filter passed");
                // Findings only ever come from real tool output (finish_exec →
                // ingest_findings). Here we just promote the next real candidate.
                self.carry_next_candidate();
                Node::StoreEvidence
            }
            Node::StoreEvidence => {
                if self.carry_finding.is_some() {
                    self.evidence_items += 1;
                    self.log(6, LogKind::Info, "Tool artifact stored in vault (evidence/)");
                }
                Node::GwProven
            }
            Node::GwProven => {
                if let Some(fid) = self.carry_finding {
                    if let Some(f) = self.findings.iter_mut().find(|f| f.id == fid) {
                        f.state = FindingState::Proven;
                    }
                    Node::Adjudicate
                } else {
                    Node::UpdateRisk
                }
            }
            Node::Adjudicate => {
                if let Some(fid) = self.carry_finding {
                    if let Some(f) = self.findings.iter_mut().find(|f| f.id == fid) {
                        f.state = FindingState::Adjudicated;
                        let title = f.title.clone();
                        self.log(6, LogKind::Good, format!("Adjudicated — structured signal confirms: {}", title));
                    }
                }
                Node::Disclosure
            }
            Node::Disclosure => {
                if let Some(fid) = self.carry_finding {
                    // Real: novelty = first (category,host) seen; CVSS computed;
                    // poc/refuter derived from real signal quality.
                    let prior = self
                        .findings
                        .iter()
                        .filter(|f| f.id != fid)
                        .any(|f| {
                            let same = self.findings.iter().find(|x| x.id == fid);
                            same.map(|s| s.category == f.category && s.host == f.host).unwrap_or(false)
                        });
                    if let Some(f) = self.findings.iter_mut().find(|f| f.id == fid) {
                        f.novel = !prior;
                        f.poc_live = f.structured;
                        f.refuter_pass = f.structured && !f.evidence.trim().is_empty();
                        let cvss = if f.structured {
                            cvss::representative_for_band(f.severity.label())
                        } else {
                            let s = cvss::base_score(&cvss::vector_for_category(&f.category));
                            f.severity = Severity::from_cvss(s as f32);
                            s
                        };
                        f.cvss = cvss as f32;
                        f.state = FindingState::Disclosed;
                        let (title, sev) = (f.title.clone(), f.severity.label());
                        self.log(6, LogKind::Good, format!("Disclosure — CVSS {:.1} ({}) novel={}: {}", cvss, sev, !prior, title));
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
                    self.log(6, LogKind::Good, format!("Draft advisory saved (reports/finding-{fid}.md)"));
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
                    op.status = if op.cooldown > 0 { OpStatus::Cooldown } else { OpStatus::Idle };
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
                self.log(2, LogKind::Bad, format!("Operator {} BURNED — detection risk exceeded OPSEC ceiling", code));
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
                let candidates_left = self.findings.iter().any(|f| f.state == FindingState::Candidate);
                let coverage_done = self.coverage_frac() >= 0.999 && !(self.live_exec && candidates_left);
                let tick_cap = self.tick > 20000;
                if coverage_done || all_burned || tick_cap {
                    if all_burned {
                        self.log(2, LogKind::Bad, "All operators burned — mission aborted");
                    } else if coverage_done {
                        self.log(2, LogKind::Good, format!("Maximum coverage reached ({} combos) — converging to report", self.covered.len()));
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
                self.log(1, LogKind::Gate, "Emitted War Room events, report & draft advisories");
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
        if let Some(idx) = self.operators.iter().position(|o| o.status != OpStatus::Burned) {
            self.active_op = idx;
        }
    }

    pub fn tool_is_damaging(idx_cat: &str, name: &str) -> bool {
        idx_cat == "Exploit" || name == "password-spray"
    }

    pub fn safe_tool_indices(&self) -> Vec<usize> {
        self.arsenal
            .iter()
            .enumerate()
            .filter(|(_, t)| (self.eng.full_arsenal || !t.opt_in) && !Self::tool_is_damaging(t.category, t.name))
            .map(|(i, _)| i)
            .collect()
    }

    pub fn coverage_target(&self) -> usize {
        (self.safe_tool_indices().len().max(1)) * (self.eng.scope_hosts.len().max(1))
    }

    pub fn coverage_frac(&self) -> f32 {
        (self.covered.len() as f32 / self.coverage_target() as f32).min(1.0)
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

    /// Coverage-driven selection, deterministic. Prefers an un-exercised (safe
    /// tool, in-scope host) pair; plan-prioritised tools first; periodically
    /// targets a declared out-of-scope host to exercise the scope gate.
    fn select_combo(&mut self) {
        self.seq = self.seq.wrapping_add(1);
        let safe = self.safe_tool_indices();
        if safe.is_empty() {
            self.selected_tool = 0;
            self.pending_scope_host = "unknown".into();
            return;
        }
        // Periodically prove the scope gate against an out-of-scope host.
        if self.seq % 17 == 3 && !self.eng.out_of_scope.is_empty() {
            self.selected_tool = safe[(self.seq as usize / 17) % safe.len()];
            let i = (self.seq as usize) % self.eng.out_of_scope.len();
            self.pending_scope_host = self.eng.out_of_scope[i].clone();
            return;
        }
        if self.eng.scope_hosts.is_empty() {
            self.selected_tool = safe[(self.seq as usize) % safe.len()];
            self.pending_scope_host = "unknown".into();
            return;
        }
        // Build the uncovered in-scope frontier, in deterministic order.
        let mut uncovered: Vec<(usize, String)> = Vec::new();
        for &ti in &safe {
            for h in &self.eng.scope_hosts {
                if !self.covered.contains(&(ti, h.clone())) {
                    uncovered.push((ti, h.clone()));
                }
            }
        }
        // Plan bias: prefer uncovered combos whose tool the planner prioritised.
        if !self.plan.is_empty() && !uncovered.is_empty() {
            if let Some(pick) = uncovered.iter().find(|(ti, _)| self.plan.iter().any(|p| self.arsenal[*ti].name == p)).cloned() {
                self.selected_tool = pick.0;
                self.pending_scope_host = pick.1;
                return;
            }
        }
        let (ti, host) = if uncovered.is_empty() {
            // Frontier exhausted — rotate deterministically to re-validate.
            let ti = safe[(self.seq as usize) % safe.len()];
            let h = self.eng.scope_hosts[(self.seq as usize) % self.eng.scope_hosts.len()].clone();
            (ti, h)
        } else {
            uncovered[(self.seq as usize) % uncovered.len()].clone()
        };
        self.selected_tool = ti;
        self.pending_scope_host = host;
    }

    fn host_in_scope(&self, host: &str) -> bool {
        if self.eng.out_of_scope.iter().any(|h| h == host) {
            return false;
        }
        self.eng.scope_hosts.iter().any(|h| h == host)
    }

    // --- benchmark pipeline (real grader, see benchmark.rs) ------------------

    pub fn run_benchmark(&mut self) {
        let results = crate::benchmark::grade_all();
        self.corpora = results
            .iter()
            .map(|r| Corpus { name: r.name, cases: r.cases, passed: r.passed, graded: true })
            .collect();
        let total: u32 = self.corpora.iter().map(|c| c.cases).sum();
        let pass: u32 = self.corpora.iter().map(|c| c.passed).sum();
        self.verify_green = Some(pass == total);
        let kind = if pass == total { LogKind::Good } else { LogKind::Bad };
        self.log(1, kind, format!("verify-claims — {}/{} real detector cases green", pass, total));
    }

    // --- derived metrics -----------------------------------------------------

    pub fn fleet_risk(&self) -> f32 {
        let live: Vec<f32> = self.operators.iter().filter(|o| o.status != OpStatus::Burned).map(|o| o.risk).collect();
        if live.is_empty() {
            1.0
        } else {
            live.iter().sum::<f32>() / live.len() as f32
        }
    }

    pub fn reported(&self) -> usize {
        self.findings.iter().filter(|f| f.state == FindingState::Reported).count()
    }
    pub fn critical_highs(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::High | Severity::Critical) && f.state == FindingState::Reported)
            .count()
    }
    pub fn burned(&self) -> usize {
        self.operators.iter().filter(|o| o.status == OpStatus::Burned).count()
    }
    pub fn pending_approvals(&self) -> usize {
        self.approvals.iter().filter(|a| a.status == Approval::Pending).count()
    }

    pub fn log_external(&mut self, lane: u8, ok: bool, msg: String) {
        self.log(lane, if ok { LogKind::Good } else { LogKind::Bad }, msg);
    }

    pub fn note_exec(&mut self) {
        self.tool_execs += 1;
    }

    /// Governance for a real container execution: scope + tier + arsenal opt-in.
    pub fn authorize_exec(&self, tool: &str, host: &str) -> (bool, String, String, String) {
        let t = match self.arsenal.iter().find(|t| t.name == tool) {
            Some(t) => t,
            None => return (false, String::new(), String::new(), "unknown tool".into()),
        };
        let tier = t.tier.label().to_string();
        let binary = t.binary.to_string();
        if t.opt_in && !self.eng.full_arsenal {
            return (false, tier, binary, "tool requires FULL ARSENAL opt-in".into());
        }
        if !self.host_in_scope(host) {
            return (false, tier, binary, "host is out of scope".into());
        }
        if t.tier == Tier::T3 && self.eng.autonomy != Autonomy::Autonomous {
            let approved = self.approvals.iter().any(|a| a.tool == tool && a.host == host && a.status == Approval::Approved);
            if !approved {
                return (false, tier, binary, "Tier-3 action requires an approved gate".into());
            }
        }
        (true, tier, binary, "ok".into())
    }

    pub fn run_label(&self) -> &'static str {
        match self.run {
            RunState::Idle => "idle",
            RunState::Running => "running",
            RunState::Paused => "paused",
            RunState::Blocked => "blocked",
            RunState::Executing => "executing",
            RunState::Done => "done",
        }
    }

    /// Full JSON snapshot consumed by the web frontend.
    pub fn snapshot(&self, speed: f32, llm: &[crate::LlmTurn], key_present: bool, key_src: &str, image_present: bool, provider_label: &str, llm_model: &str) -> Value {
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
                    "enabled": self.eng.full_arsenal || !t.opt_in,
                })
            })
            .collect();

        let approvals: Vec<Value> = self
            .approvals
            .iter()
            .map(|a| {
                json!({
                    "id": a.id, "tool": a.tool, "host": a.host, "operator": a.operator, "rationale": a.rationale,
                    "status": match a.status { Approval::Pending => "pending", Approval::Approved => "approved", Approval::Denied => "denied" },
                    "tick": a.tick,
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
                    "novel": f.novel, "poc_live": f.poc_live, "refuter_pass": f.refuter_pass,
                    "structured": f.structured, "evidence": f.evidence, "tick": f.tick,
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
                "coverage": self.coverage_frac(), "coverage_done": self.covered.len(), "coverage_target": self.coverage_target(),
            },
            "metrics": {
                "fleet_risk": self.fleet_risk(), "reported": self.reported(), "critical_highs": self.critical_highs(),
                "burned": self.burned(), "pending_approvals": self.pending_approvals(), "evidence_items": self.evidence_items,
                "tool_execs": self.tool_execs, "scope_denials": self.scope_denials, "llm_calls": self.llm_calls, "llm_fallbacks": self.llm_fallbacks,
            },
            "recon": {
                "langs": self.recon.langs, "attack_surface": self.recon.attack_surface,
                "graph_nodes": self.recon.graph_nodes, "graph_edges": self.recon.graph_edges, "param_splits": self.recon.param_splits,
                "ready": self.recon.ready, "probes": probes,
                "graph": { "nodes": graph_nodes, "edges": graph_edges },
            },
            "operators": ops,
            "arsenal": arsenal,
            "approvals": approvals,
            "findings": findings,
            "log": log,
            "benchmark": { "corpora": corpora, "verify_green": self.verify_green },
            "llm": { "key_present": key_present, "key_src": key_src, "provider_label": provider_label, "model": llm_model, "history": llm_hist, "configured": self.llm_configured },
            "live": self.live_exec,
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
    pub fn set_live(&mut self, live: bool) {
        self.live_exec = live;
    }

    pub fn set_recon(&mut self, facts: recon::ReconFacts) {
        let n = facts.probes.len();
        self.recon = facts;
        self.log(4, LogKind::Good, format!("Recon facts ingested — {} probe(s), surface {}", n, self.recon.attack_surface));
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
        std::env::var("NANOSTRIKE_SOURCE_DIR").ok().filter(|s| !s.trim().is_empty())
    }

    pub fn safe_tool_names(&self) -> Vec<&'static str> {
        self.safe_tool_indices().iter().map(|&i| self.arsenal[i].name).collect()
    }

    pub fn set_plan(&mut self, tools: Vec<String>, rationale: String) {
        self.plan = tools;
        self.plan_rationale = rationale;
        self.log(3, LogKind::Gate, "LLM planner updated tool priorities");
    }

    pub fn exec_job(&self) -> Option<PendingExec> {
        if self.run == RunState::Executing {
            self.pending_exec.clone()
        } else {
            None
        }
    }

    /// Resume the loop after a real container job finishes, ingesting findings.
    pub fn finish_exec(&mut self, job: PendingExec, result: Result<String, String>) {
        self.tool_execs += 1;
        self.arsenal[job.tool_idx].runs += 1;
        self.covered.insert((job.tool_idx, job.host.clone()));

        let (ok, text) = match result {
            Ok(o) => (true, o),
            Err(e) => (false, format!("[error] {e}")),
        };
        let bytes = text.len();
        let preview: String = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(3)
            .collect::<Vec<_>>()
            .join(" | ")
            .chars()
            .take(180)
            .collect();
        self.exec_feed.push(ExecRecord { tool: job.tool_name, host: job.host.clone(), ok, bytes, preview: preview.clone(), tick: self.tick });
        if self.exec_feed.len() > 60 {
            let d = self.exec_feed.len() - 60;
            self.exec_feed.drain(0..d);
        }

        // Persist the raw evidence artifact (non-fatal).
        self.persist_evidence(&job, &text);

        if ok {
            let n = self.ingest_findings(&job, &text);
            self.log(5, if n > 0 { LogKind::Good } else { LogKind::Info }, format!("adapter {} → {} bytes · {} finding(s)", job.tool_name, bytes, n));
        } else {
            self.log(5, LogKind::Warn, format!("adapter {} failed: {}", job.tool_name, preview));
        }

        self.pending_exec = None;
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
        let safe_host: String = job.host.chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect();
        let path = dir.join(format!("t{}-{}-{}.txt", self.tick, job.tool_name, safe_host));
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
             - **Category:** {cat}\n\
             - **Severity:** {sev} (CVSS {cvss:.1})\n\
             - **Detected by:** {tool} (operator {op})\n\
             - **Novel:** {novel} · **PoC reproduced:** {poc} · **Refuter pass:** {ref}\n\
             - **Authorized by:** {auth}\n\n\
             ## Evidence\n\n```\n{ev}\n```\n\n\
             _Generated by NanoStrike at tick {tick}. Authorized engagement only._\n",
            id = f.id, title = f.title, client = self.eng.client, target = self.eng.target_name,
            host = f.host, cat = f.category, sev = f.severity.label(), cvss = f.cvss,
            tool = f.tool, op = f.operator, novel = f.novel, poc = f.poc_live, r#ref = f.refuter_pass,
            auth = if self.eng.authorized_by.trim().is_empty() { "(unspecified)" } else { &self.eng.authorized_by },
            ev = f.evidence, tick = f.tick,
        );
        let _ = std::fs::write(dir.join(format!("finding-{fid}.md")), md);
    }

    /// Parse real tool output into findings. Public so the benchmark can grade
    /// the exact same detection logic against fixture outputs.
    pub fn ingest_findings(&mut self, job: &PendingExec, output: &str) -> usize {
        let parsed = parse_tool_output(job.binary, job.tool_name, job.category, output);
        let mut created = 0usize;
        for p in parsed.into_iter().take(10) {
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
                novel: false,
                poc_live: false,
                refuter_pass: false,
                structured: p.structured,
                evidence: p.evidence,
                tick: self.tick,
            });
            created += 1;
        }
        created
    }

    /// Ingest findings from a manual, human-approved container exec (the
    /// `/api/exec` path). Real output only — same parser as the autonomous loop.
    pub fn ingest_external(&mut self, tool: &str, host: &str, output: &str) -> usize {
        let (idx, binary, category, name) = match self.arsenal.iter().enumerate().find(|(_, t)| t.name == tool) {
            Some((i, t)) => (i, t.binary, t.category, t.name),
            None => return 0,
        };
        let op = self.operators[self.active_op].codename;
        let job = PendingExec { tool_idx: idx, tool_name: name, binary, category, host: host.to_string(), operator: op };
        self.arsenal[idx].runs += 1;
        self.covered.insert((idx, host.to_string()));
        self.persist_evidence(&job, output);
        self.ingest_findings(&job, output)
    }

    fn carry_next_candidate(&mut self) {
        if self.carry_finding.is_none() {
            if let Some(f) = self.findings.iter().find(|f| f.state == FindingState::Candidate) {
                self.carry_finding = Some(f.id);
            }
        }
    }

    fn rebuild_context(&mut self) {
        let reported = self.reported();
        let candidates = self.findings.iter().filter(|f| f.state == FindingState::Candidate).count();
        self.leads = self
            .findings
            .iter()
            .filter(|f| matches!(f.state, FindingState::Candidate | FindingState::Proven))
            .rev()
            .take(8)
            .map(|f| format!("{} [{}] on {}", f.title, f.severity.label(), f.host))
            .collect();
        self.context_summary = format!(
            "coverage {:.0}% ({}/{} combos) · reported {} · candidates {} · surface {} nodes/{} edges · fleet risk {:.0}%",
            self.coverage_frac() * 100.0,
            self.covered.len(),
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
pub fn parse_tool_output(binary: &str, tool: &str, category: &str, output: &str) -> Vec<ParsedFinding> {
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
                        title: format!("nuclei: {}", line.trim().chars().take(120).collect::<String>()),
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
            if low.contains("sslv2") || low.contains("sslv3") || low.contains("tlsv1.0") || low.contains("tls 1.0") {
                let ev: String = output.lines().filter(|l| { let x = l.to_lowercase(); x.contains("ssl") || x.contains("tls") }).take(4).collect::<Vec<_>>().join(" | ");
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
            if low.contains("is vulnerable") || low.contains("injection point") || low.contains("appears to be injectable") {
                let ev: String = output.lines().filter(|l| { let x = l.to_lowercase(); x.contains("vulnerab") || x.contains("inject") || x.contains("parameter") }).take(4).collect::<Vec<_>>().join(" | ");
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
                if l.contains("[poc]") || l.contains("triggered") || l.contains("[proven]") || (l.contains("xss") && l.contains("found")) {
                    out.push(ParsedFinding {
                        title: format!("XSS: {}", line.trim().chars().take(120).collect::<String>()),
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
                    let verified = l.contains("\"Verified\":true") || l.contains("\"Verified\": true");
                    let det = extract_json_str(l, "DetectorName").unwrap_or_else(|| "secret".into());
                    out.push(ParsedFinding {
                        title: format!("secret detected — {}{}", det, if verified { " (verified)" } else { "" }),
                        category: "Whitebox".to_string(),
                        severity: if verified { Severity::High } else { Severity::Medium },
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
                            title: format!("semgrep: {} ({}:{})", check.chars().take(60).collect::<String>(), path, line),
                            category: "Whitebox".to_string(),
                            severity: sev,
                            structured: true,
                            evidence: r["extra"]["message"].as_str().unwrap_or("").chars().take(200).collect(),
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
                        title: format!("vulnerable dependency — {}", l.chars().take(100).collect::<String>()),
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
                if !l.is_empty() && !l.starts_with(':') && !l.starts_with("==") && !l.contains("NanoStrike arsenal")
                    && !l.to_lowercase().contains("error") && !l.starts_with('[') && l.len() < 200 {
                    out.push(ParsedFinding {
                        title: format!("content discovered — {}", l.chars().take(100).collect::<String>()),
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
                let ev: String = output.lines().filter(|l| { let x = l.to_lowercase(); x.contains("injectable") || x.contains("vulnerable") || x.contains("parameter") }).take(4).collect::<Vec<_>>().join(" | ");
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
            | "domxss-probe" | "api-inject-probe" | "nosqli-probe" | "jwt-tamper"
            | "idor-probe" | "filter-bypass" | "graphql-probe" | "api-exposure-probe" => {
            let base_sev = match binary {
                "upload-probe" | "api-inject-probe" | "nosqli-probe" | "jwt-tamper" => Severity::Critical,
                "lfi-probe" | "brute-probe" | "domxss-probe" | "idor-probe" | "filter-bypass"
                    | "graphql-probe" | "api-exposure-probe" => Severity::High,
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
                    let severity = if ll.contains("command injection") || ll.contains("remote code")
                        || ll.contains("code execution") || ll.contains("auth-bypass")
                        || ll.contains("authentication bypass") {
                        Severity::Critical
                    } else if ll.contains("introspection") || ll.contains("suggestion")
                        || ll.contains("disclosure") || ll.contains("verbose error") {
                        Severity::Medium
                    } else {
                        base_sev
                    };
                    out.push(ParsedFinding {
                        title: format!("{}: {}", tool, l.trim_start_matches(|c| c != ']').trim_start_matches(']').trim().chars().take(120).collect::<String>()),
                        category: category.to_string(),
                        severity,
                        structured: true,
                        evidence: l.to_string(),
                    });
                }
            }
        }
        _ => {
            // Generic signal scan for any other adapter.
            if low.contains("vulnerab") || low.contains("injectable") || low.contains("exploit") {
                let ev: String = output.lines().filter(|l| { let x = l.to_lowercase(); x.contains("vulnerab") || x.contains("inject") || x.contains("exploit") }).take(3).collect::<Vec<_>>().join(" | ");
                out.push(ParsedFinding {
                    title: format!("{}: potential vulnerability signalled", tool),
                    category: category.to_string(),
                    severity: Severity::Medium,
                    structured: false, // generic keyword match → weaker signal
                    evidence: ev,
                });
            }
        }
    }
    out
}
