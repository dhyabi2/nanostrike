# Deep fixes — status (2026-12-27)

Work against the four decisive changes + supporting fixes. Build is green,
`cargo test` passes **30 tests** (was 6), **0 warnings**. No new crate
dependencies were added (SHA-256 is hand-rolled) so the offline build stays
robust. **No target-specific code was added anywhere** (RULE 0 upheld — see the
"RULE 0" note at the end).

## Honesty up front

Two items in the brief **cannot be completed-and-measured in an offline session**
without the live targets and a running LLM, and I did not fake them:

- **Live benchmark numbers.** I built the full runnable harness (`bench/`), the
  answer-key schema, and the target lab compose — but it was **not executed**
  here (no lab was up). No recall/precision is claimed. See `bench/README.md`.
- **The AI agent loop end-to-end against a live model + container.** The code is
  complete, compiles, and its pure logic is unit-tested, but I could not drive a
  real model/Docker run from here to watch it target an endpoint for real.

Everything below marked ✅ is implemented and unit-tested; ⚠️ is
code-complete-but-unrun; ❌ is not done (with why).

---

## 1. Real AI agent loop — ⚠️ code-complete, unit-tested, not live-run

- `arsenal::run_tool` signature is now `run_tool(binary, tool, host, &ToolArgs)`.
  `ToolArgs {target, method, param, data, depth}` with strict `validate()`
  (rejects control chars / shell metacharacters; `&` only inside a query string).
- `llm::chat_with_tools(cfg, messages, tools)` sends real
  `tools:[{type:function,…}]`, parses native `tool_calls`, **and** falls back to
  a JSON action embedded in prose (`parse_json_action`) for models without tool
  calling.
- `src/agent.rs`: `AgentState` with message history, discovered-surface list,
  `seen_calls` dedupe, a hard `AgentBudget`, and `decide()` which validates a
  model tool-call into `Run{tool,target,args}` / `Finish` / `Invalid` /
  `Duplicate`. Plus `sanitize_model_text()` — a real prompt-injection neutraliser
  applied to the untrusted tool output before the model reads it.
- The planner task in `main.rs` is replaced by a real agent loop: it feeds the
  model the **actual** attack surface, recent tool results, and findings *with
  proof level* (`engine.agent_context()`), gets a tool-call, and steers the FSM
  by setting a one-shot targeted action (`engine.set_agent_action`) that
  `select_combo` dispatches first. The deterministic sweep remains the no-key
  fallback. Single execution path (no racy parallel driver).
- Why not fully "live": no LLM key / arsenal container was available to run it
  from here. The pure decision/validation/parse/dedupe/sanitize logic **is**
  tested (`agent.rs`, `llm` fallback).

## 2. Make confirmation real — ✅ done, unit-tested (the credibility core)

- `src/evidence.rs::gate()` — a finding passes only if it cites a concrete locus
  (URL / path / named param) **and** its persisted artifact still exists and
  hashes to the recorded SHA-256 (`src/sha256.rs`, FIPS test vectors).
- `src/refute.rs::review()` — deterministic: requires a class-appropriate
  **differential** (baseline-vs-payload / negative control / rendered sink /
  verified secret / advisory id) and rejects false-positive shapes
  (reflected-but-not-executed XSS, soft-404 / WAF blocks, keyword-only signals).
- The pipeline no longer rubber-stamps: `GwProven` now runs gate→refuter and
  promotes to `Proven` only on a real pass, else **Discards as unproven**.
  `Disclosure` no longer sets `poc_live = structured`; those come from the real
  verdict. New `ProofLevel` ladder (Unverified→EvidenceGated→Reproduced→
  Confirmed / Refuted) exposed in the snapshot and in every advisory report.
- The fake "prompt-injection filter passed" log is gone; a real sanitizer now
  exists where tool text actually reaches the model.
- New metric `confirmed` (proof==CONFIRMED) — the honest, publishable count —
  plus `discarded_unproven`.

## 3. Stop losing & padding findings — ✅ done, unit-tested

- **8 KB truncation removed.** `run_tool` writes the **full** artifact to
  `evidence/raw/…` first, SHA-256s it, and returns `ToolOutput{stdout, stderr,
  exit_code, success, duration_ms, full_path, sha256, truncated}`. In-memory is
  bounded at 4 MiB (file is always complete) vs. the old hard 8 KB cut.
- **10-finding cap removed** in `ingest_findings`; every real finding is kept.
- **`FindingKind {Observation, Weakness, Vulnerability}`** — recon/discovery/info
  output (nmap ports, httpx reachable, ffuf paths) is routed to a separate
  `observations` list that feeds the attack surface, **never** padded into
  findings.
- **Catch-all parser killed.** A binary with no dedicated parser now yields
  **zero** findings and an honest log line (`has_parser()`), instead of flagging
  anything containing "vulnerab"/"injectable"/"exploit" (which used to fire on
  curl/katana output and the adapters' own stub messages).
- **Dedupe** on (host, class, locus) so the same issue isn't double-counted.

## 4. Live benchmark — ⚠️ runner built, NOT executed

- `bench/run_bench.py` (HTTP-only, stdlib-only, syntax-checked), 
  `bench/answer-key.example.json` (schema + Juice Shop / VAmPI ground truth),
  `bench/targets.docker-compose.yml` (Juice Shop, VAmPI, DVWA), `bench/README.md`.
- Reports recall / precision / **confirmed_precision** / time, with/without model.
- **Not run here** — no numbers claimed. See the honesty note above.

---

## Supporting fixes

- **OSV novelty (P1)** — ✅ `src/novelty.rs`: `advisory_id()` is used live so a
  finding citing a public CVE/GHSA is never auto-labelled "novel"; `osv_lookup()`
  / `corroborate()` are the network corroboration path (unit-tested), intended to
  run OFF the engine lock (no blocking network call under the mutex).
- **Restore safety** — ✅ generic, operator-controlled scope guard in `run_tool`
  (`NANOSTRIKE_SCOPE_HOSTS`, suffix match, **off by default** so it does not
  break the project's deliberate "direct execution" model). ⚠️ Tier-3 approval
  gates / RoE-at-launch were intentionally stripped by commit `681f468`; I did
  **not** silently re-add a gate that reverses that product decision — see
  "Flag" below.
- **Cut post-exploitation tools** — ✅ removed the six opt-in adapters
  (ysoserial/metasploit/linpeas/chisel/sliver + exfil sim); they find no
  vulnerabilities and only inflated the coverage denominator.
- **Build unblock** — ✅ moot: the box already has Rust 1.94 and Docker 29; the
  build is green. No `rust-toolchain.toml` pin was needed.

## ❌ Not done (and why)

- **Discovery cache + adapter parallelism.** `katana_discover` still re-runs
  inside each adapter and the server runs one container at a time. This is a
  real perf win but a deep change to the shell adapter contract + the server's
  execution driver that I could not validate without running the container
  stack. Left for a session where the arsenal image can be exercised.
- **White-box tree-sitter + reachability + bundled semgrep rules + source
  anchors.** Large, and unverifiable offline. `recon::scan_source_langs` still
  only counts extensions.
- **New stub implementations** (real OOB ssrf-canary listener, etc.). The shell
  adapters for openapi-parse / graphql-introspect / js-secret-scan already map to
  working generic tools; the genuine stub (ssrf-canary needs operator OOB infra)
  is unchanged — it honestly says so rather than faking a callback.

## ⚠️ Flag (RULE 0 / product-decision disclosure)

- **No target-specific code was added.** The scope guard, `ToolArgs`, agent tool
  schema, evidence gate, and refuter all key off *generic shapes* (URL/param
  loci, differential phrasing, advisory-id format) — never a host, path, payload
  or per-target branch. The benchmark answer key is target-specific **by design
  and lives only in `bench/`**, never in the engine.
- **Safety vs. the "direct execution" decision — SETTLED:** commit `681f468`
  deliberately removed approval/RoE/Tier gates. The user has confirmed they stay
  removed; this is now **RULE 1 (STRICT)** in `CLAUDE.md`. Re-adding any such gate
  is a violation. I added only a **default-off** generic scope guard
  (`NANOSTRIKE_SCOPE_HOSTS`), which is engagement scoping, not an approval gate.

---

# Frontend / UI overhaul — status (2026-12-27)

No-build vanilla JS kept (no React / bundler / htmx). `web/app.js` is now an ES
module that imports four new modules under `web/js/`. All JS syntax-checks under
`node --check`; the pure logic has a **14-assertion Node test** that passes
(`web/js/__tests__/pure.test.mjs`). The backend SSE + detail endpoints were
verified live with curl (events stream; `/api/evidence/:id`, `/api/reports/:id`
respond; module files serve as `text/javascript`; `#findings` deep-link works).

## Honesty up front (UI)

- **Not rendered in a real browser this session.** The Chrome extension was not
  connected and I did not opt into the unrelated `jevim` browser's gate, so I
  could not watch the SPA paint. Verification is: ES-module parse (`node --check`
  on every file incl. `app.js`), the pure-logic unit test, a field-by-field
  cross-check of every snapshot key the UI reads against `engine.rs`, and live
  curl of the endpoints. A **Playwright smoke spec** is provided but **not run**
  (`web/js/__tests__/smoke.spec.mjs`).

## Done (✅) / partial (⚠️) / not done (❌)

- **ES-module split — ✅.** `web/js/util.js` (colors, DOM helpers, widgets,
  canvas utils, icons, BPMN metadata), `web/js/filters.js` (pure: filter / sort /
  group / URL-hash state), `web/js/exports.js` (pure: JSON / CSV / Markdown /
  SARIF), `web/js/sse.js` (EventSource client w/ backoff reconnect). `app.js`
  imports them; `index.html` loads `type="module"`.
- **Live event stream — ✅ (backend+client).** `GET /api/events` (SSE via
  `broadcast` + `BroadcastStream`) emits node / tool.started / tool.finished /
  finding.created / finding.state_changed / agent.step / run.state. Client
  reconnects with backoff; **polling remains the fallback** (2.5 s) and drives
  updates if SSE is down. There is **no `approval.requested` event** — direct
  execution has no approvals (RULE 1).
- **Stop rebuilding every poll — ⚠️ partial.** The findings workspace refreshes
  its list **in place** (`wsUpdate`) instead of rebuilding the view; scroll,
  selection, open detail tab, and filter chips survive polls/events; the detail
  panel only rebuilds on selection change (no per-poll re-fetch); typing in a
  field suppresses re-render. Other views still rebuild on poll (acceptable —
  they hold no transient user state). A full keyed DOM diff was **not** done.
- **Findings workspace — ✅.** Facet filters (severity / state / category /
  tool), confirmed-only toggle, text search, sort (severity / cvss / proof / id /
  host / tool), duplicate grouping, recon **observations split into their own
  tab** (fed by the engine's separate `observations` stream), filter state
  mirrored in the URL hash (shareable), clear button.
- **Evidence + reports detail — ✅.** Detail tabs **Evidence** (excerpt) / **Raw
  artifact** (fetches `/api/evidence/:id`, shows artifact-present +
  **SHA-256-verified** badges and full content) / **Advisory** (fetches
  `/api/reports/:id`). Copy buttons on evidence, SHA-256, artifact and advisory.
- **Honest confirmation status — ✅.** Real `ProofLevel` ladder rendered
  (Evidence captured → Evidence-gated → Reproduced → Refuter-reviewed/Confirmed,
  with a Refuted/rejected state); `gate_reason` shown; proof colour on every row.
  No fabricated "PoC reproduced" — those came out of the engine fixes.
- **Exports — ✅ (client-side, pure).** JSON / CSV / Markdown bundle / SARIF
  2.1.0, each over the currently-filtered set.
- **Agent timeline — ✅.** THINK / TOOL / RESULT / GATE / REFUTE / AGENT rows
  built from the exec feed + plan + LLM/evidence log lanes.
- **Scope view — ✅ (read-only).** In-scope / out-of-scope + the generic
  `NANOSTRIKE_SCOPE_HOSTS` guard explained. **No approvals queue and no launch
  block** — the spec's "approvals + launch-gate" item is exactly what RULE 1
  forbids, so it was deliberately omitted (flagged below).
- **Interactive attack graph — ⚠️ partial.** The real-topology graph (from the
  engine crawl) was already present; I **removed the fabricated "synthetic"
  fallback** that drew random nodes from a count (honesty). Click-to-select,
  zoom/pan, in-graph search and a list-view alternative were **not** added (canvas
  work I could not verify without a browser).
- **Real progress + errors — ⚠️ partial.** Tool failures surface in the agent
  timeline (RESULT rows go red on `ok==false`) and the log; the catalog-based
  coverage meter on other views was left as-is.
- **P2 (responsive / a11y / command-view simplify / misleading-indicator sweep)
  — ❌ mostly not done.** Existing aria/role/focus affordances were preserved and
  the new workspace rows are keyboard-activable; a broader responsive +
  reduced-motion + aria-live pass was not attempted without browser verification.

## ⚠️ Flag (RULE 1 — disclosed, not silently obeyed)

The UI brief's P1 "Approvals + scope in the UI (pairs with restoring the gates):
an approvals queue with approve/deny and a launch block until authorization + RoE
are confirmed" **directly contradicts RULE 1 (direct execution, no gates)**. I
did **not** build the approvals queue, approve/deny controls, `approval.requested`
events, or any launch block. I built only the **read-only** Scope view. If you
actually want execution gates back, that reverses commit `681f468` and RULE 1 —
tell me explicitly and I'll wire it then, not before.
