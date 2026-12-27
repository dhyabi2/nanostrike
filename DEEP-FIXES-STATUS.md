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
