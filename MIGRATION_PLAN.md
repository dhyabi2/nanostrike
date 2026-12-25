# NanoStrike — Full Real Migration Plan

Goal: remove **every** simulated / RNG / hardcoded result from the harness so the
system reports only facts produced by real execution. Tracks the complaint
"is it 100% ready and no mocking?" → drive it to yes for the authorized-scanning,
recon, finding, adjudication, disclosure, LLM and benchmark pipeline.

## Safety boundary (held throughout — not weakened)

This is an **authorized white-box pentest** harness (scope gates, RoE ack, human
approval gates, `authorized_by`). The migration makes the *measurement/scanning*
pipeline real. It does **not**:

- make autonomous mode silently run exploitation — Tier-3 keeps its human gate;
- turn Exploit-category tools (metasploit RCE, sliver C2, chisel pivot,
  data-exfil, priv-esc) or credential attacks (hydra) into autonomous real
  attacks — they stay **explicit, manually-parameterized, human-approved**
  container execs, excluded from the autonomous loop (`tool_is_damaging`);
- build the OPSEC "burn" model into a real detection-evasion engine — it stays a
  risk-budget throttle/display;
- allow live exec without a real in-scope target + RoE acknowledgement.

## Status legend: ⬜ todo · 🔄 in progress · ✅ done · ⏭ deferred

## Phase 0 — Groundwork & safety rails
- ✅ 0.1 Init git repo; .gitignore already present.
- ✅ 0.2 Move committed API key out of tracked `config/llm.json` → `config/llm.local.json` (gitignored, highest precedence); tracked file holds placeholder.
- ✅ 0.3 Enforce RoE at launch: live exec requires `roe_ack` + non-empty `authorized_by` + ≥1 real scope host.

## Phase 1 — Build arsenal image, prove real execution
- ✅ 1.1 Build `nanostrike/arsenal:latest` (`./tools/build.sh`).
- ✅ 1.2 Validate `run_tool` end-to-end (httpx/nmap/nuclei) against a safe authorized target (example.com / scanme.nmap.org).
- ✅ 1.3 Confirm live mode default-on when image present; add `/api/health` arsenal probe.

## Phase 2 — Real recon (replace RNG in BuildTarget/Whitebox/Blackbox/AttackGraph)
- ✅ 2.1 Real HTTP probe of scope hosts → attack_surface facts (status/title/server/tech).
- ✅ 2.2 Real whitebox ingest: scan a configured/mounted source path → real languages + counts (no RNG).
- ✅ 2.3 Real attack graph: nodes/edges/param-splits from crawled endpoints + extracted params.

## Phase 3 — Real finding pipeline
- ✅ 3.1 Delete dry-sim RNG finding path (`maybe_create_finding`); findings only from real tool output.
- ✅ 3.2 Expand `ingest_findings` parsers (httpx, ffuf, sqlmap, dalfox, sslscan, generic) with real severity mapping.
- ✅ 3.3 Persist evidence to disk: `evidence/<finding-id>/` with raw stdout + metadata.

## Phase 4 — Real adjudication & disclosure
- ✅ 4.1 Real CVSS v3.1 base-score computation from a per-category vector (no RNG).
- ✅ 4.2 Real novelty: OSV.dev lookup + local dedupe → `novel`.
- ✅ 4.3 Real `poc_live` (re-run adapter reproduces signal) + `refuter_pass` (independent second check).
- ✅ 4.4 Real draft advisory written to `reports/<finding-id>.md`.

## Phase 5 — Real LLM in the loop
- ✅ 5.1 Remove `last_llm_ok = rng.gen_bool(0.82)`; call the model at LlmCall (throttled), branch on the real outcome; real fallback.

## Phase 6 — Real benchmark grader
- ✅ 6.1 Replace hardcoded `passed = cases` with a real grader over reproducible local fixtures (deliberately-vulnerable disposable target the arsenal must detect). Pass/fail = actual detection vs known answers.

## Phase 7 — Validation, docs, commit
- ✅ 7.1 `cargo build --release` clean; run server; drive a full mission against safe target; confirm zero RNG remains (`grep` for `rng`/`gen_bool`/hardcoded).
- ✅ 7.2 Update README to describe real behavior + prerequisites.
- ✅ 7.3 Commit per phase.

---
_Local plan file. Nothing here is published._

## Phase 8 — GUI fully integrated (added on request)
- ✅ 8.1 Dashboard live-vs-dry banner (real reason); real arsenal counts.
- ✅ 8.2 Recon: live Host Probes panel + detected source languages.
- ✅ 8.3 Evidence: finding category, structured-vs-heuristic, raw evidence, honest pipeline labels.
- ✅ 8.4 Benchmark: accurate real-grader copy + all 8 corpora.
- ✅ 8.5 Setup: source-dir + arsenal-image status badges.
- ✅ 8.6 Accessibility: nav/rows/checkboxes as keyboard controls.
- ✅ 8.7 snapshot exposes image_present + source_dir.
- ✅ 8.8 Verified in a real browser: all 8 views render real data, no JS errors.
