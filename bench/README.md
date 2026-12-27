# NanoStrike live benchmark

Proves **detection**, not just parsing. The in-repo `src/benchmark.rs` corpus
grades the parsers/scoring against fixtures (unit-level truth). This directory is
the separate, HTTP-only runner that measures whether the engine, pointed at a
real running app, **discovers and confirms** that app's vulnerabilities by its
own generic capability.

## RULE 0 (why this is here and not in the engine)

The runner talks to NanoStrike **only over its public HTTP API** — the same
surface a human operator uses. It never imports engine code, never hands the
engine an endpoint or payload, and never tunes a default. The ground-truth
`answer-key.json` is target-specific and lives **only here**. If the engine
cannot find an issue generically, the benchmark records a miss; nothing is ever
patched to make a target pass. This keeps the project's anti-benchmark-fitting
rule intact.

## Run it

```bash
# 1. Bring up the vulnerable lab (ISOLATED host/network only)
docker compose -f bench/targets.docker-compose.yml up -d

# 2. Build the arsenal image + start NanoStrike
./tools/build.sh
cargo run --release            # serves http://127.0.0.1:3333

# 3a. No-model (deterministic probes only) baseline
python3 bench/run_bench.py --nanostrike http://127.0.0.1:3333 \
    --answer-key bench/answer-key.example.json --out bench/results-nomodel.json

# 3b. Model-driven run (configure the LLM key in NanoStrike's Settings first)
python3 bench/run_bench.py --nanostrike http://127.0.0.1:3333 \
    --answer-key bench/answer-key.example.json --out bench/results-model.json --with-model
```

## Metrics

Per target and overall: `recall`, `precision`, **`confirmed_precision`** (true
positives among findings at `proof == CONFIRMED`), and wall-clock time. Run both
3a and 3b to report the with/without-model delta, and point the same runner at a
second tool on the same targets/budget for a head-to-head.

## Honesty

**These numbers have not been produced in this session** — no lab was running
here. This runner is the executable basis for the live-benchmark claim; the
claim is only earned once it is run against real targets and the measured
`results-*.json` are published as-is. Do not quote recall/precision until then.

crAPI and the XBEN 104-challenge suite bring their own compose stacks; add them
to `targets.docker-compose.yml` and extend `answer-key.json` with their ground
truth to include them.
