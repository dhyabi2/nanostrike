#!/usr/bin/env python3
"""NanoStrike live benchmark runner (HTTP-only).

RULE 0 compliance: this runner lives OUTSIDE the engine and talks to NanoStrike
only over its public HTTP API (the same surface a human operator uses). It never
imports engine code, never passes payloads or endpoints to the engine, and never
tunes a default. The engine must discover and confirm each target's surface by
its own generic capability; this script only *launches* it and *scores* what it
reports against a ground-truth answer key. If the engine cannot find an issue
generically, the benchmark shows a miss — it is never patched here.

Metrics reported per target and overall:
  - recall              = true-positive classes found / expected classes
  - precision           = true positives / all reported findings
  - confirmed_precision = true positives among proof==CONFIRMED / confirmed count
  - wall_time_s

Usage:
  # 1. start the lab targets (see bench/targets.docker-compose.yml)
  # 2. start NanoStrike (cargo run), note its base URL + bearer token (if any)
  python3 bench/run_bench.py \
      --nanostrike http://127.0.0.1:3333 \
      --answer-key bench/answer-key.example.json \
      --out bench/results.json \
      [--token <bearer>] [--budget-secs 900] [--with-model]

This script has NOT been executed in CI; it is the runnable harness the claim of
a live benchmark rests on. Run it against real targets to produce real numbers.
"""
import argparse
import json
import time
import urllib.request
import urllib.error


def api(base, path, token=None, method="GET", body=None, timeout=30):
    url = base.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:400]}
    except Exception as e:  # noqa: BLE001 — surface any transport error as a result
        return 0, {"error": str(e)}


def locus_match(finding, expected_locus):
    """A finding matches an expected locus if the locus string appears in the
    finding's host or evidence. Generic substring match — no per-target logic."""
    hay = (finding.get("host", "") + " " + finding.get("evidence", "")
           + " " + finding.get("title", "")).lower()
    return expected_locus.lower() in hay


def score_target(nanostrike, token, target, budget_secs, with_model):
    name = target["name"]
    engagement = {
        "client": "benchmark",
        "target_name": name,
        "scope_hosts": target["scope_hosts"],
        "out_of_scope": [],
        "objectives": ["Maximize confirmed findings"],
        "autonomy": "Autonomous",
        "opsec": "Loud",
        "model_name": "benchmark",
        "swarm_mode": True,
        "full_arsenal": False,
        "authorized_by": "benchmark-operator",
        "roe_ack": True,
    }
    t0 = time.time()
    status, _ = api(nanostrike, "/api/launch", token, "POST", engagement, timeout=60)
    if status not in (200, 201):
        return {"name": name, "error": f"launch failed ({status})"}

    # Drive the autonomous loop until coverage completes or the budget expires.
    last = {}
    while time.time() - t0 < budget_secs:
        time.sleep(5)
        s, state = api(nanostrike, "/api/state", token)
        if s != 200:
            continue
        last = state
        run = state.get("run")
        mission = state.get("mission", {})
        if run == "done" or mission.get("coverage", 0) >= 0.999:
            break

    findings = last.get("findings", [])
    reported = [f for f in findings if f.get("state") in ("REPORTED", "DISCLOSED", "PROVEN")]
    confirmed = [f for f in findings if f.get("proof") == "CONFIRMED"]

    expected = target.get("expected", [])
    exp_classes = set()
    hit_classes = set()
    for e in expected:
        key = (e["class"], e["locus"])
        exp_classes.add(key)
        for f in reported:
            if f.get("category") == e["class"] and locus_match(f, e["locus"]):
                hit_classes.add(key)
                break

    tp = len(hit_classes)
    recall = tp / len(exp_classes) if exp_classes else 0.0

    # precision: a reported finding is a TP if it matches any expected entry.
    def is_tp(f):
        return any(f.get("category") == e["class"] and locus_match(f, e["locus"])
                   for e in expected)

    rep_tp = sum(1 for f in reported if is_tp(f))
    precision = rep_tp / len(reported) if reported else 0.0
    conf_tp = sum(1 for f in confirmed if is_tp(f))
    confirmed_precision = conf_tp / len(confirmed) if confirmed else 0.0

    return {
        "name": name,
        "wall_time_s": round(time.time() - t0, 1),
        "with_model": with_model,
        "expected": len(exp_classes),
        "reported": len(reported),
        "confirmed": len(confirmed),
        "recall": round(recall, 3),
        "precision": round(precision, 3),
        "confirmed_precision": round(confirmed_precision, 3),
        "coverage": last.get("mission", {}).get("coverage"),
        "missed": [list(k) for k in sorted(exp_classes - hit_classes)],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nanostrike", required=True)
    ap.add_argument("--answer-key", required=True)
    ap.add_argument("--out", default="bench/results.json")
    ap.add_argument("--token", default=None)
    ap.add_argument("--budget-secs", type=int, default=900)
    ap.add_argument("--with-model", action="store_true",
                    help="label the run as model-driven (configure the key in NanoStrike itself)")
    args = ap.parse_args()

    with open(args.answer_key) as fh:
        key = json.load(fh)

    results = []
    for target in key.get("targets", []):
        print(f"[bench] {target['name']} …", flush=True)
        r = score_target(args.nanostrike, args.token, target,
                         args.budget_secs, args.with_model)
        print("        " + json.dumps(r), flush=True)
        results.append(r)

    valid = [r for r in results if "error" not in r]
    overall = {
        "targets": len(results),
        "mean_recall": round(sum(r["recall"] for r in valid) / len(valid), 3) if valid else 0.0,
        "mean_precision": round(sum(r["precision"] for r in valid) / len(valid), 3) if valid else 0.0,
        "mean_confirmed_precision":
            round(sum(r["confirmed_precision"] for r in valid) / len(valid), 3) if valid else 0.0,
    }
    report = {"overall": overall, "per_target": results,
              "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    with open(args.out, "w") as fh:
        json.dump(report, fh, indent=2)
    print("[bench] wrote " + args.out)
    print(json.dumps(overall, indent=2))


if __name__ == "__main__":
    main()
