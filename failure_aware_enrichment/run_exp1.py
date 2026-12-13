"""Run Experiment 1 for all scenarios, both pipelines and the seeds; append one row per run.

Usage: python run_exp1.py TRUTH_DIR WORK_DIR OUT_CSV
Deterministic scenarios (clean, quota) run once (seed 1); stochastic ones run with seeds 1-3.
Runs execute one at a time so that machine load cannot cause timeouts that are not injected.
"""
import csv
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H  # noqa: E402

truth_dir, work, out_csv = sys.argv[1:4]
SEEDS = {"clean": [1], "quota": [1]}
done = set()
if os.path.exists(out_csv):
    with open(out_csv) as fh:
        for r in csv.DictReader(fh):
            done.add((r["scenario"], r["pipeline"], r["seed"]))
for sc in H.SCENARIOS:
    for seed in SEEDS.get(sc, [1, 2, 3]):
        for pl in ("original", "failure_aware"):
            if (sc, pl, str(seed)) in done:
                continue
            t0 = time.time()
            m = H.run_one(sc, pl, seed, work, truth_dir)
            new = not os.path.exists(out_csv)
            with open(out_csv, "a", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(m))
                if new:
                    w.writeheader()
                w.writerow(m)
            print(f"{sc:14s} {pl:14s} seed {seed}: {time.time() - t0:6.1f} s, complete {m['complete_pct']:.2f}%, "
                  f"silent lost {m['silent_lost_fields']}", flush=True)
            # keep logs small: drop the per-run record/attempt files of runs already scored
print("all runs done", flush=True)
