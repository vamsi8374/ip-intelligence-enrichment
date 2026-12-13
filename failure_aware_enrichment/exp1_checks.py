"""Experiment 1 checks from the kept run folders: (1) is every injected fault logged under its matching error class?
(2) which reconciliation classes did the failure-aware output assign?

Usage: python exp1_checks.py RUNS_DIR EXP1_RUNS_CSV OUT_DIR
Writes exp1_classification_check.csv and exp1_reconciliation_classes.csv.
"""
import collections
import glob
import json
import os
import sys

import pandas as pd

runs_dir, runs_csv, out = sys.argv[1:4]
runs = pd.read_csv(runs_csv)
INJ = {"rate_limited|quota": ("quota429", "bucket429"), "timeout": ("hang",), "connection_error": ("reset",),
       "server_error": ("s503",), "parse_error": ("trunc",), "schema_error": ("empty",)}
LOG = {"rate_limited|quota": ("rate_limited", "quota_exhausted"), "timeout": ("timeout",),
       "connection_error": ("connection_error",), "server_error": ("server_error",), "parse_error": ("parse_error",),
       "schema_error": ("schema_error",)}
rows, recon = [], []
for _, r in runs[runs.pipeline == "failure_aware"].iterrows():
    d = os.path.join(runs_dir, f"{r.scenario}_failure_aware_s{r.seed}")
    oc = collections.Counter()
    for f in glob.glob(os.path.join(d, "**", "attempts*.jsonl"), recursive=True):
        with open(f) as fh:
            for line in fh:
                try:
                    a = json.loads(line)
                except ValueError:
                    continue
                oc[(a["src"], a["outcome"])] += 1
    st = json.loads(r.server_stats)
    for src, s in st.items():
        k = "geoip" if src == "geo" else "rdap"
        for cls in INJ:
            inj = sum(s.get(x, 0) for x in INJ[cls])
            got = sum(oc[(k, x)] for x in LOG[cls])
            if inj or got:
                rows.append({"scenario": r.scenario, "seed": int(r.seed), "source": k, "class": cls, "injected": inj,
                             "logged": got})
    rec = {}
    with open(os.path.join(d, "fa_out", "records.jsonl")) as fh:
        for line in fh:
            try:
                x = json.loads(line)
            except ValueError:
                continue
            rec[x["ip"]] = x
    recon.append({"scenario": r.scenario, "seed": int(r.seed), "records": len(rec),
                  **collections.Counter(x["reconcile"] for x in rec.values())})
cl = pd.DataFrame(rows)
rc = pd.DataFrame(recon).fillna(0)
cl.to_csv(os.path.join(out, "exp1_classification_check.csv"), index=False)
rc.to_csv(os.path.join(out, "exp1_reconciliation_classes.csv"), index=False)
print(cl.groupby("class")[["injected", "logged"]].sum().to_string())
print("rows where logged != injected:\n", cl[cl.injected != cl.logged].to_string())
print(rc.drop(columns=["seed"]).drop_duplicates().to_string(index=False))
