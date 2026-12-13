"""Failure-aware pipeline (command line). Resumes from --out-dir automatically.

Exit codes: 0 complete; 3 suspended (rate limit persisted through every cool-down, or bad
credentials) -- run the same command again later to resume.

Usage (experiment): python improved_pipeline.py --input ips.csv --out-dir DIR \
    --rdap-base URL --geo-base URL --time-scale 0.002 --timeout 0.05
"""
import argparse
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import faenrich as fe  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--input", required=True)
ap.add_argument("--out-dir", required=True)
ap.add_argument("--rdap-base", required=True)
ap.add_argument("--geo-base", required=True)
ap.add_argument("--timeout", type=float, default=10.0)
ap.add_argument("--time-scale", type=float, default=1.0)
ap.add_argument("--pace", type=float, default=1.0, help="nominal seconds between records, as the original")
ap.add_argument("--workers", type=int, default=1)
ap.add_argument("--max-attempts", type=int, default=5)
args = ap.parse_args()

ips = pd.read_csv(args.input)["ip"].astype(str).tolist()
policy = fe.Policy(timeout=args.timeout, time_scale=args.time_scale, pace=args.pace, max_attempts=args.max_attempts)
state = fe.run(ips, args.out_dir, fe.RDAPSource(args.rdap_base), fe.GeoIPLegacy(args.geo_base), policy,
               workers=args.workers)
print(state["status"], state["cause"], state["done"], "/", state["total"], flush=True)
sys.exit(0 if state["status"] == "complete" else 3)
