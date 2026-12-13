"""Aggregate Experiment 1 runs: exp1_summary.json (for the manuscript) and exp1_table.csv.

Usage: python exp1_aggregate.py EXP1_RUNS_CSV OUT_DIR
"""
import json
import os
import sys

import pandas as pd

ORDER = ["clean", "quota", "rate_limit", "timeouts", "server_errors", "malformed", "interrupted", "combined"]
LABEL = {"clean": "No failures", "quota": "Daily quota", "rate_limit": "Rate limit", "timeouts": "Delayed responses",
         "server_errors": "HTTP 503, resets", "malformed": "Malformed bodies", "interrupted": "Process kill",
         "combined": "Combined"}

runs_csv, out = sys.argv[1:3]
os.makedirs(out, exist_ok=True)
d = pd.read_csv(runs_csv)
d["dup_ok"] = d["dup_ok_geo"] + d["dup_ok_rdap"]
d["cause_pct"] = 100 * d["missing_with_correct_cause"] / d["missing_fields"]
d["lost_records_pct"] = 100 - d["complete_pct"]
rows, summ = [], {}
for sc in ORDER:
    summ[sc] = {"label": LABEL[sc]}
    for pl in ("original", "failure_aware"):
        g = d[(d.scenario == sc) & (d.pipeline == pl)]
        if g.empty:
            continue
        s = {"runs": int(len(g)), "seeds": sorted(int(x) for x in g.seed),
             "complete_mean": g.complete_pct.mean(), "complete_min": g.complete_pct.min(), "complete_max": g.complete_pct.max(),
             "complete_records_min": int(g.complete_records.min()),
             "lost_fields_mean": g.lost_fields.mean(), "silent_mean": g.silent_lost_fields.mean(),
             "silent_max": int(g.silent_lost_fields.max()), "wrong_total": int(g.wrong_values.sum()),
             "req_mean": g.requests_per_record.mean(), "req_max": g.requests_per_record.max(),
             "wall_mean": g.wall_s.mean(), "agree_err_mean": g.agreement_error_pp.mean(),
             "agree_err_min": g.agreement_error_pp.min(), "agree_err_max": g.agreement_error_pp.max(),
             "cause_pct_mean": g.cause_pct.mean(), "cause_pct_min": g.cause_pct.min(),
             "dup_mean": g.dup_ok.mean(), "dup_max": int(g.dup_ok.max()),
             "dup_geo_max": int(g.dup_ok_geo.max()), "dup_rdap_max": int(g.dup_ok_rdap.max()),
             "events": [json.loads(e) for e in g.events]}
        summ[sc][pl] = s
    o, f = summ[sc].get("original"), summ[sc].get("failure_aware")
    if o and f:
        summ[sc]["wall_ratio"] = f["wall_mean"] / o["wall_mean"]
        rows.append({"scenario": LABEL[sc], "runs_per_pipeline": f["runs"],
                     "orig_complete_pct": o["complete_mean"], "fa_complete_pct": f["complete_mean"],
                     "orig_silent_losses": o["silent_mean"], "fa_silent_losses": f["silent_mean"],
                     "orig_agree_err_pp": o["agree_err_mean"], "fa_agree_err_pp": f["agree_err_mean"],
                     "orig_req_per_addr": o["req_mean"], "fa_req_per_addr": f["req_mean"],
                     "orig_dup_ok": o["dup_mean"], "fa_dup_ok": f["dup_mean"],
                     "fa_cause_pct": f["cause_pct_mean"], "wall_ratio_fa_over_orig": summ[sc]["wall_ratio"]})
tab = pd.DataFrame(rows)
tab.to_csv(os.path.join(out, "exp1_table.csv"), index=False)
fa = d[d.pipeline == "failure_aware"]
orig = d[d.pipeline == "original"]
faults = [s for s in ORDER if s != "clean"]
overall = {
    "n": int(d.n.iloc[0]), "runs_total": int(len(d)), "runs_fa": int(len(fa)),
    "fa_all_complete": bool((fa.complete_pct == 100).all()), "fa_min_complete": fa.complete_pct.min(),
    "fa_silent_total": int(fa.silent_lost_fields.sum()), "fa_wrong_total": int(fa.wrong_values.sum()),
    "fa_cause_min": fa.cause_pct.min(), "fa_agree_err_max_abs": fa.agreement_error_pp.abs().max(),
    "fa_req_min": fa.requests_per_record.min(), "fa_req_max": fa.requests_per_record.max(),
    "fa_req_mean_faults": fa[fa.scenario.isin(faults)].requests_per_record.mean(),
    "fa_dup_total": int(fa.dup_ok.sum()), "fa_dup_max_run": int(fa.dup_ok.max()),
    "orig_wrong_total": int(orig.wrong_values.sum()),
    "orig_scen_with_loss": int(sum(summ[s]["original"]["silent_mean"] > 0 for s in faults if "original" in summ[s])),
    "orig_min_complete": orig.complete_pct.min(), "orig_max_abs_agree_err": orig.agreement_error_pp.abs().max(),
    "orig_cause_max": orig.cause_pct.max(),
    "truth_cond_agreement": float(d.truth_cond_agreement.iloc[0]), "truth_comparable": int(d.truth_comparable.iloc[0]),
}
json.dump({"overall": overall, "scenarios": summ, "order": ORDER}, open(os.path.join(out, "exp1_summary.json"), "w"),
          indent=1, default=float)
pd.set_option("display.width", 250)
print(tab.round(2).to_string(index=False))
print(json.dumps(overall, indent=1, default=float))
