"""Analyse the live Colab results (live_results.zip) for Experiments 2 and 3.

Usage: python analyze_live.py LIVE_RESULTS_DIR DATASET_CSV LITE_NOV24_CSV OUT_DIR

Experiment 2 (RDAP baselines, 1,000-address sample): coverage, field completeness, failures by
registry and type, time per lookup and wall time for ipwhois default, inc_nir=False, the IANA
bootstrap path and the paper's dual path (ipwhois default, then ARIN for the failures).

Experiment 3 (same-window RDAP + GeoIP for all addresses): reconciliation counts, conditional
agreement with Wilson interval, comparable coverage, agreement yield, collection window, failure
log summary, and a paired comparison with the 8-month-gap estimate (March RDAP x Nov GeoIP).
Writes exp2_table.csv, exp2_failures.csv, exp3_records.csv, exp3_summary.json and live_summary.json to OUT_DIR.
"""
import json
import os
import sys
from collections import Counter

import numpy as np
import pandas as pd
from statsmodels.stats.contingency_tables import mcnemar
from statsmodels.stats.proportion import proportion_confint

NONC = {"EU", "AP", "ZZ"}
FIELDS = ["country", "name", "handle", "start", "end", "registrant", "abuse_email"]


def cc(v):
    if v is None or (isinstance(v, float) and np.isnan(v)) or str(v).strip() == "":
        return None
    return str(v).strip().upper()


def wilson(k, n):
    lo, hi = proportion_confint(k, n, method="wilson") if n else (np.nan, np.nan)
    return 100 * lo, 100 * hi


def present(s):
    return s.notna() & (s.astype(str).str.strip() != "") & (s.astype(str) != "nan")


def exp2(live, ds):
    log = pd.read_csv(os.path.join(live, "exp2_rdap_baselines.csv"), dtype=str)
    meta = json.load(open(os.path.join(live, "meta.json")))
    wall = meta.get("exp2_wall_s", {})
    reg = ds.set_index("ip")["asn_registry"]
    for c in ("ok", "attempts"):
        log[c] = pd.to_numeric(log[c], errors="coerce")
    log["seconds"] = pd.to_numeric(log["seconds"], errors="coerce")
    a = log[log.config == "ipwhois_default"].set_index("ip")
    fb = log[log.config == "dual_path_fallback"].set_index("ip")
    dual = a.copy()
    for ip in fb.index:
        if ip in dual.index and dual.at[ip, "ok"] != 1:
            dual.loc[ip, FIELDS + ["ok", "error_type"]] = fb.loc[ip, FIELDS + ["ok", "error_type"]]
    dual["seconds"] = a["seconds"].add(fb["seconds"], fill_value=0)
    configs = {"ipwhois_default": a, "ipwhois_no_nir": log[log.config == "ipwhois_no_nir"].set_index("ip"),
               "iana_bootstrap": log[log.config == "iana_bootstrap"].set_index("ip"), "dual_path": dual}
    wall = dict(wall)
    wall["dual_path"] = wall.get("ipwhois_default", np.nan) + wall.get("dual_path_fallback", 0.0)
    rows, fails = [], []
    for name, d in configs.items():
        n = len(d)
        ok = int((d["ok"] == 1).sum())
        lo, hi = wilson(ok, n)
        row = {"config": name, "n": n, "records": ok, "coverage_pct": 100 * ok / n, "ci_lo": lo, "ci_hi": hi}
        for f in FIELDS:
            row[f"{f}_pct"] = 100 * float((present(d[f]) & (d["ok"] == 1)).sum()) / n
        okd = d[d["ok"] == 1]
        row["median_s"] = float(okd["seconds"].median()) if len(okd) else np.nan
        row["p95_s"] = float(okd["seconds"].quantile(0.95)) if len(okd) else np.nan
        row["wall_s_4workers"] = float(wall.get(name, np.nan))
        row["lookups_per_s"] = n / row["wall_s_4workers"] if row["wall_s_4workers"] else np.nan
        if "attempts" in d and name == "iana_bootstrap":
            row["retried"] = int((d["attempts"] > 1).sum())
        rows.append(row)
        bad = d[d["ok"] != 1]
        for ip, r in bad.iterrows():
            fails.append({"config": name, "ip": ip, "registry": reg.get(ip), "error_type": r["error_type"]})
    tab = pd.DataFrame(rows)
    fl = pd.DataFrame(fails, columns=["config", "ip", "registry", "error_type"])
    # Retrieval consistency: identical network country between methods where both returned one
    agree = {}
    base = configs["iana_bootstrap"]
    for name in ("ipwhois_default", "ipwhois_no_nir", "dual_path"):
        d = configs[name]
        j = pd.DataFrame({"x": base["country"].map(cc), "y": d["country"].reindex(base.index).map(cc)}).dropna()
        agree[name] = {"both": len(j), "identical": int((j.x == j.y).sum())}
    return tab, fl, agree, meta


def exp3(live, ds, lite):
    """Same-window RDAP + GeoIP. Records written by faenrich <= 1.1.0 stored the IPinfo Lite country NAME in
    geo_country (it overwrote the code), and a record whose GeoIP answer was reused in the retry pass was then
    labelled from that name. So the code is recovered from the name, using the name-code pairs of IPinfo Lite's
    own 24 Nov answers (one code per name, one name per code), and every label is recomputed; the recomputed
    labels must equal the stored ones for every record finished in a single pass."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("faenrich_for_analysis", os.path.join(os.path.dirname(os.path.abspath(__file__)), "faenrich.py"))
    fe = importlib.util.module_from_spec(spec); sys.modules[spec.name] = fe; spec.loader.exec_module(fe)
    path = os.path.join(live, "exp3")
    lines = {}
    with open(os.path.join(path, "records.jsonl")) as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            lines.setdefault(r["ip"], []).append(r)          # retry passes append; the last record wins
    pairs = lite.loc[lite["country"] != "", ["country", "country_code"]].drop_duplicates()
    assert not pairs.groupby("country")["country_code"].nunique().gt(1).any()
    assert not pairs.groupby("country_code")["country"].nunique().gt(1).any()
    name2code = dict(zip(pairs["country"], pairs["country_code"]))
    name2code.setdefault("Iran", "IR")                       # ISO 3166-1; no Iranian address in the 24 Nov answers

    def geo_code(r):
        if "geo_country_name" in r:                          # faenrich >= 1.1.1: geo_country is the code
            return r["geo_country"]
        return name2code[r["geo_country"]] if r["geo_country"] else None

    def label(r):
        return fe.reconcile(r["rdap_country"], r["rdap_country_status"], geo_code(r), r["geo_country_status"])

    single = [v[0] for v in lines.values() if len(v) == 1]
    assert all(label(r) == r["reconcile"] for r in single), "recomputed labels differ from the library's"
    rows = []
    for ip, v in lines.items():
        r = v[-1]
        rows.append({"ip": ip, "rdap_country": r["rdap_country"], "rdap_country_status": r["rdap_country_status"],
                     "rdap_outcome": r["rdap_outcome"], "rdap_attempts": r["rdap_attempts"], "geo_country_code": geo_code(r),
                     "geo_country_status": r["geo_country_status"], "reconcile": label(r), "reconcile_stored": r["reconcile"],
                     "passes": len(v)})
    df = pd.DataFrame(rows).set_index("ip")
    N = len(ds)
    cnt = Counter(df["reconcile"])
    k, c = cnt.get("agree", 0), cnt.get("agree", 0) + cnt.get("conflict", 0)
    lo, hi = wilson(k, c)
    att = pd.read_json(os.path.join(path, "attempts.jsonl"), lines=True)
    att["registry"] = ds.set_index("ip")["asn_registry"].reindex(att["ip"]).values
    t0, t1 = att["t"].min(), att["t"].max()
    bad = att[att["outcome"] != "ok"]
    unres = df[df["reconcile"] == "not_comparable_failure"]
    out = {"records": len(df), "dataset": N, "reconcile": dict(cnt), "relabelled": int((df["reconcile"] != df["reconcile_stored"]).sum()),
           "agree": k, "comparable": c, "cond_agreement": 100 * k / c if c else None, "ci_lo": lo, "ci_hi": hi,
           "coverage": 100 * c / N, "yield": 100 * k / N,
           "window_start_utc": pd.to_datetime(t0, unit="s").strftime("%Y-%m-%d %H:%M"),
           "window_min": (t1 - t0) / 60,
           "requests": {s: int(n) for s, n in att.groupby("src").size().items()},
           "failed_attempts": {f"{s}|{g}|{o}": int(n) for (s, g, o), n in bad.groupby(["src", "registry", "outcome"]).size().items()},
           "second_pass": int((df["passes"] > 1).sum()),
           "recovered_second_pass": int(((df["passes"] > 1) & (df["reconcile"] != "not_comparable_failure")).sum()),
           "unresolved": {f"{g}|{o}": int(n) for (g, o), n in unres.groupby([ds.set_index("ip")["asn_registry"].reindex(unres.index), "rdap_outcome"]).size().items()},
           "state": json.load(open(os.path.join(path, "state.json")))}
    reg = ds.set_index("ip")["asn_registry"].reindex(df.index)
    out["rdap_country_present_by_registry"] = {
        str(g): round(100 * float((v["rdap_country_status"] == "present").mean()), 2) for g, v in df.groupby(reg)}
    # 8-month gap: March RDAP country (either path) x 24 Nov IPinfo Lite, dataset-wide and paired
    mar = ds.set_index("ip")
    gap_r = mar["country_rdap"].fillna(mar["arin_country"]).map(cc).reindex(df.index)
    gap_g = lite.set_index("ip")["country_code"].map(cc).reindex(df.index)
    okg = gap_r.notna() & gap_g.notna() & ~gap_r.isin(NONC) & ~gap_g.isin(NONC)
    kg, cg = int((gap_r[okg] == gap_g[okg]).sum()), int(okg.sum())
    glo, ghi = wilson(kg, cg)
    out["gap_all"] = {"agree": kg, "comparable": cg, "cond_agreement": 100 * kg / cg, "ci_lo": glo, "ci_hi": ghi,
                      "coverage": 100 * cg / N, "yield": 100 * kg / N}
    p = pd.DataFrame({"same_r": df["rdap_country"].map(cc), "same_g": df["geo_country_code"].map(cc), "gap_r": gap_r, "gap_g": gap_g})
    okp = p.notna().all(axis=1) & ~p.isin(NONC).any(axis=1)
    q = p[okp]
    a_same, a_gap = q.same_r == q.same_g, q.gap_r == q.gap_g
    tab = pd.crosstab(a_same, a_gap).reindex(index=[False, True], columns=[False, True], fill_value=0)
    d1, d2 = q[a_same & ~a_gap], q[~a_same & a_gap]
    out["paired"] = {"n": int(len(q)), "agree_same_pct": 100 * float(a_same.mean()), "agree_gap_pct": 100 * float(a_gap.mean()),
                     "table_same_rows_gap_cols": tab.values.tolist(), "mcnemar_p": float(mcnemar(tab.values, exact=True).pvalue),
                     "rdap_changed": int((q.same_r != q.gap_r).sum()), "geo_changed": int((q.same_g != q.gap_g).sum()),
                     "only_same_agrees": int(len(d1)), "only_same_rdap_moved": int((d1.same_r != d1.gap_r).sum()),
                     "only_same_geo_moved": int((d1.same_g != d1.gap_g).sum()),
                     "only_gap_agrees": int(len(d2)), "only_gap_rdap_moved": int((d2.same_r != d2.gap_r).sum()),
                     "only_gap_geo_moved": int((d2.same_g != d2.gap_g).sum())}
    out["_records"] = df
    return out


def main():
    live, dsp, litep, outd = sys.argv[1:5]
    os.makedirs(outd, exist_ok=True)
    ds = pd.read_csv(dsp, dtype=str)
    lite = pd.read_csv(litep, dtype=str, keep_default_na=False)
    summary = {}
    if os.path.exists(os.path.join(live, "exp2_rdap_baselines.csv")):
        tab, fl, agree, meta = exp2(live, ds)
        tab.to_csv(os.path.join(outd, "exp2_table.csv"), index=False)
        fl.to_csv(os.path.join(outd, "exp2_failures.csv"), index=False)
        summary["exp2"] = {"table": tab.round(4).to_dict(orient="records"), "country_identical_vs_bootstrap": agree,
                           "failures_by_registry": fl.groupby(["config", "registry"]).size().rename("n").reset_index().to_dict(orient="records"),
                           "failures_by_type": fl.groupby(["config", "error_type"]).size().rename("n").reset_index().to_dict(orient="records"),
                           "meta": meta}
        print(tab.round(2).to_string(index=False))
    if os.path.exists(os.path.join(live, "exp3", "records.jsonl")):
        e3 = exp3(live, ds, lite)
        e3.pop("_records").to_csv(os.path.join(outd, "exp3_records.csv"))
        summary["exp3"] = e3
        json.dump(summary["exp3"], open(os.path.join(outd, "exp3_summary.json"), "w"), indent=1, default=str)
        print(json.dumps({k: v for k, v in summary["exp3"].items() if k != "state"}, indent=1, default=str))
    json.dump(summary, open(os.path.join(outd, "live_summary.json"), "w"), indent=1, default=str)


if __name__ == "__main__":
    main()
