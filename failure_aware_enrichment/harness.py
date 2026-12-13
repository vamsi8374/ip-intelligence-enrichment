"""Experiment 1 harness: original vs failure-aware pipeline under injected faults.

build_truth(merged_csv, lite_csv, out_dir) -> writes ips.csv (export order), truth.json (what the
    mock server replays) and truth.csv (per-address truth used for scoring).
run_one(scenario, pipeline, seed, workdir) -> dict of metrics for one run.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
NON_COUNTRY = {"EU", "AP", "ZZ"}

TIME_SCALE = 0.002        # 1 nominal second = 2 ms
TIMEOUT_S = 0.05          # client timeout for both pipelines (real seconds)
HANG_S = 0.2              # an injected hang outlasts the timeout

SCENARIOS = {
    "clean":        {},
    "quota":        {"quota": 1608},
    "rate_limit":   {"bucket_rate": 120.0, "bucket_burst": 20},
    "timeouts":     {"p_hang": 0.05, "hang_s": HANG_S},
    "server_errors": {"p_503": 0.04, "p_reset": 0.02},
    "malformed":    {"p_trunc": 0.02, "p_empty": 0.03},
    "interrupted":  {"interrupt": True},
    "combined":     {"bucket_rate": 160.0, "bucket_burst": 20, "p_hang": 0.02, "hang_s": HANG_S,
                     "p_reset": 0.01, "p_503": 0.02, "p_trunc": 0.01, "p_empty": 0.01, "interrupt": True},
}


def norm(v):
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return None
    v = str(v).strip().upper()
    return v or None


def build_truth(merged_csv, lite_csv, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    df = pd.read_csv(merged_csv, dtype=str)
    lite = pd.read_csv(lite_csv, dtype=str, keep_default_na=False).set_index("ip")
    data, rows = {}, []
    for r in df.itertuples(index=False):
        ip = r.ip
        cc = r.country_rdap if isinstance(r.country_rdap, str) else (r.arin_country if isinstance(r.arin_country, str) else None)
        no_record = isinstance(r.rdap_error, str) and not isinstance(r.arin_handle, str) and cc is None
        if no_record:
            rdap = None
        else:
            rdap = {"objectClassName": "ip network", "handle": r.arin_handle if isinstance(r.arin_handle, str) else f"NET-{ip}",
                    "name": r.arin_name if isinstance(r.arin_name, str) else None,
                    "startAddress": r.arin_start_ip if isinstance(r.arin_start_ip, str) else None,
                    "endAddress": r.arin_end_ip if isinstance(r.arin_end_ip, str) else None}
            if cc is not None:
                rdap["country"] = cc
            if isinstance(r.org_name_rdap, str):
                rdap["entities"] = [{"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                                                       ["fn", {}, "text", r.org_name_rdap]]]}]
        lr = lite.loc[ip]
        geo = {"ip": ip, "country": lr["country_code"] or None, "org": f'{lr["asn"]} {lr["as_name"]}'.strip()}
        data[ip] = {"geo": geo, "rdap": rdap}
        rows.append({"ip": ip, "truth_rdap_country": cc, "truth_rdap_exists": rdap is not None,
                     "truth_geo_country": lr["country_code"] or None})
    pd.DataFrame({"ip": df.ip}).to_csv(os.path.join(out_dir, "ips.csv"), index=False)
    json.dump(data, open(os.path.join(out_dir, "truth.json"), "w"))
    t = pd.DataFrame(rows)
    t.to_csv(os.path.join(out_dir, "truth.csv"), index=False)
    return t


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http_json(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read())


def agreement(rdap, geo):
    r = [norm(x) for x in rdap]
    g = [norm(x) for x in geo]
    comp = [(a, b) for a, b in zip(r, g) if a and b and a not in NON_COUNTRY and b not in NON_COUNTRY]
    agree = sum(a == b for a, b in comp)
    n = len(r)
    return {"comparable": len(comp), "agree": agree, "cond_agreement": 100 * agree / len(comp) if comp else float("nan"),
            "coverage": 100 * len(comp) / n, "yield": 100 * agree / n}


def run_one(scenario, pipeline, seed, workdir, truth_dir, interrupt_frac=None):
    cfg = dict(SCENARIOS[scenario])
    interrupt = cfg.pop("interrupt", False)
    cfg.update({"seed": seed, "time_scale": TIME_SCALE})
    run_dir = os.path.join(workdir, f"{scenario}_{pipeline}_s{seed}")
    if os.path.isdir(run_dir):
        shutil.rmtree(run_dir)
    os.makedirs(run_dir)
    cfg_path = os.path.join(run_dir, "server_config.json")
    json.dump(cfg, open(cfg_path, "w"))
    ips_csv = os.path.join(truth_dir, "ips.csv")
    truth = pd.read_csv(os.path.join(truth_dir, "truth.csv"), dtype={"truth_rdap_country": str, "truth_geo_country": str},
                        keep_default_na=False, na_values=[""])
    n = len(truth)
    port = free_port()
    srv = subprocess.Popen([PY, os.path.join(HERE, "mockserver.py"), "--port", str(port), "--config", cfg_path,
                            "--data", os.path.join(truth_dir, "truth.json")], stdout=subprocess.PIPE, text=True)
    srv.stdout.readline()                                  # "ready"
    base = f"http://127.0.0.1:{port}"
    if pipeline == "original":
        out_csv = os.path.join(run_dir, "original_output.csv")
        cmd = [PY, os.path.join(HERE, "original_pipeline.py"), "--input", ips_csv, "--out", out_csv,
               "--rdap-base", f"{base}/rdap", "--geo-base", f"{base}/geo", "--timeout", str(TIMEOUT_S),
               "--time-scale", str(TIME_SCALE)]
    else:
        out_dir = os.path.join(run_dir, "fa_out")
        cmd = [PY, os.path.join(HERE, "improved_pipeline.py"), "--input", ips_csv, "--out-dir", out_dir,
               "--rdap-base", f"{base}/rdap", "--geo-base", f"{base}/geo", "--timeout", str(TIMEOUT_S),
               "--time-scale", str(TIME_SCALE)]
    rng = np.random.default_rng(seed + 1000)
    k_interrupt = int((interrupt_frac if interrupt_frac is not None else rng.uniform(0.2, 0.8)) * n) if interrupt else None
    events, t0 = [], time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    interrupted = False
    while True:
        rc = proc.poll()
        if rc is not None:
            if pipeline != "original" and rc == 3:
                st = json.load(open(os.path.join(out_dir, "state.json")))
                events.append({"event": "suspended", "t": round(time.time() - t0, 2), "cause": st["cause"],
                               "done": st["done"], "failed": st["reconcile"].get("not_comparable_failure", 0)})
                http_json(f"{base}/admin/reset_quota")
                if sum(e["event"] == "suspended" for e in events) > 5:
                    break
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                continue
            if rc not in (0,):
                events.append({"event": "exit", "rc": rc, "stderr": proc.stderr.read()[-300:]})
            break
        if k_interrupt is not None and not interrupted:
            s = http_json(f"{base}/admin/stats")["stats"]
            if s["geo"]["requests"] >= k_interrupt:
                proc.send_signal(signal.SIGKILL)
                proc.wait()
                interrupted = True
                lost = None
                if pipeline != "original":
                    recs = os.path.join(out_dir, "records.jsonl")
                    lost = 0 if os.path.exists(recs) else None
                events.append({"event": "killed", "t": round(time.time() - t0, 2), "geo_requests": s["geo"]["requests"]})
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                continue
        time.sleep(0.02)
    wall = time.time() - t0
    stats = http_json(f"{base}/admin/stats")["stats"]
    srv.send_signal(signal.SIGTERM)
    srv.wait()

    # ---- read output -------------------------------------------------------------------------
    if pipeline == "original":
        out = pd.read_csv(out_csv, dtype=str) if os.path.exists(out_csv) else pd.DataFrame({"ip": []})
        for c in ("arin_country", "geo_country", "arin_handle"):
            if c not in out:
                out[c] = None
        out = out.set_index("ip").reindex(truth.ip)
        rdap_out, geo_out = out["arin_country"].tolist(), out["geo_country"].tolist()
        rdap_status = geo_status = [None] * n             # no provenance recorded
        rdap_got_record = out["arin_handle"].notna().tolist()
    else:
        recs = {}
        with open(os.path.join(out_dir, "records.jsonl")) as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                    recs[r["ip"]] = r
                except ValueError:
                    pass
        rr = [recs.get(ip) for ip in truth.ip]
        rdap_out = [r["rdap_country"] if r else None for r in rr]
        geo_out = [r["geo_country"] if r else None for r in rr]
        rdap_status = [r["rdap_country_status"] if r else "pending" for r in rr]
        geo_status = [r["geo_country_status"] if r else "pending" for r in rr]
        rdap_got_record = [bool(r and r["rdap_outcome"] == "ok") for r in rr]

    # ---- score ---------------------------------------------------------------------------------
    tg = [norm(x) for x in truth.truth_geo_country]
    tr = [norm(x) for x in truth.truth_rdap_country]
    og = [norm(x) for x in geo_out]
    orr = [norm(x) for x in rdap_out]

    def field_scores(t, o, status):
        miss = [i for i in range(n) if o[i] is None]
        wrong = sum(1 for i in range(n) if o[i] is not None and o[i] != t[i])
        lost = [i for i in miss if t[i] is not None]          # a value existed but is absent from output
        if status[0] is None and all(s is None for s in status):
            silent = len(lost)
            correct_cause = 0
        else:
            silent = sum(1 for i in lost if not str(status[i]).startswith(("not_collected", "pending")))
            correct_cause = sum(1 for i in miss if (t[i] is not None and str(status[i]).startswith(("not_collected", "pending")))
                                or (t[i] is None and status[i] in ("absent_in_response", "not_found")))
        return {"missing": len(miss), "lost": len(lost), "wrong": wrong, "silent_lost": silent,
                "missing_with_correct_cause": correct_cause, "correct": sum(1 for i in range(n) if o[i] == t[i])}

    g = field_scores(tg, og, geo_status)
    r = field_scores(tr, orr, rdap_status)
    a_out, a_true = agreement(orr, og), agreement(tr, tg)
    complete = sum(1 for i in range(n) if og[i] == tg[i] and orr[i] == tr[i])
    res = {"scenario": scenario, "pipeline": pipeline, "seed": seed, "n": n, "wall_s": round(wall, 2),
           "requests_geo": stats["geo"]["requests"], "requests_rdap": stats["rdap"]["requests"],
           "requests_per_record": (stats["geo"]["requests"] + stats["rdap"]["requests"]) / n,
           "dup_ok_geo": stats["geo"]["dup_ok"], "dup_ok_rdap": stats["rdap"]["dup_ok"],
           "complete_records": complete, "complete_pct": 100 * complete / n,
           "geo_correct_pct": 100 * g["correct"] / n, "rdap_correct_pct": 100 * r["correct"] / n,
           "geo_lost": g["lost"], "rdap_lost": r["lost"], "lost_fields": g["lost"] + r["lost"],
           "silent_lost_fields": g["silent_lost"] + r["silent_lost"],
           "wrong_values": g["wrong"] + r["wrong"],
           "missing_fields": g["missing"] + r["missing"],
           "missing_with_correct_cause": g["missing_with_correct_cause"] + r["missing_with_correct_cause"],
           "cond_agreement": a_out["cond_agreement"], "coverage": a_out["coverage"], "yield": a_out["yield"],
           "comparable": a_out["comparable"],
           "agreement_error_pp": a_out["cond_agreement"] - a_true["cond_agreement"],
           "truth_cond_agreement": a_true["cond_agreement"], "truth_comparable": a_true["comparable"],
           "events": json.dumps(events), "server_stats": json.dumps(stats), "k_interrupt": k_interrupt}
    json.dump(res, open(os.path.join(run_dir, "metrics.json"), "w"), indent=1)
    return res
