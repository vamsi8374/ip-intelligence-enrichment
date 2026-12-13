"""Build live_experiments.ipynb (Colab): Experiment 2 (RDAP baselines) and Experiment 3 (same-window
RDAP + GeoIP collection). Usage: python make_live_notebook.py OUT.ipynb"""
import sys
from pathlib import Path

import nbformat as nbf

HERE = Path(__file__).parent
LIB = (HERE / "faenrich.py").read_text()
nb = nbf.v4.new_notebook()
nb.metadata = {"colab": {"name": "live_experiments.ipynb"}, "kernelspec": {"name": "python3", "display_name": "Python 3"},
               "language_info": {"name": "python"}}
C = []
C.append(nbf.v4.new_markdown_cell("""# Live experiments: RDAP baselines and same-window cross-provider consistency

**Experiment 2** compares four ways of looking up the registry record (RDAP) for the same 1,000 random addresses (the sample used in the earlier RDAP speed test, seed 42):

| Config | What it does |
|---|---|
| `ipwhois_default` | `IPWhois(ip).lookup_rdap()` with default settings (`inc_nir=True`), as the original pipeline |
| `ipwhois_no_nir` | the same with `inc_nir=False` (skips the KRNIC/JPNIC web-WHOIS step) |
| `iana_bootstrap` | RFC 9224: the IANA bootstrap file names the responsible registry; query its RDAP server directly (failure-aware: classified, retried, logged) |
| `dual_path` | the paper's approach: `ipwhois_default`, then ARIN's RDAP service (which redirects to the right registry) for the addresses that failed |

It records coverage, which fields each method returns, and time per lookup.

**Experiment 3** collects RDAP (IANA bootstrap) and IPinfo Lite for all 9,986 addresses **in one time window**, so registry and geolocation data are compared at the same moment.

**How to run**: Runtime → Run all. Cell 4 asks for your IPinfo token (typed into a hidden prompt; never saved in the notebook). The token is optional: press Enter to run Experiment 2 only, which needs no token. Experiment 2 takes about 20 minutes and Experiment 3 about 35–45 minutes; keep the tab open. If Colab disconnects during Experiment 3, run the notebook again: it resumes where it stopped. At the end one file downloads, `live_results.zip`. Send it back.
"""))
C.append(nbf.v4.new_code_cell("!pip install -q ipwhois==1.3.0"))
C.append(nbf.v4.new_code_cell("%%writefile faenrich.py\n" + LIB))
C.append(nbf.v4.new_code_cell('''# 3. Data: the enriched dataset from the project's GitHub repository, and the 1,000-address sample
import os, json, time, random, urllib.request, platform
import pandas as pd, requests
import faenrich as fe

URL = ("https://raw.githubusercontent.com/Serajummunira/ip-intelligence-enrichment/main/"
       "merged_rdap_geoip_final_9986_ip_after_cleaning.csv")
if not os.path.exists("dataset.csv"):
    urllib.request.urlretrieve(URL, "dataset.csv")
df = pd.read_csv("dataset.csv", dtype=str)
ALL = df["ip"].astype(str).tolist()
SAMPLE = random.Random(42).sample(sorted(set(ALL)), 1000)     # same sample as the RDAP speed test
os.makedirs("live_results", exist_ok=True)
META = {"python": platform.python_version(), "faenrich": fe.__version__, "n_all": len(ALL), "n_sample": len(SAMPLE)}
print(len(ALL), "addresses;", len(SAMPLE), "in the sample")'''))
C.append(nbf.v4.new_code_cell('''# 4. IPinfo token: OPTIONAL. Needed only for Experiment 3 (GeoIP); Experiment 2 (RDAP) needs none.
# Press Enter at the prompt to skip Experiment 3. The token is typed into a hidden prompt and never saved.
from getpass import getpass
import re
tok = getpass("IPinfo token (press Enter to skip Experiment 3): ").strip()
m = re.search(r"token=([A-Za-z0-9]+)", tok)
TOKEN = m.group(1) if m else tok
if TOKEN:
    r = requests.get(f"https://api.ipinfo.io/lite/8.8.8.8?token={TOKEN}", timeout=15)
    print("IPinfo check:", r.status_code, r.json().get("country_code") if r.ok else r.text[:120])
    assert r.ok, "Fix the token (or leave it empty to skip Experiment 3), then run this cell again."
else:
    print("No token: Experiment 3 will be skipped; Experiment 2 runs as normal.")
BOOT = requests.get(fe.RDAPBootstrap.IANA_V4, timeout=30).json()
json.dump(BOOT, open("live_results/iana_ipv4_bootstrap.json", "w"))
print("IANA bootstrap:", BOOT.get("publication"), len(BOOT["services"]), "services")'''))
C.append(nbf.v4.new_code_cell('''# 5. Experiment 2: four RDAP methods on the same 1,000 addresses (4 parallel lookups each)
import csv
from concurrent.futures import ThreadPoolExecutor
from ipwhois import IPWhois
import ipwhois as _ipw

WORKERS = 4
LOG = "live_results/exp2_rdap_baselines.csv"
COLS = ["config", "ip", "t_start", "seconds", "ok", "error_type", "error", "asn", "asn_registry", "country", "name",
        "handle", "start", "end", "registrant", "entity_names", "abuse_email", "attempts", "first_attempt_ok"]

def ipwhois_lookup(ip, inc_nir):
    t0 = time.time()
    row = {"ip": ip, "t_start": round(t0, 3), "attempts": 1}
    try:
        res = IPWhois(ip, timeout=10).lookup_rdap(depth=0, inc_nir=inc_nir, retry_count=3, rate_limit_timeout=120)
        net, objs = res.get("network") or {}, res.get("objects") or {}
        names, registrant, abuse = [], None, None
        for o in objs.values():
            if not o:
                continue
            contact = o.get("contact") or {}
            if contact.get("name"):
                names.append(contact["name"])
            roles = o.get("roles") or []
            if registrant is None and "registrant" in roles:
                registrant = contact.get("name")
            if abuse is None and "abuse" in roles:
                abuse = next((e.get("value") for e in (contact.get("email") or []) if e.get("value")), None)
        row.update(ok=1, error_type="", error="", asn=res.get("asn"), asn_registry=res.get("asn_registry"),
                   country=net.get("country"), name=net.get("name"), handle=net.get("handle"),
                   start=net.get("start_address"), end=net.get("end_address"), registrant=registrant,
                   entity_names="|".join(names), abuse_email=abuse, first_attempt_ok=1)
    except Exception as e:
        row.update(ok=0, error_type=type(e).__name__, error=str(e)[:200], first_attempt_ok=0)
    row["seconds"] = round(time.time() - t0, 3)
    return row

ARIN = fe.RDAPSource("https://rdap.arin.net/registry/")
def arin_lookup(ip, session=requests.Session()):
    t0 = time.time()
    row = {"ip": ip, "t_start": round(t0, 3), "attempts": 1}
    try:
        r = session.get(ARIN.url(ip), timeout=10, headers=ARIN.headers(), allow_redirects=True)
        outcome, data, _ = fe.classify(r, ARIN)
        if outcome == "ok":
            f = ARIN.parse(data)
            row.update(ok=1, error_type="", error="", country=f["country"], name=f["name"], handle=f["handle"],
                       start=f["startAddress"], end=f["endAddress"], registrant=f["registrant"], entity_names=f["registrant"] or "",
                       abuse_email=f["abuse_email"], first_attempt_ok=1)
        else:
            row.update(ok=0, error_type=outcome, error=(r.text or "")[:200], first_attempt_ok=0)
    except Exception as e:
        row.update(ok=0, error_type=type(e).__name__, error=str(e)[:200], first_attempt_ok=0)
    row["seconds"] = round(time.time() - t0, 3)
    return row

BOOT_SRC = fe.RDAPBootstrap(bootstrap=BOOT)
BOOT_LOG = fe.AttemptLog("live_results/exp2_bootstrap_attempts.jsonl")
BOOT_FETCH = fe.Fetcher(BOOT_SRC, fe.Policy(timeout=10, time_scale=1.0), BOOT_LOG)
def bootstrap_lookup(ip):
    t0 = time.time()
    row = {"ip": ip, "t_start": round(t0, 3)}
    try:
        res = BOOT_FETCH.fetch(ip)
        row["attempts"] = res.attempts
        if res.outcome == "ok":
            f = BOOT_SRC.parse(res.data)
            row.update(ok=1, error_type="", error="", country=f["country"], name=f["name"], handle=f["handle"],
                       start=f["startAddress"], end=f["endAddress"], registrant=f["registrant"],
                       entity_names=f["registrant"] or "", abuse_email=f["abuse_email"])
        else:
            row.update(ok=0, error_type=res.outcome, error=(res.error or "")[:200])
    except fe.Suspend as s:
        row.update(ok=0, error_type="suspended", error=str(s), attempts=0)
    row["seconds"] = round(time.time() - t0, 3)
    return row

def run_config(name, fn, ips):
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        rows = list(ex.map(fn, ips))
    wall = time.time() - t0
    for r in rows:
        r["config"] = name
    ok = sum(r["ok"] for r in rows)
    print(f"{name:16s} {len(rows)} lookups in {wall:7.1f} s; ok {ok}", flush=True)
    return rows, wall

new = not os.path.exists(LOG)
fh = open(LOG, "a", newline="")
w = csv.DictWriter(fh, fieldnames=COLS, extrasaction="ignore")
if new:
    w.writeheader()
WALL = {}
EXP2_START = time.time()
rows_a, WALL["ipwhois_default"] = run_config("ipwhois_default", lambda ip: ipwhois_lookup(ip, True), SAMPLE)
w.writerows(rows_a); fh.flush()
failed = [r["ip"] for r in rows_a if not r["ok"]]
rows_d, WALL["dual_path_fallback"] = run_config("dual_path_fallback", arin_lookup, failed)
w.writerows(rows_d); fh.flush()
rows_b, WALL["ipwhois_no_nir"] = run_config("ipwhois_no_nir", lambda ip: ipwhois_lookup(ip, False), SAMPLE)
w.writerows(rows_b); fh.flush()
rows_c, WALL["iana_bootstrap"] = run_config("iana_bootstrap", bootstrap_lookup, SAMPLE)
w.writerows(rows_c); fh.flush(); fh.close(); BOOT_LOG.close()
META.update({"ipwhois": getattr(_ipw, "__version__", ""), "exp2_start_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(EXP2_START)),
             "exp2_wall_s": WALL, "workers": WORKERS})
json.dump(META, open("live_results/meta.json", "w"), indent=1)'''))
C.append(nbf.v4.new_code_cell('''# 6. Experiment 3: RDAP (IANA bootstrap) and IPinfo Lite for all 9,986 addresses in one window.
# Failure-aware: every request is logged, failures are classified and retried, and the run resumes
# from live_results/exp3 if it is interrupted (just run this cell again).
if not TOKEN:
    print("Skipped: no IPinfo token was given in cell 4.")
else:
    policy = fe.Policy(timeout=10, time_scale=1.0, pace=0.0, max_attempts=5)
    t0 = time.time()
    state = fe.run(ALL, "live_results/exp3", fe.RDAPBootstrap(bootstrap=BOOT), fe.GeoIPLite(TOKEN), policy,
                   workers=4, retry_failed_passes=1, progress_every=500)
    META["exp3_last_session_s"] = round(time.time() - t0, 1)
    json.dump(META, open("live_results/meta.json", "w"), indent=1)
    print(state["status"], state["cause"], state["done"], "/", state["total"]); print(state["reconcile"])'''))
C.append(nbf.v4.new_code_cell('''# 7. Package the results (the token is not in any of these files) and download
import shutil, glob
for f in glob.glob("live_results/**/*", recursive=True):
    if TOKEN and os.path.isfile(f) and TOKEN in open(f, errors="ignore").read():
        raise SystemExit(f"token found in {f}; not packaging")
shutil.make_archive("live_results", "zip", "live_results")
print(os.path.getsize("live_results.zip") // 1024, "KB")
try:
    from google.colab import files
    files.download("live_results.zip")
except ImportError:
    print("Not in Colab: live_results.zip is in this folder.")'''))
nb.cells = C
nbf.validate(nb)
nbf.write(nb, sys.argv[1])
print("wrote", sys.argv[1])
