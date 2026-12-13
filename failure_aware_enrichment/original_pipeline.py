"""Faithful emulation of the released enrichment notebook (ip_enrichment_pipeline_rdap_geoip.ipynb).

get_arin_data and get_ipinfo_data are copied from the notebook's cells 6 and 8, with three
changes needed to run them in the experiment: the base URLs are parameters, the 10 s timeout and
the 1 s pause between records are scaled by --time-scale like every other wait, and the IPinfo
token prompt (getpass on every call) is removed. Error handling is unchanged: any non-200 answer
or exception returns {} with no retry and no log, and results are kept in memory and written to
CSV only after the loop ends (notebook cells 14 and 16).

Usage: python original_pipeline.py --input ips.csv --out out.csv --rdap-base URL --geo-base URL
"""
import argparse
import time

import pandas as pd
import requests

ap = argparse.ArgumentParser()
ap.add_argument("--input", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--rdap-base", required=True)   # stands for https://rdap.arin.net/registry
ap.add_argument("--geo-base", required=True)    # stands for https://ipinfo.io
ap.add_argument("--timeout", type=float, default=10.0)
ap.add_argument("--time-scale", type=float, default=1.0)
args = ap.parse_args()


def get_arin_data(ip):
    try:
        url = f"{args.rdap_base}/ip/{ip}"
        res = requests.get(url, timeout=args.timeout)
        if res.status_code != 200:
            return {}

        data = res.json()

        result = {
            "arin_handle": data.get("handle"),
            "arin_name": data.get("name"),
            "arin_type": data.get("type"),
            "arin_start_ip": data.get("startAddress"),
            "arin_end_ip": data.get("endAddress"),
            "arin_country": data.get("country"),
            "arin_parent": data.get("parentHandle")
        }

        abuse_email = None
        for ent in data.get("entities", []):
            roles = ent.get("roles", [])
            if "abuse" in roles:
                vcard = ent.get("vcardArray", [])
                if len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "email":
                            abuse_email = item[3]

        result["arin_abuse_email"] = abuse_email
        return result

    except:
        return {}


def get_ipinfo_data(ip):
    try:
        url = f"{args.geo_base}/{ip}/json"

        res = requests.get(url, timeout=args.timeout)
        if res.status_code != 200:
            return {}

        data = res.json()

        return {
            "geo_country": data.get("country"),
            "geo_region": data.get("region"),
            "geo_city": data.get("city"),
            "geo_location": data.get("loc"),
            "org": data.get("org"),
            "hostname": data.get("hostname")
        }

    except:
        return {}


df = pd.read_csv(args.input)

results = []

for ip in df["ip"]:
    record = {"ip": ip}
    record.update(get_arin_data(ip))
    record.update(get_ipinfo_data(ip))
    results.append(record)
    time.sleep(1 * args.time_scale)  # avoid rate limits

enriched_df = pd.DataFrame(results)
enriched_df.to_csv(args.out, index=False)
