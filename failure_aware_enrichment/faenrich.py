"""faenrich: failure-aware enrichment of IP addresses with RDAP and GeoIP data.

Design goals (each one addresses a failure seen in the original pipeline):
  1. Every request attempt is logged (append-only JSONL): time, URL kind, HTTP status, outcome
     class, latency, retry delay.
  2. Every outcome is classified: ok, not_found, rate_limited, quota_exhausted, auth_error,
     server_error, timeout, connection_error, parse_error, schema_error, client_error.
  3. Transient failures are retried with capped exponential backoff and full jitter, honouring
     Retry-After; repeated rate limiting opens a breaker that cools down and, if the limit
     persists, suspends the run instead of writing empty records (a quota is not missing data).
  4. Progress is checkpointed per record, so an interrupted run resumes without losing finished
     records or repeating successful queries.
  5. Every output field carries a provenance status: present, absent_in_response (the source
     answered without that field), not_found (no record), or not_collected:<cause> (the query
     failed).
  6. RDAP and GeoIP countries are reconciled into agree, conflict, region_code,
     not_comparable_structural and not_comparable_failure.

The module needs only `requests`. Time values called "nominal" are multiplied by
Policy.time_scale before sleeping, so experiments can compress time.
"""
from __future__ import annotations

import ipaddress
import json
import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass

import requests

__version__ = "1.1.1"

TRANSIENT = {"rate_limited", "server_error", "timeout", "connection_error", "parse_error", "schema_error"}
FATAL = {"auth_error", "quota_exhausted"}
DEFINITIVE = {"ok", "not_found", "client_error"}
NON_COUNTRY = {"EU", "AP", "ZZ"}


class Suspend(Exception):
    """Raised when continuing would only produce failures (quota exhausted, bad credentials)."""

    def __init__(self, cause: str, source: str):
        super().__init__(f"{source}: {cause}")
        self.cause, self.source = cause, source


@dataclass
class Policy:
    max_attempts: int = 5
    backoff_base: float = 0.5          # nominal seconds
    backoff_cap: float = 30.0          # nominal seconds
    timeout: float = 10.0              # real seconds (connect and read)
    time_scale: float = 1.0            # real seconds per nominal second
    breaker_threshold: int = 8         # consecutive rate-limited answers that open the breaker
    cooldowns: tuple = (60.0, 120.0, 240.0)   # nominal seconds; after the last, suspend
    pace: float = 0.0                  # nominal seconds between records (per worker)
    adaptive_pace_step: float = 0.25   # nominal seconds added to the pace after a 429
    adaptive_pace_max: float = 5.0     # nominal seconds

    def sleep(self, nominal: float) -> None:
        if nominal > 0:
            time.sleep(nominal * self.time_scale)


# ----------------------------------------------------------------------------------------------
# Sources: what to request and how to read the answer
# ----------------------------------------------------------------------------------------------
class Source:
    name = "source"
    country_key = "country"
    required_keys: tuple = ()
    fields: tuple = ()

    def url(self, ip: str) -> str:
        raise NotImplementedError

    def headers(self) -> dict:
        return {"Accept": "application/json"}

    def parse(self, data: dict) -> dict:
        return {f: data.get(f) for f in self.fields}


class GeoIPLegacy(Source):
    """IPinfo's legacy endpoint, https://ipinfo.io/<ip>/json (the original pipeline's)."""

    name, country_key = "geoip", "country"
    required_keys = ("ip",)
    fields = ("country", "region", "city", "loc", "org", "hostname")

    def __init__(self, base: str = "https://ipinfo.io", token: str | None = None):
        self.base, self.token = base.rstrip("/"), token

    def url(self, ip):
        return f"{self.base}/{ip}/json" + (f"?token={self.token}" if self.token else "")


class GeoIPLite(Source):
    """IPinfo Lite, https://api.ipinfo.io/lite/<ip>?token=... (country and ASN, no quota)."""

    name, country_key = "geoip", "country_code"
    required_keys = ("ip",)
    fields = ("country_code", "country", "continent_code", "asn", "as_name", "as_domain")

    def __init__(self, token: str, base: str = "https://api.ipinfo.io/lite"):
        self.base, self.token = base.rstrip("/"), token

    def url(self, ip):
        return f"{self.base}/{ip}?token={self.token}"


def _vcard_value(entity: dict, prop: str):
    try:
        for item in entity.get("vcardArray", [None, []])[1]:
            if item[0] == prop:
                return item[3]
    except (IndexError, TypeError):
        return None
    return None


class RDAPSource(Source):
    """An RDAP IP network lookup at a fixed base URL (e.g. ARIN's, which redirects onward)."""

    name, country_key = "rdap", "country"
    required_keys = ("objectClassName",)
    fields = ("handle", "name", "type", "startAddress", "endAddress", "country", "parentHandle",
              "registrant", "abuse_email", "rir_url")

    def __init__(self, base: str = "https://rdap.arin.net/registry/"):
        self.base = base if base.endswith("/") else base + "/"

    def headers(self):
        return {"Accept": "application/rdap+json, application/json"}

    def url(self, ip):
        return f"{self.base}ip/{ip}"

    def parse(self, data):
        out = {f: data.get(f) for f in ("handle", "name", "type", "startAddress", "endAddress", "country",
                                        "parentHandle")}
        registrant = abuse = None
        for ent in data.get("entities", []) or []:
            roles = ent.get("roles", []) or []
            if registrant is None and "registrant" in roles:
                registrant = _vcard_value(ent, "fn")
            if abuse is None and "abuse" in roles:
                abuse = _vcard_value(ent, "email")
            for sub in ent.get("entities", []) or []:
                if abuse is None and "abuse" in (sub.get("roles", []) or []):
                    abuse = _vcard_value(sub, "email")
        out["registrant"], out["abuse_email"] = registrant, abuse
        out["rir_url"] = next((l.get("href") for l in data.get("links", []) or [] if l.get("rel") == "self"), None)
        return out


class RDAPBootstrap(RDAPSource):
    """RDAP via the IANA bootstrap registry (RFC 9224): query the responsible RIR directly."""

    IANA_V4 = "https://data.iana.org/rdap/ipv4.json"

    def __init__(self, bootstrap: dict | None = None, session: requests.Session | None = None,
                 bootstrap_url: str | None = None):
        if bootstrap is None:
            s = session or requests.Session()
            bootstrap = s.get(bootstrap_url or self.IANA_V4, timeout=30).json()
        self.table = []
        for prefixes, urls in bootstrap["services"]:
            https = [u for u in urls if u.startswith("https")] or urls
            for p in prefixes:
                self.table.append((ipaddress.ip_network(p), https[0]))
        self.table.sort(key=lambda t: t[0].prefixlen, reverse=True)
        self.base = None

    def base_for(self, ip: str):
        a = ipaddress.ip_address(ip)
        for net, base in self.table:
            if a in net:
                return base if base.endswith("/") else base + "/"
        return None

    def url(self, ip):
        base = self.base_for(ip)
        return f"{base}ip/{ip}" if base else None


# ----------------------------------------------------------------------------------------------
# Classification, logging, breaker
# ----------------------------------------------------------------------------------------------
def classify(resp: requests.Response, source: Source):
    """Return (outcome, data_or_None, retry_after_nominal_or_None)."""
    status = resp.status_code
    ra = resp.headers.get("Retry-After")
    try:
        ra = float(ra) if ra is not None else None
    except ValueError:
        ra = None
    if status == 200:
        try:
            data = resp.json()
        except ValueError:
            return "parse_error", None, None
        if not isinstance(data, dict) or any(k not in data for k in source.required_keys):
            return "schema_error", None, None
        return "ok", data, None
    if status == 404:
        return "not_found", None, None
    if status == 429:
        body = (resp.text or "")[:400].lower()
        return ("quota_exhausted" if "quota" in body and "exceeded" in body and "daily" in body
                else "rate_limited"), None, ra
    if status in (401, 403):
        return "auth_error", None, None
    if 500 <= status < 600:
        return "server_error", None, ra
    return "client_error", None, None


class AttemptLog:
    """Append-only JSONL log of every request attempt (thread-safe, flushed per line)."""

    def __init__(self, path: str):
        self.path, self.lock = path, threading.Lock()
        self.fh = open(path, "a", encoding="utf-8")

    def write(self, rec: dict) -> None:
        line = json.dumps(rec, separators=(",", ":"))
        with self.lock:
            self.fh.write(line + "\n")
            self.fh.flush()

    def close(self):
        self.fh.close()


class Breaker:
    """Opens after `threshold` consecutive rate-limited answers; cools down; then suspends."""

    def __init__(self, policy: Policy, source_name: str):
        self.p, self.name = policy, source_name
        self.lock = threading.Lock()
        self.consecutive = 0
        self.stage = 0
        self.extra_pace = 0.0

    def update(self, outcome: str) -> None:
        with self.lock:
            if outcome in ("rate_limited", "quota_exhausted"):
                self.consecutive += 1
                self.extra_pace = min(self.p.adaptive_pace_max, self.extra_pace + self.p.adaptive_pace_step)
            else:
                if outcome == "ok":
                    self.stage = 0
                    self.extra_pace = max(0.0, self.extra_pace * 0.9)
                self.consecutive = 0

    def check(self) -> None:
        """Cool down if open; raise Suspend once every cool-down is used."""
        with self.lock:
            open_ = self.consecutive >= self.p.breaker_threshold
            if not open_:
                return
            if self.stage >= len(self.p.cooldowns):
                raise Suspend("quota_exhausted", self.name)
            wait = self.p.cooldowns[self.stage]
            self.stage += 1
            self.consecutive = 0
        self.p.sleep(wait)


@dataclass
class FetchResult:
    outcome: str
    data: dict | None
    attempts: int
    http_status: int | None
    error: str | None
    seconds: float


class Fetcher:
    def __init__(self, source: Source, policy: Policy, log: AttemptLog, session: requests.Session | None = None):
        self.src, self.p, self.log = source, policy, log
        self.session = session or requests.Session()
        self.breaker = Breaker(policy, source.name)

    def fetch(self, ip: str) -> FetchResult:
        t_start = time.time()
        url = self.src.url(ip)
        if url is None:
            return FetchResult("client_error", None, 0, None, "no RDAP service for address", 0.0)
        outcome, data, status, err = "connection_error", None, None, None
        for attempt in range(1, self.p.max_attempts + 1):
            self.breaker.check()
            t0 = time.time()
            ra = None
            try:
                r = self.session.get(url, timeout=self.p.timeout, headers=self.src.headers(), allow_redirects=True)
                status = r.status_code
                outcome, data, ra = classify(r, self.src)
                err = None if outcome == "ok" else (r.text or "")[:160]
            except requests.exceptions.Timeout as e:
                outcome, status, err = "timeout", None, type(e).__name__
            except requests.exceptions.RequestException as e:
                outcome, status, err = "connection_error", None, type(e).__name__
            latency = time.time() - t0
            self.breaker.update(outcome)
            wait = None
            if outcome in TRANSIENT and attempt < self.p.max_attempts:
                if ra is not None:
                    wait = min(ra, self.p.backoff_cap)
                else:
                    wait = random.uniform(0, min(self.p.backoff_cap, self.p.backoff_base * 2 ** (attempt - 1)))
            self.log.write({"t": round(t0, 4), "src": self.src.name, "ip": ip, "attempt": attempt,
                            "status": status, "outcome": outcome, "latency_s": round(latency, 4),
                            "retry_after": ra, "wait_nominal_s": None if wait is None else round(wait, 4),
                            "error": err if outcome != "ok" else None})
            if outcome in DEFINITIVE:
                break
            if outcome in FATAL:
                raise Suspend(outcome, self.src.name)
            if wait is not None:
                self.p.sleep(wait)
        return FetchResult(outcome, data, attempt, status, err, time.time() - t_start)


# ----------------------------------------------------------------------------------------------
# Provenance, reconciliation, checkpointed runner
# ----------------------------------------------------------------------------------------------
def field_status(res: FetchResult, value) -> str:
    if res.outcome == "ok":
        return "present" if value not in (None, "") else "absent_in_response"
    if res.outcome == "not_found":
        return "not_found"
    return f"not_collected:{res.outcome}"


def norm_country(v):
    if v is None or v == "":
        return None
    v = str(v).strip().upper()
    return v or None


def reconcile(rdap_cc, rdap_status: str, geo_cc, geo_status: str) -> str:
    r, g = norm_country(rdap_cc), norm_country(geo_cc)
    if rdap_status.startswith("not_collected") or geo_status.startswith("not_collected"):
        return "not_comparable_failure"
    if r is None or g is None:
        return "not_comparable_structural"
    if r in NON_COUNTRY or g in NON_COUNTRY:
        return "region_code"
    return "agree" if r == g else "conflict"


class Store:
    """Checkpoint store: records.jsonl (one finished record per line), state.json (atomic)."""

    def __init__(self, out_dir: str):
        os.makedirs(out_dir, exist_ok=True)
        self.dir = out_dir
        self.records_path = os.path.join(out_dir, "records.jsonl")
        self.state_path = os.path.join(out_dir, "state.json")
        self.lock = threading.Lock()
        self.done = {}
        if os.path.exists(self.records_path):
            with open(self.records_path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:      # a line cut short by a hard kill
                        continue
                    self.done[rec["ip"]] = rec
        self.fh = open(self.records_path, "a", encoding="utf-8")

    def put(self, rec: dict) -> None:
        with self.lock:
            self.fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            self.fh.flush()
            self.done[rec["ip"]] = rec

    def state(self, **kw) -> None:
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(kw, fh, indent=1)
        os.replace(tmp, self.state_path)

    def close(self):
        self.fh.close()


def _key(prefix: str, field: str, src: Source) -> str:
    """Record key for a source field. `<prefix>_country` always holds the country code compared in
    reconciliation; a source whose code field is not called "country" (IPinfo Lite: "country_code")
    keeps its "country" field, the country name, as `<prefix>_country_name`. (Up to 1.1.0 the name
    overwrote the code in `<prefix>_country`; reconciliation labels were computed before that and are
    unaffected, except for records whose GeoIP answer was reused in a retry pass.)"""
    if field == "country" and src.country_key != "country":
        return f"{prefix}_country_name"
    return f"{prefix}_{field}"


def _reuse(prev: dict | None, prefix: str, src: Source):
    """A source's settled result from an earlier attempt at this record, so it is not re-queried."""
    if not prev or prev.get(f"{prefix}_outcome") not in DEFINITIVE:
        return None, None
    fields = {f: prev.get(_key(prefix, f, src)) for f in src.fields if f != src.country_key}
    fields[src.country_key] = prev.get(f"{prefix}_country")
    res = FetchResult(prev[f"{prefix}_outcome"], None, prev.get(f"{prefix}_attempts", 0), prev.get(f"{prefix}_http"), None, 0.0)
    return res, fields


def enrich_one(ip: str, rdap: Fetcher, geo: Fetcher, prev: dict | None = None) -> dict:
    """Enrich one address. With `prev` (an earlier, partly failed record), a source whose answer
    was already settled (ok, not_found, client_error) is reused rather than queried again."""
    rr, rf = _reuse(prev, "rdap", rdap.src)
    gr, gf = _reuse(prev, "geo", geo.src)
    if rr is None:
        rr = rdap.fetch(ip)
        rf = rdap.src.parse(rr.data) if rr.data else {f: None for f in rdap.src.fields}
    if gr is None:
        gr = geo.fetch(ip)
        gf = geo.src.parse(gr.data) if gr.data else {f: None for f in geo.src.fields}
    rc, gc = rf.get(rdap.src.country_key), gf.get(geo.src.country_key)
    rs, gs = field_status(rr, rc), field_status(gr, gc)
    rec = {"ip": ip,
           "rdap_outcome": rr.outcome, "rdap_attempts": rr.attempts, "rdap_http": rr.http_status,
           "geo_outcome": gr.outcome, "geo_attempts": gr.attempts, "geo_http": gr.http_status,
           "rdap_country": rc, "rdap_country_status": rs, "geo_country": gc, "geo_country_status": gs,
           "reconcile": reconcile(rc, rs, gc, gs), "t_done": round(time.time(), 3)}
    rec.update({_key("rdap", k, rdap.src): v for k, v in rf.items() if k != rdap.src.country_key})
    rec.update({_key("geo", k, geo.src): v for k, v in gf.items() if k != geo.src.country_key})
    return rec


def run(ips, out_dir: str, rdap_source: Source, geo_source: Source, policy: Policy | None = None,
        workers: int = 1, retry_failed_passes: int = 1, progress_every: int = 0) -> dict:
    """Enrich `ips`, resuming from `out_dir`. Returns the final state dict.

    Records whose queries failed after all retries are finalized as not_collected (so nothing is
    silently empty), then re-attempted in up to `retry_failed_passes` further passes.
    Raises Suspend when a source stays rate-limited through every cool-down, or rejects the
    credentials; the checkpoint lets a later call resume.
    """
    policy = policy or Policy()
    store = Store(out_dir)
    log = AttemptLog(os.path.join(out_dir, "attempts.jsonl"))
    rdap = Fetcher(rdap_source, policy, log)
    geo = Fetcher(geo_source, policy, log)
    ips = list(dict.fromkeys(ips))
    t0 = time.time()

    def failed(rec):
        return rec["reconcile"] == "not_comparable_failure"

    def one(ip):
        rec = enrich_one(ip, rdap, geo, store.done.get(ip))
        store.put(rec)
        extra = max(rdap.breaker.extra_pace, geo.breaker.extra_pace)
        policy.sleep(policy.pace + extra)
        return rec

    status, cause = "running", None
    try:
        for pass_no in range(retry_failed_passes + 1):
            if pass_no == 0:
                todo = [ip for ip in ips if ip not in store.done]
            else:
                todo = [ip for ip in ips if ip in store.done and failed(store.done[ip])]
                if todo:
                    policy.sleep(policy.cooldowns[0] if policy.cooldowns else 0)
            if not todo:
                continue
            store.state(status="running", pass_no=pass_no, todo=len(todo), done=len(store.done), total=len(ips))
            if workers <= 1:
                for i, ip in enumerate(todo, 1):
                    one(ip)
                    if progress_every and i % progress_every == 0:
                        print(f"pass {pass_no}: {i}/{len(todo)}", flush=True)
            else:
                with ThreadPoolExecutor(max_workers=workers) as ex:
                    for i, _ in enumerate(ex.map(one, todo), 1):
                        if progress_every and i % progress_every == 0:
                            print(f"pass {pass_no}: {i}/{len(todo)}", flush=True)
        status = "complete"
    except Suspend as s:
        status, cause = "suspended", f"{s.source}:{s.cause}"
    finally:
        recs = [store.done[ip] for ip in ips if ip in store.done]
        counts = {}
        for r in recs:
            counts[r["reconcile"]] = counts.get(r["reconcile"], 0) + 1
        state = {"status": status, "cause": cause, "done": len(recs), "total": len(ips),
                 "pending": len(ips) - len(recs), "reconcile": counts,
                 "seconds_this_session": round(time.time() - t0, 2), "policy": asdict(policy),
                 "faenrich_version": __version__}
        store.state(**state)
        store.close()
        log.close()
    return state
