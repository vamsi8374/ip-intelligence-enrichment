"""Fault-injecting mock of the two services the pipelines call.

  GET /geo/<ip>/json   IPinfo legacy-style answer, replayed from the 24 Nov 2026 IPinfo Lite re-run
  GET /rdap/ip/<ip>    RDAP IP-network answer, rebuilt from the enriched dataset's registry fields
                       (404 for the one address with no registry record)
  GET /admin/stats     request and outcome counters (JSON)
  GET /admin/reset_quota   lifts the simulated daily quota (models resuming the next day)

Faults are drawn per request from random.Random("<seed>:<source>:<request index>"), so a scenario
and seed always inject the same faults at the same request positions. Configuration (JSON):
  seed, time_scale (real s per nominal s), quota (GeoIP successes before every GeoIP request is
  answered 429), bucket_rate / bucket_burst (token-bucket rate limit per source, requests per real
  second), p_hang, hang_s, p_reset, p_503, p_trunc, p_empty, sources (which sources get the
  random faults: "geo", "rdap" or both).
"""
import argparse
import json
import math
import random
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, required=True)
ap.add_argument("--config", required=True)
ap.add_argument("--data", required=True)
args = ap.parse_args()

CFG = json.load(open(args.config))
DATA = json.load(open(args.data))           # ip -> {"geo": {...}, "rdap": {...} or null}
SEED = CFG.get("seed", 0)
TS = CFG.get("time_scale", 1.0)
FAULT_SOURCES = set(CFG.get("sources", ["geo", "rdap"]))
LOCK = threading.Lock()

GEO_LIMIT_BODY = json.dumps({"status": 429, "error": {
    "title": "Rate limit exceeded",
    "message": "You've hit the daily limit for the unauthenticated API. Create an API access token by "
               "signing up to get 50k req/month."}}).encode()


class Bucket:
    def __init__(self, rate, burst):
        self.rate, self.cap, self.tokens, self.t = rate, burst, float(burst), time.monotonic()
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.cap, self.tokens + (now - self.t) * self.rate)
            self.t = now
            if self.tokens >= 1:
                self.tokens -= 1
                return True, 0.0
            return False, (1 - self.tokens) / self.rate


BUCKETS = {s: Bucket(CFG["bucket_rate"], CFG.get("bucket_burst", 10)) for s in ("geo", "rdap")} \
    if CFG.get("bucket_rate") else {}
STATS = {s: {"requests": 0, "served_ok": 0, "dup_ok": 0, "quota429": 0, "bucket429": 0, "hang": 0,
             "reset": 0, "s503": 0, "trunc": 0, "empty": 0, "not_found": 0, "normal": 0} for s in ("geo", "rdap")}
OK_IPS = {"geo": set(), "rdap": set()}
QUOTA = {"active": bool(CFG.get("quota")), "geo_ok": 0}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True        # no 40 ms Nagle/delayed-ACK stall on kept-alive connections

    def log_message(self, *a):
        pass

    def send(self, code, body: bytes, headers=None):
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self._headers_buffer.append(b"\r\n" + body)     # headers and body in one write
            self.flush_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        parts = self.path.strip("/").split("/")
        if parts[0] == "admin":
            if parts[1] == "stats":
                with LOCK:
                    body = json.dumps({"stats": STATS, "quota": QUOTA}).encode()
                return self.send(200, body)
            if parts[1] == "reset_quota":
                with LOCK:
                    QUOTA["active"] = False
                return self.send(200, b'{"ok":true}')
            return self.send(200, b'{"ready":true}')
        if parts[0] == "geo" and len(parts) == 3:
            src, ip = "geo", parts[1]
        elif parts[0] == "rdap" and len(parts) == 3 and parts[1] == "ip":
            src, ip = "rdap", parts[2]
        else:
            return self.send(400, b'{"error":"bad path"}')
        st = STATS[src]
        with LOCK:
            idx = st["requests"]
            st["requests"] += 1
            quota_hit = src == "geo" and QUOTA["active"] and QUOTA["geo_ok"] >= CFG["quota"]
            if quota_hit:
                st["quota429"] += 1
        if quota_hit:
            return self.send(429, GEO_LIMIT_BODY)
        if BUCKETS:
            ok, wait = BUCKETS[src].take()
            if not ok:
                with LOCK:
                    st["bucket429"] += 1
                ra = max(1, math.ceil(wait / TS))
                return self.send(429, b'{"error":"Too Many Requests"}', {"Retry-After": str(ra)})
        rng = random.Random(f"{SEED}:{src}:{idx}")
        u = rng.random() if src in FAULT_SOURCES else 1.0
        rec = DATA.get(ip)
        obj = None if rec is None else rec[src]
        full = json.dumps(obj).encode() if obj is not None else None
        c = 0.0
        for kind in ("hang", "reset", "s503", "trunc", "empty"):
            c += CFG.get("p_503" if kind == "s503" else f"p_{kind}", 0.0)   # config key for 503 is p_503
            if u < c:
                break
        else:
            kind = "normal"
        with LOCK:
            st[kind] += 1
        hung = kind == "hang"
        if hung:
            time.sleep(CFG.get("hang_s", 1.0))
            kind = "normal"                       # answers, but after the client's timeout
        if kind == "reset":
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        if kind == "s503":
            return self.send(503, b'{"error":"Service Unavailable"}', {"Retry-After": "1"})
        if obj is None:
            with LOCK:
                st["not_found"] += 1
            return self.send(404, json.dumps({"errorCode": 404, "title": "Not Found"}).encode())
        if kind == "trunc":
            return self.send(200, full[: max(1, len(full) // 2)])
        if kind == "empty":
            return self.send(200, b"{}")
        if not hung:                              # a hung answer reaches no client: not "served"
            with LOCK:
                st["served_ok"] += 1
                if ip in OK_IPS[src]:
                    st["dup_ok"] += 1
                OK_IPS[src].add(ip)
                if src == "geo":
                    QUOTA["geo_ok"] += 1
        return self.send(200, full)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    def handle_error(self, request, client_address):
        pass                              # clients that time out or are killed reset sockets


srv = Server(("127.0.0.1", args.port), H)
print("ready", flush=True)
srv.serve_forever()
