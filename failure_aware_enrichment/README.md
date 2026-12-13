# faenrich: failure-aware RDAP and GeoIP enrichment, with a replay-based fault-injection evaluation

This folder holds the code for the failure-aware revision of the paper "Failure-Aware RDAP and GeoIP Enrichment for
Threat Intelligence".

## Library

`faenrich.py` (version 1.1.1) needs only `requests`. It wraps any RDAP or GeoIP source and adds:

- **Outcome classification.** Each request attempt gets one of eleven outcomes: `ok`, `not_found`, `rate_limited`,
  `quota_exhausted`, `auth_error`, `server_error`, `timeout`, `connection_error`, `parse_error`, `schema_error` or
  `client_error`.
- **Attempt log.** Every attempt goes to an append-only JSONL log. URLs are never logged, so API tokens do not end up
  in the log.
- **Retries.** Transient failures are retried with capped exponential backoff and full jitter. A `Retry-After`
  header is honoured.
- **Breaker.** Repeated rate limiting opens a breaker, which cools down (60, 120 and 240 s) and then suspends the run.
  An exhausted quota or a credential error suspends the run at once, so no empty records are written.
- **Checkpoint and resume.** Records go to `records.jsonl` and the run state to `state.json`, which is written
  atomically. A source whose answer is already settled is not queried again.
- **Field provenance.** Each value is marked `present`, `absent_in_response`, `not_found` or
  `not_collected:<cause>`.
- **Country reconciliation.** Each record is classed as `agree`, `conflict`, `region_code`,
  `not_comparable_structural` or `not_comparable_failure`.

```python
import faenrich as fe
state = fe.run(ips, "out_dir", fe.RDAPBootstrap(), fe.GeoIPLite(token), fe.Policy(), workers=4)
```

## Experiment 1: controlled failures (offline, reproducible)

| File | Role |
|---|---|
| `mockserver.py` | Replay server. It answers `/rdap/ip/<ip>` and `/geo/<ip>/json` from recorded responses and injects seeded failures: a quota, a token-bucket rate limit, delays past the timeout, 503 with Retry-After, connection resets, truncated or empty JSON. |
| `original_pipeline.py` | The released notebook's request functions, kept as they were. Only the base URLs, the timeout and the time scale are configurable. |
| `improved_pipeline.py` | The same task done with `faenrich`. |
| `harness.py` | Builds the ground truth from the released dataset and the IPinfo Lite re-run. It runs one scenario for one pipeline, kills and restarts the run where the scenario says so, and scores the output against the truth. |
| `run_exp1.py` | Runs all 8 scenarios × 2 pipelines × seeds (40 runs, about 40 minutes on 2 cores). It can resume. |
| `exp1_aggregate.py` | Writes `exp1_table.csv` and `exp1_summary.json`. |
| `exp1_checks.py` | Checks the logged error classes against the faults the server injected, and counts the reconciliation classes of each failure-aware run. |

```bash
python -c "import harness; harness.build_truth('merged_rdap_geoip_final_9986_ip_after_cleaning.csv', 'geoip_lite_rerun.csv', 'truth')"
python run_exp1.py truth runs exp1_runs.csv
python exp1_aggregate.py exp1_runs.csv exp1
python exp1_checks.py runs exp1_runs.csv exp1
```

## Experiments 2 and 3: live (Google Colab)

- `make_live_notebook.py` builds `live_experiments.ipynb`, which embeds the library.
- **Experiment 2** compares four RDAP strategies on the 1,000-address sample: ipwhois defaults, `inc_nir=False`,
  IANA bootstrap, and the dual path.
- **Experiment 3** collects RDAP (through the IANA bootstrap) and IPinfo Lite for all addresses in one session. It
  can resume if interrupted.
- The IPinfo token is typed into a hidden prompt and is never written to a file. The packaging cell refuses to zip
  any file that contains the token.
- `analyze_live.py LIVE_DIR DATASET_CSV LITE_CSV OUT_DIR` turns the downloaded `live_results.zip` (unpacked) into
  `exp2_table.csv`, `exp3_records.csv`, `exp3_summary.json` and `live_summary.json`.
- The raw files of the run (13 Dec 2026, 01:22–02:29 UTC) are in `results/live_results_2026-12-13.zip`; the
  summaries are in `results/exp2_*` and `results/exp3_*`.

## Changelog

- **1.1.1 (12 Dec 2026).** For IPinfo Lite, whose country code is in `country_code`, versions up to 1.1.0 stored the
  country *name* over the code in `geo_country`. Reconciliation labels were computed from the code before it was
  overwritten, so they were right, except for records whose GeoIP answer was reused in a retry pass: those were
  compared using the name. Version 1.1.1 keeps the code in `geo_country` and the name in `geo_country_name`.
  Experiment 1 used the legacy GeoIP source and was not affected. In the Experiment 3 run (made with 1.1.0), 23 of
  the 72 records finished in the retry pass were wrongly labelled `conflict`. `analyze_live.py` recovers each code
  from its name, using IPinfo Lite's own name-code pairs, recomputes every label, and checks that the recomputed
  labels equal the library's for all 9,914 records finished in one pass; the paper reports the recomputed values.
