# Host-scan: whole-host SQL injection path discovery

`--host-scan` turns sqlmap from "test the URL/parameter I give you" into "point me at a
host and find every injectable SQL injection path." It adds a discovery + orchestration
layer (`lib/scanner/`) on top of sqlmap's existing detection engine — it does **not** change
how injection is tested, so every discovered endpoint is assessed with the same techniques
(boolean/error/UNION/stacked/time, plus this build's `--nosql`/`--graphql`/etc.) as a
hand-specified `-u` target.

## Quick start

```bash
# discover and test an entire host (interactive authorization prompt)
python sqlmap.py --host-scan -u "http://target/"

# non-interactive (CI / batch) — authorization must be explicitly asserted
python sqlmap.py --host-scan -u "http://target/" --batch --i-am-authorized \
    --param-mine --max-rps 10 --scan-report ./target-report
```

Reports are written to `<prefix>.json`, `<prefix>.md` and `<prefix>.html` (prefix defaults
to `<output-dir>/host-scan-<host>`).

## How it works

```
--host-scan  ->  lib/scanner/orchestrator.hostScan()   (runs during option setup)
                    1. scope.confirmAuthorization()      guardrail: authorized-use gate
                    2. discovery.*                        fan-out across sources ->
                    3. paramminer.mineParams()            hidden GET/POST parameters
                    4. normalize.normalizeIntoTargets()   de-dupe + prioritize -> kb.targets
                 controller.start()  (unchanged)          tests every kb.targets entry
                 report.writeReport()                     consolidated JSON/MD/HTML
```

Everything funnels through sqlmap's existing `kb.targets` seam, so discovery and detection
stay cleanly decoupled and the change is minimal and upstream-mergeable.

## Discovery sources (`--scan-sources`, default: all)

| Source     | What it does                                                                    |
|------------|---------------------------------------------------------------------------------|
| `crawl`    | Bounded, scope-locked crawl. Extracts HTML links **and JavaScript endpoints** (`fetch`/`axios`/`XHR`/config paths) and parses forms into targets. |
| `robots`   | Harvests `Allow`/`Disallow`/`Sitemap` entries from `/robots.txt`.               |
| `sitemap`  | Parses `/sitemap.xml` (recursively) for parametrized URLs.                       |
| `archive`  | Passive OSINT: pulls historical parametrized URLs from the Wayback Machine CDX.  |
| `openapi`  | Auto-probes common OpenAPI/Swagger spec locations and derives endpoint targets.  |
| `graphql`  | Detects live GraphQL endpoints via introspection (advises `--graphql`).          |

Hidden-parameter mining (`--param-mine`) is opt-in: for each discovered endpoint it probes a
bundled wordlist (`data/txt/params.txt`) and keeps names that either reflect a canary value
or measurably change the response beyond its natural variance (Arjun-style).

## Options

| Option | Meaning |
|--------|---------|
| `--host-scan` | Enable whole-host discovery + testing. |
| `--scan-sources=LIST` | Comma list of sources to use (default all). |
| `--scan-scope=REGEX` | Restrict discovery scope (default: derived from the target host + sub-domains). |
| `--param-mine` | Mine hidden parameters on discovered endpoints. |
| `--max-rps=N` | Cap total requests/second (mapped onto sqlmap's request delay). |
| `--scan-report=PREFIX` | Output path prefix for the `.json`/`.md`/`.html` report. |
| `--i-am-authorized` | Assert authorization so `--host-scan` may run under `--batch`. |

## Round 2 — bug-bounty features

These build on the discovery pipeline above (all self-contained in `lib/scanner/*.py`).

### Authenticated scanning

Log in once and reuse the session across **all** discovery and detection, so login-gated
endpoints get tested too (they are invisible to an unauthenticated scan). The captured session
cookie is pinned onto every discovered target.

```bash
python sqlmap.py --host-scan -u "http://target/" --batch --i-am-authorized \
    --scan-login-url "http://target/login" --scan-login-data "user=admin&pass=secret" \
    --login-check-url "http://target/account" --logged-in-regexp "Sign out"
```

| Option | Meaning |
|--------|---------|
| `--scan-login-url` / `--scan-login-data` | Form login: POST these creds before scanning. |
| `--scan-login-req` | Replay a recorded raw HTTP login request instead. |
| `--login-check-url` | URL fetched to verify the session is valid. |
| `--logged-in-regexp` | Regexp marking a still-authenticated response. |
| `--reauth-interval N` | Re-check/re-authenticate every N targets (session-expiry recovery). |

Reuses sqlmap's own `conf.cj` cookie jar + `--csrf-token`/`--csrf-url` machinery (`lib/scanner/auth.py`).

### Opportunistic multi-bug flagging (on by default)

While crawling, the scanner flags *potential* non-SQLi bugs it can see for free — reflected-XSS,
open-redirect, SSRF, LFI/path-traversal, and non-SQL backend errors (LDAP/XPath/SSTI/XXE). These
appear in an "Other potential findings (unverified)" report section. Disable with `--no-flag-other`.
(`lib/scanner/passive.py`, `data/txt/ssrf-params.txt`.)

### Enriched, submittable findings

Every confirmed SQLi is annotated with a severity + CVSS 3.1 vector, a ready-to-run reproduction
`curl`, and remediation guidance — the body of a bug-bounty submission. Filter with
`--min-severity High`. (`lib/scanner/enrich.py`, `data/txt/remediation.json`.)

### False-positive reduction

`--verify-findings N` re-confirms each injection N times with an independent oracle before it
reaches the report, dropping flaky findings that get submissions rejected. (`lib/scanner/verify.py`.)

### Wider passive discovery

* `--scan-sources ...,feeds` — aggregate historical parametrized URLs from urlscan.io, CommonCrawl,
  and AlienVault OTX (env-gated VirusTotal/GitHub) alongside Wayback. (`lib/scanner/feeds.py`.)
* `--scan-subdomains` (+ `--max-subdomains N`) — passively enumerate live subdomains (crt.sh + OTX
  passive DNS), resolve them, and fold each in as a new discovery seed. (`lib/scanner/subdomains.py`.)

## Round 2 (cont.) — scale, reporting & CI

### Fleet mode (many hosts in parallel)

`sqlmaprecon.py` scans a whole scope by spawning bounded, isolated `--host-scan` worker processes and
merging their reports into one ranked, de-duplicated view.

```bash
python sqlmaprecon.py --fleet-file scope.txt --fleet-workers 8 --output-dir out \
    --fleet-report out/combined -- --max-rps 10 --scan-profile deep --detect-only
```

Everything after `--` is passed straight through to each host-scan. Per-host reports land under
`out/<host>/report.*`; the merged report is `out/combined.{json,md,html}`.
(`lib/scanner/fleet.py`, `lib/scanner/aggregate.py`.)

### Continuous monitoring (diff + CI + alerts)

* `--scan-diff PREV.json` — compare against a previous report; each finding is marked new / unchanged,
  and fixed findings are listed. (`lib/scanner/diff.py`.)
* `--scan-fail-on-new` — exit non-zero when a new injection appears since the baseline (CI gate).
* `--scan-baseline FILE` (+ `--scan-new-only`) — persist a manifest of discovered endpoints; on the next
  run only test endpoints not seen before (incremental sweeps). (`lib/scanner/manifest.py`.)
* `--notify-slack/-discord/-telegram/-webhook URL` (+ `--notify-on new|all`) — push an alert when
  findings land (default: only new ones). Also honors `SLACK_WEBHOOK_URL` etc. (`lib/scanner/integrations.py`.)

### Output formats

* `--scan-formats sarif,csv` — additionally emit SARIF 2.1.0 (GitHub code-scanning) and CSV, alongside
  the default JSON/Markdown/HTML. (`lib/scanner/formats.py`.)

### More detection & auth

* `--oob-sqli` — out-of-band (OAST) SQLi confirmation via the bundled interactsh client, for fully-blind
  cases time-based checks miss. Degrades to a no-op without pycryptodome / a reachable server.
  (`lib/scanner/oobsqli.py`.)
* `--scan-bearer TOKEN` / `--scan-header "Name: value"` — send a static `Authorization: Bearer` /
  arbitrary header on every request (API-first targets).

### Safety & UX

* `--scan-allowlist FILE` — **fail-closed** authorized-targets allowlist (host / `*.wildcard` / CIDR /
  `host/path`); a missing/empty file or an out-of-scope target aborts before any request.
  (`lib/scanner/allowlist.py`, example: `data/txt/allowlist.example.txt`.)
* `--detect-only` — confirm injections but never exploit, dump, or read data.
* `--scan-profile quick|standard|deep` — apply a coherent tuning bundle, without overriding any option
  you set explicitly. (`lib/scanner/profiles.py`.)

## Guardrails

Because a host-scan is far more aggressive than a single `-u` run, three safeguards are
built in (`lib/scanner/scope.py`):

* **Authorization gate** — a confirmation prompt before the first request; under `--batch` it
  *fails closed* unless `--i-am-authorized` is also given.
* **Scope allow-list** — discovery never leaves the target host (host-boundary anchored, so
  `target.com` does not match `nottarget.com`).
* **Rate limiting** — `--max-rps` throttles the whole engine (discovery and injection).

## Notes / limitations

* `archive` requires outbound access to `web.archive.org`; it degrades to empty if offline.
* `graphql` only *detects* endpoints; run `--graphql` for dedicated GraphQL injection testing.
* Form parsing depends on sqlmap's `findPageForms`, which is limited on Python 3; the other
  sources do not rely on it.
* Out-of-band (OAST) blind detection uses this build's existing `lib/request/interactsh.py`
  client via the relevant technique flags; wiring a dedicated OAST oracle into the SQL boolean/
  time checks is a documented follow-on.
