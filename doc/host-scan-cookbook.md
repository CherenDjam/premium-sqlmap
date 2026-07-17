<!--
  sqlmap-hostscan cookbook — a fork of sqlmapproject/sqlmap (GPLv2). See NOTICE.
-->

# 🎯 sqlmap-hostscan — Cookbook & Parameter Reference

> Point it at a **host**, not a URL. It discovers the injectable surface, tests every candidate with
> sqlmap's engine, and hands you one submittable report.

![host-scan](https://img.shields.io/badge/mode-%2D%2Dhost--scan-brightgreen) ![license](https://img.shields.io/badge/license-GPLv2-red) ![fork](https://img.shields.io/badge/fork%20of-sqlmap-blue) ![auth](https://img.shields.io/badge/authorized%20use-only-orange)

```
        ___
       __H__
 ___ ___[.]_____ ___ ___   {1.10.7.105#dev | hostscan-1.0}
|_ -| . [.]     | .'| . |   sqlmap-hostscan
|___|_  [.]_|_|_|__,|  _|   whole-host SQL injection discovery
      |_|V...       |_|
```

---

## 📑 Contents

1. [60-second quick start](#-60-second-quick-start)
2. [How it works](#-how-it-works)
3. [Parameter reference](#-parameter-reference)
   - [Core](#core) · [Discovery](#discovery) · [Parameter mining](#parameter-mining) ·
     [Authentication](#authentication) · [Detection](#detection) · [Reporting & output](#reporting--output) ·
     [Continuous / CI](#continuous--ci) · [Alerts](#alerts) · [Safety & guardrails](#safety--guardrails) ·
     [Fleet mode](#fleet-mode-sqlmapreconpy)
4. [Recipes (copy-paste examples)](#-recipes)
5. [Tips, gotchas & precedence](#-tips-gotchas--precedence)
6. [Authorized-use](#-authorized-use)

---

## ⚡ 60-second quick start

```bash
# The one you'll use most: discover + test the whole host, mine hidden params, throttle, write a report
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --param-mine --max-rps 10 --scan-report ./report
```

`--host-scan` is **purely additive** — every normal sqlmap flag still works, and without `--host-scan`
the tool behaves exactly like upstream sqlmap.

Want to see it work right now against a local lab? See [Recipe 0](#recipe-0--try-it-on-a-local-lab).

---

## 🧭 How it works

```
  -u host ──▶  DISCOVER              ──▶  MINE            ──▶  NORMALISE  ──▶  TEST            ──▶  REPORT
              crawl (+JS), robots,        hidden params        de-dup +        sqlmap engine        JSON / MD / HTML
              sitemap, archives,          GET/POST/JSON/hdr     prioritise      (B/E/U/S/T +         SARIF / CSV
              OpenAPI, GraphQL,                                 into            OAST, path-params)   + diff + alerts
              .well-known, sourcemaps,                          kb.targets
              subdomains
```

Guardrails (authorization gate, scope lock, allow-list, rate limit) wrap the whole thing.

---

## 🔧 Parameter reference

All switches live in the **`Host scan`** group (`python sqlmap.py -hh`). They combine freely with normal
sqlmap options (`--level`, `--risk`, `--technique`, `--dbms`, `--proxy`, `--tor`, `--tamper`, `--threads`, …).

### Core

| Flag | Argument | What it does |
|------|----------|--------------|
| `--host-scan` | — | Turn a bare host into a full discovery → test → report run. |
| `--i-am-authorized` | — | Assert authorization so host-scan may run under `--batch` (fail-closed otherwise). |
| `--scan-scope` | regexp | Restrict discovery scope. Default: derived from the target host + its sub-domains. |
| `--max-rps` | N | Cap **all** requests to N/second (maps onto sqlmap's request delay). |
| `--scan-profile` | quick \| standard \| deep | Apply a coherent tuning bundle **without** overriding flags you set. |

### Discovery

| Flag | Argument | What it does |
|------|----------|--------------|
| `--scan-sources` | list | Which sources to use (default = all): `crawl,robots,sitemap,archive,openapi,graphql,feeds,wellknown,sourcemaps`. |
| `--scan-subdomains` | — | Passively enumerate live subdomains (crt.sh + OTX) and fold each in as a seed. |
| `--max-subdomains` | N | Cap subdomains folded in (default 25). |
| `--scan-render` | — | Render JS-heavy SPAs with a headless browser (optional; degrades to regex if absent). |

**Source cheat-sheet:** `crawl` (HTML links + JS `fetch`/`axios`/XHR) · `robots`/`sitemap` (classic) ·
`archive` (Wayback) · `feeds` (urlscan + CommonCrawl + OTX; env-gated VT/GitHub) · `openapi`
(auto-probe `/openapi.json`, `/swagger.json`, …) · `graphql` (introspection) · `wellknown`
(`/.well-known`, Swagger-UI, GraphQL-Playground) · `sourcemaps` (`.js.map` endpoint extraction).

### Parameter mining

| Flag | Argument | What it does |
|------|----------|--------------|
| `--param-mine` | — | Arjun-style hidden-parameter discovery on each endpoint. |
| `--mine-places` | list | Where to mine: `get,post,json,headers` (default `get`). |
| `--scan-path-params` | — | Test REST path parameters, e.g. `/news/42` → `/news/42*` (URI injection). |

### Authentication

| Flag | Argument | What it does |
|------|----------|--------------|
| `--scan-login-url` | URL | Form login: POST creds here before scanning. |
| `--scan-login-data` | body | Login body, e.g. `"user=admin&pass=secret"`. |
| `--scan-login-req` | file | Replay a recorded raw HTTP login request instead. |
| `--login-check-url` | URL | Fetched to verify the session is valid. |
| `--logged-in-regexp` | regexp | Presence marks a still-authenticated response. |
| `--logged-out-regexp` | regexp | Presence marks a lapsed session → triggers re-auth. |
| `--reauth-interval` | N | Re-check / re-authenticate every N targets. |
| `--scan-bearer` | token | Send `Authorization: Bearer <token>` on every request. |
| `--scan-header` | "Name: value" | Send an arbitrary header on every request (e.g. API key). |
| `--scan-roles` | file | Scan the target as **each identity** in a roles file (isolated per-role). |

> 🔑 The captured session cookie is **pinned onto every discovered target**, so login-gated endpoints
> (invisible to an anonymous scan) get tested too. This is the single biggest coverage multiplier.

### Detection

| Flag | Argument | What it does |
|------|----------|--------------|
| `--oob-sqli` | — | Out-of-band (OAST) confirmation via the interactsh client (needs pycryptodome + a reachable server; degrades otherwise). |
| `--second-order-auto` | — | Auto-pick a "stored output" URL and run a **second-order** sweep (see gotcha ⚠️). |
| `--verify-findings` | N | Re-verify each finding N times with an independent oracle (kills false positives). |
| `--no-flag-other` | — | Turn **off** the opportunistic XSS/SSRF/LFI/redirect flagging (on by default). |

### Reporting & output

| Flag | Argument | What it does |
|------|----------|--------------|
| `--scan-report` | prefix | Output path prefix. Always writes `.json` `.md` `.html`. |
| `--scan-formats` | list | Also emit `sarif` and/or `csv`. |
| `--min-severity` | level | Only report at/above `Low`/`Medium`/`High`/`Critical`. (In-band SQLi = Critical; blind = High.) |

### Continuous / CI

| Flag | Argument | What it does |
|------|----------|--------------|
| `--scan-diff` | prev.json | Compare vs a previous report; marks findings new / unchanged / fixed. |
| `--scan-fail-on-new` | — | Exit **non-zero** if a new injection appears vs `--scan-diff` (CI gate). |
| `--scan-baseline` | file | Manifest of discovered endpoints (for resume / incremental). |
| `--scan-resume` | — | Reload the baseline's targets and **skip re-discovery**. |
| `--scan-new-only` | — | Test only endpoints **not** in the baseline (incremental sweep). |

### Alerts

| Flag | Argument | What it does |
|------|----------|--------------|
| `--notify-slack` | webhook | Slack incoming-webhook URL. |
| `--notify-discord` | webhook | Discord webhook URL. |
| `--notify-telegram` | botTOKEN:CHATID | Telegram bot alert. |
| `--notify-webhook` | URL | Generic webhook (POSTed the full report JSON). |
| `--notify-on` | new \| all | Alert only on **new** findings (default) or every finding. |

> Secrets can also come from the environment: `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`,
> `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`, `SCAN_WEBHOOK_URL`. Feeds honor `VT_API_KEY`, `GITHUB_TOKEN`.

### Safety & guardrails

| Flag | Argument | What it does |
|------|----------|--------------|
| `--scan-allowlist` | file | **Fail-closed** allow-list (host / `*.wildcard` / CIDR / `host/path`). Missing/empty ⇒ abort. |
| `--detect-only` | — | Confirm injections but never exploit, dump, or read data. |
| `--max-rps` | N | (also in Core) polite pacing for bug-bounty programs. |

### Fleet mode (`sqlmaprecon.py`)

Scan many hosts in parallel, each as an isolated `--host-scan` worker, then merge.

| Flag | Argument | Default | What it does |
|------|----------|---------|--------------|
| `--fleet-file` | file | (required) | One host/URL per line. |
| `--fleet-workers` | N | 5 | Concurrent worker processes. |
| `--fleet-timeout` | secs | 1800 | Per-host timeout. |
| `--output-dir` | dir | `./fleet-output` | Per-host output goes here. |
| `--fleet-report` | prefix | `<out>/fleet` | Merged report prefix. |
| `-- …` | args | — | Everything after `--` is passed straight through to each host-scan. |

---

## 📖 Recipes

### Recipe 0 — try it on a local lab

The repo ships a stdlib vulnerable server pattern; any deliberately-vulnerable app works (DVWA, testphp/
testaspnet.vulnweb.com, etc.). Against a local target on `:8899`:

```bash
python sqlmap.py --host-scan -u "http://127.0.0.1:8899/" --batch --i-am-authorized \
    --scan-sources crawl,robots,sitemap --param-mine \
    --dbms sqlite --technique BEU --flush-session --skip-waf \
    --scan-report ./lab-report
```

### Recipe 1 — fast triage of one host

```bash
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --scan-profile quick --scan-report ./quick
```

### Recipe 2 — deep authenticated assessment

```bash
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --scan-profile deep \
    --scan-login-url "http://TARGET/login" --scan-login-data "user=admin&pass=secret" \
    --login-check-url "http://TARGET/account" --logged-in-regexp "Sign out" \
    --reauth-interval 25 \
    --scan-report ./deep
```

### Recipe 3 — modern JSON/API target

```bash
python sqlmap.py --host-scan -u "http://api.TARGET/" --batch --i-am-authorized \
    --scan-sources crawl,openapi,graphql,wellknown \
    --param-mine --mine-places get,json,headers \
    --scan-path-params \
    --scan-bearer "eyJhbGciOi..." \
    --scan-report ./api
```

### Recipe 4 — bug-bounty wide scope (subdomains + archives)

```bash
python sqlmap.py --host-scan -u "https://APEX.com/" --batch --i-am-authorized \
    --scan-subdomains --max-subdomains 40 \
    --scan-sources crawl,feeds,archive,robots,sitemap \
    --param-mine --max-rps 8 --random-agent \
    --min-severity high --detect-only \
    --notify-slack "$SLACK_WEBHOOK_URL" \
    --scan-report ./bounty
```

### Recipe 5 — CI/CD security gate (SARIF + diff + fail-on-new)

```bash
python sqlmap.py --host-scan -u "http://staging.TARGET/" --batch --i-am-authorized \
    --scan-profile standard --detect-only \
    --scan-formats sarif,csv \
    --scan-diff ./baseline.json --scan-fail-on-new \
    --scan-report ./ci-report
# exit code is non-zero when a NEW injection appears -> the pipeline fails
```

### Recipe 6 — scan a whole scope in parallel (fleet)

```bash
# scope.txt: one host per line
python sqlmaprecon.py --fleet-file scope.txt --fleet-workers 8 \
    --output-dir out --fleet-report out/combined -- \
    --scan-profile deep --detect-only --max-rps 10
# -> out/combined.{json,md,html}  (ranked, de-duplicated across hosts)
```

### Recipe 7 — stealthy / low-and-slow

```bash
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --max-rps 2 --random-agent --tor --tor-type SOCKS5 \
    --scan-sources crawl,robots,sitemap \
    --detect-only --scan-report ./stealth
```

### Recipe 8 — per-role (authz-dependent SQLi)

```bash
# roles.txt:
#   anon =
#   user  = login-url:http://TARGET/login; login-data:user=bob&pass=x
#   admin = bearer:eyJhbGciOi...
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --scan-roles roles.txt --detect-only --scan-report ./roles
```

### Recipe 9 — out-of-band blind (OAST)

```bash
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --oob-sqli --oob-server "oast.example" \
    --param-mine --scan-report ./oob
# needs pycryptodome + a reachable interactsh server; otherwise it degrades to time-based
```

### Recipe 10 — resumable / incremental monitoring

```bash
# first run: establishes the baseline manifest
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --scan-baseline ./target.manifest --scan-report ./run1

# next day: only test endpoints that are NEW since the baseline
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --scan-baseline ./target.manifest --scan-new-only --scan-report ./run2

# or resume an interrupted run without re-crawling
python sqlmap.py --host-scan -u "http://TARGET/" --batch --i-am-authorized \
    --scan-baseline ./target.manifest --scan-resume --scan-report ./resume
```

---

## 💡 Tips, gotchas & precedence

- **`--batch` + `--i-am-authorized`** are the non-interactive pair. Under `--batch` the scan refuses to
  start without `--i-am-authorized` (fail-closed).
- **Speed:** add `--dbms`, restrict `--technique` (e.g. `BEU` drops slow time-based), raise `--threads`,
  and prefer `--scan-profile quick`. Time-based blind over the internet is the slow part.
- **`--scan-profile` never overrides you.** It only fills options you didn't set, so
  `--scan-profile deep --threads 2` really runs 2 threads.
- **⚠️ `--second-order-auto` is a *mode*.** sqlmap's observe-URL is global, so enabling it makes detection
  watch the stored-output page for **all** targets — first-order (direct-response) findings are **not**
  collected that run. Run it *separately* from a normal scan. You'll see a `[WARNING]` when it activates.
- **Session cache = "0 findings" on re-runs?** sqlmap resumes cached injections from its session file.
  Re-scans still report them, but to force fresh detection add `--flush-session`.
- **`--min-severity critical`** surfaces only in-band SQLi (error/UNION/stacked); blind-only findings are
  rated High.
- **Feeds & subdomains reach the internet** (Wayback, urlscan, crt.sh, …). They degrade to empty when
  offline — restrict with `--scan-sources` for pure-local testing.
- **`--scan-render`** needs `pip install playwright && playwright install chromium` (or Selenium). Without
  it, the fast regex JS extractor is used instead.
- **Reports:** `--scan-report ./x` → `x.json`, `x.md`, `x.html` (+ `x.sarif`/`x.csv` with `--scan-formats`).

---

## 🛡️ Authorized-use

Host-scan actively crawls, mines, and injects across an entire host — **far** more aggressive than a single
`-u` run. Only use it against systems you own or are **explicitly authorized** to test.

- It won't run under `--batch` without `--i-am-authorized`.
- Use `--scan-allowlist authorized.txt` for broad scopes — it **fails closed**: a missing/empty file, or any
  out-of-scope target, aborts before a single request is sent.
- Use `--detect-only` when you must prove exploitability *is possible* without touching data.
- Respect program rate limits with `--max-rps` and stealth flags.

_sqlmap-hostscan is a GPLv2 fork of [sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap). See
`NOTICE` and `README.md` for attribution._
