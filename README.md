# premium-sqlmap ![](https://raw.githubusercontent.com/sqlmapproject/sqlmap/refs/heads/gh-pages/favicon-32.png)

[![Python 2.7|3.x](https://img.shields.io/badge/python-2.7|3.x-yellow.svg)](https://www.python.org/) [![License](https://img.shields.io/badge/license-GPLv2-red.svg)](./LICENSE) [![fork of sqlmap](https://img.shields.io/badge/fork%20of-sqlmapproject%2Fsqlmap-blue.svg)](https://github.com/sqlmapproject/sqlmap)

**A whole-host SQL injection discovery layer built on top of [sqlmap](https://github.com/sqlmapproject/sqlmap).**

> **This is a fork.** sqlmap is the work of the sqlmap project — © 2006-2026 Bernardo Damele Assumpcao Guimaraes
> and Miroslav Stampar — and is distributed under the GPLv2. This repository is a *derivative work*: it keeps
> sqlmap's detection/exploitation engine unchanged and adds a **host-scan** layer (`lib/scanner/`) on top. All
> upstream copyright, `LICENSE`, and credit files are preserved; no claim of original authorship over sqlmap is
> made. See [`NOTICE`](./NOTICE). If you want the original tool, get it at
> [sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap).

Vanilla sqlmap tests a URL/parameter **you already know is there**. `premium-sqlmap` points at a whole host,
**discovers** the injectable surface for you, tests every candidate with sqlmap's engine, and hands you one
consolidated, submittable report — with guardrails so it stays authorized-use only.

    python sqlmap.py --host-scan -u "http://target/" --batch --i-am-authorized --param-mine --scan-report ./report

What it adds
----

| Area | Capabilities |
|------|--------------|
| **Discovery** | Crawler with JavaScript endpoint extraction, `robots.txt`, `sitemap.xml`, Wayback + urlscan/CommonCrawl/OTX archives, OpenAPI/Swagger auto-probe, GraphQL introspection, `.well-known`/source-map mining, and passive subdomain enumeration |
| **Hidden params** | Arjun-style hidden-parameter mining across GET / POST / JSON body / headers |
| **Auth** | Log in once (form or recorded request) and reuse the session across the whole scan; session-expiry re-auth; Bearer/JWT + API-key headers |
| **Detection** | Rides sqlmap's engine (Boolean/Error/UNION/Stacked/Time); optional out-of-band (OAST) confirmation; REST path-parameter (`/users/{id}`) testing; auto second-order mode |
| **Findings** | Severity + CVSS, a ready-to-run `curl` repro, remediation; opportunistic XSS/SSRF/LFI/redirect flags; N-pass false-positive re-verification |
| **Reporting** | JSON / Markdown / HTML / **SARIF** / CSV; cross-scan **diff** (new/fixed) + `--scan-fail-on-new` CI gate; Slack/Discord/Telegram/webhook alerts |
| **Scale** | Parallel multi-host **fleet** mode (`sqlmaprecon.py`) with an aggregate report; resumable + incremental scans |
| **Safety** | Authorization gate, fail-closed target allow-list, scope locking, rate limiting (`--max-rps`), and a no-exploit `--detect-only` mode |

Installation
----

Preferably clone the repository:

    git clone --depth 1 https://github.com/CherenDjam/premium-sqlmap.git premium-sqlmap

Works out of the box with [Python](https://www.python.org/download/) **2.7** and **3.x** on any platform, with
no required third-party packages (optional features soft-degrade when their libraries are absent).

Usage
----

Basic options:

    python sqlmap.py -h

All options (the **Host scan** group holds the new switches):

    python sqlmap.py -hh

Everything sqlmap can do still works exactly as before — `--host-scan` is purely additive.

Host scan
----

Point it at a host and let it find, test, and report the SQL injection paths:

    python sqlmap.py --host-scan -u "http://target/" --batch --i-am-authorized \
        --param-mine --max-rps 10 --scan-formats sarif,csv --scan-report ./report

Scan authenticated (login-gated endpoints are invisible otherwise):

    python sqlmap.py --host-scan -u "http://target/" --batch --i-am-authorized \
        --scan-login-url "http://target/login" --scan-login-data "user=admin&pass=secret" \
        --login-check-url "http://target/account" --logged-in-regexp "Sign out"

Scan an entire scope in parallel and merge the results:

    python sqlmaprecon.py --fleet-file scope.txt --fleet-workers 8 --output-dir out \
        --fleet-report out/combined -- --scan-profile deep --detect-only --max-rps 10

The full option reference and guardrails live in **[doc/host-scan.md](./doc/host-scan.md)**, and a
copy-paste **cookbook** with every parameter explained + example commands for each scenario is in
**[doc/host-scan-cookbook.md](./doc/host-scan-cookbook.md)**.

> **Authorized use only.** Host-scan is aggressive by design. Only run it against systems you own or are
> explicitly authorized to test. It refuses to run under `--batch` unless you pass `--i-am-authorized`, and a
> fail-closed `--scan-allowlist` is available for broad scopes.

Credits & license
----

* Upstream tool: **sqlmap** — https://sqlmap.org — © 2006-2026 Bernardo Damele Assumpcao Guimaraes,
  Miroslav Stampar. See [`doc/THANKS.md`](./doc/THANKS.md) and [`doc/AUTHORS`](./doc/AUTHORS).
* This fork and its `lib/scanner/` additions are released under the same **GPLv2** — see [`LICENSE`](./LICENSE)
  and [`NOTICE`](./NOTICE).
* Third-party components: [`doc/THIRD-PARTY.md`](./doc/THIRD-PARTY.md).
