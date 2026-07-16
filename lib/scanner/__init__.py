#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

"""
sqlmap host-scan / recon package.

This package adds a unified "point-at-a-host" discovery layer on top of sqlmap's
existing detection engine. It does NOT re-implement injection testing: everything it
discovers is normalized into sqlmap's own `kb.targets` seam so the regular
controller.start() -> checks.checkSqlInjection() pipeline (including the advanced
--nosql/--graphql/OAST techniques this fork already ships) tests it unchanged.

Modules:
    scope        - authorization prompt + in-scope allow-listing (guardrails)
    discovery    - enhanced crawler (JS/robots/sitemap), web-archive mining,
                   OpenAPI auto-probe, GraphQL introspection
    paramminer   - Arjun-style hidden GET/POST parameter mining
    normalize    - de-duplication + prioritization of discovered endpoints into kb.targets
    report       - consolidated JSON / Markdown / HTML host report
    orchestrator - hostScan(): ties the above together (entry point)

The single shared result structure `SCAN` is populated by the orchestrator and read
by the reporter, so we avoid touching sqlmap's global `kb` initialization.
"""

# Shared, process-wide scan bookkeeping (populated by orchestrator, consumed by report).
# Deliberately a plain dict (not kb) to keep the core knowledge-base init untouched.
SCAN = {
    "target": None,          # the host/URL the scan was launched against
    "startTime": None,
    "sources": {},           # source name -> count of endpoints contributed
    "discovered": [],        # every unique (url, method) candidate found (pre-dedup display)
    "minedParams": {},       # url -> [discovered hidden parameter names]
    "targetsQueued": 0,      # number of endpoints handed to the detection engine
    "notes": [],             # human-readable notes / warnings surfaced during discovery
}
