#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

sqlmaprecon - fleet driver for wide bug-bounty scopes.

Reads a list of hosts and runs sqlmap's --host-scan against each one in parallel
(bounded, per-process isolation) via lib.scanner.fleet.runFleet(), then folds the
per-host JSON reports into a single combined fleet report via lib.scanner.aggregate.
Any arguments after a literal `--` are forwarded verbatim to every host-scan
subprocess (e.g. --max-rps, --technique, --scan-sources, auth flags).

Usage:
    python sqlmaprecon.py --fleet-file hosts.txt --fleet-workers 10 \\
        -- --max-rps 10 --technique BEUST --scan-sources crawl,archive
"""

from __future__ import print_function

import argparse
import json
import os
import sys

# insert the repo root on sys.path so `import lib.scanner.fleet` works when this script is
# invoked directly as `python sqlmaprecon.py`
_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


def _splitPassthrough(argv):
    """Split argv on the first literal '--'; everything after it is passed to sqlmap."""

    if "--" in argv:
        idx = argv.index("--")
        return argv[:idx], argv[idx + 1:]
    return argv, []


def _readHosts(path):
    """
    Read newline-delimited hosts from `path`. Prefers sqlmap's own getFileItems (comment
    stripping + trimming) and degrades to a self-contained stdlib reader if that import
    is unavailable.
    """

    try:
        from lib.core.common import getFileItems
        return getFileItems(path)
    except Exception:
        hosts = []
        with open(path, "r") as f:
            for line in f:
                if "#" in line:
                    line = line[:line.index("#")]
                line = line.strip()
                if line:
                    hosts.append(line)
        return hosts


def _hostFindings(reportJson):
    """Return the SQL injection path count recorded in a per-host report JSON (0 on error)."""

    if not reportJson:
        return 0
    try:
        with open(reportJson, "r") as f:
            data = json.load(f)
        return int(data.get("findingsCount") or len(data.get("findings") or []))
    except Exception:
        return 0


def _printSummary(results):
    """Print a final fleet summary: totals plus a one-line status per host."""

    total = len(results)
    hostsWithFindings = 0
    totalPaths = 0
    for r in results:
        n = _hostFindings(r.get("reportJson"))
        if n:
            hostsWithFindings += 1
            totalPaths += n

    timedOut = sum(1 for r in results if r.get("timedOut"))
    failed = sum(1 for r in results if r.get("returncode") not in (0, None))

    print("", file=sys.stderr)
    print("==== sqlmaprecon fleet summary ====", file=sys.stderr)
    print("  hosts scanned       : %d" % total, file=sys.stderr)
    print("  hosts with findings : %d" % hostsWithFindings, file=sys.stderr)
    print("  total SQLi paths    : %d" % totalPaths, file=sys.stderr)
    if timedOut:
        print("  timed out           : %d" % timedOut, file=sys.stderr)
    print("  failed (rc != 0)    : %d" % failed, file=sys.stderr)
    print("", file=sys.stderr)

    for r in results:
        n = _hostFindings(r.get("reportJson"))
        if n:
            flag = "VULN(%d)" % n
        elif r.get("timedOut"):
            flag = "TIMEOUT"
        elif r.get("returncode") == 0:
            flag = "OK"
        else:
            flag = "FAIL"
        print("  - %-45s rc=%-4s %s" % (r.get("host"), r.get("returncode"), flag), file=sys.stderr)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    known, passthrough = _splitPassthrough(argv)

    parser = argparse.ArgumentParser(
        prog="sqlmaprecon",
        description="Fleet-scale sqlmap host-scan orchestrator (parallel, per-process isolated).",
        epilog="Any arguments after a literal '--' are forwarded to every sqlmap --host-scan subprocess.",
    )
    parser.add_argument("--fleet-file", dest="fleetFile", required=True,
        help="File with one host/URL per line ('#' comments allowed)")
    parser.add_argument("--fleet-workers", dest="fleetWorkers", type=int, default=5,
        help="Maximum concurrent host scans (default 5)")
    parser.add_argument("--fleet-timeout", dest="fleetTimeout", type=int, default=1800,
        help="Per-host timeout in seconds (default 1800)")
    parser.add_argument("--output-dir", dest="outputDir", default=os.path.join(".", "fleet-output"),
        help="Directory for per-host output (default ./fleet-output)")
    parser.add_argument("--fleet-report", dest="fleetReport", default=None,
        help="Combined fleet report path prefix (default <output-dir>/fleet)")

    args = parser.parse_args(known)

    outputDir = os.path.abspath(args.outputDir)
    fleetReport = args.fleetReport or os.path.join(outputDir, "fleet")

    try:
        hosts = _readHosts(args.fleetFile)
    except Exception as ex:
        print("sqlmaprecon: could not read host file '%s' (%s)" % (args.fleetFile, ex), file=sys.stderr)
        return 1

    if not hosts:
        print("sqlmaprecon: no hosts found in '%s'" % args.fleetFile, file=sys.stderr)
        return 1

    print("sqlmaprecon: scanning %d host(s) with %d worker(s), per-host timeout %ds" % (
        len(hosts), args.fleetWorkers, args.fleetTimeout), file=sys.stderr)

    from lib.scanner import fleet
    results = fleet.runFleet(
        hosts,
        workers=args.fleetWorkers,
        timeout=args.fleetTimeout,
        extraArgs=passthrough,
        outDir=outputDir,
    )

    # fold per-host reports into one combined fleet report; aggregate.py is provided in
    # parallel, so import it lazily and degrade gracefully if it is unavailable
    reportPaths = [r["reportJson"] for r in results if r.get("reportJson")]
    try:
        from lib.scanner import aggregate
        combined = aggregate.aggregate(reportPaths)
        written = aggregate.writeAggregate(combined, fleetReport)
        for p in (written or []):
            print("sqlmaprecon: fleet report written to '%s'" % p, file=sys.stderr)
    except Exception as ex:
        print("sqlmaprecon: aggregate unavailable (%s); per-host summary only" % ex, file=sys.stderr)

    _printSummary(results)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
