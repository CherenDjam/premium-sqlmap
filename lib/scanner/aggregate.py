#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Fleet-mode aggregation of per-host host-scan reports.

When a sweep runs against many hosts (fleet mode), each host emits its own JSON report via
report.writeReport(). This module merges those per-host JSON reports into ONE combined,
ranked, de-duplicated report whose dict shape stays compatible with the report.py writers,
so the same JSON / Markdown / HTML renderers can emit the consolidated view unchanged.

Findings are de-duplicated across hosts by (url, place, parameter) - keeping the richest copy
(the one carrying a reproduction curl / severity) - then ranked Critical > High > Medium > Low
and finally by URL. Discovery counters (sources, endpoints tested, notes) are summed across the
fleet, and a per-host roll-up is attached under the extra "hosts" key (harmless to the writers).
"""

import json
import os
import time

from lib.core.data import logger
from lib.core.common import getSafeExString
from lib.scanner.report import _writeJson
from lib.scanner.report import _writeMarkdown
from lib.scanner.report import _writeHtml


# Ranking used to sort merged findings (Critical highest). Mirrors enrich._SEVERITY_RANK.
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def loadReports(paths):
    """
    json.load each path into a report dict, skipping missing/unreadable/invalid files.

    Returns the list of successfully loaded report dicts (order preserved). Never raises.
    """

    reports = []
    for path in (paths or []):
        try:
            if not path or not os.path.isfile(path):
                continue
            with open(path, "rb") as f:
                data = json.loads(f.read().decode("utf-8", "replace"))
            if isinstance(data, dict):
                reports.append(data)
        except Exception as ex:
            logger.debug("host-scan: could not load report '%s' (%s)" % (path, getSafeExString(ex)))
    return reports


def _severityRank(finding):
    """Numeric rank of a finding's severity (unknown/missing -> -1, sorts last)."""

    try:
        severity = (finding.get("severity") or "").strip().lower()
        return _SEVERITY_RANK.get(severity, -1)
    except Exception:
        return -1


def _richness(finding):
    """
    Rough score of how much detail a finding carries, so the de-duplicator keeps the
    richest copy (curl / severity weighted highest) when the same path is seen twice.
    """

    score = 0
    try:
        if finding.get("curl"):
            score += 4
        if finding.get("severity"):
            score += 2
        if finding.get("cvss") or finding.get("cvssScore"):
            score += 1
        if finding.get("remediation"):
            score += 1
        if finding.get("dbms"):
            score += 1
        if finding.get("types"):
            score += len(finding.get("types") or [])
    except Exception:
        pass
    return score


def _mergeFindings(reports):
    """De-duplicate findings across reports by (url, place, parameter), keeping the richest."""

    merged = {}
    for report in reports:
        for finding in (report.get("findings") or []):
            try:
                key = (finding.get("url"), finding.get("place"), finding.get("parameter"))
            except Exception:
                continue
            existing = merged.get(key)
            if existing is None or _richness(finding) > _richness(existing):
                merged[key] = finding

    findings = list(merged.values())
    # Rank Critical > High > Medium > Low (descending), then URL ascending for stability.
    findings.sort(key=lambda f: (-_severityRank(f), str(f.get("url") or "")))
    return findings


def _mergeOtherFindings(reports):
    """De-duplicate secondary findings across reports by (url, type, parameter)."""

    merged = {}
    for report in reports:
        for finding in (report.get("otherFindings") or []):
            try:
                key = (finding.get("url"), finding.get("type"), finding.get("parameter"))
            except Exception:
                continue
            if key not in merged:
                merged[key] = finding
    return list(merged.values())


def _mergeDiscovery(reports):
    """Sum discovery counters (sources, endpoints tested), and union mined params / notes."""

    sources = {}
    minedParameters = {}
    notes = []
    targetsTested = 0

    for report in reports:
        discovery = report.get("discovery") or {}

        for name, count in (discovery.get("sources") or {}).items():
            try:
                sources[name] = sources.get(name, 0) + int(count)
            except Exception:
                sources[name] = sources.get(name, 0)

        for url, params in (discovery.get("minedParameters") or {}).items():
            if url not in minedParameters:
                minedParameters[url] = params

        for note in (discovery.get("notes") or []):
            if note not in notes:
                notes.append(note)

        try:
            targetsTested += int(discovery.get("targetsTested") or 0)
        except Exception:
            pass

    return {
        "sources": sources,
        "targetsTested": targetsTested,
        "minedParameters": minedParameters,
        "notes": notes,
    }


def aggregate(reportPaths):
    """
    Merge many per-host host-scan JSON reports into ONE combined report dict.

    The returned dict is shape-compatible with the report.py writers (_writeJson /
    _writeMarkdown / _writeHtml) and additionally carries the fleet roll-up keys
    "hosts" / "hostCount" / "hostsWithFindings". Never raises.
    """

    reports = loadReports(reportPaths)

    findings = _mergeFindings(reports)
    otherFindings = _mergeOtherFindings(reports)
    discovery = _mergeDiscovery(reports)

    # union of vulnerable hosts reported across the fleet
    vulnerableHosts = set()
    for report in reports:
        for host in (report.get("vulnerableHosts") or []):
            vulnerableHosts.add(host)

    # per-host roll-up (uses each report's own findings count), richest first
    hosts = []
    for report in reports:
        try:
            count = report.get("findingsCount")
            if count is None:
                count = len(report.get("findings") or [])
            count = int(count)
        except Exception:
            count = 0
        hosts.append({"target": report.get("target"), "findings": count})
    hosts.sort(key=lambda h: -h["findings"])

    hostsWithFindings = sum(1 for h in hosts if h["findings"] > 0)

    return {
        "tool": "sqlmap host-scan (fleet)",
        "target": "%d hosts" % len(reports),
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsedSeconds": None,
        "discovery": discovery,
        "vulnerableHosts": sorted(vulnerableHosts),
        "authenticated": None,
        "findings": findings,
        "findingsCount": len(findings),
        "otherFindings": otherFindings,
        "otherFindingsCount": len(otherFindings),
        "hosts": hosts,
        "hostCount": len(reports),
        "hostsWithFindings": hostsWithFindings,
    }


def writeAggregate(combined, base):
    """
    Emit the combined report as base+".json"/".md"/".html" by reusing the report.py writers.

    Returns the list of written paths (may be shorter than 3 if a writer fails). Never raises.
    """

    written = []
    try:
        directory = os.path.dirname(base)
        if directory and not os.path.isdir(directory):
            os.makedirs(directory)
    except Exception as ex:
        logger.debug("host-scan: could not create aggregate report dir (%s)" % getSafeExString(ex))

    for writer, suffix in ((_writeJson, ".json"), (_writeMarkdown, ".md"), (_writeHtml, ".html")):
        try:
            written.append(writer(combined, base + suffix))
        except Exception as ex:
            logger.debug("host-scan: could not write aggregate %s (%s)" % (suffix, getSafeExString(ex)))

    return written
