#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Machine-readable export formats for the host-scan reporter.

report.writeReport() emits human-facing JSON/Markdown/HTML. This module turns the same
consolidated report dict (see report._buildReport()) into formats that downstream tooling
consumes: a SARIF 2.1.0 log for code-scanning dashboards (GitHub, Azure DevOps, ...) and a
flat CSV for spreadsheets / triage pipelines. Everything here is best-effort and defensive:
each writer is wrapped in try/except and never raises, so an export bug can never break the
scan pipeline that calls it.
"""

import csv
import io
import json
import sys

from lib.core.data import logger

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

# SQL injection findings rated High/Critical map to SARIF "error"; everything else "warning".
_HIGH_SEVERITIES = ("high", "critical")

# other-finding confidences that are too weak to warrant "warning" are downgraded to "note"
_LOW_CONFIDENCES = ("low", "info", "informational", "potential", "unverified")

CSV_HEADER = ["Kind", "URL", "Place", "Parameter", "Severity", "Techniques", "DBMS", "CVSS", "Evidence", "Curl"]


def _toolVersion():
    """Best-effort tool version string (never raises)."""

    try:
        from lib.core.settings import VERSION_STRING
        return str(VERSION_STRING)
    except Exception:
        return "sqlmap"


def _text(value):
    """Coerce any value to a plain string ('' for None)."""

    try:
        if value is None:
            return ""
        return value if isinstance(value, str) else str(value)
    except Exception:
        return ""


def _sarifResultForFinding(finding):
    """Build one SARIF result object for a confirmed SQL injection finding."""

    place = _text(finding.get("place"))
    parameter = _text(finding.get("parameter"))
    url = _text(finding.get("url"))
    severity = _text(finding.get("severity"))
    types = finding.get("types") or []
    techniques = ", ".join(_text(_) for _ in types)

    level = "error" if severity.strip().lower() in _HIGH_SEVERITIES else "warning"

    return {
        "ruleId": "sql-injection",
        "level": level,
        "message": {
            "text": "SQL injection in %s parameter '%s' at %s" % (place, parameter, url),
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": url},
            },
        }],
        "properties": {
            "severity": severity,
            "cvss": _text(finding.get("cvss")),
            "cvssScore": finding.get("cvssScore"),
            "dbms": _text(finding.get("dbms")),
            "techniques": techniques,
            "curl": _text(finding.get("curl")),
            "remediation": _text(finding.get("remediation")),
        },
    }


def _sarifResultForOther(finding):
    """Build one SARIF result object for an unverified 'other' finding."""

    ftype = _text(finding.get("type")) or "other-finding"
    parameter = _text(finding.get("parameter"))
    url = _text(finding.get("url"))
    confidence = _text(finding.get("confidence"))

    level = "note" if confidence.strip().lower() in _LOW_CONFIDENCES else "warning"

    return {
        "ruleId": ftype,
        "level": level,
        "message": {
            "text": "%s at %s (parameter '%s')" % (ftype, url, parameter),
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": url},
            },
        }],
        "properties": {
            "evidence": _text(finding.get("evidence")),
            "confidence": confidence,
        },
    }


def writeSarif(report, path):
    """Emit a valid SARIF 2.1.0 JSON log for the given report and return the written path."""

    try:
        report = report or {}
        findings = report.get("findings") or []
        otherFindings = report.get("otherFindings") or []

        # rules: always the sql-injection rule, plus one rule per distinct other-finding type
        rules = [{
            "id": "sql-injection",
            "name": "SqlInjection",
            "shortDescription": {"text": "SQL injection"},
            "fullDescription": {"text": "A parameter is exploitable via SQL injection."},
            "helpUri": "https://owasp.org/www-community/attacks/SQL_Injection",
        }]
        seenTypes = set()
        for f in otherFindings:
            ftype = _text((f or {}).get("type")) or "other-finding"
            if ftype in seenTypes:
                continue
            seenTypes.add(ftype)
            rules.append({
                "id": ftype,
                "name": ftype,
                "shortDescription": {"text": ftype},
            })

        results = []
        for f in findings:
            try:
                results.append(_sarifResultForFinding(f or {}))
            except Exception:
                continue
        for f in otherFindings:
            try:
                results.append(_sarifResultForOther(f or {}))
            except Exception:
                continue

        sarif = {
            "$schema": SARIF_SCHEMA,
            "version": SARIF_VERSION,
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "sqlmap-host-scan",
                        "version": _toolVersion(),
                        "informationUri": "https://sqlmap.org",
                        "rules": rules,
                    },
                },
                "results": results,
            }],
        }

        data = json.dumps(sarif, indent=2)
        try:
            if isinstance(data, bytes):
                data = data.decode("utf-8")
        except Exception:
            pass

        with io.open(path, "w", encoding="utf-8") as f:
            f.write(data)
        return path
    except Exception as ex:
        logger.debug("host-scan: could not write SARIF report (%s)" % ex)
        return None


def _openCsv(path):
    """Open a file for csv writing in a Python 2/3, universal-newline safe way."""

    if sys.version_info[0] >= 3:
        return io.open(path, "w", newline="", encoding="utf-8")
    return open(path, "wb")


def writeCsv(report, path):
    """Emit a flat CSV of all findings for the given report and return the written path."""

    try:
        report = report or {}
        findings = report.get("findings") or []
        otherFindings = report.get("otherFindings") or []

        f = _openCsv(path)
        try:
            writer = csv.writer(f, quoting=csv.QUOTE_MINIMAL)
            writer.writerow(CSV_HEADER)

            for item in findings:
                item = item or {}
                techniques = ", ".join(_text(_) for _ in (item.get("types") or []))
                writer.writerow([
                    "sqli",
                    _text(item.get("url")),
                    _text(item.get("place")),
                    _text(item.get("parameter")),
                    _text(item.get("severity")),
                    techniques,
                    _text(item.get("dbms")),
                    _text(item.get("cvss")),
                    "",
                    _text(item.get("curl")),
                ])

            for item in otherFindings:
                item = item or {}
                writer.writerow([
                    _text(item.get("type")) or "other-finding",
                    _text(item.get("url")),
                    _text(item.get("place")),
                    _text(item.get("parameter")),
                    "",
                    "",
                    "",
                    "",
                    _text(item.get("evidence")),
                    "",
                ])
        finally:
            f.close()
        return path
    except Exception as ex:
        logger.debug("host-scan: could not write CSV report (%s)" % ex)
        return None


def writeFormats(report, base, formats):
    """Write each requested export format ('sarif', 'csv') next to `base`; return written paths."""

    written = []
    try:
        for fmt in (formats or []):
            try:
                name = _text(fmt).strip().lower()
                if name == "sarif":
                    path = writeSarif(report, base + ".sarif")
                elif name == "csv":
                    path = writeCsv(report, base + ".csv")
                else:
                    continue
                if path:
                    written.append(path)
            except Exception as ex:
                logger.debug("host-scan: could not write '%s' export (%s)" % (fmt, ex))
    except Exception as ex:
        logger.debug("host-scan: could not write exports (%s)" % ex)
    return written
