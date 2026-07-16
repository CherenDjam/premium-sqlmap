#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Consolidated host-scan report.

Findings are recorded live via recordFinding() (called from controller.start() as each
injection is confirmed), so the report captures the URL/place/parameter/technique of every
vulnerable path without re-deriving them afterwards. writeReport() then emits one JSON, one
Markdown and one HTML file summarizing the discovery surface and the confirmed SQL injection
paths, and prints a short summary to the console.
"""

import json
import os
import time

from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.data import paths
from lib.core.common import getSafeExString
from lib.core.common import openFile
from lib.core.enums import PAYLOAD
from lib.scanner import SCAN
from thirdparty.six.moves import urllib as _urllib


def recordFinding(url, injection):
    """Record one confirmed SQL injection point into the shared scan state (deduplicated)."""

    try:
        types = []
        dbms = None
        for key, data in (injection.data or {}).items():
            name = PAYLOAD.SQLINJECTION.get(key, str(key))
            types.append(name)
            candidate = getattr(data, "dbms", None)
            if isinstance(candidate, (list, tuple)):
                candidate = next((_ for _ in candidate if _ and _ != "Unknown"), None)
            if candidate and candidate != "Unknown":
                dbms = dbms or candidate

        # fall back to the globally fingerprinted DBMS (findings are recorded during
        # detection, before the per-target fingerprint completes)
        if not dbms:
            dbms = str(kb.dbms) if kb.get("dbms") else (str(conf.dbms) if conf.get("dbms") else None)

        finding = {
            "url": url,
            "place": injection.place,
            "parameter": injection.parameter,
            "types": types,
            "dbms": dbms,
        }

        # enrich into a submittable artifact (severity/CVSS + reproduction curl + remediation);
        # honor --min-severity by dropping findings below the threshold
        try:
            from lib.scanner import enrich
            finding = enrich.enrichFinding(finding, injection)
            if not enrich.passesMinSeverity(finding):
                return
        except Exception:
            pass

        findings = SCAN.setdefault("findings", [])
        keyset = {(f["url"], f["place"], f["parameter"]) for f in findings}
        if (finding["url"], finding["place"], finding["parameter"]) not in keyset:
            findings.append(finding)
    except Exception as ex:
        logger.debug("host-scan: could not record finding (%s)" % getSafeExString(ex))


def _reportBasePath():
    if conf.get("scanReport"):
        return os.path.abspath(conf.scanReport)

    host = _urllib.parse.urlparse(SCAN.get("target") or (conf.url or "")).hostname or "target"
    host = host.replace(':', '_')
    base = paths.get("SQLMAP_OUTPUT_PATH") or os.getcwd()
    return os.path.join(base, "host-scan-%s" % host)


def _buildReport():
    findings = SCAN.get("findings", [])

    # Backfill DBMS for findings recorded during fresh detection (before the per-target
    # fingerprint completed, so their dbms came back None). By report time the engine has
    # fingerprinted the back-end, so use that as the fallback label.
    dbmsFallback = str(kb.dbms) if kb.get("dbms") else (str(conf.dbms) if conf.get("dbms") else None)
    if dbmsFallback:
        for _f in findings:
            if not _f.get("dbms"):
                _f["dbms"] = dbmsFallback

    elapsed = None
    if SCAN.get("startTime"):
        elapsed = round(time.time() - SCAN["startTime"], 1)

    return {
        "tool": "sqlmap host-scan",
        "target": SCAN.get("target"),
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsedSeconds": elapsed,
        "discovery": {
            "sources": SCAN.get("sources", {}),
            "targetsTested": SCAN.get("targetsQueued", 0),
            "minedParameters": SCAN.get("minedParams", {}),
            "notes": SCAN.get("notes", []),
        },
        "vulnerableHosts": sorted(kb.vulnHosts) if kb.get("vulnHosts") else [],
        "authenticated": SCAN.get("authenticated"),
        "findings": findings,
        "findingsCount": len(findings),
        "otherFindings": SCAN.get("otherFindings", []),
        "otherFindingsCount": len(SCAN.get("otherFindings", [])),
    }


def _writeJson(report, path):
    with openFile(path, "w+") as f:
        f.write(json.dumps(report, indent=4, sort_keys=False))
    return path


def _writeMarkdown(report, path):
    lines = []
    lines.append("# sqlmap host-scan report")
    lines.append("")
    lines.append("- **Target:** %s" % report["target"])
    lines.append("- **Generated:** %s" % report["generated"])
    if report["elapsedSeconds"] is not None:
        lines.append("- **Elapsed:** %ss" % report["elapsedSeconds"])
    lines.append("- **Endpoints tested:** %d" % report["discovery"]["targetsTested"])
    lines.append("- **SQL injection paths found:** %d" % report["findingsCount"])
    lines.append("")

    lines.append("## Discovery sources")
    lines.append("")
    if report["discovery"]["sources"]:
        lines.append("| Source | Endpoints |")
        lines.append("| --- | --- |")
        for name, count in report["discovery"]["sources"].items():
            lines.append("| %s | %s |" % (name, count))
    else:
        lines.append("_No discovery sources recorded._")
    lines.append("")

    lines.append("## Confirmed SQL injection paths")
    lines.append("")
    if report["findings"]:
        lines.append("| URL | Place | Parameter | Severity | Technique(s) | DBMS |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                f["url"], f["place"], f["parameter"], f.get("severity") or "-",
                ", ".join(f["types"]) or "-", f["dbms"] or "-"))
        lines.append("")
        lines.append("### Reproduction & remediation")
        lines.append("")
        for f in report["findings"]:
            lines.append("- **%s** parameter `%s` @ %s" % (f["place"], f["parameter"], f["url"]))
            if f.get("cvss"):
                lines.append("  - CVSS: %s (`%s`)" % (f.get("cvssScore"), f.get("cvss")))
            if f.get("curl"):
                lines.append("  - Repro: `%s`" % f["curl"])
            if f.get("remediation"):
                lines.append("  - Fix: %s" % f["remediation"])
        lines.append("")
    else:
        lines.append("_No SQL injection confirmed on the discovered surface._")
        lines.append("")

    if report.get("otherFindings"):
        lines.append("## Other potential findings (unverified)")
        lines.append("")
        lines.append("| URL | Type | Parameter | Evidence |")
        lines.append("| --- | --- | --- | --- |")
        for f in report["otherFindings"]:
            lines.append("| %s | %s | %s | %s |" % (
                f.get("url"), f.get("type"), f.get("parameter") or "-", (f.get("evidence") or "")[:80]))
        lines.append("")

    if report["discovery"]["notes"]:
        lines.append("## Notes")
        lines.append("")
        for note in report["discovery"]["notes"]:
            lines.append("- %s" % note)
        lines.append("")

    with openFile(path, "w+") as f:
        f.write("\n".join(lines))
    return path


def _esc(value):
    return (str(value) if value is not None else "-").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _writeHtml(report, path):
    rows = ""
    for f in report["findings"]:
        rows += "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>" % (
            _esc(f["url"]), _esc(f["place"]), _esc(f["parameter"]), _esc(f.get("severity")),
            _esc(", ".join(f["types"])), _esc(f["dbms"]), _esc(f.get("curl")))
    if not rows:
        rows = "<tr><td colspan='7'>No SQL injection confirmed on the discovered surface.</td></tr>"

    other = ""
    for f in report.get("otherFindings", []):
        other += "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            _esc(f.get("url")), _esc(f.get("type")), _esc(f.get("parameter")), _esc((f.get("evidence") or "")[:120]))

    sources = "".join("<tr><td>%s</td><td>%s</td></tr>" % (_esc(k), _esc(v)) for k, v in report["discovery"]["sources"].items())

    cls = "vuln" if report["findingsCount"] else "ok"

    # NOTE: built by concatenation (not %-formatting) because the inline CSS contains
    # literal '%' characters (e.g. width:100%) that would collide with format specifiers.
    style = (
        "body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#1b1b1b;background:#fafafa}"
        "h1{margin-bottom:.2rem}.meta{color:#555;margin-bottom:1.5rem}"
        "table{border-collapse:collapse;width:100%;margin:.5rem 0 2rem;background:#fff}"
        "th,td{border:1px solid #ddd;padding:.5rem .6rem;text-align:left;font-size:.9rem;word-break:break-all}"
        "th{background:#f0f0f0}.count{font-size:1.1rem;font-weight:600}"
        ".vuln{color:#b00020}.ok{color:#0a7a2f}"
    )

    html = (
        "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>sqlmap host-scan report</title>\n"
        "<style>" + style + "</style></head><body>\n"
        "<h1>sqlmap host-scan report</h1>\n"
        "<div class=\"meta\">Target: <b>" + _esc(report["target"]) + "</b> &middot; Generated: "
        + _esc(report["generated"]) + " &middot; Endpoints tested: " + str(report["discovery"]["targetsTested"]) + "</div>\n"
        "<p class=\"count " + cls + "\">SQL injection paths found: " + str(report["findingsCount"]) + "</p>\n"
        "<h2>Discovery sources</h2>\n"
        "<table><tr><th>Source</th><th>Endpoints</th></tr>" + (sources or "<tr><td colspan=\"2\">-</td></tr>") + "</table>\n"
        "<h2>Confirmed SQL injection paths</h2>\n"
        "<table><tr><th>URL</th><th>Place</th><th>Parameter</th><th>Severity</th><th>Technique(s)</th><th>DBMS</th><th>Repro (curl)</th></tr>" + rows + "</table>\n"
        + (("<h2>Other potential findings (unverified)</h2>\n"
            "<table><tr><th>URL</th><th>Type</th><th>Parameter</th><th>Evidence</th></tr>" + other + "</table>\n") if other else "")
        + "</body></html>"
    )

    with openFile(path, "w+") as f:
        f.write(html)
    return path


def writeReport():
    """Emit JSON/Markdown/HTML host-scan reports and print a console summary."""

    if not conf.get("hostScan"):
        return

    report = _buildReport()
    base = _reportBasePath()

    # cross-scan diff: annotate findings new/unchanged and compute fixed (for CI + alerts)
    if conf.get("scanDiff"):
        try:
            from lib.scanner import diff
            d = diff.diffFindings(report["findings"], conf.scanDiff)
            report["diff"] = d.get("counts", {})
            report["fixedFindings"] = d.get("fixed", [])
        except Exception as ex:
            logger.debug("host-scan: diff failed (%s)" % getSafeExString(ex))

    written = []
    try:
        directory = os.path.dirname(base)
        if directory and not os.path.isdir(directory):
            os.makedirs(directory)
        written.append(_writeJson(report, base + ".json"))
        written.append(_writeMarkdown(report, base + ".md"))
        written.append(_writeHtml(report, base + ".html"))
    except (IOError, OSError) as ex:
        logger.error("host-scan: could not write report ('%s')" % getSafeExString(ex))

    # extra machine-readable formats (SARIF for GitHub code scanning, CSV for triage)
    if conf.get("scanFormats"):
        try:
            from lib.scanner import formats
            fmts = [_.strip().lower() for _ in conf.scanFormats.split(',') if _.strip()]
            written.extend(formats.writeFormats(report, base, fmts) or [])
        except Exception as ex:
            logger.debug("host-scan: extra formats failed (%s)" % getSafeExString(ex))

    count = report["findingsCount"]
    logger.info("host-scan complete: tested %d endpoint(s), found %d SQL injection path(s)" % (
        report["discovery"]["targetsTested"], count))
    for f in report["findings"]:
        logger.info("  [VULN] %s -> %s parameter '%s' (%s) [%s]" % (
            f["url"], f["place"], f["parameter"], ", ".join(f["types"]) or "?", f.get("severity") or "?"))
    if report.get("otherFindingsCount"):
        logger.info("  %d other potential (unverified) finding(s) flagged - see report" % report["otherFindingsCount"])
    if report.get("diff"):
        logger.info("  diff vs previous scan: %d new, %d fixed, %d unchanged" % (
            report["diff"].get("new", 0), report["diff"].get("fixed", 0), report["diff"].get("unchanged", 0)))
    for path in written:
        logger.info("host-scan report written to '%s'" % path)

    # real-time alerts (Slack/Discord/Telegram/webhook) - no-op unless configured
    try:
        from lib.scanner import integrations
        sent = integrations.notify(report)
        if sent:
            logger.info("host-scan: sent alert(s) to %s" % ", ".join(sent))
    except Exception as ex:
        logger.debug("host-scan: notification failed (%s)" % getSafeExString(ex))

    # CI gate: exit non-zero when a NEW injection appeared vs '--scan-diff'
    if conf.get("scanFailOnNew") and report.get("diff", {}).get("new"):
        os._exitcode = 1
        logger.warning("host-scan: %d new SQL injection path(s) since the baseline; failing (--scan-fail-on-new)" % report["diff"]["new"])
