#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Cross-scan de-duplication and DIFF mode for host-scan reports.

Recurring bug-bounty sweeps re-test the same surface over and over, so the raw report is
mostly noise. This module reduces a finding to a stable fingerprint (host + normalized path +
place + parameter + technique class, with all volatile bits such as query VALUES and DBMS
version dropped) and diffs the current findings against a prior report .json. The result
buckets every finding into new / unchanged / fixed so a sweep only surfaces what changed and
can gate CI (e.g. fail when "new" is non-empty).
"""

import hashlib
import json
import re

from lib.core.data import logger
from thirdparty.six.moves import urllib as _urllib


def fingerprint(finding):
    """
    Return a stable sha1 hex digest identifying a finding across scans.

    The digest is built from the non-volatile identity of the finding: the host and path
    (query VALUES are dropped entirely), the injection place, the parameter name and the
    sorted set of technique classes (finding["types"]). Volatile fields such as query values
    and the DBMS version are deliberately excluded so the same bug fingerprints identically
    from one sweep to the next.
    """

    try:
        finding = finding or {}

        # host + path only; drop the query string (and therefore all volatile values)
        host = ""
        path = ""
        try:
            parsed = _urllib.parse.urlparse(finding.get("url") or "")
            host = (parsed.netloc or "").lower()
            path = parsed.path or ""
        except Exception:
            host = ""
            path = ""

        place = str(finding.get("place") or "")
        parameter = str(finding.get("parameter") or "")

        types = finding.get("types") or []
        if isinstance(types, (list, tuple, set)):
            technique = sorted(str(_) for _ in types)
        else:
            technique = [str(types)]

        raw = "\x00".join([host, path, place, parameter, "\x00".join(technique)])
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()
    except Exception as ex:
        logger.debug("host-scan diff: could not fingerprint finding (%s)" % ex)
        # deterministic fallback so distinct broken findings do not all collide
        try:
            return hashlib.sha1(repr(finding).encode("utf-8")).hexdigest()
        except Exception:
            return ""


def loadPreviousFindings(path):
    """
    Read a prior report .json at `path` and return its "findings" list.

    Returns [] if the path is None, the file is missing/unreadable, the JSON is malformed, or
    it lacks a list-typed "findings" entry.
    """

    try:
        if not path:
            return []

        with open(path, "rb") as f:
            data = json.loads(f.read().decode("utf-8", "replace"))

        findings = data.get("findings") if isinstance(data, dict) else None
        return findings if isinstance(findings, list) else []
    except Exception as ex:
        logger.debug("host-scan diff: could not load previous findings from '%s' (%s)" % (path, ex))
        return []


def diffFindings(currentFindings, previousPath):
    """
    Diff `currentFindings` against the findings in the prior report at `previousPath`.

    Each current finding is tagged in place with finding["status"] = "new" (its fingerprint was
    not seen in the previous report) or "unchanged". "fixed" collects the previous findings
    whose fingerprint is absent from the current set. On the first run (previousPath is None or
    missing/unreadable) every current finding is "new" and "fixed" is empty.

    Returns {"new": [...], "unchanged": [...], "fixed": [...], "counts": {"new", "unchanged", "fixed"}}.
    """

    result = {"new": [], "unchanged": [], "fixed": [], "counts": {"new": 0, "unchanged": 0, "fixed": 0}}

    try:
        current = currentFindings or []
        previous = loadPreviousFindings(previousPath)

        previousByFp = {}
        for f in previous:
            previousByFp[fingerprint(f)] = f
        previousFps = set(previousByFp)

        currentFps = set()
        for f in current:
            fp = fingerprint(f)
            currentFps.add(fp)
            if fp in previousFps:
                try:
                    f["status"] = "unchanged"
                except Exception:
                    pass
                result["unchanged"].append(f)
            else:
                try:
                    f["status"] = "new"
                except Exception:
                    pass
                result["new"].append(f)

        for fp, f in previousByFp.items():
            if fp not in currentFps:
                result["fixed"].append(f)

        result["counts"] = {
            "new": len(result["new"]),
            "unchanged": len(result["unchanged"]),
            "fixed": len(result["fixed"]),
        }
    except Exception as ex:
        logger.debug("host-scan diff: could not diff findings (%s)" % ex)

    return result
