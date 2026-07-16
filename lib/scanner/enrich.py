#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Finding enrichment for the host-scan reporter.

report.recordFinding() produces a bare SQL injection finding (url / place / parameter /
technique list / dbms). enrichFinding() turns that into a submittable bug-bounty artifact by
attaching a severity + CVSS 3.1 rating, a single-line copy-pasteable curl reproduction, and
remediation guidance. Everything here is best-effort and defensive: it never raises - on any
error it falls back to sensible defaults and returns the finding annotated as far as it got, so
a reporting bug can never break the scan pipeline that calls it.
"""

import json
import os

from lib.core.data import conf
from lib.core.data import paths
from lib.core.enums import PLACE
from thirdparty.six.moves import urllib as _urllib

# Full-impact SQLi rating: network, low complexity, no privileges/interaction, high C/I/A.
# 9.8 is used for in-band techniques (error/UNION/stacked/inline) where data can be read and
# modified directly.
SQLI_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
SQLI_SCORE = 9.8

# Blind-only findings (time-based / boolean-based, no in-band channel) are still remotely
# exploitable at low complexity (AC:L kept) but extraction is slow/indirect, so availability
# impact is dropped to reflect the "blind" nature and the score is reduced to 8.6.
SQLI_BLIND_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L"
SQLI_BLIND_SCORE = 8.6

# In-band / directly-exploitable technique names (see enums.PAYLOAD.SQLINJECTION values).
_STRONG_TYPES = frozenset(("error-based", "union query", "stacked queries", "inline query"))

# Realistic desktop User-Agent for the reproduction request (kept off sqlmap's own UA).
_DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")

# Info < Low < Medium < High < Critical - used by passesMinSeverity().
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Parsed data/txt/remediation.json, loaded once and cached at module level.
_REMEDIATION_CACHE = None

# Last-resort remediation used only if the JSON file cannot be read.
_FALLBACK_REMEDIATION = {
    "sqli": ("Use parameterized queries (prepared statements) or a vetted ORM so user input is "
             "always bound as data and never concatenated into SQL. Enforce input validation, a "
             "least-privilege database account, and a single reviewed data-access layer."),
    "default": ("Treat all input as untrusted: validate against a strict allow-list, encode or "
                "parameterize data at every context boundary, and enforce least privilege."),
}


def severityFor(finding):
    """
    Map a finding to (severity, cvssVector, cvssScore). Deterministic and based only on the
    technique names in finding["types"]. In-band techniques rate 9.8; blind-only findings rate
    8.6 with a slightly reduced (availability-lowered) vector. Defaults to the full 9.8 rating
    when the technique list is missing/empty.
    """

    try:
        types = finding.get("types") if isinstance(finding, dict) else None
        lowered = [str(_).strip().lower() for _ in (types or [])]
    except Exception:
        lowered = []

    hasStrong = any(_ in _STRONG_TYPES for _ in lowered)

    # in-band (error/UNION/stacked/inline) = full data extraction -> Critical; blind-only or
    # unknown techniques rate High. This keeps '--min-severity critical' meaningful.
    if hasStrong:
        return ("Critical", SQLI_VECTOR, SQLI_SCORE)

    return ("High", SQLI_BLIND_VECTOR, SQLI_BLIND_SCORE)


def _shq(value):
    """Wrap a value in single quotes for POSIX shells, escaping embedded single quotes."""

    text = "" if value is None else str(value)
    return "'%s'" % text.replace("'", "'\\''")


def _userAgent():
    """A realistic User-Agent - reuse a configured one unless it is sqlmap's own."""

    try:
        for header, hvalue in (conf.get("httpHeaders") or []):
            if str(header).lower() == "user-agent" and hvalue and "sqlmap" not in str(hvalue).lower():
                return hvalue
    except Exception:
        pass
    return _DEFAULT_UA


def _proofPayload(finding, injection):
    """First available injection.data[stype].payload, else a generic '<param>=<value>'' proof."""

    try:
        data = getattr(injection, "data", None) or {}
        for _stype, sdata in data.items():
            payload = getattr(sdata, "payload", None)
            if payload:
                return str(payload)
    except Exception:
        pass

    parameter = (finding.get("parameter") if isinstance(finding, dict) else None) or "id"
    return "%s=%s'" % (parameter, _currentValue(finding, parameter))


def _currentValue(finding, parameter):
    """Best-effort original value of 'parameter' (from URL query / POST data / cookie), else '1'."""

    try:
        url = (finding.get("url") if isinstance(finding, dict) else None) or conf.get("url") or ""
        query = _urllib.parse.urlsplit(url).query
        for name, value in _urllib.parse.parse_qsl(query, keep_blank_values=True):
            if name == parameter:
                return value or "1"
    except Exception:
        pass
    return "1"


def _mergeRawQuery(query, parameter, payloadPair):
    """
    Replace parameter's 'name=value' pair inside a raw query/body string with payloadPair
    (verbatim), appending it if the parameter is not already present. Other pairs are preserved
    exactly so their existing encoding is not disturbed.
    """

    out = []
    replaced = False
    for part in (query or "").split('&'):
        if not part:
            continue
        name = part.split('=', 1)[0]
        if name == parameter and not replaced:
            out.append(payloadPair)
            replaced = True
        else:
            out.append(part)
    if not replaced:
        out.append(payloadPair)
    return "&".join(out)


def _mergeCookie(cookie, parameter, payloadPair):
    """Replace/append parameter's entry inside a 'a=b; c=d' cookie string with payloadPair."""

    out = []
    replaced = False
    for item in (cookie or "").split(';'):
        item = item.strip()
        if not item:
            continue
        name = item.split('=', 1)[0].strip()
        if name == parameter and not replaced:
            out.append(payloadPair)
            replaced = True
        else:
            out.append(item)
    if not replaced:
        out.append(payloadPair)
    return "; ".join(out)


def _headerParts(place, parameter, payload):
    """Return (headerName, headerValue) for a header-place injection."""

    if place == PLACE.CUSTOM_HEADER:
        if ',' in payload:
            name, value = payload.split(',', 1)
            return (name.strip() or (parameter or "X-Injected"), value)
        return (parameter or "X-Injected", payload)
    # USER_AGENT / REFERER / HOST: the place is the header name, payload is the whole value
    return (place, payload)


def _baseRequest():
    """curl fragments carrying the original request method/body (for cookie/header PoCs)."""

    body = conf.get("data")
    if body:
        return ["-X", "POST", "--data", _shq(body)]
    return []


def buildCurl(finding, injection):
    """
    Build a single-line, copy-pasteable curl that reproduces the injection, placing the proof
    payload into the correct location for finding["place"] (GET query / POST body / cookie /
    header). Includes -k and a realistic User-Agent. Never raises.
    """

    try:
        place = (finding.get("place") if isinstance(finding, dict) else None) or PLACE.GET
        parameter = (finding.get("parameter") if isinstance(finding, dict) else None) or ""
        url = (finding.get("url") if isinstance(finding, dict) else None) or conf.get("url") or ""
        payload = _proofPayload(finding, injection)

        headerPlaces = (PLACE.USER_AGENT, PLACE.REFERER, PLACE.HOST, PLACE.CUSTOM_HEADER)

        # skip the default UA header when the injection itself lives in the User-Agent
        skipUa = (place == PLACE.USER_AGENT or
                  (place == PLACE.CUSTOM_HEADER and str(parameter).lower() == "user-agent"))

        cmd = ["curl", "-k"]
        if not skipUa:
            cmd += ["-H", _shq("User-Agent: %s" % _userAgent())]

        if place == PLACE.COOKIE:
            cmd += ["-b", _shq(_mergeCookie(conf.get("cookie") or "", parameter, payload))]
            cmd += _baseRequest()
            cmd.append(_shq(url))
        elif place in headerPlaces:
            name, value = _headerParts(place, parameter, payload)
            cmd += ["-H", _shq("%s: %s" % (name, value))]
            cmd += _baseRequest()
            cmd.append(_shq(url))
        elif place == PLACE.POST:
            base = conf.get("data") or ""
            if base.strip().startswith(('{', '[')):
                body = payload                     # JSON/custom body: payload carries the body
            else:
                body = _mergeRawQuery(base, parameter, payload)
            cmd += ["-X", "POST", "--data", _shq(body)]
            cmd.append(_shq(url))
        else:
            # GET / URI: place the payload into the query string of the target URL
            scheme, netloc, path, query, fragment = _urllib.parse.urlsplit(url)
            newQuery = _mergeRawQuery(query, parameter, payload).replace(" ", "%20")
            newUrl = _urllib.parse.urlunsplit((scheme, netloc, path, newQuery, fragment))
            cmd.append(_shq(newUrl))

        return " ".join(cmd)
    except Exception:
        return _fallbackCurl(finding)


def _fallbackCurl(finding):
    """Minimal, always-valid curl used when a full reproduction cannot be built."""

    try:
        url = (finding.get("url") if isinstance(finding, dict) else None) or conf.get("url") or ""
    except Exception:
        url = ""
    return "curl -k -H %s %s" % (_shq("User-Agent: %s" % _DEFAULT_UA), _shq(url))


def _remediationPath():
    """Absolute path to data/txt/remediation.json (via paths, else relative to this file)."""

    try:
        base = paths.get("SQLMAP_TXT_PATH")
        if base:
            return os.path.join(base, "remediation.json")
    except Exception:
        pass
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(root, "data", "txt", "remediation.json")


def _remediationData():
    """Parsed remediation.json, cached at module level. Falls back to a built-in map on error."""

    global _REMEDIATION_CACHE
    if _REMEDIATION_CACHE is not None:
        return _REMEDIATION_CACHE

    data = None
    try:
        with open(_remediationPath()) as handle:
            data = json.load(handle)
    except Exception:
        data = None

    if not isinstance(data, dict):
        data = dict(_FALLBACK_REMEDIATION)

    _REMEDIATION_CACHE = data
    return _REMEDIATION_CACHE


def remediationFor(finding):
    """Remediation guidance string for the finding (SQLi by default)."""

    try:
        data = _remediationData()
        bugType = (finding.get("bugType") if isinstance(finding, dict) else None) or "sqli"
        return data.get(bugType) or data.get("default") or _FALLBACK_REMEDIATION["default"]
    except Exception:
        return _FALLBACK_REMEDIATION["default"]


def enrichFinding(finding, injection):
    """
    Annotate 'finding' in place with severity / cvss / cvssScore / curl / remediation and return
    it. Tolerant of a None injection or any internal failure: always returns the finding, filled
    in as far as it got with sensible defaults.
    """

    if not isinstance(finding, dict):
        return finding

    try:
        severity, cvss, score = severityFor(finding)
    except Exception:
        severity, cvss, score = ("High", SQLI_VECTOR, SQLI_SCORE)
    finding["severity"] = severity
    finding["cvss"] = cvss
    finding["cvssScore"] = score

    try:
        finding["curl"] = buildCurl(finding, injection)
    except Exception:
        finding["curl"] = _fallbackCurl(finding)

    try:
        finding["remediation"] = remediationFor(finding)
    except Exception:
        finding["remediation"] = _FALLBACK_REMEDIATION["default"]

    return finding


def passesMinSeverity(finding):
    """
    True unless conf["minSeverity"] is set and the finding ranks below it (Info < Low < Medium <
    High < Critical). Lenient by design: returns True when unset, unrecognized, or on any error.
    """

    try:
        minSeverity = conf.get("minSeverity")
        if not minSeverity:
            return True

        want = _SEVERITY_RANK.get(str(minSeverity).strip().lower())
        if want is None:
            return True

        severity = finding.get("severity") if isinstance(finding, dict) else None
        if not severity:
            severity = severityFor(finding)[0]
        have = _SEVERITY_RANK.get(str(severity).strip().lower())
        if have is None:
            return True

        return have >= want
    except Exception:
        return True
