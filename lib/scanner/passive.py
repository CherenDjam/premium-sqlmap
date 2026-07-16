#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Passive, opportunistic multi-bug flagging for host-scan.

During a host-scan the crawler (lib/scanner/discovery.crawlSite) already fetches every
in-scope page. This module re-uses that content plus the URL's own query parameters to
look for signals of bug classes OTHER than SQL injection, so a single recon pass yields
multi-vulnerability output for ~zero extra requests. It performs NO network I/O.

Everything here is deliberately conservative and precision-favouring: findings are
labelled "potential" (low-confidence hints for manual follow-up) and it is fine to miss.
Every entry point is fully defensive - it wraps its work in try/except, logs at debug
level, and returns an empty list on any error rather than raising into the crawler.

Detected classes:
    reflected-xss        - a GET query-param value reflected raw (angle brackets intact) in the page
    open-redirect        - a redirect-style param whose value is an absolute / protocol-relative URL
    ssrf                 - an SSRF-prone param (see data/txt/ssrf-params.txt) carrying a URL/host/IP
    lfi-path-traversal   - a file-style param with path-ish value, or a filesystem/include error in the body
    other-injection-error- non-SQL back-end error signatures (LDAP / XPath / SSTI-template / XXE)
"""

import os
import re

from lib.core.data import logger
from thirdparty import six
from thirdparty.six.moves import urllib as _urllib

# Optional helper for pretty exception strings; degrade to str() if unavailable.
try:
    from lib.core.common import getSafeExString as _getSafeExString
except Exception:
    _getSafeExString = None

# Re-use the fork's own, battle-tested error-signature regexes where possible so the
# passive layer stays consistent with the active detection engine. Fall back to
# conservative literals if a name is ever removed/renamed, so this module never fails
# to import.
try:
    from lib.core.settings import FI_ERROR_REGEX
    from lib.core.settings import LDAP_ERROR_REGEX
    from lib.core.settings import XPATH_ERROR_REGEX
    from lib.core.settings import SSTI_ERROR_REGEX
    from lib.core.settings import XXE_ERROR_REGEX
    from lib.core.settings import IP_ADDRESS_REGEX
except Exception:
    FI_ERROR_REGEX = r"(?i)[^\n]{0,100}(?:no such file|failed (?:to )?open)[^\n]{0,100}"
    LDAP_ERROR_REGEX = r"(?i)(?:javax\.naming|LDAP:\s*error code|LdapErr|Bad search filter|Invalid DN syntax)"
    XPATH_ERROR_REGEX = r"(?i)(?:XPathException|unclosed token|XPath (?:expression|syntax) error|xmlXPathEval)"
    SSTI_ERROR_REGEX = r"(?i)(?:jinja2|TemplateSyntaxError|freemarker|template.*?(?:error|syntax|exception))"
    XXE_ERROR_REGEX = r"(?i)(?:SAXParseException|xml\.parsers\.expat\.ExpatError|DOCTYPE is disallowed|undefined entity)"
    IP_ADDRESS_REGEX = r"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\b"

# Hard cap on findings emitted for a single page (defends against pathological input).
MAX_FINDINGS = 20

# Reflected-XSS value length bounds (too short = noise, too long = unlikely a real reflection).
XSS_MIN_VALUE_LEN = 3
XSS_MAX_VALUE_LEN = 512

# Fixed value used to label every finding produced here.
CONFIDENCE = "potential"

# Query-param names classically abused for open redirects.
REDIRECT_PARAMS = frozenset((
    "url", "redirect", "redir", "next", "return", "returnurl", "returnto",
    "continue", "dest", "destination", "goto", "r", "u", "link",
))

# Query-param names classically abused for local file inclusion / path traversal.
LFI_PARAMS = frozenset((
    "file", "path", "page", "template", "doc", "document", "include", "dir",
    "folder", "download", "view", "cat", "action",
))

# Fallback SSRF param set; the shipped data/txt/ssrf-params.txt is merged on top of this
# at first use (see _ssrfParams). Keeps detection working even if the file is missing.
_SSRF_PARAMS_DEFAULT = frozenset((
    "url", "uri", "urls", "link", "href", "src", "source", "dest", "destination",
    "redirect", "redirect_uri", "redirect_url", "redirecturl", "redir", "return",
    "returnurl", "returnto", "continue", "goto", "next", "forward", "window", "out",
    "view", "show", "path", "dir", "folder", "file", "filename", "document", "doc",
    "page", "template", "callback", "webhook", "proxy", "fetch", "load", "remote",
    "host", "hostname", "domain", "server", "target", "port", "to", "feed", "site",
    "reference", "ref", "open", "image", "img", "image_url", "imageurl", "imgurl",
    "avatar", "photo", "media", "resource", "endpoint", "api", "service", "data",
))


def _safeCompile(pattern, flags=0):
    """Compile `pattern`, returning None (rather than raising) on any failure."""

    try:
        return re.compile(pattern, flags)
    except Exception:
        return None


# Absolute or protocol-relative URL at the very start of a value (open-redirect signal).
_ABSOLUTE_URL_REGEX = _safeCompile(r"(?i)\A\s*(?:https?:)?//[^/\s]")

# A URL scheme (or leading //host) that a fetching back-end would follow (SSRF signal).
_SSRF_SCHEME_REGEX = _safeCompile(
    r"(?i)\A\s*(?:https?|ftp|ftps|gopher|dict|file|ldap|ldaps|redis|smb|tftp|sftp|ws|wss)://"
    r"|\A\s*//[^/\s]")

# A bare host[:port][/path] that looks like a domain (used, with a static-file guard, for SSRF).
_DOMAINISH_REGEX = _safeCompile(r"(?i)\A[a-z0-9\-]+(?:\.[a-z0-9\-]+)+(?::\d+)?(?:[/?#].*)?\Z")

# Static asset extensions - a bare "domain-ish" value ending like this is almost certainly a
# filename, not an SSRF target, so it is excluded.
_STATIC_FILE_EXT_REGEX = _safeCompile(
    r"(?i)\.(?:html?|php\d?|aspx?|jsp|mjs|js|css|png|jpe?g|gif|svg|ico|txt|pdf|xml|json|csv|woff2?|ttf|eot|map|md)\Z")

_IP_ADDRESS_COMPILED = _safeCompile(IP_ADDRESS_REGEX)

# Path-ish value for a file-style parameter: traversal, a path separator, a home-dir prefix,
# or an interesting server-side/file extension. Deliberately narrower than "any dot" to favour precision.
_PATHISH_REGEX = _safeCompile(
    r"(?i)(?:\.\.[\\/]|\.\.%2f|%2e%2e|[\\/]|\A~[\\/]"
    r"|\.(?:php\d?|phtml|phar|asp|aspx|jsp|jspx|do|action|cfm|pl|py|rb|cgi|sh|bak|old|inc|conf|config"
    r"|ini|log|env|xml|ya?ml|json|txt|htaccess|htpasswd|passwd|shadow|sql|db|sqlite|tpl|tmpl|twig|htm|html)\Z)")

_FI_ERROR_COMPILED = _safeCompile(FI_ERROR_REGEX)

# Extra filesystem / include-error literals not covered by FI_ERROR_REGEX.
_LFI_CONTENT_EXTRA = _safeCompile(
    r"(?i)(?:failed to open stream|no such file or directory|java\.io\.FileNotFoundException"
    r"|\binclude\([^)\n]{0,120}\)|root:x:0:0|open_basedir restriction"
    r"|Warning:\s*(?:include|require)(?:_once)?\()")

# Non-SQL back-end error families for the "other-injection-error" class. Compiled defensively;
# any family whose regex fails to compile is simply dropped.
_OTHER_ERROR_FAMILIES = tuple(
    (label, compiled) for label, compiled in (
        ("LDAP", _safeCompile(LDAP_ERROR_REGEX)),
        ("XPath", _safeCompile(XPATH_ERROR_REGEX)),
        ("SSTI/template", _safeCompile(SSTI_ERROR_REGEX)),
        ("XXE", _safeCompile(XXE_ERROR_REGEX)),
    ) if compiled is not None)

# Lazily-populated, merged SSRF param set (default + shipped txt file).
_SSRF_PARAMS_CACHE = None


def _safe(ex):
    """Best-effort, never-raising rendering of an exception for a debug log line."""

    try:
        if _getSafeExString is not None:
            return _getSafeExString(ex)
    except Exception:
        pass
    try:
        return str(ex)
    except Exception:
        return "unknown error"


def _short(value, limit=160):
    """Collapse whitespace and truncate `value` to a short, log/report-friendly string."""

    try:
        s = value if isinstance(value, six.string_types) else six.text_type(value)
    except Exception:
        return ""
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()
    if len(s) > limit:
        s = s[:max(0, limit - 3)] + "..."
    return s


def _asText(content):
    """Coerce fetched page content to text; empty string if it cannot be decoded."""

    try:
        if content is None:
            return ""
        if isinstance(content, six.text_type):
            return content
        if isinstance(content, bytes):
            return content.decode("utf-8", "ignore")
        return six.text_type(content)
    except Exception:
        return ""


def _queryParams(url):
    """Return the URL's query parameters as a list of decoded (name, value) tuples."""

    try:
        query = _urllib.parse.urlparse(url).query
        return _urllib.parse.parse_qsl(query, keep_blank_values=True)
    except Exception:
        return []


def _ssrfParamsFilePath():
    """Locate data/txt/ssrf-params.txt via sqlmap's resolved paths, else module-relative."""

    try:
        from lib.core.data import paths
        base = paths.get("SQLMAP_TXT_PATH") if hasattr(paths, "get") else None
        if base:
            candidate = os.path.join(base, "ssrf-params.txt")
            if os.path.isfile(candidate):
                return candidate
    except Exception:
        pass
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        os.pardir, os.pardir, "data", "txt", "ssrf-params.txt")


def _ssrfParams():
    """Return the (cached) merged set of SSRF-prone parameter names."""

    global _SSRF_PARAMS_CACHE
    if _SSRF_PARAMS_CACHE is not None:
        return _SSRF_PARAMS_CACHE

    params = set(_SSRF_PARAMS_DEFAULT)
    try:
        path = _ssrfParamsFilePath()
        if path and os.path.isfile(path):
            with open(path, "rb") as f:
                for raw in f:
                    try:
                        line = raw.decode("utf-8", "ignore").strip()
                    except Exception:
                        continue
                    if not line or line.startswith("#"):
                        continue
                    params.add(line.lower())
    except Exception as ex:
        logger.debug("passive: could not load ssrf-params.txt (%s)" % _safe(ex))

    _SSRF_PARAMS_CACHE = frozenset(params)
    return _SSRF_PARAMS_CACHE


def _add(findings, seen, url, ftype, parameter, evidence):
    """Append one finding if under the cap and not a duplicate (type, parameter)."""

    if len(findings) >= MAX_FINDINGS:
        return False
    key = (ftype, parameter)
    if key in seen:
        return False
    seen.add(key)
    findings.append({
        "url": url,
        "type": ftype,
        "parameter": parameter,
        "evidence": _short(evidence),
        "confidence": CONFIDENCE,
    })
    return True


def _looksLikeAbsoluteUrl(value):
    """True if `value` starts with an absolute or protocol-relative URL (//host, http(s)://host)."""

    try:
        return bool(_ABSOLUTE_URL_REGEX and _ABSOLUTE_URL_REGEX.match(value.strip()))
    except Exception:
        return False


def _looksLikeUrlOrHost(value):
    """True if `value` looks like a URL, host[:port][/path] or IP a back-end might fetch."""

    try:
        v = value.strip()
        if not v or len(v) > 2048:
            return False
        low = v.lower()
        if low == "localhost" or low.startswith("localhost:") or low.startswith("localhost/"):
            return True
        if _SSRF_SCHEME_REGEX and _SSRF_SCHEME_REGEX.match(v):
            return True
        if _IP_ADDRESS_COMPILED and _IP_ADDRESS_COMPILED.search(v):
            return True
        if _DOMAINISH_REGEX and _DOMAINISH_REGEX.match(v):
            head = v.split('?', 1)[0].split('#', 1)[0].rstrip('/')
            if not (_STATIC_FILE_EXT_REGEX and _STATIC_FILE_EXT_REGEX.search(head)):
                return True
        return False
    except Exception:
        return False


def _detectReflectedXss(url, params, text, findings, seen):
    """Flag a GET param value reflected verbatim in the body with raw angle brackets intact."""

    try:
        if not text:
            return
        for name, value in params:
            if len(findings) >= MAX_FINDINGS:
                break
            if not value or not (XSS_MIN_VALUE_LEN <= len(value) <= XSS_MAX_VALUE_LEN):
                continue
            # Require a raw angle bracket in the value: if it survives unencoded into the
            # response, HTML-encoding did not happen - the core reflected-XSS condition.
            if "<" not in value and ">" not in value:
                continue
            idx = text.find(value)
            if idx == -1:
                continue
            start = max(0, idx - 20)
            end = min(len(text), idx + len(value) + 20)
            _add(findings, seen, url, "reflected-xss", name,
                 "value reflected unencoded near: %s" % _short(text[start:end], 120))
    except Exception as ex:
        logger.debug("passive: reflected-xss check failed for '%s' (%s)" % (url, _safe(ex)))


def _detectOpenRedirect(url, params, findings, seen):
    """Flag a redirect-style param whose value is an absolute / protocol-relative URL."""

    try:
        for name, value in params:
            if len(findings) >= MAX_FINDINGS:
                break
            if not value or name.lower() not in REDIRECT_PARAMS:
                continue
            if _looksLikeAbsoluteUrl(value):
                _add(findings, seen, url, "open-redirect", name,
                     "redirect param '%s' -> absolute URL: %s" % (name, _short(value, 100)))
    except Exception as ex:
        logger.debug("passive: open-redirect check failed for '%s' (%s)" % (url, _safe(ex)))


def _detectSsrf(url, params, findings, seen):
    """Flag an SSRF-prone param whose value looks like a URL / host / IP."""

    try:
        ssrf = _ssrfParams()
        for name, value in params:
            if len(findings) >= MAX_FINDINGS:
                break
            if not value or name.lower() not in ssrf:
                continue
            if _looksLikeUrlOrHost(value):
                _add(findings, seen, url, "ssrf", name,
                     "param '%s' carries URL/host/IP: %s" % (name, _short(value, 100)))
    except Exception as ex:
        logger.debug("passive: ssrf check failed for '%s' (%s)" % (url, _safe(ex)))


def _detectLfi(url, params, text, findings, seen):
    """Flag file-style params with path-ish values, or a filesystem/include error in the body."""

    try:
        # Parameter-based: a file-style param whose value looks like a path or a file.
        for name, value in params:
            if len(findings) >= MAX_FINDINGS:
                break
            if not value or name.lower() not in LFI_PARAMS:
                continue
            if _PATHISH_REGEX and _PATHISH_REGEX.search(value):
                _add(findings, seen, url, "lfi-path-traversal", name,
                     "file param '%s' value looks path-like: %s" % (name, _short(value, 100)))

        # Response-based: a filesystem / include error betrays a file-handling back-end.
        if text and len(findings) < MAX_FINDINGS:
            match = None
            if _FI_ERROR_COMPILED is not None:
                match = _FI_ERROR_COMPILED.search(text)
            if match is None and _LFI_CONTENT_EXTRA is not None:
                match = _LFI_CONTENT_EXTRA.search(text)
            if match is not None:
                param = None
                for name, _value in params:
                    if name.lower() in LFI_PARAMS:
                        param = name
                        break
                _add(findings, seen, url, "lfi-path-traversal", param,
                     "filesystem/include error in response: %s" % _short(match.group(0), 120))
    except Exception as ex:
        logger.debug("passive: lfi check failed for '%s' (%s)" % (url, _safe(ex)))


def _detectOtherInjectionErrors(url, params, text, findings, seen):
    """Flag non-SQL back-end error signatures (LDAP / XPath / SSTI-template / XXE) in the body."""

    try:
        if not text:
            return
        matched = []
        detail = None
        for label, compiled in _OTHER_ERROR_FAMILIES:
            match = compiled.search(text)
            if match:
                matched.append(label)
                if detail is None:
                    detail = _short(match.group(0), 100)
        if matched:
            _add(findings, seen, url, "other-injection-error", None,
                 "non-SQL back-end error (%s): %s" % (", ".join(matched), detail or ""))
    except Exception as ex:
        logger.debug("passive: other-injection-error check failed for '%s' (%s)" % (url, _safe(ex)))


def inspect(url, content, method="GET"):
    """
    Passively inspect one already-fetched page for signals of non-SQLi bug classes.

    Pure and defensive: performs no network I/O, never raises, and returns [] on any error.
    Returns a list of finding dicts, each shaped:
        {"url": url, "type": <class>, "parameter": <name or None>,
         "evidence": <short string>, "confidence": "potential"}
    At most one finding per (type, parameter) and at most MAX_FINDINGS per page.
    """

    findings = []
    try:
        if not url or not isinstance(url, six.string_types):
            return findings

        text = _asText(content)
        params = _queryParams(url)
        seen = set()

        _detectReflectedXss(url, params, text, findings, seen)
        _detectOpenRedirect(url, params, findings, seen)
        _detectSsrf(url, params, findings, seen)
        _detectLfi(url, params, text, findings, seen)
        _detectOtherInjectionErrors(url, params, text, findings, seen)
    except Exception as ex:
        logger.debug("passive: inspect failed for '%s' (%s)" % (url, _safe(ex)))
        return []

    return findings[:MAX_FINDINGS]


def record(url, content, method="GET"):
    """
    Convenience wrapper: inspect() the page and append the (de-duplicated) findings into the
    shared SCAN["otherFindings"] bucket, returning only the newly-added findings.

    De-duplication key is (url, type, parameter) across the whole scan. Defensive: never
    raises, returns [] on any error, and leaves SCAN untouched if it cannot be reached.
    """

    added = []
    try:
        candidates = inspect(url, content, method=method)
        if not candidates:
            return added

        from lib.scanner import SCAN
        bucket = SCAN.setdefault("otherFindings", [])

        existing = set()
        for f in bucket:
            try:
                existing.add((f.get("url"), f.get("type"), f.get("parameter")))
            except Exception:
                continue

        for f in candidates:
            try:
                key = (f.get("url"), f.get("type"), f.get("parameter"))
            except Exception:
                continue
            if key in existing:
                continue
            existing.add(key)
            bucket.append(f)
            added.append(f)
    except Exception as ex:
        logger.debug("passive: record failed for '%s' (%s)" % (url, _safe(ex)))
        return []

    return added
