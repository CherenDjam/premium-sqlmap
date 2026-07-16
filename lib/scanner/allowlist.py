#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Fail-closed authorized-targets allow-list for the host-scan mode.

Broad bug-bounty scopes are dangerous: a single typo can point an aggressive, host-wide
assessment at a system the user is not authorized to test. When '--scan-allowlist' is given
this module turns the scanner into a strict opt-in tool - it refuses to touch anything that
is not explicitly listed. The guardrail is deliberately fail-closed: a missing or empty
allow-list file aborts the scan *before* the first request rather than defaulting to
"allow everything".

Supported entry forms (one per line, '#' comments and blank lines ignored):

  * exact host            api.example.com
  * wildcard sub-domain   *.example.com        (matches example.com and any sub-domain)
  * CIDR network          10.0.0.0/8           (also 2001:db8::/32, or a bare IP)
  * host with path prefix example.com/app      (only URLs under /app on that host)
"""

import ipaddress
import os
import re

from lib.core.common import openFile
from lib.core.data import conf
from lib.core.data import logger
from lib.core.exception import SqlmapUserQuitException
from thirdparty.six.moves import urllib as _urllib

# parsed entries from the most recent enforce() call, reused by isAllowed()
_ENTRIES = []


def loadAllowlist(path):
    """
    Read an allow-list file into a list of raw entries.

    One entry per line; blank lines and '#' comments are ignored and surrounding
    whitespace is stripped. A missing/unreadable file yields an empty list (the caller
    is responsible for treating that as fail-closed) - this function never raises.

    >>> loadAllowlist("this-path-does-not-exist-42")
    []
    """

    entries = []

    if not path or not os.path.isfile(path):
        return entries

    try:
        with openFile(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                entries.append(line)
    except Exception:
        # defensive: any read/decoding problem is treated as "no usable entries"
        return entries

    return entries


def _hostAndPath(url):
    """
    Extract the lower-cased host and the path from a URL. Bare hosts (no scheme) are
    accepted. Returns ("", "") when the URL cannot be parsed.
    """

    try:
        target = url if re.search(r"\A\w+://", url or "") else "http://%s" % (url or "")
        parsed = _urllib.parse.urlparse(target)
        return (parsed.hostname or "").lower(), parsed.path or ""
    except ValueError:
        return "", ""


def _matchEntry(host, path, hostIp, entry):
    """
    True if a single allow-list `entry` matches the given `host`/`path`. `hostIp` is the
    parsed ipaddress object for `host` (or None when `host` is not an IP literal).
    """

    entry = (entry or "").strip()
    if not entry:
        return False

    # CIDR / IP-network entry (also covers a bare IP, parsed as a /32 or /128)
    network = None
    try:
        network = ipaddress.ip_network(u"%s" % entry, strict=False)
    except ValueError:
        network = None
    if network is not None:
        # an IP-network entry only ever matches IP-literal hosts
        return hostIp is not None and hostIp in network

    # host [+ optional path-prefix] entry
    if "/" in entry:
        entryHost, entryPath = entry.split("/", 1)
        entryPath = "/" + entryPath
    else:
        entryHost, entryPath = entry, None

    entryHost = entryHost.lower()

    if entryHost.startswith("*."):
        domain = entryHost[2:]
        hostMatch = bool(domain) and (host == domain or host.endswith("." + domain))
    else:
        hostMatch = host == entryHost

    if not hostMatch:
        return False

    if entryPath:
        return path.startswith(entryPath)

    return True


def matches(url, entries):
    """
    True if the host of `url` matches ANY entry in `entries`. Host comparison is
    case-insensitive. Defensive: a malformed URL or entry never raises, it simply
    fails to match.

    >>> matches("http://api.example.com/x", ["*.example.com"])
    True
    >>> matches("http://evil.com/", ["*.example.com"])
    False
    >>> matches("http://10.1.2.3/", ["10.0.0.0/8"])
    True
    """

    host, path = _hostAndPath(url)
    if not host:
        return False

    try:
        hostIp = ipaddress.ip_address(u"%s" % host)
    except ValueError:
        hostIp = None

    for entry in entries or []:
        try:
            if _matchEntry(host, path, hostIp, entry):
                return True
        except Exception:
            # never let a single bad entry break enforcement
            continue

    return False


def isAllowed(url):
    """
    True if `url` may be touched: either the allow-list feature is off (no
    '--scan-allowlist' given) or `url` matches one of the loaded entries.
    """

    if not conf.get("scanAllowlist"):
        return True

    return matches(url, _ENTRIES)


def enforce(target):
    """
    Host-scan authorization gate. A no-op when '--scan-allowlist' was not supplied.

    Otherwise it loads the allow-list and, fail-closed:
      * aborts if the file is missing or yields zero entries, and
      * aborts if `target` is not covered by the allow-list.

    The raised SqlmapUserQuitException instances are intentional refusals and must not
    be swallowed by callers.
    """

    global _ENTRIES

    path = conf.get("scanAllowlist")
    if not path:
        # feature disabled - nothing to enforce
        return

    _ENTRIES = loadAllowlist(path)

    if not _ENTRIES:
        errMsg = "host-scan: --scan-allowlist '%s' is missing or empty; " % path
        errMsg += "refusing to scan (fail-closed)"
        raise SqlmapUserQuitException(errMsg)

    if not matches(target, _ENTRIES):
        raise SqlmapUserQuitException("host-scan: target '%s' is not in the authorized allowlist" % target)

    logger.info("host-scan: target '%s' authorized by allow-list ('%s', %d entr%s)" % (target, path, len(_ENTRIES), "y" if len(_ENTRIES) == 1 else "ies"))
