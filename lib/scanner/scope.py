#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Guardrails for the host-scan mode.

The host-scan actively crawls, mines parameters and (through the normal engine) injects
payloads across an entire host - far more aggressive than a single '-u' run. To keep the
feature usable only against authorized targets it enforces three things:

  * an explicit authorization confirmation before the first request (skippable only with
    '--batch' + '--i-am-authorized', so it can't be silently mass-run),
  * an in-scope allow-list so discovery never wanders off the intended host, and
  * an optional request-rate cap (mapped onto sqlmap's existing per-request delay).
"""

import re

from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.common import readInput
from lib.core.exception import SqlmapUserQuitException
from thirdparty.six.moves import urllib as _urllib


def deriveScopeRegex(target):
    """
    Build a conf.scope-style regexp that keeps discovery pinned to the target host
    (and its 'www.' variant). Used when the user did not supply '--scan-scope'.

    >>> deriveScopeRegex("http://www.target.com/app/index.php?id=1")
    '(?i)://(?:[\\\\w.-]+\\\\.)?target\\\\.com([:/]|\\\\Z)'
    """

    host = _urllib.parse.urlparse(target if re.search(r"\A\w+://", target or "") else "http://%s" % (target or "")).hostname or ""
    host = re.sub(r"(?i)\Awww\.", "", host)

    if not host:
        return None

    # match the bare host or any sub-domain of it, host-boundary anchored so
    # 'target.com' cannot also match 'nottarget.com' or 'target.com.evil.net'
    return r"(?i)://(?:[\w.-]+\.)?%s([:/]|\Z)" % re.escape(host)


def confirmAuthorization(target):
    """
    One-time authorization gate. Returns True to proceed, otherwise raises
    SqlmapUserQuitException. Honors '--batch': in batch mode the scan proceeds only
    if the user also passed '--i-am-authorized', otherwise it refuses (fail-closed).
    """

    if conf.get("iAmAuthorized"):
        return True

    if conf.get("batch"):
        errMsg = "host-scan is an aggressive, host-wide assessment; in '--batch' mode it "
        errMsg += "refuses to run unless you also confirm authorization with '--i-am-authorized'"
        raise SqlmapUserQuitException(errMsg)

    message = "host-scan will actively crawl, mine parameters and inject payloads across "
    message += "'%s'. Only do this against systems you are authorized to test. " % target
    message += "Do you confirm you are authorized to assess this target? [y/N] "

    if not readInput(message, default='N', boolean=True):
        raise SqlmapUserQuitException("host-scan aborted (authorization not confirmed)")

    return True


class ScopeGuard(object):
    """
    Holds the resolved scope regexp and answers in-scope questions for discovery.
    A single instance is shared across every discovery source in a scan.
    """

    def __init__(self, target, scopeRegex=None):
        self.target = target
        self.regex = scopeRegex or deriveScopeRegex(target)
        self._seenOutOfScope = set()

    def inScope(self, url):
        """True if `url` is within the configured scope (same host / sub-domain)."""

        if not url:
            return False

        if not self.regex:
            # fall back to strict same-host comparison if we could not build a regexp
            from lib.core.common import checkSameHost
            return bool(checkSameHost(url, self.target))

        if re.search(self.regex, url):
            return True

        # log each distinct out-of-scope host once, at debug level, for transparency
        try:
            host = _urllib.parse.urlparse(url).hostname or url
        except ValueError:
            host = url
        if host not in self._seenOutOfScope:
            self._seenOutOfScope.add(host)
            logger.debug("host-scan: skipping out-of-scope '%s'" % host)

        return False

    def filter(self, urls):
        """Yield only the in-scope members of an iterable of URLs."""

        for url in urls or []:
            if self.inScope(url):
                yield url


def applyRateLimit():
    """
    Map '--max-rps' onto sqlmap's existing per-request delay so every request the whole
    engine makes (discovery AND injection) is throttled by the same mechanism. A value of
    0/None leaves conf.delay untouched.
    """

    maxRps = conf.get("maxRps")
    if not maxRps or maxRps <= 0:
        return

    delay = 1.0 / float(maxRps)

    # never loosen an explicit, stricter --delay the user already set
    if not conf.get("delay") or conf.delay < delay:
        conf.delay = delay
        logger.info("host-scan: rate limited to %.3g request(s)/second (delay %.3fs)" % (maxRps, delay))
