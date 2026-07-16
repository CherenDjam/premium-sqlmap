#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Hidden-parameter mining (Arjun-style) for host-scan.

Many injectable parameters are never linked in the HTML - the endpoint quietly reads them
if present. This module discovers those by probing an endpoint with a wordlist of common
parameter names and watching for two independent signals:

  * reflection - a per-parameter random canary value that comes back in the response means
    the back-end read that parameter, and
  * behavioural change - adding the parameter measurably changes the response (status code
    or body size) beyond the endpoint's own natural response variance.

Reflection is chunked (distinct canary per name, so one request clears many names). Change
detection isolates responsible names with a bounded binary split, then confirms each one
individually to keep false positives down. A global request budget caps the cost per URL.
"""

import json
import os
import re

from lib.core.data import conf
from lib.core.data import logger
from lib.core.data import paths
from lib.core.common import openFile
from lib.core.common import randomStr
from lib.request.connect import Connect as Request
from lib.core.exception import SqlmapBaseException
from thirdparty.six.moves import urllib as _urllib

CHUNK_SIZE = 30
DEFAULT_MAX_PARAMS = 400
REQUEST_BUDGET = 500          # hard ceiling on mining requests per URL


def _loadWordlist(maxParams):
    path = os.path.join(paths.SQLMAP_TXT_PATH, "params.txt")
    names = []
    try:
        with openFile(path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    names.append(line)
    except (IOError, OSError):
        logger.warning("host-scan: parameter wordlist '%s' not found; skipping mining" % path)
        return []

    # de-dupe preserving order, cap to budget
    seen = set()
    retVal = []
    for name in names:
        if name not in seen:
            seen.add(name)
            retVal.append(name)
        if len(retVal) >= maxParams:
            break
    return retVal


def _request(url, post=None, headers=None):
    try:
        page, _, code = Request.getPage(url=url, post=post, crawling=True, raise404=False, silent=True, auxHeaders=headers)
        return page or "", code
    except SqlmapBaseException:
        return None, None
    except Exception:
        return None, None


def _mutate(url, extra, method):
    """Return (url, post, headers) with the extra (name, value) pairs injected into the given
    place: GET query, POST form body, JSON body, or HTTP request headers."""

    if method == "POST":
        return url, _urllib.parse.urlencode(extra), None
    if method == "JSON":
        return url, json.dumps(dict(extra)), {"Content-Type": "application/json"}
    if method == "HEADER":
        return url, None, dict((str(k), str(v)) for k, v in extra)
    # GET (default): merge into the query string
    parsed = _urllib.parse.urlparse(url)
    query = _urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) + list(extra)
    return _urllib.parse.urlunparse(parsed._replace(query=_urllib.parse.urlencode(query))), None, None


def _signature(content, code):
    return (code, len(content or ""))


def _anomalous(sig, baseline, tolerance):
    """True if `sig` deviates from `baseline` beyond the endpoint's measured variance."""

    if sig[0] != baseline[0]:                                  # status code changed
        return True
    return abs(sig[1] - baseline[1]) > tolerance


def _chunks(seq, size):
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def mineParams(url, guard, method="GET", maxParams=DEFAULT_MAX_PARAMS):
    """
    Return a sorted list of hidden parameter names the endpoint at `url` appears to read.
    """

    if not guard.inScope(url):
        return []

    names = _loadWordlist(maxParams)
    if not names:
        return []

    canary = "z%sz" % randomStr(6, lowercase=True)

    # Two baseline probes with throwaway names establish (a) whether the app echoes ANY
    # value we send (which would make reflection meaningless) and (b) the natural size
    # variance of a dynamic page, so change detection doesn't fire on ordinary jitter.
    u1, p1, h1 = _mutate(url, [(randomStr(9), canary)], method)
    u2, p2, h2 = _mutate(url, [(randomStr(9), canary)], method)
    b1, c1 = _request(u1, p1, h1)
    b2, c2 = _request(u2, p2, h2)
    budget = 2

    if b1 is None or b2 is None:
        return []

    reflectionUsable = (canary not in b1) and (canary not in b2)
    baseline = _signature(b1, c1)
    tolerance = max(abs(len(b1) - len(b2)), 32)                # floor tolerance avoids twitchy pages

    reflected = set()
    changedCandidates = []

    for chunk in _chunks(names, CHUNK_SIZE):
        if budget >= REQUEST_BUDGET:
            logger.debug("host-scan: parameter mining hit request budget on '%s'" % url)
            break

        pairs = [(name, "%s%d" % (canary, i)) for i, name in enumerate(chunk)]
        murl, mpost, mheaders = _mutate(url, pairs, method)
        content, code = _request(murl, mpost, mheaders)
        budget += 1
        if content is None:
            continue

        if reflectionUsable:
            for i, name in enumerate(chunk):
                if ("%s%d" % (canary, i)) in content:
                    reflected.add(name)

        if _anomalous(_signature(content, code), baseline, tolerance):
            changedCandidates.extend(_ for _ in chunk if _ not in reflected)

    # Confirm behavioural-change candidates individually (reproducible anomaly, not jitter)
    confirmed = set()
    for name in changedCandidates:
        if budget >= REQUEST_BUDGET:
            break
        murl, mpost, mheaders = _mutate(url, [(name, "1")], method)
        content, code = _request(murl, mpost, mheaders)
        budget += 1
        if content is not None and _anomalous(_signature(content, code), baseline, tolerance):
            confirmed.add(name)

    found = sorted(reflected | confirmed)
    if found:
        logger.info("host-scan: mined %d hidden %s parameter(s) on '%s': %s" % (len(found), method, url, ", ".join(found)))
    return found


_PLACE_MAP = {"get": "GET", "post": "POST", "json": "JSON", "header": "HEADER", "headers": "HEADER"}


def minePlacesList():
    """Resolve conf.minePlaces into engine place names (default: GET). Unknown tokens are ignored."""

    raw = conf.get("minePlaces")
    if not raw:
        return ["GET"]
    out = []
    for tok in re.split(r"[\s,]+", raw):
        place = _PLACE_MAP.get(tok.strip().lower())
        if place and place not in out:
            out.append(place)
    return out or ["GET"]
