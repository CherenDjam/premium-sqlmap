#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Normalization of discovered endpoints into sqlmap's kb.targets.

Discovery produces a lot of near-duplicate URLs (same endpoint, different parameter values).
Testing every one wastes requests, so we collapse them to one target per unique
(method, host, path, parameter-name-set) and drop the volatile values. High-value targets
(parameters whose names commonly map to a SQL lookup - id, cat, user, order, ...) are moved
to the front so the engine reaches the most likely injectable endpoints first.
"""

import re

from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.datatype import OrderedSet
from thirdparty.six.moves import urllib as _urllib

# parameter names that most often feed a back-end SQL query -> tested first
PRIORITY_REGEX = re.compile(
    r"(?i)\A(id|.*_id|.*id|cat|category|catid|user|userid|uid|order|orderid|sort|sortby|"
    r"page|pageid|pid|item|itemid|product|news|article|blog|post|file|fileid|doc|document|"
    r"query|search|q|s|action|act|view|type|key|ref|group|role|node|parent|year|month)\Z"
)


def _paramNames(url, data):
    names = []
    try:
        names += [k for k, _ in _urllib.parse.parse_qsl(_urllib.parse.urlparse(url).query, keep_blank_values=True)]
    except ValueError:
        pass
    if data and not data.strip().startswith(('{', '[')):
        try:
            names += [k for k, _ in _urllib.parse.parse_qsl(data, keep_blank_values=True)]
        except ValueError:
            pass
    return names


def _dedupKey(target):
    url, method, data, _, _ = target
    parsed = _urllib.parse.urlparse(url)
    names = tuple(sorted(_paramNames(url, data)))
    # JSON bodies have no query names; fall back to the raw body so distinct payloads survive
    body = data if (data and data.strip().startswith(('{', '['))) else ""
    return (method or "GET", parsed.netloc, parsed.path, names, body)


def _priorityScore(target):
    url, _, data, _, _ = target
    names = _paramNames(url, data)
    return sum(1 for n in names if PRIORITY_REGEX.match(n)), len(names)


def normalizeIntoTargets(paramUrls):
    """
    Merge the discovered parametrized URLs with whatever discovery already pushed into
    kb.targets (forms, OpenAPI operations), de-duplicate, prioritize, and rewrite kb.targets
    in-place. Returns the final target count.
    """

    combined = list(kb.targets)                                # forms / openapi already here
    for url in paramUrls or []:
        combined.append((url, None, None, conf.cookie, None))

    seen = set()
    unique = []
    for target in combined:
        key = _dedupKey(target)
        # a bare URL with no parameters is only worth keeping if nothing else covers its path
        if key not in seen:
            seen.add(key)
            unique.append(target)

    # stable sort: high-priority (more id-like params) first, then more-parameters first
    unique.sort(key=lambda t: _priorityScore(t), reverse=True)

    kb.targets = OrderedSet()
    for target in unique:
        kb.targets.add(target)

    logger.info("host-scan: %d unique target(s) queued for injection testing" % len(kb.targets))
    return len(kb.targets)
