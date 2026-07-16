#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Second-order (stored) SQL injection observation-URL selection for host-scan.

A stored / second-order injection is one where the payload is written at endpoint A (a
comment box, a profile / registration form, a guestbook) and only surfaces - and is only
executed - when a *different* endpoint B renders it back (a listing, an admin page, a recent
feed). sqlmap's engine already supports this: when conf.secondUrl (or conf.secondReq) is set,
after injecting into a parameter it fetches that second location and runs its boolean/time
inference against the SECOND response (see lib/request/connect.py). The catch is that the
user normally has to know, and type, that observation URL by hand.

This module removes that manual step for host-scan. From the surface already discovered
(kb.targets) it AUTO-PICKS the single most plausible page where stored input reappears, so
that '--second-order-auto' can wire conf.secondUrl for the user. It only provides heuristics:
which of our targets look like write points worth stored-testing (looksLikeWriteTarget) and
which discovered page most likely echoes them back (pickObserveUrl). It never fetches, never
injects and never runs the engine itself - and, like the rest of host-scan, it is strictly
best-effort and never raises into the caller.
"""

from thirdparty.six.moves import urllib as _urllib

# Optional logger; degrade silently if the data module is unavailable (keeps this importable
# in a stripped environment and keeps every entry point non-raising).
try:
    from lib.core.data import logger
except Exception:
    logger = None

# Parameter-name substrings that hint an endpoint ACCEPTS stored, free-text input - i.e. the
# kind of field whose value later gets rendered on some other page. A target carrying one of
# these is worth second-order testing.
WRITE_PARAM_HINTS = (
    "name", "comment", "message", "title", "bio", "profile", "post", "review",
    "feedback", "guestbook", "subject", "body", "description",
)

# Path substrings that hint a page SURFACES previously-stored input - listings, feeds, admin
# and dashboard views where a comment / profile / guestbook entry gets echoed back.
OBSERVE_PATH_HINTS = (
    "list", "index", "home", "recent", "latest", "all", "view", "show", "board",
    "guestbook", "comments", "feed", "dashboard", "admin",
)


def _debug(message):
    """Best-effort debug log line; never raises even if no logger is wired."""

    try:
        if logger is not None:
            logger.debug(message)
    except Exception:
        pass


def _targetUrl(target):
    """Return target[0] (the URL) or None; tolerant of malformed tuples."""

    try:
        if isinstance(target, (list, tuple)) and target:
            return target[0]
        if isinstance(target, str):
            return target
    except Exception:
        pass
    return None


def _targetMethod(target):
    """Return the target's HTTP method (upper-cased); None/'' is treated as GET."""

    try:
        if isinstance(target, (list, tuple)) and len(target) > 1 and target[1]:
            return str(target[1]).upper()
    except Exception:
        pass
    return "GET"


def _targetData(target):
    """Return the target's POST body (target[2]) or None."""

    try:
        if isinstance(target, (list, tuple)) and len(target) > 2:
            return target[2]
    except Exception:
        pass
    return None


def _paramNames(url, data):
    """Collect query-string and (non-JSON) POST-body parameter names for one target.

    Mirrors lib/scanner/normalize._paramNames: JSON bodies carry no urlencoded names and are
    skipped rather than mis-parsed. Never raises; returns whatever it could extract.
    """

    names = []
    try:
        query = _urllib.parse.urlparse(url).query
        names += [k for k, _ in _urllib.parse.parse_qsl(query, keep_blank_values=True)]
    except Exception:
        pass
    try:
        if data and not str(data).strip().startswith(("{", "[")):
            names += [k for k, _ in _urllib.parse.parse_qsl(str(data), keep_blank_values=True)]
    except Exception:
        pass
    return names


def _siteRoot(url):
    """Return 'scheme://host/' for `url`, or None when it has no usable scheme+host."""

    try:
        parsed = _urllib.parse.urlparse(url)
        if parsed.scheme and parsed.netloc:
            return "%s://%s/" % (parsed.scheme, parsed.netloc)
    except Exception:
        pass
    return None


def looksLikeWriteTarget(target):
    """True when `target` has a parameter (query or POST body) whose name matches a
    WRITE_PARAM_HINT - i.e. it accepts free-text that could be stored and later surfaced,
    making it worth second-order testing.

    `target` is a host-scan kb.targets-style (url, method, data, cookie, headers) tuple
    (a bare URL string is also accepted). Fully defensive: returns False on any error.
    """

    try:
        url = _targetUrl(target)
        if not url:
            return False
        for name in _paramNames(url, _targetData(target)):
            low = (name or "").lower()
            if any(hint in low for hint in WRITE_PARAM_HINTS):
                return True
    except Exception as ex:
        _debug("second-order: looksLikeWriteTarget errored (%s)" % ex)
    return False


def pickObserveUrl(targets, primaryTarget):
    """Choose the single most likely page where stored input reappears.

    From the discovered kb.targets-style tuples plus the primary target URL, prefer a GET URL
    whose path matches an OBSERVE_PATH_HINT (a listing / feed / admin / dashboard page). When
    several qualify, a pure display page is preferred over one that itself looks like a write
    target (a page that also accepts stored input is where you submit, not primarily where it
    resurfaces). If nothing matches, fall back to the site root of `primaryTarget`
    ('scheme://host/'). Returns None only when nothing sensible can be derived.

    The orchestrator assigns the result to conf.secondUrl so the engine's existing
    second-order inference runs against it. Never raises.
    """

    try:
        best = None
        bestScore = 0

        for target in targets or []:
            url = _targetUrl(target)
            if not url:
                continue
            # observation is a page render; second-order write endpoints (POST/PUT/...) are
            # not where input surfaces, so only GET pages are considered here
            if _targetMethod(target) != "GET":
                continue

            try:
                path = (_urllib.parse.urlparse(url).path or "").lower()
            except Exception:
                continue

            if not any(hint in path for hint in OBSERVE_PATH_HINTS):
                continue

            # observe-hint match is the baseline; a page that does NOT itself accept stored
            # input is the better observation point, so give it the edge
            score = 2 + (0 if looksLikeWriteTarget(target) else 1)
            if score > bestScore:
                best = url
                bestScore = score

        if best:
            _debug("second-order: auto-picked observation URL '%s'" % best)
            return best

        root = _siteRoot(primaryTarget)
        if root:
            _debug("second-order: no listing-style page found; falling back to site root '%s'" % root)
            return root
    except Exception as ex:
        _debug("second-order: pickObserveUrl errored (%s)" % ex)

    return None


def describe(observeUrl):
    """One-line, human-readable summary of the chosen observation URL, for logging."""

    if not observeUrl:
        return "second-order: no observation URL could be auto-selected"
    return "second-order: watching '%s' for stored injection responses" % observeUrl
