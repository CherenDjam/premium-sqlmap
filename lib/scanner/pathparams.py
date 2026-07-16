#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

REST path-parameter targeting for host-scan.

Query-string discovery only finds injectable values that live in a '?name=value' pair, so it
misses SQLi that hides inside a *path segment*. Endpoints like '/news/42' or
'/users/8f14e45f/profile' carry the record id in the URI itself, with nothing for the normal
parameter machinery to latch onto. This module spots such segments and turns them into
sqlmap URI-injection targets by appending sqlmap's custom injection marker ('*') right after
the suspect value, e.g. 'http://h/news/42' -> 'http://h/news/42*'.

Detection is heuristic and deliberately conservative. A path segment qualifies only if it
either looks like a strong id (all-numeric, a UUID, or a long hex string) or repeats across
the discovered URL set with two or more distinct concrete values at the same position. A
curated stop-list keeps structural segments (api, v1, static, login, ...) from ever being
mistaken for an id. Everything is best-effort: any error degrades to an empty result and no
function ever raises.
"""

import re

from collections import OrderedDict

from lib.core.data import conf
from lib.core.data import logger
from lib.core.common import getSafeExString
from lib.core.settings import CUSTOM_INJECTION_MARK_CHAR
from thirdparty import six
from thirdparty.six.moves import urllib as _urllib

# never emit more than this many path-parameter targets from one derivation pass
MAX_PATH_PARAM_TARGETS = 100

# internal sentinel that stands in for an id-like segment when building a path template
_PLACEHOLDER = "\x00id\x00"

# structural / framework segments that must never be treated as record ids. These are the
# containers around an id ('/news/42', '/users/<uuid>/profile'), routing verbs, versions,
# asset roots and common language codes - static parts of a URL, not injectable values.
STATIC_PATH_WORDS = frozenset((
    "api", "apis", "rest", "restapi", "graphql", "gql", "rpc", "soap", "ws", "wss",
    "v1", "v2", "v3", "v4", "v5", "v6", "beta", "alpha", "latest", "current", "stable",
    "admin", "administrator", "dashboard", "console", "manage", "management", "cpanel",
    "static", "assets", "asset", "public", "dist", "build", "vendor", "node_modules",
    "css", "js", "javascript", "scripts", "script", "styles", "style", "fonts", "font",
    "img", "imgs", "image", "images", "media", "photo", "photos", "pics", "thumb", "thumbs",
    "upload", "uploads", "download", "downloads", "files", "file", "cdn", "resource", "resources",
    "login", "logout", "signin", "signout", "signup", "register", "auth", "oauth", "oauth2",
    "sso", "saml", "callback", "session", "token", "verify", "reset", "password", "forgot",
    "index", "home", "main", "default", "welcome", "start", "landing", "root",
    "about", "contact", "help", "faq", "support", "terms", "privacy", "legal", "docs", "doc",
    "search", "browse", "list", "feed", "feeds", "rss", "atom", "sitemap", "robots", "status",
    "user", "users", "account", "accounts", "profile", "profiles", "me", "settings", "config",
    "page", "pages", "post", "posts", "news", "article", "articles", "blog", "blogs", "story",
    "category", "categories", "cat", "tag", "tags", "topic", "topics", "section", "sections",
    "product", "products", "item", "items", "order", "orders", "cart", "checkout", "payment",
    "app", "apps", "web", "www", "www2", "site", "sites", "portal", "public_html",
    "new", "edit", "create", "update", "delete", "remove", "add", "view", "show",
    "detail", "details", "info", "data", "content", "html", "print", "export", "import",
    "en", "us", "uk", "gb", "de", "fr", "es", "it", "ru", "jp", "cn", "nl", "pt", "br",
))

_NUMERIC_RE = re.compile(r"\A\d+\Z")
_UUID_RE = re.compile(r"(?i)\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_HEX_RE = re.compile(r"(?i)\A[0-9a-f]{8,}\Z")           # md5/sha-style hashes, short object hashes
_SLUG_RE = re.compile(r"(?i)\A[a-z0-9]+(?:-[a-z0-9]+)+\Z")   # hyphenated slug (at least one '-')
_FILE_EXT_RE = re.compile(r"(?i)\.[a-z0-9]{1,8}\Z")     # trailing '.ext' -> a file, not an id


def _text(segment):
    """Best-effort coercion of a path segment to text; '' if it cannot be represented."""

    try:
        if isinstance(segment, bytes):
            segment = segment.decode("utf8", "ignore")
        if not isinstance(segment, six.string_types):
            return ""
        return segment
    except Exception:
        return ""


def _looksLikeFile(segment):
    """True if the segment ends in a '.<ext>' with an alphabetic extension (index.html, x.php)."""

    try:
        seg = _text(segment)
        if not seg or not _FILE_EXT_RE.search(seg):
            return False
        ext = seg.rsplit('.', 1)[-1]
        return any(c.isalpha() for c in ext)
    except Exception:
        return False


def _isStrongId(segment):
    """
    True for a value that is injectable on its own even from a single sample: an all-numeric
    id, a canonical UUID, or a long hex string (a hash or short object id) containing a digit.
    """

    try:
        seg = _text(segment)
        if not seg:
            return False
        if _NUMERIC_RE.match(seg):
            return True
        if _UUID_RE.match(seg):
            return True
        if _HEX_RE.match(seg) and any(c.isdigit() for c in seg):
            return True
        return False
    except Exception:
        return False


def looksLikeId(segment):
    """
    True if a path segment looks like an injectable record id: all-numeric, a UUID, a long
    hex string, or a hyphenated slug ending in digits. Structural / static segments (api, v1,
    index.html and other known words) are never treated as ids.
    """

    try:
        seg = _text(segment)
        if not seg:
            return False
        if seg.lower() in STATIC_PATH_WORDS:
            return False
        if _looksLikeFile(seg):
            return False
        if _isStrongId(seg):
            return True
        # slug ending in digits, e.g. 'breaking-news-2024', 'chapter-12'
        if _SLUG_RE.match(seg) and seg[-1:].isdigit() and any(c.isalpha() for c in seg):
            return True
        return False
    except Exception:
        return False


def _splitPath(url):
    """
    Return (scheme, netloc, [segments]) for an absolute, query-free http(s) URL, or None if
    the URL is unusable, carries a query string (handled elsewhere) or has no path segments.
    """

    try:
        parsed = _urllib.parse.urlparse(url)
    except (ValueError, AttributeError):
        return None
    except Exception:
        return None

    if (parsed.scheme or "").lower() not in ("http", "https"):
        return None
    if not parsed.netloc:
        return None
    if parsed.query or parsed.params:                       # query-bearing URLs are tested elsewhere
        return None

    segments = [s for s in (parsed.path or "").split('/') if s != ""]
    if not segments:
        return None

    return parsed.scheme, parsed.netloc, segments


def _markSegment(scheme, netloc, segments, pos):
    """Rebuild the URL with the sqlmap URI-injection marker appended to segment `pos`."""

    try:
        marked = list(segments)
        marked[pos] = "%s%s" % (marked[pos], CUSTOM_INJECTION_MARK_CHAR)
        path = "/" + "/".join(marked)
        return _urllib.parse.urlunparse((scheme, netloc, path, "", "", ""))
    except Exception:
        return None


def derivePathParamTargets(urls, guard=None):
    """
    Turn an iterable of discovered absolute URL strings into sqlmap URI-injection targets for
    REST-style path parameters.

    URLs are grouped by a path template in which every id-like segment is collapsed to a
    placeholder. For each template position that held an id, a target is emitted when the
    position either shows two or more distinct concrete values across the URL set, or holds a
    strong id (numeric / UUID / long hex) even from a single sample. The marker '*' is appended
    to that segment's value, e.g. 'http://h/news/42' -> 'http://h/news/42*'.

    If `guard` is supplied, only in-scope source URLs are considered. Output is capped to
    MAX_PATH_PARAM_TARGETS and de-duplicated. Returns kb.targets-style tuples:
        (markedUrl, None, None, conf.get("cookie"), None)
    Never raises; returns [] on error or when nothing qualifies.
    """

    targets = []

    try:
        groups = OrderedDict()

        for url in urls or []:
            try:
                if not url or not isinstance(url, six.string_types):
                    continue
                if CUSTOM_INJECTION_MARK_CHAR in url:           # already marked; leave it alone
                    continue
                if guard is not None and not guard.inScope(url):
                    continue

                split = _splitPath(url)
                if split is None:
                    continue
                scheme, netloc, segments = split

                template = []
                idPositions = []
                for i, seg in enumerate(segments):
                    if looksLikeId(seg):
                        template.append(_PLACEHOLDER)
                        idPositions.append(i)
                    else:
                        template.append(seg)

                if not idPositions:
                    continue

                key = (scheme.lower(), netloc.lower(), tuple(template))
                bucket = groups.get(key)
                if bucket is None:
                    bucket = {"rep": (scheme, netloc, segments), "positions": idPositions, "values": {}}
                    for p in idPositions:
                        bucket["values"][p] = set()
                    groups[key] = bucket
                for p in idPositions:
                    bucket["values"][p].add(segments[p])
            except Exception as ex:
                logger.debug("host-scan: path-parameter parse error on '%s' (%s)" % (url, getSafeExString(ex)))
                continue

        cookie = conf.get("cookie") if conf else None
        seen = set()

        for _, bucket in groups.items():
            scheme, netloc, segments = bucket["rep"]
            for pos in bucket["positions"]:
                distinct = list(bucket["values"].get(pos) or [])
                strong = any(_isStrongId(v) for v in distinct)
                if not (len(distinct) >= 2 or strong):
                    continue

                markedUrl = _markSegment(scheme, netloc, segments, pos)
                if not markedUrl or markedUrl in seen:
                    continue
                seen.add(markedUrl)
                targets.append((markedUrl, None, None, cookie, None))

                if len(targets) >= MAX_PATH_PARAM_TARGETS:
                    logger.debug("host-scan: path-parameter target cap (%d) reached" % MAX_PATH_PARAM_TARGETS)
                    return targets
    except Exception as ex:
        logger.debug("host-scan: path-parameter derivation failed (%s)" % getSafeExString(ex))
        return targets

    if targets:
        logger.info("host-scan: derived %d path-parameter URI-injection target(s)" % len(targets))

    return targets
