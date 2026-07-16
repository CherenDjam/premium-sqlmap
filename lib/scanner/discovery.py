#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Discovery sources for host-scan.

Each public function takes the target plus a ScopeGuard and returns a set of candidate
URLs (absolute, in-scope). Two sources push straight into kb.targets because they carry
bodies/methods that don't fit a bare URL: page forms (via sqlmap's findPageForms) and
OpenAPI/Swagger operations (via sqlmap's openApiTargets). Everything is best-effort:
a source that errors or finds nothing degrades to an empty result, never aborts the scan.
"""

import json
import re

from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.common import findPageForms
from lib.core.common import getSafeExString
from lib.core.datatype import OrderedSet
from lib.core.exception import SqlmapBaseException
from lib.core.settings import CRAWL_EXCLUDE_EXTENSIONS
from lib.parse.sitemap import parseSitemap
from lib.request.connect import Connect as Request
from thirdparty import six
from thirdparty.six.moves import urllib as _urllib

# endpoint references buried in JavaScript/JSON that a plain href/src scrape misses
JS_ENDPOINT_REGEXES = (
    r"""(?i)\bfetch\(\s*[`'"]([^`'"]+)[`'"]""",
    r"""(?i)\baxios\s*(?:\.(?:get|post|put|patch|delete|request))?\(\s*[`'"]([^`'"]+)[`'"]""",
    r"""(?i)\.open\(\s*[`'"](?:GET|POST|PUT|PATCH|DELETE|HEAD)[`'"]\s*,\s*[`'"]([^`'"]+)[`'"]""",
    r"""(?i)\b(?:url|endpoint|action|href|src|path|uri|api)\s*[:=]\s*[`'"]([^`'"]+\?[^`'"\s]+)[`'"]""",
    r"""[`'"](/[A-Za-z0-9_./~-]+\?[^`'"\s<>]+)[`'"]""",       # relative path carrying a query string
    r"""[`'"](https?://[^`'"\s<>]+\?[^`'"\s<>]+)[`'"]""",      # absolute URL carrying a query string
)

# treat these as "has a testable parameter" without fetching them again
_HAS_PARAM_REGEX = r"\?[^?/]*=[^&]*"


def _get(url, post=None, cookie=None):
    """
    Thin wrapper over sqlmap's request stack. Returns (content, code); (None, None) on any
    connection/parse failure. Uses crawling=True so it inherits the crawler's redirect and
    404 handling and stays quiet in the logs.
    """

    try:
        page, _, code = Request.getPage(url=url, post=post, cookie=cookie, crawling=True, raise404=False, silent=True)
        return page, code
    except SqlmapBaseException as ex:
        logger.debug("host-scan: request to '%s' failed (%s)" % (url, getSafeExString(ex)))
    except Exception as ex:
        logger.debug("host-scan: unexpected error requesting '%s' (%s)" % (url, getSafeExString(ex)))
    return None, None


def _absolutize(base, href):
    """Resolve `href` against `base` and strip fragments; return None if unusable."""

    try:
        url = _urllib.parse.urljoin(base, href.strip())
    except (ValueError, AttributeError):
        return None
    url = url.split('#', 1)[0]
    if not re.match(r"(?i)\Ahttps?://", url):
        return None
    return url


def _hasBadExtension(url):
    ext = (re.search(r"\A[^?]+\.(?P<ext>\w+)(\?|\Z)", url) or {})
    ext = ext.group("ext").lower() if ext else ""
    return ext in CRAWL_EXCLUDE_EXTENSIONS


def extractEndpoints(content, baseUrl):
    """
    Pull candidate endpoints out of one page: HTML href/src/window.open plus JavaScript/
    JSON endpoint references. Returns (linksForCrawl, paramUrls) where paramUrls are the
    subset that already carry a testable query string.
    """

    links = OrderedSet()
    paramUrls = OrderedSet()

    if not isinstance(content, six.text_type):
        return links, paramUrls

    hrefs = re.findall(r"""(?i)\b(?:href|src)\s*=\s*["']([^"'<>]+)""", content)
    hrefs += re.findall(r"""(?i)window\.open\(\s*["']([^"')]+)""", content)
    for regex in JS_ENDPOINT_REGEXES:
        hrefs += re.findall(regex, content)

    for href in hrefs:
        if not href or href.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
            continue
        url = _absolutize(baseUrl, href)
        if not url:
            continue
        if not _hasBadExtension(url):
            links.add(url)
        if re.search(_HAS_PARAM_REGEX, url):
            paramUrls.add(url)

    return links, paramUrls


def crawlSite(target, guard, maxPages=200, depth=None):
    """
    Bounded, scope-restricted crawl starting from `target`. Extracts links + JS endpoints,
    parses forms into kb.targets, and follows in-scope links breadth-first up to `depth`
    levels and `maxPages` fetched pages. Returns the set of URLs carrying query parameters.

    Single-threaded by design: it is a discovery pass, its request volume is capped, and
    keeping it serial makes it easy to reason about scope and rate-limit compliance. The
    heavy lifting (injection) is still fully threaded downstream.
    """

    depth = conf.crawlDepth if depth is None else depth
    depth = depth if depth and depth > 0 else 2

    paramUrls = OrderedSet()
    visited = set()
    frontier = [target]
    fetched = 0

    logger.info("host-scan: crawling '%s' (depth %d, max %d pages)" % (target, depth, maxPages))

    for level in range(depth):
        nextFrontier = []
        for url in frontier:
            if url in visited or not guard.inScope(url):
                continue
            if fetched >= maxPages:
                logger.warning("host-scan: reached crawl page cap (%d); stopping crawl early" % maxPages)
                return paramUrls
            visited.add(url)

            if conf.get("crawlExclude") and re.search(conf.crawlExclude, url):
                continue

            content, _ = _get(url)
            fetched += 1
            if content is None:
                continue

            try:
                findPageForms(content, url, False, True)     # adds any POST forms to kb.targets
            except Exception as ex:
                logger.debug("host-scan: form parsing failed for '%s' (%s)" % (url, getSafeExString(ex)))

            # opportunistic multi-bug flagging (on by default under host-scan; --no-flag-other disables)
            if conf.get("hostScan") and not conf.get("noFlagOther"):
                try:
                    from lib.scanner import passive
                    passive.record(url, content)
                except Exception:
                    pass

            links, params = extractEndpoints(content, url)
            for p in params:
                if guard.inScope(p):
                    paramUrls.add(p)
            for link in links:
                if link not in visited and guard.inScope(link):
                    nextFrontier.append(link)

        if not nextFrontier:
            break
        frontier = nextFrontier

    logger.info("host-scan: crawl visited %d page(s), found %d parametrized URL(s)" % (fetched, len(paramUrls)))

    # remember every in-scope page we saw (parametrized or not) so the path-parameter pass
    # (--scan-path-params) can look for id-like path segments on otherwise param-less URLs
    try:
        from lib.scanner import SCAN
        SCAN.setdefault("crawledUrls", set()).update(visited)
    except Exception:
        pass

    return paramUrls


def parseRobots(target, guard):
    """Harvest Allow/Disallow/Sitemap entries from /robots.txt (in-scope, absolute)."""

    retVal = OrderedSet()
    url = _urllib.parse.urljoin(target, "/robots.txt")
    content, code = _get(url)

    if not content or (code and code >= 400):
        return retVal

    for line in content.splitlines():
        match = re.match(r"(?i)\s*(?:allow|disallow|sitemap)\s*:\s*(\S+)", line)
        if not match:
            continue
        entry = match.group(1)
        abs_ = _absolutize(target, entry.replace('*', ''))
        if abs_ and guard.inScope(abs_):
            retVal.add(abs_)

    if retVal:
        logger.info("host-scan: robots.txt yielded %d path(s)" % len(retVal))
    return retVal


def discoverSitemap(target, guard):
    """Parse /sitemap.xml (recursively via sqlmap's parser); keep in-scope parametrized URLs."""

    retVal = OrderedSet()
    url = _urllib.parse.urljoin(target, "/sitemap.xml")
    try:
        items = parseSitemap(url) or []
    except SqlmapBaseException:
        return retVal
    except Exception as ex:
        logger.debug("host-scan: sitemap parsing failed (%s)" % getSafeExString(ex))
        return retVal

    for item in items:
        if guard.inScope(item) and re.search(_HAS_PARAM_REGEX, item):
            retVal.add(item)

    if retVal:
        logger.info("host-scan: sitemap.xml yielded %d parametrized URL(s)" % len(retVal))
    return retVal


def mineArchives(target, guard, limit=1000):
    """
    Passive OSINT: pull historical URLs for the host from the Wayback Machine CDX index and
    keep the in-scope, parametrized ones. This surfaces forgotten/legacy endpoints that no
    longer appear in the live HTML. Read-only, hits only web.archive.org.
    """

    retVal = OrderedSet()
    host = _urllib.parse.urlparse(target).hostname or ""
    if not host:
        return retVal

    cdx = ("http://web.archive.org/cdx/search/cdx?url=%s/*&output=json&fl=original"
           "&collapse=urlkey&limit=%d") % (_urllib.parse.quote(host), limit)

    content, _ = _get(cdx)
    if not content:
        return retVal

    try:
        rows = json.loads(content)
    except ValueError:
        return retVal

    # first row is the CDX header (["original"]); skip it
    for row in rows[1:] if isinstance(rows, list) else []:
        original = row[0] if isinstance(row, list) and row else None
        if original and guard.inScope(original) and re.search(_HAS_PARAM_REGEX, original):
            retVal.add(original)

    if retVal:
        logger.info("host-scan: web archive yielded %d parametrized URL(s)" % len(retVal))
    return retVal


# common, unauthenticated locations for machine-readable API specs
OPENAPI_PROBE_PATHS = (
    "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml",
    "/api-docs", "/v2/api-docs", "/v3/api-docs", "/api/swagger.json",
    "/swagger/v1/swagger.json", "/api/openapi.json", "/docs/openapi.json",
)


def probeOpenApi(target, guard):
    """
    Auto-probe well-known OpenAPI/Swagger spec locations; on a hit, derive concrete
    endpoint targets with sqlmap's own openApiTargets() and push them into kb.targets.
    Returns the number of targets added.
    """

    from lib.parse.openapi import openApiTargets

    added = 0
    for path in OPENAPI_PROBE_PATHS:
        url = _urllib.parse.urljoin(target, path)
        if not guard.inScope(url):
            continue
        content, code = _get(url)
        if not content or (code and code >= 400):
            continue
        if not re.search(r"(?i)(swagger|openapi)\b|\"paths\"\s*:", content):
            continue

        origin = re.match(r"(?i)(https?://[^/]+)", url)
        origin = origin.group(1) if origin else None
        try:
            targets = openApiTargets(content, origin, None)
        except Exception as ex:
            logger.debug("host-scan: failed parsing spec at '%s' (%s)" % (url, getSafeExString(ex)))
            continue

        before = len(kb.targets)
        for turl, method, data, headers in targets:
            if guard.inScope(turl):
                kb.targets.add((turl, method, data, conf.cookie, tuple(headers) if headers else None))
        gained = len(kb.targets) - before
        if gained:
            added += gained
            logger.info("host-scan: OpenAPI/Swagger spec at '%s' derived %d target(s)" % (url, gained))

    return added


# common GraphQL endpoint locations + a minimal introspection probe
GRAPHQL_PROBE_PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/graphql/console", "/query", "/gql")
_GRAPHQL_INTROSPECTION = '{"query":"query{__schema{queryType{name}}}"}'


def graphqlIntrospect(target, guard):
    """
    Detect a live GraphQL endpoint via a tiny introspection query. Returns the set of
    endpoint URLs that responded with a schema (added as plain targets; the user is advised
    to rerun with '--graphql' for the fork's dedicated GraphQL injection technique).
    """

    retVal = OrderedSet()
    for path in GRAPHQL_PROBE_PATHS:
        url = _urllib.parse.urljoin(target, path)
        if not guard.inScope(url):
            continue
        content, code = _get(url, post=_GRAPHQL_INTROSPECTION)
        if content and re.search(r"(?i)__schema|\"queryType\"|\"data\"\s*:", content):
            retVal.add(url)
            logger.info("host-scan: GraphQL endpoint detected at '%s'" % url)

    return retVal


# common /.well-known and API-doc UI locations worth probing for extra endpoints
WELLKNOWN_PROBE_PATHS = (
    "/.well-known/security.txt", "/.well-known/openid-configuration",
    "/.well-known/assetlinks.json", "/.well-known/apple-app-site-association",
    "/swagger-ui.html", "/swagger/index.html", "/api-docs", "/graphql/console",
    "/graphiql", "/playground",
)


def probeWellKnown(target, guard):
    """Probe common /.well-known and API-doc UI locations; harvest any in-scope parametrized
    URLs referenced in their bodies. Best-effort, in-scope only."""

    retVal = OrderedSet()
    for path in WELLKNOWN_PROBE_PATHS:
        url = _urllib.parse.urljoin(target, path)
        if not guard.inScope(url):
            continue
        content, code = _get(url)
        if not content or (code and code >= 400):
            continue
        _, params = extractEndpoints(content, url)
        for p in params:
            if guard.inScope(p):
                retVal.add(p)
    if retVal:
        logger.info("host-scan: .well-known/API-doc probing yielded %d parametrized URL(s)" % len(retVal))
    return retVal


# JavaScript source maps often expose original source with hard-coded API endpoints
_SOURCEMAP_REF_REGEX = r"(?i)//[#@]\s*sourceMappingURL=([^\s'\"]+\.map)"


def mineSourceMaps(target, guard):
    """Fetch linked .js files, follow their sourceMappingURL to the .map, and extract any
    in-scope parametrized endpoints embedded in the original sources. Bounded + best-effort."""

    retVal = OrderedSet()
    content, code = _get(target)
    if not content:
        return retVal

    jsUrls = OrderedSet()
    for m in re.finditer(r"""(?i)<script[^>]+src=["']([^"']+\.js[^"']*)""", content):
        abs_ = _absolutize(target, m.group(1))
        if abs_ and guard.inScope(abs_):
            jsUrls.add(abs_)

    fetched = 0
    for jsUrl in jsUrls:
        if fetched >= 20:
            break
        js, jcode = _get(jsUrl)
        fetched += 1
        if not js:
            continue
        mapUrl = None
        mref = re.search(_SOURCEMAP_REF_REGEX, js)
        if mref:
            mapUrl = _absolutize(jsUrl, mref.group(1))
        elif not jsUrl.endswith(".map"):
            mapUrl = jsUrl.split('?', 1)[0] + ".map"
        if not mapUrl or not guard.inScope(mapUrl):
            continue
        mapContent, mcode = _get(mapUrl)
        if not mapContent:
            continue
        _, params = extractEndpoints(mapContent, target)
        for p in params:
            if guard.inScope(p):
                retVal.add(p)

    if retVal:
        logger.info("host-scan: source-map mining yielded %d parametrized URL(s)" % len(retVal))
    return retVal
