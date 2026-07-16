#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Host-scan orchestrator (entry point).

hostScan() runs during option setup, right before the crawler hook, when '--host-scan' is
given. It gates on authorization, fans out across the enabled discovery sources, optionally
mines hidden parameters, and normalizes everything into kb.targets. Detection itself is left
entirely to the normal controller.start() loop that runs afterwards, so discovered endpoints
are tested with the same (advanced) techniques as a hand-specified '-u' target.
"""

import json as _json
import re
import time

from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.common import getSafeExString
from lib.core.datatype import OrderedSet
from lib.core.exception import SqlmapUserQuitException
from lib.core.settings import PARAMETER_SPLITTING_REGEX
from lib.scanner import SCAN
from lib.scanner import discovery
from lib.scanner.normalize import normalizeIntoTargets
from lib.scanner.paramminer import mineParams
from lib.scanner.scope import ScopeGuard
from lib.scanner.scope import applyRateLimit
from lib.scanner.scope import confirmAuthorization
from thirdparty.six.moves import urllib as _urllib

DEFAULT_SOURCES = ("crawl", "robots", "sitemap", "archive", "openapi", "graphql", "feeds", "wellknown", "sourcemaps")
MINE_ENDPOINT_CAP = 20            # distinct paths to run hidden-parameter mining against


def _enabledSources():
    raw = conf.get("scanSources")
    if not raw or raw.strip().lower() == "all":
        return list(DEFAULT_SOURCES)
    requested = [_.strip().lower() for _ in re.split(PARAMETER_SPLITTING_REGEX, raw) if _.strip()]
    unknown = [_ for _ in requested if _ not in DEFAULT_SOURCES]
    if unknown:
        logger.warning("host-scan: ignoring unknown discovery source(s): %s" % ", ".join(unknown))
    return [_ for _ in requested if _ in DEFAULT_SOURCES] or list(DEFAULT_SOURCES)


def _normalizeTarget(url):
    if url and not re.match(r"(?i)\Ahttps?://", url):
        return "http://%s" % url
    return url


def _minePaths(target, paramUrls):
    """Unique scheme://host/path values worth mining, base target first, capped."""

    paths = OrderedSet()
    paths.add(target.split('#', 1)[0].split('?', 1)[0])
    for url in paramUrls:
        paths.add(url.split('#', 1)[0].split('?', 1)[0])
        if len(paths) >= MINE_ENDPOINT_CAP:
            break
    return list(paths)[:MINE_ENDPOINT_CAP]


def _applyAuthHeaders():
    """Apply --scan-bearer / --scan-header onto conf.httpHeaders so every request carries them.
    Runs during option setup, so these become the per-target initialHeaders in controller.start()."""

    try:
        headers = list(conf.httpHeaders or [])
        if conf.get("scanBearer"):
            token = conf.scanBearer.strip()
            if not token.lower().startswith("bearer "):
                token = "Bearer %s" % token
            headers.append(("Authorization", token))
            logger.info("host-scan: sending a static Authorization (bearer) header on every request")
        if conf.get("scanHeader") and ':' in conf.scanHeader:
            name, value = conf.scanHeader.split(':', 1)
            headers.append((name.strip(), value.strip()))
            logger.info("host-scan: sending extra header '%s' on every request" % name.strip())
        conf.httpHeaders = headers
    except Exception as ex:
        logger.debug("host-scan: could not apply auth headers (%s)" % getSafeExString(ex))


def hostScan():
    """Guarded entry point. Runs the discovery pipeline; on an unexpected error it aborts the
    scan cleanly (rather than crashing option setup), while intentional authorization/allowlist
    quits (SqlmapUserQuitException) still propagate."""

    if not conf.get("hostScan"):
        return
    try:
        _runHostScan()
    except SqlmapUserQuitException:
        raise
    except Exception as ex:
        logger.error("host-scan: aborting (%s)" % getSafeExString(ex))


def _runHostScan():
    target = _normalizeTarget(conf.url)
    if not target:
        logger.error("host-scan requires a target URL/host via '-u'")
        return

    # apply a tuning profile first so its choices (sources, level/risk, depth) take effect
    if conf.get("scanProfile"):
        from lib.scanner.profiles import applyProfile
        applyProfile(conf.scanProfile)

    # fail-closed authorized-targets allowlist (aborts if the target is not explicitly authorized)
    from lib.scanner.allowlist import enforce as _enforceAllowlist
    try:
        _enforceAllowlist(target)
    except SqlmapUserQuitException as ex:
        logger.critical(getSafeExString(ex))
        raise

    # static auth token/header sent on every request (Bearer/JWT, API key)
    _applyAuthHeaders()

    # --scan-roles is driven by isolated per-role subprocess scans (dispatched from sqlmap.py),
    # so the in-process discovery/detection pass is skipped here
    if conf.get("scanRoles"):
        return

    SCAN["target"] = target
    SCAN["startTime"] = time.time()
    SCAN["sources"] = {}
    SCAN["findings"] = []

    guard = ScopeGuard(target, conf.get("scanScope"))
    confirmAuthorization(target)
    applyRateLimit()

    # pin the whole run to scope so the multi-target engine loop runs non-interactively
    if not conf.get("scope") and guard.regex:
        conf.scope = guard.regex

    logger.info("host-scan: starting assessment of '%s'" % target)

    # establish an authenticated session up-front so ALL discovery + detection runs logged in
    if conf.get("scanLoginUrl") or conf.get("scanLoginReq"):
        from lib.scanner.auth import establishSession
        authed = bool(establishSession())
        SCAN["authenticated"] = authed
        # Pin the captured session cookie(s) onto conf.cookie so EVERY normalized target tuple
        # carries them. The engine's per-target loop resets conf.cookie to each tuple's stored
        # value, and the cookie jar alone is not reliably re-sent across that loop - without this,
        # discovered auth-gated endpoints get tested logged-out. Runs before discovery+normalize.
        if authed and conf.get("cj"):
            try:
                pairs = ["%s=%s" % (c.name, c.value) for c in conf.cj if c.value is not None]
                if pairs:
                    sess = "; ".join(pairs)
                    conf.cookie = ("%s; %s" % (conf.cookie, sess)) if conf.get("cookie") else sess
                    logger.info("host-scan: pinned %d session cookie(s) onto all discovered targets" % len(pairs))
            except Exception as ex:
                logger.debug("host-scan: could not pin session cookie(s) (%s)" % getSafeExString(ex))

    # --scan-resume: reload the previous run's discovered targets and skip re-discovery
    if conf.get("scanResume") and conf.get("scanBaseline"):
        from lib.scanner import manifest as _manifest
        resumed = _manifest.loadTargets(_manifest.loadManifest(conf.scanBaseline))
        if resumed:
            for t in resumed:
                kb.targets.add(t)
            conf.multipleTargets = True
            kb.skipVulnHost = False
            SCAN["targetsQueued"] = len(kb.targets)
            logger.info("host-scan: resumed %d target(s) from '%s' (discovery skipped)" % (len(kb.targets), conf.scanBaseline))
            return
        logger.warning("host-scan: '--scan-resume' found no saved targets in '%s'; running full discovery" % conf.scanBaseline)

    sources = _enabledSources()
    paramUrls = OrderedSet()

    def _run(name, fn, *args):
        if name not in sources:
            return
        try:
            before = len(paramUrls)
            result = fn(*args)
            if result:
                for url in result:
                    if guard.inScope(url):
                        paramUrls.add(url)
            SCAN["sources"][name] = SCAN["sources"].get(name, 0) + (len(paramUrls) - before)
        except Exception as ex:
            logger.warning("host-scan: source '%s' failed (%s)" % (name, getSafeExString(ex)))
            SCAN["sources"].setdefault(name, 0)

    # build discovery seeds: the target plus (optionally) live subdomains under the same apex
    seeds = [target]
    if conf.get("scanSubdomains"):
        try:
            from lib.scanner import subdomains as _subs
            live = _subs.enumerateSubdomains(target, guard, conf.get("maxSubdomains") or 25)
            SCAN["sources"]["subdomains"] = len(live)
            for host in live:
                seeds.append("http://%s/" % host)
        except Exception as ex:
            logger.warning("host-scan: subdomain enumeration failed (%s)" % getSafeExString(ex))

    # the target URL itself, if it already carries parameters
    if re.search(r"\?[^?/]*=", target):
        paramUrls.add(target)

    # active discovery, per seed (crawl seeds kb.targets with page forms; openapi/graphql
    # push straight into kb.targets)
    for seed in seeds:
        _run("crawl", discovery.crawlSite, seed, guard)
        _run("robots", discovery.parseRobots, seed, guard)
        _run("sitemap", discovery.discoverSitemap, seed, guard)
        _run("archive", discovery.mineArchives, seed, guard)
        _run("wellknown", discovery.probeWellKnown, seed, guard)
        _run("sourcemaps", discovery.mineSourceMaps, seed, guard)

        # optional headless-browser render for JS-heavy SPAs (degrades cleanly when absent)
        if conf.get("scanRender"):
            try:
                from lib.scanner import renderer
                if renderer.available():
                    before = len(paramUrls)
                    for url in renderer.renderEndpoints(seed, guard):
                        if guard.inScope(url):
                            paramUrls.add(url)
                    SCAN["sources"]["render"] = SCAN["sources"].get("render", 0) + (len(paramUrls) - before)
                else:
                    SCAN["notes"].append("--scan-render requested but no headless browser is installed (pip install playwright && playwright install chromium)")
            except Exception as ex:
                logger.warning("host-scan: headless render failed (%s)" % getSafeExString(ex))

        if "openapi" in sources:
            try:
                added = discovery.probeOpenApi(seed, guard)
                SCAN["sources"]["openapi"] = SCAN["sources"].get("openapi", 0) + added
            except Exception as ex:
                logger.warning("host-scan: OpenAPI probe failed (%s)" % getSafeExString(ex))

        if "graphql" in sources:
            try:
                endpoints = discovery.graphqlIntrospect(seed, guard)
                SCAN["sources"]["graphql"] = SCAN["sources"].get("graphql", 0) + len(endpoints)
                for url in endpoints:
                    paramUrls.add(url)
                    SCAN["notes"].append("GraphQL endpoint '%s' detected - rerun with '--graphql' for dedicated GraphQL injection testing" % url)
            except Exception as ex:
                logger.warning("host-scan: GraphQL introspection failed (%s)" % getSafeExString(ex))

    # passive external URL feeds (once, for the whole apex - not per subdomain seed)
    if "feeds" in sources:
        try:
            from lib.scanner import feeds as _feeds
            _run("feeds", _feeds.collect, target, guard)
        except Exception as ex:
            logger.warning("host-scan: feeds failed (%s)" % getSafeExString(ex))

    # hidden-parameter mining (opt-in via --param-mine): attach discovered names as targets.
    # --mine-places controls which vectors are mined (get, post, json, headers).
    if conf.get("paramMine"):
        from lib.scanner.paramminer import minePlacesList
        places = minePlacesList()
        mined = 0
        for endpoint in _minePaths(target, paramUrls):
            for place in places:
                try:
                    names = mineParams(endpoint, guard, method=place)
                except Exception as ex:
                    logger.debug("host-scan: mining failed on '%s' (%s)" % (endpoint, getSafeExString(ex)))
                    names = []
                if not names:
                    continue
                mined += len(names)
                SCAN["minedParams"].setdefault(endpoint, []).extend("%s:%s" % (place.lower(), n) for n in names)
                if place == "GET":
                    query = _urllib.parse.urlencode([(n, "1") for n in names])
                    paramUrls.add("%s?%s" % (endpoint, query))
                elif place == "POST":
                    kb.targets.add((endpoint, "POST", _urllib.parse.urlencode([(n, "1") for n in names]), conf.cookie, None))
                elif place == "JSON":
                    body = _json.dumps(dict((n, "1") for n in names))
                    kb.targets.add((endpoint, "POST", body, conf.cookie, ("Content-Type: application/json",)))
                elif place == "HEADER":
                    SCAN["notes"].append("mined hidden header param(s) on %s: %s (retest with '--headers'/'--level 5')" % (endpoint, ", ".join(names)))
        SCAN["sources"]["param-mine"] = mined

    # REST path-parameter targets (e.g. /news/42 -> /news/42*), derived from crawled URLs
    if conf.get("scanPathParams"):
        try:
            from lib.scanner import pathparams
            crawled = list(SCAN.get("crawledUrls") or []) + list(paramUrls)
            ppTargets = pathparams.derivePathParamTargets(crawled, guard)
            for t in ppTargets:
                kb.targets.add(t)
            if ppTargets:
                SCAN["sources"]["path-params"] = len(ppTargets)
        except Exception as ex:
            logger.warning("host-scan: path-parameter derivation failed (%s)" % getSafeExString(ex))

    normalizeIntoTargets(paramUrls)

    # incremental re-scan: keep only endpoints not present in the baseline manifest
    if conf.get("scanNewOnly") and conf.get("scanBaseline"):
        try:
            from lib.scanner import manifest as _manifest
            baseline = _manifest.loadManifest(conf.scanBaseline)
            before = len(kb.targets)
            kb.targets = OrderedSet(_manifest.filterNewTargets(list(kb.targets), baseline))
            logger.info("host-scan: incremental mode kept %d of %d target(s) new since baseline" % (len(kb.targets), before))
        except Exception as ex:
            logger.warning("host-scan: incremental filter failed (%s)" % getSafeExString(ex))

    conf.multipleTargets = True

    # a host-scan wants EVERY injectable path, so don't let the engine stop testing a host
    # after the first hit (sqlmap's default "skip vulnerable host" behavior)
    kb.skipVulnHost = False

    SCAN["targetsQueued"] = len(kb.targets)

    # second-order (stored) SQLi: auto-pick an observe URL so the engine's existing second-order
    # inference (conf.secondUrl) runs without the user hand-picking it. NOTE: the engine's
    # observe-URL is global, so enabling it turns the whole run into a STORED/second-order sweep -
    # first-order (direct-response) findings are not collected. It is opt-in for exactly that reason.
    if conf.get("secondOrderAuto") and not conf.get("secondUrl") and not conf.get("secondReq"):
        try:
            from lib.scanner import secondorder
            observe = secondorder.pickObserveUrl(list(kb.targets), target)
            if observe:
                conf.secondUrl = observe
                logger.warning("host-scan: '--second-order-auto' enabled STORED/second-order mode - "
                               "detection now observes '%s' for injection effects, so first-order findings "
                               "are NOT collected this run. Run it separately from a normal scan." % observe)
        except Exception as ex:
            logger.debug("host-scan: second-order auto-pick failed (%s)" % getSafeExString(ex))

    # out-of-band (OAST) SQLi confirmation over discovered GET endpoints (opt-in via --oob-sqli)
    if conf.get("oobSqli"):
        try:
            from lib.scanner import oobsqli
            if oobsqli.available():
                for hit in (oobsqli.testTargets(list(kb.targets), guard) or []):
                    finding = {"url": hit.get("url"), "place": "GET", "parameter": hit.get("parameter"),
                               "types": ["out-of-band"], "dbms": hit.get("dbms")}
                    try:
                        from lib.scanner import enrich
                        finding = enrich.enrichFinding(finding, None)
                    except Exception:
                        pass
                    SCAN["findings"].append(finding)
                    logger.info("host-scan: OOB-confirmed SQLi on '%s' parameter '%s'" % (hit.get("url"), hit.get("parameter")))
            else:
                logger.warning("host-scan: '--oob-sqli' requested but OOB is unavailable (needs pycryptodome + a reachable interactsh server)")
        except Exception as ex:
            logger.warning("host-scan: OOB SQLi pass failed (%s)" % getSafeExString(ex))

    # persist a manifest so future runs can '--scan-resume' / '--scan-new-only'
    if conf.get("scanBaseline"):
        try:
            from lib.scanner import manifest as _manifest
            _manifest.saveManifest(conf.scanBaseline, list(kb.targets), SCAN.get("findings"))
        except Exception as ex:
            logger.debug("host-scan: could not save manifest (%s)" % getSafeExString(ex))

    if not kb.targets:
        logger.warning("host-scan: no testable endpoints discovered on '%s'" % target)
