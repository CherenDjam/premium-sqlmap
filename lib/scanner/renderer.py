#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Optional headless-browser rendering for host-scan.

Many modern applications are single-page apps: their DOM is built and their API calls are
fired only after JavaScript runs, so the plain regex/href crawler in discovery.py never sees
those endpoints. When a headless engine is installed this module renders the page in a real
(headless) browser, lets the JavaScript settle, and then harvests endpoints from both the
final rendered HTML and the network requests the page issued.

This is entirely OPTIONAL. It has NO hard dependency: Playwright and Selenium are soft-imported
inside try/except, and with neither installed every function degrades cleanly to a no-op (an
empty set) - it never raises and never hangs. To enable it, install one of:

    pip install playwright && playwright install chromium      (preferred - clean network capture)
    pip install selenium                                       (fallback - best-effort capture)

Playwright is preferred because it exposes per-request events (page.on('request')) that give a
complete, reliable capture of the page's network traffic. Selenium has no first-class network
API, so its capture is best-effort: it reads Chrome's performance log when that is available and
otherwise falls back to the rendered HTML only.
"""

import json
import time

from lib.core.data import logger
from lib.core.common import checkSameHost
from lib.core.common import getSafeExString
from lib.scanner import discovery

# how long, beyond the JS-settle wait, to allow for the initial navigation before giving up (ms)
_NAV_OVERHEAD_MS = 15000

# module-level engine probe cache: None = not probed yet, "" = none available,
# otherwise the name of the engine to use ("playwright" / "selenium")
_engineCache = None

# only emit the "no headless engine" debug line once per process
_warnedUnavailable = False


def _detectEngine():
    """
    Return the name of the headless engine to use ("playwright" or "selenium"), or "" when
    neither can be imported. Result is cached for the life of the process. Playwright wins
    when both are present. Never raises; logs a single debug line when nothing is available.
    """

    global _engineCache, _warnedUnavailable

    if _engineCache is not None:
        return _engineCache

    # probe importability without an actual 'import' statement (keeps linters quiet and avoids
    # importing the heavy module until it is really needed in renderEndpoints)
    import importlib.util

    engine = ""
    try:
        if importlib.util.find_spec("playwright.sync_api") is not None:
            engine = "playwright"
        elif importlib.util.find_spec("selenium") is not None:
            engine = "selenium"
    except Exception:
        engine = ""

    if not engine and not _warnedUnavailable:
        _warnedUnavailable = True
        logger.debug("host-scan: headless rendering unavailable (neither Playwright nor Selenium is "
                     "installed); install with 'pip install playwright && playwright install chromium' "
                     "to harvest JavaScript-rendered endpoints")

    _engineCache = engine
    return engine


def available():
    """True if a headless engine (Playwright or Selenium) can be imported, otherwise False."""

    try:
        return bool(_detectEngine())
    except Exception:
        return False


def _inScope(candidate, base, guard):
    """
    Keep `candidate` only if it is in scope: via guard.inScope when a guard is supplied,
    otherwise a same-ish host comparison against `base` (ignoring a leading 'www.'). Any
    error is treated as out-of-scope. Never raises.
    """

    if not candidate:
        return False

    if guard is not None:
        try:
            return bool(guard.inScope(candidate))
        except Exception:
            return False

    try:
        return bool(checkSameHost(candidate, base))
    except Exception:
        return False


def _endpointsFromHtml(html, base):
    """Parse the rendered HTML through discovery.extractEndpoints; return a set of URLs."""

    retVal = set()
    try:
        links, paramUrls = discovery.extractEndpoints(html, base)
        for item in links:
            retVal.add(item)
        for item in paramUrls:
            retVal.add(item)
    except Exception as ex:
        logger.debug("host-scan: post-render HTML parsing failed (%s)" % getSafeExString(ex))
    return retVal


def _addRequestUrl(endpoints, reqUrl, base):
    """Normalize/validate a captured request URL against `base` and add it to `endpoints`."""

    try:
        abs_ = discovery._absolutize(base, reqUrl)
        if abs_:
            endpoints.add(abs_)
    except Exception:
        pass


def _renderWithPlaywright(url, waitMs):
    """
    Render `url` with headless Chromium via Playwright and return a set of raw (unfiltered)
    endpoint URLs harvested from the final HTML and from every network request the page made.
    Best-effort: any failure degrades to whatever was collected so far. Never raises.
    """

    from playwright.sync_api import sync_playwright

    endpoints = set()
    requestUrls = []

    try:
        pw = sync_playwright().start()
    except Exception as ex:
        logger.debug("host-scan: could not start Playwright (%s)" % getSafeExString(ex))
        return endpoints

    browser = None
    try:
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception as ex:
            # the browser binaries are commonly missing until 'playwright install chromium' is run
            logger.debug("host-scan: could not launch headless Chromium (%s); "
                         "run 'playwright install chromium'" % getSafeExString(ex))
            return endpoints

        try:
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
        except Exception as ex:
            logger.debug("host-scan: could not open a browser page (%s)" % getSafeExString(ex))
            return endpoints

        def _onRequest(request):
            try:
                requestUrls.append(request.url)
            except Exception:
                pass

        try:
            page.on("request", _onRequest)
        except Exception:
            pass

        try:
            page.goto(url, timeout=(waitMs + _NAV_OVERHEAD_MS), wait_until="domcontentloaded")
        except Exception as ex:
            logger.debug("host-scan: navigation to '%s' failed (%s)" % (url, getSafeExString(ex)))

        # let SPA JavaScript settle: prefer a network-idle signal, fall back to a fixed wait.
        # note: a 0ms timeout means "no timeout" in Playwright, so clamp to a small positive value.
        idleTimeout = waitMs if waitMs > 0 else 500
        try:
            page.wait_for_load_state("networkidle", timeout=idleTimeout)
        except Exception:
            try:
                page.wait_for_timeout(waitMs)
            except Exception:
                pass

        try:
            html = page.content()
        except Exception:
            html = None
        if html:
            endpoints |= _endpointsFromHtml(html, url)

        for reqUrl in requestUrls:
            _addRequestUrl(endpoints, reqUrl, url)

        return endpoints
    finally:
        try:
            if browser is not None:
                browser.close()
        except Exception:
            pass
        try:
            pw.stop()
        except Exception:
            pass


def _seleniumNetworkUrls(driver, base):
    """
    Best-effort recovery of request URLs from Chrome's performance log (Network.* events).
    Returns an empty set when performance logging is not enabled/available. Never raises.
    """

    retVal = set()

    try:
        entries = driver.get_log("performance")
    except Exception:
        # performance logging isn't available on this driver/config - skip cleanly
        return retVal

    for entry in entries or []:
        try:
            message = entry.get("message") if isinstance(entry, dict) else None
            if not message:
                continue
            params = (((json.loads(message) or {}).get("message") or {}).get("params") or {})
            reqUrl = None
            request = params.get("request")
            if isinstance(request, dict):
                reqUrl = request.get("url")
            if not reqUrl:
                reqUrl = params.get("documentURL")
            if reqUrl:
                _addRequestUrl(retVal, reqUrl, base)
        except Exception:
            continue

    return retVal


def _renderWithSelenium(url, waitMs):
    """
    Render `url` with headless Chrome via Selenium and return a set of raw (unfiltered)
    endpoint URLs. Network capture is best-effort (see _seleniumNetworkUrls); the rendered
    HTML is always parsed. Any failure degrades to what was collected. Never raises.
    """

    from selenium import webdriver

    endpoints = set()
    driver = None
    try:
        options = None
        try:
            from selenium.webdriver.chrome.options import Options as ChromeOptions
            options = ChromeOptions()
            options.add_argument("--headless")
            options.add_argument("--no-sandbox")
            options.add_argument("--disable-gpu")
            options.add_argument("--disable-dev-shm-usage")
            options.add_argument("--ignore-certificate-errors")
            # opt into performance logging so we can recover request URLs (best-effort)
            try:
                options.set_capability("goog:loggingPrefs", {"performance": "ALL"})
            except Exception:
                pass
        except Exception:
            options = None

        try:
            driver = webdriver.Chrome(options=options) if options is not None else webdriver.Chrome()
        except Exception as ex:
            logger.debug("host-scan: could not start headless Chrome via Selenium (%s)" % getSafeExString(ex))
            return endpoints

        try:
            driver.set_page_load_timeout((waitMs + _NAV_OVERHEAD_MS) / 1000.0)
        except Exception:
            pass

        try:
            driver.get(url)
        except Exception as ex:
            logger.debug("host-scan: navigation to '%s' failed (%s)" % (url, getSafeExString(ex)))

        # the WebDriver API exposes no reliable network-idle signal, so just wait out the JS
        try:
            time.sleep(max(0, waitMs) / 1000.0)
        except Exception:
            pass

        try:
            html = driver.page_source
        except Exception:
            html = None
        if html:
            endpoints |= _endpointsFromHtml(html, url)

        endpoints |= _seleniumNetworkUrls(driver, url)

        return endpoints
    finally:
        try:
            if driver is not None:
                driver.quit()
        except Exception:
            pass


def renderEndpoints(url, guard=None, waitMs=3000):
    """
    Render `url` in a headless browser and return the set of in-scope, absolute endpoint URLs
    discovered after JavaScript has run - the SPA endpoints the static crawler cannot see.

    Sources: (a) the final rendered HTML (via discovery.extractEndpoints) and (b) the URLs of
    the network requests the page issued while loading. Results are filtered to guard.inScope
    when a guard is supplied, otherwise to the same-ish host as `url`.

    Returns an empty set when no headless engine is available or on any error. Never raises,
    never hangs (all navigation/wait operations are bounded), and always closes the browser.
    """

    if not url or not available():
        return set()

    try:
        waitMs = int(waitMs)
    except Exception:
        waitMs = 3000
    if waitMs < 0:
        waitMs = 0

    engine = _detectEngine()
    raw = set()
    try:
        if engine == "playwright":
            raw = _renderWithPlaywright(url, waitMs)
        elif engine == "selenium":
            raw = _renderWithSelenium(url, waitMs)
    except Exception as ex:
        logger.debug("host-scan: headless render of '%s' failed (%s)" % (url, getSafeExString(ex)))
        return set()

    retVal = set()
    for candidate in raw or ():
        if _inScope(candidate, url, guard):
            retVal.add(candidate)

    if retVal:
        logger.info("host-scan: headless render of '%s' harvested %d in-scope endpoint(s)"
                    % (url, len(retVal)))
    return retVal
