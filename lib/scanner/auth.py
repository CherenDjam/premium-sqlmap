#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Authentication layer for the host-scan mode.

A host-wide scan usually has to reach past a login wall before any of the interesting
endpoints become visible. This module establishes an authenticated session ONCE at the
start of a host-scan and keeps it alive for the duration of the run, without touching
sqlmap's own request stack.

It leans entirely on sqlmap's existing cookie handling: every request goes through
lib.request.connect.Connect.getPage, and (unless '--drop-set-cookie' is used) option.py
installs an HTTPCookieProcessor bound to the process-wide cookie jar 'conf.cj'. So when
we replay a recorded login request or POST form credentials here, the Set-Cookie the
server returns is captured in conf.cj and automatically re-sent on every later request
the detection engine makes - discovery, parameter mining and injection alike.

Two ways to log in are supported:

  * Mode A - replay a recorded HTTP request file (Burp/WebScarab/raw), parsed with the
    same parseRequestFile() helper option.py uses for '--second-req'.
  * Mode B - POST a credential string ('--scan-login-data') to a login URL.

Optionally the session can be validated against a check URL (with an expected response
signature) and transparently re-established at a configurable target interval. Every
public function is best-effort: it degrades to a False/no-op result and never raises
into the caller.
"""

import re

from lib.core.data import conf
from lib.core.data import logger
from lib.core.common import getCurrentThreadData
from lib.core.common import getSafeExString
from lib.core.common import parseRequestFile
from lib.core.exception import SqlmapBaseException
from lib.request.connect import Connect as Request
from thirdparty import six

# a final (post-redirect) URL that looks like a login/authentication page
_LOGIN_PAGE_URL_REGEX = r"(?i)/(?:login|log-in|signin|sign-in|logon|auth|session|account/login)\b"

# body markers of a login page: a password field or a form/heading that asks to sign in
_LOGIN_FORM_REGEX = (r"(?i)(?:type\s*=\s*[\"']?password|name\s*=\s*[\"']?(?:password|passwd|pwd)\b|"
                     r"<form[^>]*\b(?:login|signin|sign-in|log-in|logon)\b|please\s+(?:log|sign)\s*[- ]?in\b)")


def _fetch(url, post=None, cookie=None, method=None, auxHeaders=None):
    """
    Defensive wrapper over sqlmap's request stack for the auth layer. Returns
    (page, code, finalUrl); (None, None, None) on any failure. Any Set-Cookie in the
    response is persisted into sqlmap's cookie jar (conf.cj) by the installed
    HTTPCookieProcessor, so a successful login here authenticates every later request.
    """

    try:
        page, _, code = Request.getPage(url=url, post=post, cookie=cookie, method=method, auxHeaders=auxHeaders, silent=True, raise404=False)

        finalUrl = url
        try:
            threadData = getCurrentThreadData()
            if threadData.lastRedirectURL and threadData.lastRedirectURL[0] == threadData.lastRequestUID:
                finalUrl = threadData.lastRedirectURL[1] or url
        except Exception:
            pass

        return page, code, finalUrl
    except SqlmapBaseException as ex:
        logger.debug("host-scan auth: request to '%s' failed (%s)" % (url, getSafeExString(ex)))
    except Exception as ex:
        logger.debug("host-scan auth: unexpected error requesting '%s' (%s)" % (url, getSafeExString(ex)))
    return None, None, None


def establishSession():
    """
    Establish an authenticated session once at host-scan start. Returns True on success,
    False if authentication is not configured or the login attempt fails. Never raises.
    """

    try:
        loginReq = conf.get("scanLoginReq")
        loginUrl = conf.get("scanLoginUrl")

        # nothing configured -> silent no-op
        if not loginReq and not loginUrl:
            return False

        page = code = None

        if loginReq:
            # Mode A: replay a recorded HTTP request (Burp/WebScarab/raw), mirroring how
            # option.py loads '--second-req'; the login response's Set-Cookie lands in conf.cj.
            try:
                target = next(parseRequestFile(loginReq, False))
            except StopIteration:
                logger.warning("host-scan: login request file '%s' contains no usable HTTP request" % loginReq)
                return False
            except Exception as ex:
                logger.warning("host-scan: could not parse login request file '%s' (%s)" % (loginReq, getSafeExString(ex)))
                return False

            # parseRequestFile yields (url, method, data, cookie, headers)
            url, method, data, cookie, headers = (list(target) + [None] * 5)[:5]
            auxHeaders = dict(headers) if headers else None

            logger.info("host-scan: establishing authenticated session from recorded request '%s'" % loginReq)
            page, code, _ = _fetch(url, post=data, cookie=cookie, method=method, auxHeaders=auxHeaders)
        else:
            # Mode B: POST form credentials to the login URL.
            logger.info("host-scan: establishing authenticated session via login form at '%s'" % loginUrl)
            page, code, _ = _fetch(loginUrl, post=conf.get("scanLoginData"))

        # a failed/empty request produced no response at all
        if page is None and code is None:
            logger.warning("host-scan: login request produced no response; session not established")
            return False

        if conf.get("loginCheckUrl"):
            if not verifySession():
                logger.warning("host-scan: login appears unsuccessful (login-check did not confirm an authenticated session)")
                return False
            logger.info("host-scan: authenticated session established and verified")
            return True

        # no explicit check configured: a returned response is treated as success
        logger.info("host-scan: authenticated session established (login request returned a response)")
        return True
    except Exception as ex:
        logger.warning("host-scan: failed to establish authenticated session (%s)" % getSafeExString(ex))
        return False


def verifySession():
    """
    Confirm the current session is authenticated by GET-ing conf.loginCheckUrl. Returns
    True when conf.loggedInRegexp matches the response body (case-insensitive); if no
    regexp is configured, falls back to a heuristic: a 200 response that was NOT redirected
    to something that looks like a login page. Returns False on any error. Never raises.
    """

    try:
        checkUrl = conf.get("loginCheckUrl")
        if not checkUrl:
            return False

        page, code, finalUrl = _fetch(checkUrl)

        # no response at all -> cannot confirm a session
        if page is None and code is None:
            return False

        # explicit logged-out signature wins: if it matches, the session has lapsed
        loggedOut = conf.get("loggedOutRegexp")
        if loggedOut and isinstance(page, six.text_type):
            try:
                if re.search(loggedOut, page, re.I):
                    return False
            except Exception as ex:
                logger.debug("host-scan: invalid logged-out regexp '%s' (%s)" % (loggedOut, getSafeExString(ex)))

        regexp = conf.get("loggedInRegexp")
        if regexp:
            try:
                return bool(re.search(regexp, page or "", re.I))
            except Exception as ex:
                logger.debug("host-scan: invalid login-check regexp '%s' (%s)" % (regexp, getSafeExString(ex)))
                return False

        # heuristic fallback: reject anything that is not an HTTP 200 ...
        if code is not None and code != 200:
            return False

        # ... or that ended up on a page that looks like a login prompt (the classic
        # "redirected back to /login" failure mode)
        loginLike = False
        if finalUrl and re.search(_LOGIN_PAGE_URL_REGEX, finalUrl):
            loginLike = True
        if not loginLike and isinstance(page, six.text_type) and re.search(_LOGIN_FORM_REGEX, page):
            loginLike = True

        return not loginLike
    except Exception as ex:
        logger.debug("host-scan: session verification error (%s)" % getSafeExString(ex))
        return False


def reauthenticate():
    """
    Re-establish the authenticated session (e.g. after it has expired mid-scan) by
    re-running establishSession(). Returns its result. Never raises.
    """

    try:
        logger.info("host-scan: re-authentication triggered; re-establishing session")
        return establishSession()
    except Exception as ex:
        logger.warning("host-scan: re-authentication failed (%s)" % getSafeExString(ex))
        return False


def ensureSession(targetCount):
    """
    Periodic session-maintenance hook, called once per target by the controller. When
    conf.reauthInterval is a positive integer and targetCount is a positive multiple of
    it, the session is verified and (if it has lapsed) re-established. No-op when
    reauthInterval is unset. Never raises.
    """

    try:
        interval = conf.get("reauthInterval")

        # bool is a subclass of int; exclude it so 'True' is not treated as an interval of 1
        if not isinstance(interval, int) or isinstance(interval, bool) or interval <= 0:
            return

        if not isinstance(targetCount, int) or targetCount <= 0:
            return

        if targetCount % interval != 0:
            return

        logger.debug("host-scan: periodic session check at target #%d" % targetCount)
        if not verifySession():
            logger.warning("host-scan: session no longer valid at target #%d; re-authenticating" % targetCount)
            reauthenticate()
    except Exception as ex:
        logger.debug("host-scan: session maintenance error (%s)" % getSafeExString(ex))
