#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Passive external URL feeds for the host-scan.

Where discovery.mineArchives() pulls historical URLs from the Wayback Machine, this module
widens that same passive surface across several other public indexes (urlscan.io, Common
Crawl, AlienVault OTX, and - when an API key is present - VirusTotal and GitHub code search).
Each feed harvests known/historical URLs for the target host; collect() unions them, keeps
only the in-scope ones that carry a testable query string, and caps the total. Every feed is
strictly best-effort and read-only: a feed that errors, times out or is simply unreachable
degrades to an empty set and never aborts the scan. All HTTP goes through discovery._get()
so the run's proxy/Tor/rate-limit/auth settings apply uniformly.
"""

import json
import os
import re

from lib.core.data import logger
from lib.core.common import getSafeExString
from lib.scanner import discovery
from thirdparty.six.moves import urllib as _urllib


def urlscan(host, guard, cap=500):
    """
    urlscan.io search API: return known URLs seen for the domain. Collects both the scanned
    page URL and the originally submitted task URL from each result.
    """

    retVal = set()
    try:
        url = ("https://urlscan.io/api/v1/search/?q=domain:%s&size=%d"
               % (_urllib.parse.quote(host), cap))
        content, _ = discovery._get(url)
        if not content:
            return retVal

        try:
            data = json.loads(content)
        except ValueError:
            return retVal

        for result in (data.get("results") or []) if isinstance(data, dict) else []:
            if not isinstance(result, dict):
                continue
            for key in ("page", "task"):
                node = result.get(key) or {}
                candidate = node.get("url") if isinstance(node, dict) else None
                if candidate and guard.inScope(candidate):
                    retVal.add(candidate)
            if len(retVal) >= cap:
                break
    except Exception as ex:
        logger.debug("host-scan: urlscan feed failed (%s)" % getSafeExString(ex))

    return retVal


def commoncrawl(host, guard, cap=500):
    """
    Common Crawl CDX index: query the newest monthly index for every capture under the host.
    First fetches collinfo.json to resolve the current index's cdx-api endpoint, then reads
    the JSONL response (one JSON object per line, each with a "url" field).
    """

    retVal = set()
    try:
        content, _ = discovery._get("https://index.commoncrawl.org/collinfo.json")
        if not content:
            return retVal

        try:
            indexes = json.loads(content)
        except ValueError:
            return retVal

        if not (isinstance(indexes, list) and indexes and isinstance(indexes[0], dict)):
            return retVal

        cdxApi = indexes[0].get("cdx-api")
        if not cdxApi:
            return retVal

        query = "%s?url=%s/*&output=json&limit=%d" % (cdxApi, _urllib.parse.quote(host), cap)
        content, _ = discovery._get(query)
        if not content:
            return retVal

        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            candidate = row.get("url") if isinstance(row, dict) else None
            if candidate and guard.inScope(candidate):
                retVal.add(candidate)
                if len(retVal) >= cap:
                    break
    except Exception as ex:
        logger.debug("host-scan: Common Crawl feed failed (%s)" % getSafeExString(ex))

    return retVal


def otx(host, guard, cap=500):
    """
    AlienVault OTX passive URL list for the hostname: collect entry["url"] for each entry in
    the returned url_list.
    """

    retVal = set()
    try:
        url = ("https://otx.alienvault.com/api/v1/indicators/hostname/%s/url_list?limit=%d"
               % (_urllib.parse.quote(host), cap))
        content, _ = discovery._get(url)
        if not content:
            return retVal

        try:
            data = json.loads(content)
        except ValueError:
            return retVal

        for entry in (data.get("url_list") or []) if isinstance(data, dict) else []:
            candidate = entry.get("url") if isinstance(entry, dict) else None
            if candidate and guard.inScope(candidate):
                retVal.add(candidate)
                if len(retVal) >= cap:
                    break
    except Exception as ex:
        logger.debug("host-scan: OTX feed failed (%s)" % getSafeExString(ex))

    return retVal


def virustotal(host, guard, cap=200):
    """
    VirusTotal (env-gated on VT_API_KEY). VirusTotal's v3 API requires an 'x-apikey' request
    header, which discovery._get() does not expose; rather than send a request that would only
    be rejected, this feed skips gracefully and returns empty. Never hard-fails.
    """

    retVal = set()
    try:
        if not os.environ.get("VT_API_KEY"):
            return retVal
        logger.debug("host-scan: VirusTotal feed skipped (discovery._get cannot set the "
                     "required 'x-apikey' header)")
    except Exception as ex:
        logger.debug("host-scan: VirusTotal feed failed (%s)" % getSafeExString(ex))

    return retVal


def github(host, guard, cap=100):
    """
    GitHub code search (env-gated on GITHUB_TOKEN). GitHub's search API requires an
    'Authorization' request header, which discovery._get() does not expose; without header
    auth the request is rate-limited/rejected, so this feed skips gracefully and returns
    empty. Never hard-fails.
    """

    retVal = set()
    try:
        if not os.environ.get("GITHUB_TOKEN"):
            return retVal
        logger.debug("host-scan: GitHub feed skipped (discovery._get cannot set the "
                     "required 'Authorization' header)")
    except Exception as ex:
        logger.debug("host-scan: GitHub feed failed (%s)" % getSafeExString(ex))

    return retVal


def collect(target, guard, limit=1000):
    """
    Aggregate every enabled passive feed for the target's host, union the results, keep only
    in-scope URLs carrying a testable query string, and cap the total at `limit`. urlscan,
    Common Crawl and OTX always run; VirusTotal and GitHub run only when their API key/token
    env var is set. Returns a set of URL strings; never raises.
    """

    retVal = set()

    try:
        host = _urllib.parse.urlparse(target).hostname or ""
        if not host:
            return retVal

        feeds = [urlscan, commoncrawl, otx]
        if os.environ.get("VT_API_KEY"):
            feeds.append(virustotal)
        if os.environ.get("GITHUB_TOKEN"):
            feeds.append(github)

        collected = set()
        for feed in feeds:
            try:
                collected |= feed(host, guard)
            except Exception as ex:
                logger.debug("host-scan: feed '%s' failed (%s)" % (feed.__name__, getSafeExString(ex)))

        for url in collected:
            if len(retVal) >= limit:
                break
            if guard.inScope(url) and re.search(discovery._HAS_PARAM_REGEX, url):
                retVal.add(url)
    except Exception as ex:
        logger.debug("host-scan: external feed aggregation failed (%s)" % getSafeExString(ex))
        return retVal

    if retVal:
        logger.info("host-scan: external feeds yielded %d parametrized URL(s)" % len(retVal))

    return retVal
