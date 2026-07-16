#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Passive subdomain enumeration for host-scan.

Given a single target, turn its apex domain into every discoverable live sub-domain so each
can be handed back to discovery as an additional seed. Multi-host scope is the real
force-multiplier for a bug-bounty style assessment: one '-u apex.com' fans out across
'api.apex.com', 'staging.apex.com', 'admin.apex.com', ... automatically.

Everything here is passive and best-effort. Candidate names come from two public OSINT
sources (crt.sh certificate transparency + AlienVault OTX passive DNS); liveness is a plain
DNS resolution. Every source is wrapped so that an error or an empty answer degrades to an
empty result and never aborts the scan, and DNS resolution never raises.
"""

import json
import socket

from lib.core.data import logger
from lib.core.common import getSafeExString
from lib.scanner import discovery
from thirdparty.six.moves import urllib as _urllib

# common second-level suffixes so 'a.b.example.co.uk' collapses to 'example.co.uk' rather
# than the meaningless 'co.uk'. Loose/best-effort - not a full public-suffix list.
MULTI_PART_TLDS = frozenset((
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "co.in", "net.in", "org.in", "firm.in", "gen.in",
    "co.za", "org.za", "web.za", "gov.za",
    "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.mx", "com.tr", "com.ar", "com.sg", "com.hk", "com.tw", "com.my",
    "com.pl", "com.ua", "com.ph", "com.vn", "com.co", "com.pk", "com.eg",
    "co.il", "co.id", "co.th", "co.ke", "co.ug",
))

# labels that flag a name as high-value (non-prod / infra) so it is probed first
INTERESTING_LABELS = frozenset((
    "api", "dev", "staging", "stage", "test", "admin", "internal", "intranet",
    "uat", "qa", "beta", "portal", "vpn", "git", "jenkins", "jira",
))

# DNS resolution ceiling (seconds); NXDOMAIN normally returns far faster, this only caps hangs
_RESOLVE_TIMEOUT = 2.0

# bound worst-case work: never attempt more than this many resolutions even for a huge
# candidate set. High-value names are sorted first, so the cap rarely costs a live host.
_RESOLVE_ATTEMPT_FLOOR = 300

# module-level liveness cache: host -> bool
_RESOLVE_CACHE = {}


def _hostOf(target):
    """Best-effort hostname from a URL or a bare host string ('' if none)."""

    if not target:
        return ""
    try:
        candidate = target if "://" in target else "http://%s" % target
        host = _urllib.parse.urlparse(candidate).hostname or ""
    except Exception:
        host = ""
    return host.strip(".").lower()


def deriveApex(target):
    """
    Reduce a target URL/host to a registrable-ish apex domain.

    'a.b.example.com'       -> 'example.com'
    'a.b.example.co.uk'     -> 'example.co.uk'
    'example.com'           -> 'example.com'

    Returns '' when there is no usable host. IP literals are returned unchanged (splitting
    them into "labels" would be meaningless).
    """

    host = _hostOf(target)
    if not host:
        return ""

    # leave IPv6 (contains ':') and dotted-quad IPv4 literals alone
    if ":" in host:
        return host
    labels = host.split(".")
    if labels and all(label.isdigit() for label in labels):
        return host

    if len(labels) <= 2:
        return host

    lastTwo = ".".join(labels[-2:])
    if lastTwo in MULTI_PART_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return lastTwo


def _clean(name):
    """Normalize one raw candidate: lowercase, trim, drop trailing dot and leading '*.'."""

    if not name:
        return ""
    name = name.strip().lower().strip(".")
    if name.startswith("*."):
        name = name[2:]
    return name


def _accept(name, apex):
    """Keep only non-wildcard names that are the apex itself or a sub-domain of it."""

    if not name or "*" in name:
        return False
    return name == apex or name.endswith("." + apex)


def _fromCrtSh(apex):
    """Certificate-transparency names from crt.sh (JSON list; may be newline-separated)."""

    retVal = []
    try:
        url = "https://crt.sh/?q=%%25.%s&output=json" % apex
        content, _ = discovery._get(url)
        if not content:
            return retVal
        rows = json.loads(content)
        for entry in rows if isinstance(rows, list) else []:
            value = entry.get("name_value") if isinstance(entry, dict) else None
            if not value:
                continue
            for line in value.splitlines():
                retVal.append(line)
    except Exception as ex:
        logger.debug("host-scan: crt.sh lookup for '%s' failed (%s)" % (apex, getSafeExString(ex)))
    return retVal


def _fromOtx(apex):
    """Passive-DNS hostnames from AlienVault OTX."""

    retVal = []
    try:
        url = "https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns" % apex
        content, _ = discovery._get(url)
        if not content:
            return retVal
        data = json.loads(content)
        records = data.get("passive_dns", []) if isinstance(data, dict) else []
        for rec in records:
            hostname = rec.get("hostname") if isinstance(rec, dict) else None
            if hostname:
                retVal.append(hostname)
    except Exception as ex:
        logger.debug("host-scan: OTX lookup for '%s' failed (%s)" % (apex, getSafeExString(ex)))
    return retVal


def passiveNames(apex):
    """
    Collect candidate hostnames under `apex` from the passive sources, cleaned and filtered
    to real in-apex sub-domains. Returns a de-duplicated set (empty on any failure).
    """

    retVal = set()
    if not apex:
        return retVal

    for raw in _fromCrtSh(apex) + _fromOtx(apex):
        name = _clean(raw)
        if _accept(name, apex):
            retVal.add(name)

    return retVal


def resolve(host):
    """
    True if `host` resolves via DNS within a short timeout, else False. Results are cached
    for the life of the process. Never raises.
    """

    if not host:
        return False
    if host in _RESOLVE_CACHE:
        return _RESOLVE_CACHE[host]

    alive = False
    old = None
    try:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(_RESOLVE_TIMEOUT)
        socket.getaddrinfo(host, None)
        alive = True
    except Exception:
        alive = False
    finally:
        try:
            socket.setdefaulttimeout(old)
        except Exception:
            pass

    _RESOLVE_CACHE[host] = alive
    return alive


def _priority(name):
    """Sort key: high-value (non-prod/infra) names first, then alphabetical for stability."""

    interesting = bool(set(name.split(".")) & INTERESTING_LABELS)
    return (0 if interesting else 1, name)


def enumerateSubdomains(target, guard=None, maxSubs=25):
    """
    Full passive sub-domain enumeration for `target`: derive the apex, gather candidate names,
    order the interesting ones first, keep the ones that resolve, and return up to `maxSubs`
    live hostnames (bare hostnames, NOT URLs) for the caller to use as extra discovery seeds.

    `guard`, when supplied, keeps enumeration inside the configured scope. Never raises.
    """

    try:
        apex = deriveApex(target)
        if not apex:
            return []

        names = passiveNames(apex)
        if not names:
            logger.info("host-scan: subdomain enumeration of '%s' found no candidates" % apex)
            return []

        ordered = sorted(names, key=_priority)

        # respect an explicit scope (best-effort; a guard error must not drop the whole run)
        if guard is not None:
            filtered = []
            for name in ordered:
                try:
                    if guard.inScope("http://%s/" % name):
                        filtered.append(name)
                except Exception:
                    filtered.append(name)
            ordered = filtered

        attemptCap = max(_RESOLVE_ATTEMPT_FLOOR, (maxSubs or 0) * 20)
        live = []
        attempts = 0
        for name in ordered:
            if len(live) >= maxSubs or attempts >= attemptCap:
                break
            attempts += 1
            if resolve(name):
                live.append(name)

        logger.info("host-scan: subdomain enumeration of '%s' - %d candidate(s), %d live (cap %d)"
                    % (apex, len(names), len(live), maxSubs))
        return live
    except Exception as ex:
        logger.debug("host-scan: subdomain enumeration failed (%s)" % getSafeExString(ex))
        return []
