#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Host-scan tuning profiles.

A single '--scan-profile {quick,standard,deep}' flag applies a coherent bundle of
engine + host-scan options so users don't have to hand-tune --level/--risk/--threads/
--crawl and friends for a typical assessment. Each profile is a small map of
conf option -> value.

The golden rule is non-destructive: a profile only ever *fills in* an option the user
did not already set on the command line. Any truthy value already present in `conf`
(because the user passed it explicitly) is left untouched, so '--scan-profile deep
--threads 2' still runs with 2 threads. Everything here is wrapped defensively and
never raises - a bad/misspelled profile just warns and proceeds with sqlmap defaults.
"""

from lib.core.data import conf
from lib.core.data import logger

# name -> {conf option: value}. Only the options a given profile actively tunes are
# listed; anything omitted falls back to sqlmap's own defaults.
PROFILES = {
    "quick": {
        "technique": "BEU",
        "level": 1,
        "risk": 1,
        "crawlDepth": 1,
        "verifyFindings": 1,
        "threads": 10,
        "scanSources": "crawl,robots,sitemap",
    },
    "standard": {
        "level": 1,
        "risk": 1,
        "crawlDepth": 2,
        "verifyFindings": 2,
        "threads": 5,
        "paramMine": True,
    },
    "deep": {
        "level": 3,
        "risk": 2,
        "crawlDepth": 3,
        "verifyFindings": 3,
        "threads": 5,
        "paramMine": True,
        "scanSubdomains": True,
    },
}

# short human-readable intent per profile, surfaced by describe()
_SUMMARIES = {
    "quick": "fast, low-noise surface sweep",
    "standard": "balanced host-wide assessment",
    "deep": "exhaustive, high-coverage deep scan",
}

# values that count as "user did not set this" - safe to fill from a profile. A truthy
# value already in conf means the user passed it explicitly, so we never clobber it.
_UNSET = (None, 0, "", False)


def applyProfile(name):
    """
    Fill unset conf options from the named profile ('quick'/'standard'/'deep'),
    without ever overriding anything the user set explicitly on the command line.

    Returns None. Never raises: an unknown name warns and returns.
    """

    try:
        if not name:
            return

        key = name.strip().lower()
        profile = PROFILES.get(key)

        if not profile:
            logger.warning("unknown scan profile '%s' (choose from: %s)" % (name, ", ".join(sorted(PROFILES))))
            return

        logger.info("host-scan: %s" % describe(key))

        filled = []
        for opt, value in profile.items():
            # only fill when the user has not already set a (truthy) value for this option
            if conf.get(opt) in _UNSET:
                setattr(conf, opt, value)
                filled.append("%s=%s" % (opt, value))

        if filled:
            logger.info("scan profile '%s' applied (%s)" % (key, ", ".join(sorted(filled))))
        else:
            logger.info("scan profile '%s' applied (all options already set on command line)" % key)

    except Exception as ex:
        logger.warning("failed to apply scan profile '%s' (%s)" % (name, ex))


def describe(name):
    """
    Return a one-line, human-readable summary of a profile (name, intent and the
    exact options it tunes). Returns an empty string on no/invalid input; never raises.
    """

    try:
        if not name:
            return ""

        key = name.strip().lower()
        profile = PROFILES.get(key)

        if not profile:
            return "unknown scan profile '%s'" % name

        opts = ", ".join("%s=%s" % (opt, profile[opt]) for opt in sorted(profile))
        return "%s: %s (%s)" % (key, _SUMMARIES.get(key, ""), opts)

    except Exception as ex:
        logger.warning("failed to describe scan profile '%s' (%s)" % (name, ex))
        return ""
