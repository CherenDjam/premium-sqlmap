#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Independent re-verification of confirmed SQL injection findings.

A single confirmation pass can still yield the occasional false positive (unstable
responses, timing jitter, back-end recovery quirks), and those rejected reports are
exactly what gets bug-bounty submissions bounced. Before a finding reaches the report,
reVerifyFinding() re-runs sqlmap's OWN false-positive oracle
(lib.controller.checks.checkFalsePositives) one or more times and requires every round
to hold. This module never raises and is deliberately biased towards keeping findings:
on ANY internal error or uncertainty it returns True so a genuine finding is never
discarded - it only returns False when re-verification actively fails.
"""

from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger


def shouldVerify():
    """
    Returns True when finding re-verification is enabled (conf.verifyFindings).
    """

    try:
        return bool(conf.get("verifyFindings"))
    except Exception:
        return False


def reVerifyFinding(place, parameter, value, injection, rounds=None):
    """
    Re-confirms a single SQL injection finding using sqlmap's own false-positive
    oracle before it reaches the report.

    The finding is re-checked `rounds` times (default: conf.verifyFindings or 1). Every
    round must hold; if any round flags a false positive the finding is dropped (returns
    False). This is a false-positive reduction step, so it fails OPEN: any internal error
    or uncertainty results in True so that a real finding is never thrown away.

    Returns True if the finding is (re-)confirmed or cannot be safely disproved, False
    only when re-verification actively fails.
    """

    try:
        if rounds is None:
            rounds = conf.get("verifyFindings") or 1

        try:
            rounds = int(rounds)
        except (TypeError, ValueError):
            # unparsable configuration -> do not risk dropping a real finding
            return True

        # feature off / nothing to do -> keep the finding
        if rounds < 1:
            return True

        # imported lazily to avoid a circular import with lib.controller.checks
        from lib.controller.checks import checkFalsePositives

        # save whatever injection context is currently active and pin ours in place
        previous = kb.injection

        try:
            kb.injection = injection

            for _ in range(rounds):
                # checkFalsePositives() returns a truthy value (the injection / True) when
                # the point still holds, and a falsey value (None / False) when it looks
                # like a false positive
                if not checkFalsePositives(injection):
                    warnMsg = "finding on %s " % place
                    warnMsg += "parameter '%s' dropped as a likely false positive " % parameter
                    warnMsg += "(failed re-verification)"
                    logger.warning(warnMsg)
                    return False
        finally:
            # always restore the previous injection context
            kb.injection = previous

        infoMsg = "finding on %s " % place
        infoMsg += "parameter '%s' re-verified " % parameter
        infoMsg += "(%d/%d round%s held)" % (rounds, rounds, "s" if rounds != 1 else "")
        logger.info(infoMsg)

        return True

    except Exception:
        # bias towards keeping the finding on any unexpected error
        return True
