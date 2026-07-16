#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Real-time notification integrations for the host-scan reporter.

When a host-scan confirms one or more SQL injection paths, notify() pushes a short
alert to any chat/webhook destination the user has wired up (Slack, Discord, Telegram
or a generic JSON webhook). This exists for continuous bug-bounty monitoring: a scan
left running against a scope can ping the operator the moment a fresh vulnerability is
found instead of waiting for someone to read the report.

Every destination is entirely optional and gated by either a conf option or an
environment variable; with nothing configured the whole module is a silent no-op.
Everything here is best-effort and defensive - each send is wrapped in its own
try/except with a short timeout and never raises, so a broken webhook (bad URL,
network error, TLS problem) can never interrupt or break the scan pipeline.
"""

import json
import os

from lib.core.data import conf
from lib.core.data import logger


def _post(url, payload_dict, headers=None):
    """Best-effort stdlib-only JSON POST of payload_dict to url.

    Self-contained on urllib (mirrors lib/request/interactsh.py so it works regardless
    of sqlmap's request-stack init order); honours --proxy, uses a fixed 10s timeout and
    is tolerant of self-signed / otherwise imperfect TLS (destinations may be internal
    webhooks). Returns True on a 2xx response, otherwise False, and never raises."""

    try:
        import ssl
        try:
            from urllib.request import Request as _Request, build_opener, ProxyHandler, HTTPSHandler
        except ImportError:
            from urllib2 import Request as _Request, build_opener, ProxyHandler, HTTPSHandler

        finalHeaders = {"Content-Type": "application/json"}
        if headers:
            finalHeaders.update(headers)

        data = json.dumps(payload_dict)
        if not isinstance(data, bytes):
            data = data.encode("utf-8")

        handlers = []
        try:
            # Notifications are best-effort side channels, so tolerate imperfect TLS
            # (self-signed / internal webhook endpoints) rather than dropping the alert.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            handlers.append(HTTPSHandler(context=context))
        except Exception:
            pass
        if conf.get("proxy"):
            handlers.append(ProxyHandler({"http": conf.proxy, "https": conf.proxy}))

        request = _Request(url, data=data, headers=finalHeaders)
        response = build_opener(*handlers).open(request, timeout=10)

        code = getattr(response, "code", None)
        if code is None:
            try:
                code = response.getcode()
            except Exception:
                code = None
        return code is not None and 200 <= code < 300
    except Exception as ex:
        logger.debug("host-scan: notification POST to '%s' failed (%s)" % (url, str(ex)))
        return False


def buildSummary(report):
    """Return a concise multi-line text summary of a host-scan report."""

    try:
        report = report or {}
        findings = report.get("findings") or []
        target = report.get("target") or "target"
        count = report.get("findingsCount")
        if count is None:
            count = len(findings)

        newCount = sum(1 for f in findings if f.get("status") == "new")

        header = "sqlmap host-scan: %d SQL injection path(s) on %s" % (count, target)
        if newCount:
            header += " (%d new)" % newCount

        lines = [header]
        for f in findings:
            lines.append("- [%s] %s %s @ %s" % (
                f.get("severity") or "?", f.get("place") or "?",
                f.get("parameter") or "?", f.get("url") or "?"))
        return "\n".join(lines)
    except Exception as ex:
        logger.debug("host-scan: could not build notification summary (%s)" % str(ex))
        return "sqlmap host-scan: SQL injection finding(s) detected"


def notify(report):
    """Push a real-time alert about the report's findings to every configured destination.

    Which findings warrant an alert is controlled by conf.get("notifyOn"):
        "new" (default) - only findings whose status is "new" (from diff mode); if no
                          finding carries a status at all, every finding is treated as new
        "all"           - every finding

    Returns the list of destination names that were successfully notified (empty when
    nothing was configured or nothing warranted an alert). Never raises."""

    try:
        report = report or {}
        findings = report.get("findings") or []

        mode = (conf.get("notifyOn") or "new")
        try:
            mode = mode.lower()
        except Exception:
            mode = "new"

        if mode == "all":
            alerts = list(findings)
        else:
            hasStatus = any("status" in f for f in findings)
            if not hasStatus:
                alerts = list(findings)
            else:
                alerts = [f for f in findings if f.get("status") == "new"]

        if not alerts:
            return []

        summary = buildSummary(report)
        succeeded = []

        # Slack incoming webhook
        try:
            url = conf.get("notifySlack") or os.environ.get("SLACK_WEBHOOK_URL")
            if url and _post(url, {"text": summary}):
                succeeded.append("slack")
                logger.info("host-scan: notification sent to Slack")
        except Exception as ex:
            logger.debug("host-scan: Slack notification failed (%s)" % str(ex))

        # Discord webhook
        try:
            url = conf.get("notifyDiscord") or os.environ.get("DISCORD_WEBHOOK_URL")
            if url and _post(url, {"content": summary}):
                succeeded.append("discord")
                logger.info("host-scan: notification sent to Discord")
        except Exception as ex:
            logger.debug("host-scan: Discord notification failed (%s)" % str(ex))

        # Telegram bot sendMessage ("botTOKEN:CHATID" or env TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID)
        try:
            token = chatId = None
            spec = conf.get("notifyTelegram")
            if spec and ":" in spec:
                # split on the last ':' - Telegram tokens themselves contain a ':'
                token, chatId = spec.rsplit(":", 1)
            else:
                token = os.environ.get("TELEGRAM_BOT_TOKEN")
                chatId = os.environ.get("TELEGRAM_CHAT_ID")
            if token and chatId:
                url = "https://api.telegram.org/bot%s/sendMessage" % token
                if _post(url, {"chat_id": chatId, "text": summary}):
                    succeeded.append("telegram")
                    logger.info("host-scan: notification sent to Telegram")
        except Exception as ex:
            logger.debug("host-scan: Telegram notification failed (%s)" % str(ex))

        # Generic webhook - receives the full report JSON
        try:
            url = conf.get("notifyWebhook") or os.environ.get("SCAN_WEBHOOK_URL")
            if url and _post(url, report):
                succeeded.append("webhook")
                logger.info("host-scan: notification sent to webhook")
        except Exception as ex:
            logger.debug("host-scan: webhook notification failed (%s)" % str(ex))

        return succeeded
    except Exception as ex:
        logger.debug("host-scan: notification dispatch failed (%s)" % str(ex))
        return []
