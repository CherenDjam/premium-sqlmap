#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Per-role (multi-identity) host-scanning.

The SAME target is scanned several times, once per identity (e.g. anonymous, user,
admin), so authorization-dependent SQL injection - a flaw reachable only for a given
role - is surfaced instead of missed. Each role is scanned in FULL isolation by reusing
the fleet machinery: runRoles() drives one `sqlmap.py --host-scan` subprocess per role
(via fleet.runFleet on a single-host list), each writing its own report into its own
directory. The per-role reports are then loaded and every finding is tagged with the
role that produced it, so a combined report shows which identity each injection needs.

Because it merely drives subprocess host-scans, this module lives OUTSIDE sqlmap's
option-init / conf-kb singleton flow; it is invoked from a small CLI entry point (the
orchestrator/main calls runRoles() when conf.scanRoles is set). Nothing here raises: a
role whose scan fails simply contributes an empty finding list.
"""

import json
import os
import sys
import time


# role-file auth key -> the sqlmap CLI flag that applies it (see lib/parse/cmdline.py)
_KEY_TO_FLAG = {
    "cookie": "--cookie",
    "bearer": "--scan-bearer",
    "header": "--scan-header",
    "login-url": "--scan-login-url",
    "login-data": "--scan-login-data",
}

# tolerant spellings mapped onto the canonical keys above
_KEY_ALIASES = {
    "cookies": "cookie",
    "token": "bearer",
    "jwt": "bearer",
    "headers": "header",
    "loginurl": "login-url",
    "login": "login-url",
    "logindata": "login-data",
    "data": "login-data",
}


def _log(message):
    """Emit a roles progress/diagnostic line to stderr (stdlib-only, no sqlmap logger)."""

    try:
        sys.stderr.write("%s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


def _clean(value):
    """Strip surrounding whitespace and a single layer of matching quotes from a value."""

    value = (value or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    return value


def _safeRoleName(name):
    """Return a filesystem-safe directory name derived from a role name."""

    name = (name or "").strip()
    chars = []
    for ch in name:
        if ch.isalnum() or ch in ("-", "."):
            chars.append(ch)
        else:
            chars.append("_")
    return "".join(chars).strip("._") or "role"


def _flagsFor(key, value):
    """
    Map one `key`/`value` auth pair onto its sqlmap CLI flags, or None if the key is
    unknown. A list/tuple value repeats the flag for every item.
    """

    norm = (key or "").strip().lower().replace(" ", "-").replace("_", "-")
    canon = _KEY_ALIASES.get(norm, norm)
    flag = _KEY_TO_FLAG.get(canon)
    if not flag:
        return None

    result = []
    if isinstance(value, (list, tuple)):
        for item in value:
            if item is None:
                continue
            result.extend([flag, _clean(str(item))])
    else:
        result.extend([flag, _clean(str(value))])
    return result


def _roleFromObject(obj, idx):
    """Build a {"name", "args"} role from a JSON role object. Returns None if unusable."""

    if not isinstance(obj, dict):
        return None

    name = str(obj.get("name") or obj.get("role") or ("role-%d" % idx)).strip() or ("role-%d" % idx)

    args = []
    # explicit pass-through flags, if provided
    for a in (obj.get("args") or []):
        if a is not None:
            args.append(str(a))

    for key, value in obj.items():
        if key in ("name", "role", "args"):
            continue
        if value is None:
            continue
        flags = _flagsFor(key, value)
        if flags:
            args.extend(flags)
        else:
            _log("roles: ignoring unknown auth key '%s' in role '%s'" % (key, name))

    return {"name": name, "args": args}


def _roleFromLine(line, idx):
    """
    Parse one `name = key:val; key:val` role line into {"name", "args"}.

    Keys are any of cookie|bearer|header|login-url|login-data. An empty spec (e.g.
    `anon =`) yields an anonymous role with args []. Returns None for a blank line.
    Values are split on the FIRST ':' only, so header/login-url values keep their colons.
    """

    line = (line or "").strip()
    if not line:
        return None

    if "=" in line:
        name, spec = line.split("=", 1)
    else:
        name, spec = line, ""

    name = name.strip() or ("role-%d" % idx)

    args = []
    for segment in spec.split(";"):
        segment = segment.strip()
        if not segment:
            continue
        if ":" not in segment:
            _log("roles: ignoring malformed auth spec '%s' in role '%s'" % (segment, name))
            continue
        key, value = segment.split(":", 1)
        flags = _flagsFor(key.strip(), value.strip())
        if flags:
            args.extend(flags)
        else:
            _log("roles: ignoring unknown auth key '%s' in role '%s'" % (key.strip(), name))

    return {"name": name, "args": args}


def _tryJson(text):
    """
    Parse `text` as a JSON array (or {"roles": [...]}, or a single object) of role
    objects. Returns the list of {"name", "args"} roles, or None if it isn't JSON.
    """

    try:
        data = json.loads(text)
    except Exception:
        return None

    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get("roles")
        if items is None:
            items = [data]
    else:
        return None

    if not isinstance(items, list):
        return None

    roles = []
    for idx, obj in enumerate(items):
        role = _roleFromObject(obj, idx)
        if role is not None:
            roles.append(role)
    return roles


def loadRoles(path):
    """
    Parse a roles file into a list of {"name": str, "args": [cli flags]} dicts.

    Two formats are accepted:

      * Simple lines, one role per non-comment line (lines starting with '#' are
        comments):
            anon =
            admin = login-url:http://h/login; login-data:user=admin&pass=x
            api   = bearer:TOKEN123
      * A JSON array of role objects (or {"roles": [...]}), e.g.:
            [{"name": "admin", "bearer": "TOK"}, {"name": "anon"}]

    An empty/anonymous role yields args []. Never raises: unreadable files or bad rows
    are logged and skipped.
    """

    roles = []
    if not path:
        return roles

    try:
        p = str(path).strip().strip('"\'')
        if not os.path.isfile(p):
            _log("roles: roles file not found '%s'" % p)
            return roles
        with open(p, "rb") as f:
            raw = f.read().decode("utf-8", "replace")
    except Exception as ex:
        _log("roles: could not read roles file '%s' (%s)" % (path, ex))
        return roles

    # a JSON document (array / object) takes precedence when it parses cleanly
    stripped = raw.strip()
    if stripped[:1] in ("[", "{"):
        parsed = _tryJson(stripped)
        if parsed is not None:
            return parsed

    # otherwise fall back to the simple one-role-per-line format
    for idx, line in enumerate(raw.splitlines()):
        if line.lstrip().startswith("#"):
            continue
        role = _roleFromLine(line, idx)
        if role is not None:
            roles.append(role)

    return roles


def runRoles(target, roles, workers=1, timeout=1800, extraArgs=None, outDir=None):
    """
    Scan `target` once per role, each in an isolated `sqlmap.py --host-scan` subprocess.

    For every role, fleet.runFleet([target], workers=1, ...) is invoked with the role's
    auth flags appended to extraArgs and its own output directory (<outDir>/<roleName>),
    so identities never share sqlmap's global conf/kb state. Each role's JSON report is
    then loaded and every finding is tagged with finding["role"] = <roleName>.

    Returns:
        {
            "target": target,
            "roles": [{"name", "reportJson", "findings": <int count>}, ...],
            "byRole": {roleName: [findings...]},
            "reportPaths": [<report json paths>],
        }

    Never raises: a role whose scan or report fails contributes findings [].
    """

    # imported lazily so loadRoles() stays usable without the full sqlmap stack
    from lib.scanner import fleet
    from lib.scanner import aggregate

    roles = list(roles or [])
    extraArgs = list(extraArgs or [])

    baseDir = os.path.abspath(outDir or os.path.join(os.getcwd(), "roles-output"))
    try:
        if not os.path.isdir(baseDir):
            os.makedirs(baseDir)
    except OSError:
        pass

    roleSummaries = []
    byRole = {}
    reportPaths = []

    for idx, role in enumerate(roles):
        role = role or {}
        name = str(role.get("name") or ("role-%d" % idx)).strip() or ("role-%d" % idx)
        roleArgs = list(role.get("args") or [])
        roleDir = os.path.join(baseDir, _safeRoleName(name))

        _log("roles: scanning target as role '%s'" % name)

        reportJson = None
        try:
            # workers=1: a single target per role, one isolated subprocess at a time
            results = fleet.runFleet(
                [target],
                workers=1,
                timeout=timeout,
                extraArgs=extraArgs + roleArgs,
                outDir=roleDir,
            )
            for r in (results or []):
                if r.get("reportJson"):
                    reportJson = r["reportJson"]
                    break
        except Exception as ex:
            _log("roles: error scanning role '%s' (%s)" % (name, ex))

        findings = []
        if reportJson:
            try:
                for report in aggregate.loadReports([reportJson]):
                    for finding in (report.get("findings") or []):
                        try:
                            finding["role"] = name
                        except Exception:
                            pass
                        findings.append(finding)
            except Exception as ex:
                _log("roles: could not load report for role '%s' (%s)" % (name, ex))
            reportPaths.append(reportJson)

        byRole[name] = findings
        roleSummaries.append({
            "name": name,
            "reportJson": reportJson,
            "findings": len(findings),
        })

    return {
        "target": target,
        "roles": roleSummaries,
        "byRole": byRole,
        "reportPaths": reportPaths,
    }


def writeRoleReport(result, base):
    """
    Write a combined role report (JSON/Markdown/HTML) from a runRoles() result.

    Findings from every role are merged (each already carrying finding["role"]) into a
    single dict that is shape-compatible with the report.py writers, then emitted via
    aggregate.writeAggregate(). Returns the list of written paths. Never raises.
    """

    from lib.scanner import aggregate

    result = result or {}
    byRole = result.get("byRole") or {}
    roleSummaries = result.get("roles") or []

    # merge findings in role order for stable output
    findings = []
    notes = []
    if roleSummaries:
        for summary in roleSummaries:
            name = summary.get("name")
            findings.extend(byRole.get(name) or [])
            notes.append("role '%s': %d finding(s)" % (name, summary.get("findings", 0)))
    else:
        for name, roleFindings in byRole.items():
            findings.extend(roleFindings or [])
            notes.append("role '%s': %d finding(s)" % (name, len(roleFindings or [])))

    combined = {
        "tool": "sqlmap host-scan (roles)",
        "target": result.get("target") or "roles scan",
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsedSeconds": None,
        "discovery": {
            "sources": {},
            "targetsTested": 0,
            "minedParameters": {},
            "notes": notes,
        },
        "vulnerableHosts": [],
        "authenticated": None,
        "findings": findings,
        "findingsCount": len(findings),
        "otherFindings": [],
        "otherFindingsCount": 0,
        # per-role roll-up (extra key; harmless to the report writers)
        "roles": roleSummaries,
    }

    return aggregate.writeAggregate(combined, base)
