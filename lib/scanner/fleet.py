#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Fleet mode: parallel host-scan orchestration.

runFleet() sweeps a large list of hosts by spawning bounded, isolated
`sqlmap.py --host-scan` subprocesses (one host per interpreter). Per-process isolation
sidesteps sqlmap's global conf/kb singletons, so hundreds of targets in a wide
bug-bounty scope can be scanned concurrently without cross-contamination. A threading
worker pool keeps at most `workers` scans alive at once; every host gets its own
per-scan timeout and its own report directory, and a crashing worker never brings the
pool down with it - a failed host simply yields a result dict with returncode != 0.
"""

from __future__ import print_function

import os
import subprocess
import sys
import threading
import time

try:
    import queue                     # Python 3
except ImportError:
    import Queue as queue            # Python 2.7


def _log(message):
    """Emit a fleet progress line to stderr (stdlib-only, no sqlmap logger dependency)."""

    try:
        sys.stderr.write("%s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


def _sqlmapPath():
    """Absolute path to the sqlmap.py entry point shipped at the repository root."""

    # lib/scanner/fleet.py -> repo root is three levels up (fleet.py, scanner, lib)
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(root, "sqlmap.py")


def _safeName(host):
    """
    Return a filesystem-safe directory name derived from a host/URL string.

    >>> _safeName('http://a.b.com:8080/x')
    'a.b.com_8080_x'
    """

    name = (host or "").strip()

    # drop a leading scheme like "http://" or "https://"
    if "://" in name:
        name = name.split("://", 1)[1]

    chars = []
    for ch in name:
        if ch.isalnum() or ch in ("-", "."):
            chars.append(ch)
        else:
            chars.append("_")

    result = "".join(chars).strip("._")
    return result or "host"


def _normalizeUrl(host):
    """Normalize a bare host into a URL by prepending http:// when no scheme is present."""

    host = (host or "").strip()
    if host and "://" not in host:
        host = "http://%s" % host
    return host


def _terminate(proc):
    """Best-effort kill of a subprocess (terminate, then hard kill)."""

    for killer in ("terminate", "kill"):
        fn = getattr(proc, killer, None)
        if fn is None:
            continue
        try:
            fn()
        except Exception:
            pass

        deadline = time.time() + 5
        while proc.poll() is None and time.time() < deadline:
            time.sleep(0.1)

        if proc.poll() is not None:
            break


def _waitWithTimeout(proc, timeout):
    """
    Wait for `proc`, killing it if it runs past `timeout` seconds.

    Returns a (returncode, timedOut) tuple. Implemented with polling so it stays
    Python 2.7 friendly (Popen.wait(timeout=...) is Python 3 only).
    """

    if not timeout or timeout <= 0:
        return proc.wait(), False

    deadline = time.time() + timeout
    while True:
        rc = proc.poll()
        if rc is not None:
            return rc, False

        if time.time() >= deadline:
            _terminate(proc)
            rc = proc.poll()
            return (rc if rc is not None else -1), True

        time.sleep(0.2)


def _scanHost(host, sqlmapPath, outDir, timeout, extraArgs, counterLock, state, total):
    """
    Run a single isolated `sqlmap.py --host-scan` subprocess for one host and return
    its result dict. Never raises: any failure is reported as returncode != 0.
    """

    url = _normalizeUrl(host)
    hostDir = os.path.join(outDir, _safeName(host))
    try:
        if not os.path.isdir(hostDir):
            os.makedirs(hostDir)
    except OSError:
        pass

    reportPrefix = os.path.join(hostDir, "report")
    reportJson = reportPrefix + ".json"
    logPath = os.path.join(hostDir, "scan.log")

    cmd = [
        sys.executable, sqlmapPath,
        "--host-scan",
        "-u", url,
        "--batch",
        "--i-am-authorized",
        "--scan-report", reportPrefix,
    ] + list(extraArgs or [])

    rc = 1
    timedOut = False
    proc = None
    outHandle = None

    try:
        # redirect the child's chatty output to a per-host log so the fleet console stays
        # readable; capturing to a real handle (never PIPE) also avoids a full-buffer deadlock
        try:
            outHandle = open(logPath, "wb")
        except (IOError, OSError):
            outHandle = open(os.devnull, "wb")

        proc = subprocess.Popen(
            cmd,
            stdout=outHandle,
            stderr=subprocess.STDOUT,
            cwd=os.path.dirname(sqlmapPath) or None,
        )

        rc, timedOut = _waitWithTimeout(proc, timeout)
    except Exception as ex:
        rc, timedOut = 1, False
        _log("fleet: error scanning %s (%s)" % (host, ex))
        if proc is not None and proc.poll() is None:
            _terminate(proc)
    finally:
        if outHandle is not None:
            try:
                outHandle.close()
            except Exception:
                pass

    report = reportJson if os.path.isfile(reportJson) else None

    with counterLock:
        state["done"] += 1
        _log("fleet: [%d/%d] finished %s (rc=%s)" % (state["done"], total, host, rc))

    return {
        "host": host,
        "returncode": rc,
        "reportJson": report,
        "timedOut": timedOut,
    }


def runFleet(hosts, workers=5, timeout=1800, extraArgs=None, outDir=None):
    """
    Scan a list of hosts in parallel via bounded, isolated `sqlmap.py --host-scan`
    subprocesses.

    hosts     - list of host/URL strings (each normalized to a URL; http:// prepended
                when no scheme is present).
    workers   - maximum number of concurrent subprocesses.
    timeout   - per-host timeout in seconds (the subprocess is killed if exceeded).
    extraArgs - extra arguments appended verbatim to every host-scan command line
                (e.g. --max-rps, --technique, --scan-sources, auth flags).
    outDir    - base output directory; each host writes to <outDir>/<safe-host>/.

    Returns a list of dicts, one per host:
        {"host": host, "returncode": rc, "reportJson": <path or None>, "timedOut": bool}
    """

    hosts = [h for h in (hosts or []) if h and h.strip()]
    extraArgs = list(extraArgs or [])
    total = len(hosts)

    outDir = os.path.abspath(outDir or os.path.join(os.getcwd(), "fleet-output"))
    try:
        if not os.path.isdir(outDir):
            os.makedirs(outDir)
    except OSError:
        pass

    if total == 0:
        _log("fleet: no hosts to scan")
        return []

    sqlmapPath = _sqlmapPath()
    if not os.path.isfile(sqlmapPath):
        _log("fleet: warning - sqlmap entry point not found at '%s'" % sqlmapPath)

    results = [None] * total
    work = queue.Queue()
    for i, host in enumerate(hosts):
        work.put((i, host))

    counterLock = threading.Lock()
    state = {"done": 0}

    def worker():
        while True:
            try:
                i, host = work.get_nowait()
            except queue.Empty:
                return

            try:
                results[i] = _scanHost(host, sqlmapPath, outDir, timeout, extraArgs, counterLock, state, total)
            except Exception as ex:
                # last-resort guard: a worker must never escape with an exception
                with counterLock:
                    state["done"] += 1
                    _log("fleet: [%d/%d] finished %s (rc=1)" % (state["done"], total, host))
                results[i] = {
                    "host": host,
                    "returncode": 1,
                    "reportJson": None,
                    "timedOut": False,
                    "error": str(ex),
                }
            finally:
                try:
                    work.task_done()
                except Exception:
                    pass

    nWorkers = max(1, min(int(workers) if workers else 1, total))
    threads = []
    for _ in range(nWorkers):
        t = threading.Thread(target=worker)
        t.daemon = True
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    return [r for r in results if r is not None]
