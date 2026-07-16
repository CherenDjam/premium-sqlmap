#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Persistence of a host-scan's discovered surface (RESUME + INCREMENTAL re-scan).

A big host-scan spends most of its time crawling and mining before a single injection is
tested, so re-running it from scratch is wasteful. This module writes a small JSON manifest
recording (a) a stable key for every target that was queued and (b) a stable fingerprint for
every confirmed finding. On the next run the manifest lets the scan RESUME without re-crawling
and, with --scan-new-only, do an INCREMENTAL re-scan that tests only endpoints never seen
before. Target identity reuses normalize._dedupKey (param NAMES, not values), so the same
endpoint with different query values collapses to one key. Everything here is defensive: on
any error it returns a safe default and never raises.
"""

import json
import os


def targetKey(target):
    """
    Return a stable string key for a kb.targets tuple (url, method, data, cookie, headers).

    Built from normalize._dedupKey so two requests to the same endpoint that differ only in
    parameter VALUES (e.g. ?id=1 vs ?id=9) collapse to the same key. Falls back to the raw URL
    (str(target[0])) if the tuple cannot be normalized.
    """

    try:
        from lib.scanner import normalize
        method, netloc, path, names, body = normalize._dedupKey(target)
        return "\x00".join([
            str(method or "GET"),
            str(netloc or ""),
            str(path or ""),
            ",".join(str(_) for _ in (names or ())),
            str(body or ""),
        ])
    except Exception:
        try:
            return str(target[0])
        except Exception:
            return str(target)


def loadManifest(path):
    """
    Load and return the manifest JSON at `path`.

    Returns {"seenTargets": [], "findings": []} if the path is None, the file is
    missing/unreadable, or the JSON is malformed. The returned dict is always guaranteed to have
    "seenTargets" and "findings" keys mapped to lists.
    """

    manifest = {"seenTargets": [], "findings": []}

    try:
        if path and os.path.isfile(path):
            with open(path, "rb") as f:
                data = json.loads(f.read().decode("utf-8", "replace"))
            if isinstance(data, dict):
                if isinstance(data.get("seenTargets"), list):
                    manifest["seenTargets"] = data["seenTargets"]
                if isinstance(data.get("findings"), list):
                    manifest["findings"] = data["findings"]
    except Exception:
        return {"seenTargets": [], "findings": []}

    return manifest


def saveManifest(path, targets, findings=None):
    """
    Write the manifest JSON to `path`, creating the parent directory if needed.

    The manifest stores {"seenTargets": [targetKey(t) for t in targets],
    "findings": [diff.fingerprint(f) for f in findings]}. `diff` is imported lazily; if it
    cannot be imported the findings list is stored empty. Returns True on success, False on any
    failure.
    """

    try:
        fingerprints = []
        for f in (findings or []):
            try:
                from lib.scanner import diff
                fingerprints.append(diff.fingerprint(f))
            except Exception:
                fingerprints = []
                break

        payload = {
            "seenTargets": [targetKey(t) for t in (targets or [])],
            "findings": fingerprints,
        }

        directory = os.path.dirname(path)
        if directory and not os.path.isdir(directory):
            os.makedirs(directory)

        with open(path, "wb") as f:
            f.write(json.dumps(payload, indent=4, sort_keys=False).encode("utf-8"))

        return True
    except Exception:
        return False


def filterNewTargets(targets, manifest):
    """
    Return the subset of `targets` whose targetKey is NOT already in manifest["seenTargets"].

    Used by the --scan-new-only incremental mode to test only endpoints never seen before. On
    any error the full `targets` list is returned unchanged (test everything rather than skip).
    """

    try:
        seen = set((manifest or {}).get("seenTargets", []) or [])
        return [t for t in (targets or []) if targetKey(t) not in seen]
    except Exception:
        return list(targets or [])


def mergeSeen(manifest, targets):
    """
    Return `manifest` with its "seenTargets" extended by the keys of `targets` (de-duplicated,
    original order preserved). The manifest is guaranteed to keep list-typed "seenTargets" and
    "findings" keys.
    """

    manifest = manifest if isinstance(manifest, dict) else {}
    try:
        seen = list(manifest.get("seenTargets", []) or [])
        existing = set(seen)
        for t in (targets or []):
            key = targetKey(t)
            if key not in existing:
                existing.add(key)
                seen.append(key)
        manifest["seenTargets"] = seen
        if not isinstance(manifest.get("findings"), list):
            manifest["findings"] = []
    except Exception:
        if not isinstance(manifest.get("seenTargets"), list):
            manifest["seenTargets"] = []
        if not isinstance(manifest.get("findings"), list):
            manifest["findings"] = []

    return manifest
