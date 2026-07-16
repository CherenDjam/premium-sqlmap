#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit tests for the host-scan package (lib/scanner). These pin the pure, network-free logic:
scope/allowlist matching, endpoint de-duplication, finding fingerprint/diff, severity/CVSS
enrichment, manifest round-trip, report formats (SARIF/CSV), REST path-parameter derivation,
second-order observe-URL heuristics, scan profiles, and parameter-mining place resolution.
"""

import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.data import conf
from lib.scanner import scope, allowlist, normalize, diff, enrich, manifest, formats
from lib.scanner import pathparams, secondorder, profiles, paramminer


def _t(url, method=None, data=None):
    return (url, method, data, None, None)


class TestScope(unittest.TestCase):
    def test_derive_and_match(self):
        rx = scope.deriveScopeRegex("http://www.target.com/app?id=1")
        self.assertTrue(re.search(rx, "http://api.target.com/x"))     # sub-domain in scope
        self.assertTrue(re.search(rx, "http://target.com/y"))         # apex in scope
        self.assertFalse(re.search(rx, "http://nottarget.com/"))      # boundary anchored
        self.assertFalse(re.search(rx, "http://target.com.evil.net/"))

    def test_guard_inscope(self):
        g = scope.ScopeGuard("http://target.com/")
        self.assertTrue(g.inScope("http://target.com/a?id=1"))
        self.assertFalse(g.inScope("http://evil.com/"))
        self.assertFalse(g.inScope(""))


class TestAllowlist(unittest.TestCase):
    def test_matches(self):
        entries = ["*.example.com", "10.0.0.0/8", "app.test.com/admin"]
        self.assertTrue(allowlist.matches("http://api.example.com/x", entries))
        self.assertTrue(allowlist.matches("http://example.com/", entries))
        self.assertFalse(allowlist.matches("http://evil.com/", entries))
        self.assertTrue(allowlist.matches("http://10.1.2.3/", entries))
        self.assertFalse(allowlist.matches("http://11.1.2.3/", entries))
        self.assertTrue(allowlist.matches("http://app.test.com/admin/x", entries))
        self.assertFalse(allowlist.matches("http://app.test.com/user", entries))

    def test_load_missing(self):
        self.assertEqual(allowlist.loadAllowlist(os.path.join(tempfile.gettempdir(), "no_such_allowlist_xyz.txt")), [])


class TestNormalizeDedup(unittest.TestCase):
    def test_dedup_key_ignores_values(self):
        k1 = normalize._dedupKey(_t("http://h/a?id=1"))
        k2 = normalize._dedupKey(_t("http://h/a?id=9"))
        k3 = normalize._dedupKey(_t("http://h/a?id=1&cat=2"))
        self.assertEqual(k1, k2)          # same path + param names -> same key
        self.assertNotEqual(k1, k3)       # different param set -> different key


class TestDiff(unittest.TestCase):
    def test_fingerprint_stable_across_values(self):
        f1 = {"url": "http://h/a?id=1", "place": "GET", "parameter": "id", "types": ["UNION query"]}
        f2 = {"url": "http://h/a?id=999", "place": "GET", "parameter": "id", "types": ["UNION query"]}
        self.assertEqual(diff.fingerprint(f1), diff.fingerprint(f2))

    def test_new_and_fixed(self):
        d = tempfile.mkdtemp()
        prev = os.path.join(d, "prev.json")
        old = {"url": "http://h/gone?id=1", "place": "GET", "parameter": "id", "types": ["UNION query"]}
        with open(prev, "w") as fh:
            json.dump({"findings": [old]}, fh)
        cur = [{"url": "http://h/new?id=1", "place": "GET", "parameter": "id", "types": ["UNION query"]}]
        result = diff.diffFindings(cur, prev)
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(result["counts"]["fixed"], 1)
        self.assertEqual(cur[0]["status"], "new")


class TestEnrich(unittest.TestCase):
    def test_severity_mapping(self):
        self.assertEqual(enrich.severityFor({"types": ["UNION query"]})[0], "Critical")
        self.assertEqual(enrich.severityFor({"types": ["error-based"]})[0], "Critical")
        self.assertEqual(enrich.severityFor({"types": ["time-based blind"]})[0], "High")

    def test_min_severity_filter(self):
        crit = {"url": "u", "place": "GET", "parameter": "id", "types": ["UNION query"]}
        blind = {"url": "u", "place": "GET", "parameter": "id", "types": ["time-based blind"]}
        enrich.enrichFinding(crit, None)
        enrich.enrichFinding(blind, None)
        saved = conf.get("minSeverity")
        try:
            conf.minSeverity = "critical"
            self.assertTrue(enrich.passesMinSeverity(crit))    # Critical passes 'critical'
            self.assertFalse(enrich.passesMinSeverity(blind))  # High is below 'critical'
        finally:
            conf.minSeverity = saved


class TestManifest(unittest.TestCase):
    def test_roundtrip_and_incremental(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "m.json")
        t1, t2 = _t("http://h/a?id=1"), _t("http://h/b?q=2")
        self.assertTrue(manifest.saveManifest(path, [t1]))
        loaded = manifest.loadManifest(path)
        # id=1 vs id=9 collapse to the same target (names, not values)
        self.assertEqual(manifest.filterNewTargets([_t("http://h/a?id=9"), t2], loaded), [t2])
        # loadTargets reconstructs the stored URL
        urls = [x[0] for x in manifest.loadTargets(loaded)]
        self.assertIn("http://h/a?id=1", urls)
        # saving again accumulates (union), does not overwrite
        manifest.saveManifest(path, [t2])
        self.assertEqual(len(manifest.loadManifest(path)["targets"]), 2)


class TestFormats(unittest.TestCase):
    REPORT = {
        "tool": "t", "target": "http://x/", "generated": "now", "elapsedSeconds": 1,
        "discovery": {"sources": {}, "targetsTested": 1, "minedParameters": {}, "notes": []},
        "vulnerableHosts": ["x"], "authenticated": None,
        "findings": [{"url": "http://x/a?id=1", "place": "GET", "parameter": "id",
                      "types": ["UNION query"], "dbms": "MySQL", "severity": "Critical",
                      "cvss": "CVSS:3.1/x", "cvssScore": 9.8, "curl": "curl x", "remediation": "fix"}],
        "findingsCount": 1, "otherFindings": [], "otherFindingsCount": 0,
    }

    def test_sarif_and_csv(self):
        d = tempfile.mkdtemp()
        written = formats.writeFormats(self.REPORT, os.path.join(d, "rep"), ["sarif", "csv"])
        self.assertEqual(len(written), 2)
        with open(os.path.join(d, "rep.sarif")) as fh:
            sarif = json.load(fh)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "sql-injection")
        with open(os.path.join(d, "rep.csv")) as fh:
            self.assertIn("URL", fh.readline())


class TestPathParams(unittest.TestCase):
    def test_looks_like_id_and_derive(self):
        self.assertTrue(pathparams.looksLikeId("42"))
        self.assertFalse(pathparams.looksLikeId("about"))
        targets = pathparams.derivePathParamTargets(["http://h/news/1", "http://h/news/2", "http://h/about"])
        marked = [t[0] for t in targets]
        self.assertTrue(any(u.startswith("http://h/news/1") and u.endswith("*") for u in marked))
        self.assertFalse(any("about" in u for u in marked))


class TestSecondOrder(unittest.TestCase):
    def test_pick_observe(self):
        targets = [_t("http://h/guestbook.php?name=1"), _t("http://h/list.php?id=1")]
        self.assertEqual(secondorder.pickObserveUrl(targets, "http://h/"), "http://h/list.php?id=1")
        self.assertTrue(secondorder.looksLikeWriteTarget(_t("http://h/guestbook.php?name=1")))


class TestProfiles(unittest.TestCase):
    def test_apply_and_no_override(self):
        saved = (conf.get("level"), conf.get("risk"), conf.get("technique"))
        try:
            conf.level = None
            conf.risk = None
            conf.technique = None
            profiles.applyProfile("deep")
            self.assertEqual(conf.level, 3)
            self.assertEqual(conf.risk, 2)
            conf.level = 5
            profiles.applyProfile("quick")
            self.assertEqual(conf.level, 5)     # user-set value never clobbered
        finally:
            conf.level, conf.risk, conf.technique = saved


class TestMinePlaces(unittest.TestCase):
    def test_resolution(self):
        saved = conf.get("minePlaces")
        try:
            conf.minePlaces = None
            self.assertEqual(paramminer.minePlacesList(), ["GET"])
            conf.minePlaces = "get,json,headers"
            self.assertEqual(paramminer.minePlacesList(), ["GET", "JSON", "HEADER"])
        finally:
            conf.minePlaces = saved


if __name__ == "__main__":
    unittest.main(verbosity=2)
