"""Offline checks for the pass/fail rules in scripts/dependency_scan.py."""

import datetime
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import dependency_scan as scan

TODAY = datetime.date(2027, 1, 15)
PACKAGE = "org.example:lib"


class JudgeTests(unittest.TestCase):
    def verdict(self, severity="HIGH", scope="spark-nlp", expires=None, baseline=None):
        policy = {"fail_on": ["CRITICAL", "HIGH", "UNKNOWN"], "fail_scopes": ["spark-nlp"]}
        if expires:
            policy["exception"] = [{"id": "CVE-1", "package": PACKAGE, "reason": "r", "expires": expires}]
        finding = {"id": "GHSA-1", "aliases": ["CVE-1"], "package": PACKAGE, "severity": severity, "scope": scope}
        known = {(scope, "GHSA-1", PACKAGE): {"severity": baseline, "added": "2027-01-01"}} if baseline else {}
        return scan.judge(finding, policy, known, TODAY)[0]

    def test_threshold_and_scope(self):
        self.assertEqual(self.verdict("HIGH"), "blocking")
        self.assertEqual(self.verdict("UNKNOWN"), "blocking")
        self.assertEqual(self.verdict("MEDIUM"), "below-threshold")
        self.assertEqual(self.verdict("CRITICAL", scope="host"), "host-provided")

    def test_exception_holds_through_its_last_day_then_blocks(self):
        self.assertEqual(self.verdict(expires=TODAY), "exception")
        self.assertEqual(self.verdict(expires=TODAY - datetime.timedelta(days=1)), "blocking")

    def test_baseline_covers_known_severity_only(self):
        self.assertEqual(self.verdict("HIGH", baseline="HIGH"), "baseline")
        self.assertEqual(self.verdict("CRITICAL", baseline="HIGH"), "blocking")


class ParsingTests(unittest.TestCase):
    def test_dot_drops_evicted_versions_and_keeps_paths(self):
        selected, edges = scan.parse_dot(
            '"a:root:1"[label=<x> style=""]\n"b:mid:1"[label=<x> style=""]\n'
            '"c:leaf:1"[label=<x> style="dashed"]\n"c:leaf:2"[label=<x> style=""]\n'
            '"a:root:1" -> "b:mid:1"\n"b:mid:1" -> "c:leaf:1"\n')
        self.assertEqual(selected["c:leaf"], "2")
        self.assertEqual(scan.shortest_path(edges, "a:root", "c:leaf"), ["b:mid", "c:leaf"])

    def test_severity_prefers_label_then_score_then_unknown(self):
        self.assertEqual(scan.severity_of({"max_severity": "9.8"}, [{"database_specific": {"severity": "MODERATE"}}]), "MEDIUM")
        self.assertEqual(scan.severity_of({"max_severity": "7.5"}, [{}]), "HIGH")
        self.assertEqual(scan.severity_of({"max_severity": ""}, [{}]), "UNKNOWN")

    def test_committed_policy_is_valid(self):
        scan.load_policy()


if __name__ == "__main__":
    unittest.main()
