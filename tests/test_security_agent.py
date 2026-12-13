import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security_agent import scanners  # noqa: E402
from security_agent.cli import (  # noqa: E402
    build_report,
    classify,
    classify_with_reason,
    validate_in_context,
    correlate,
    load_approved_false_positives,
    parse_unified_diff,
    to_markdown,
)
from security_agent.stride import map_stride  # noqa: E402

SAMPLE_DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -10,0 +11,2 @@ def x():
+    a = 1
+    b = 2
@@ -30 +32 @@ def y():
-old
+new
diff --git a/old.py b/old.py
--- a/old.py
+++ /dev/null
@@ -1,3 +0,0 @@
-gone
"""


class DiffParsingTests(unittest.TestCase):
    def test_collects_added_and_changed_lines_only(self):
        changed = parse_unified_diff(SAMPLE_DIFF)
        self.assertEqual(changed["app.py"], {11, 12, 32})

    def test_deleted_files_have_no_new_side_lines(self):
        changed = parse_unified_diff(SAMPLE_DIFF)
        self.assertNotIn("old.py", changed)


class StrideTests(unittest.TestCase):
    def test_sql_rule_maps_to_tampering_and_disclosure(self):
        categories, reason = map_stride({"rule": "B608", "title": "sql", "message": ""})
        self.assertEqual(categories, ["Tampering", "Information Disclosure"])
        self.assertTrue(reason)

    def test_unknown_rule_is_left_for_a_human(self):
        categories, _ = map_stride({"rule": "ZZ999", "title": "unknown", "message": ""})
        self.assertEqual(categories, ["Unclassified"])


class ValidationTests(unittest.TestCase):
    def test_low_confidence_low_severity_is_a_likely_false_positive(self):
        finding = {"file": "app.py", "rule": "B311", "severity": "low", "confidence": "low"}
        status, _ = classify(finding, [])
        self.assertEqual(status, "likely_false_positive")

    def test_only_human_approved_entries_suppress_findings(self):
        finding = {"file": "app.py", "rule": "B311", "severity": "high", "confidence": "high"}
        self.assertEqual(classify(finding, [])[0], "actionable")
        approved = [{"path": "app.py", "rule": "B311", "approved_by": "Zeina", "reason": "demo only"}]
        self.assertEqual(classify(finding, approved)[0], "approved_false_positive")

    def test_registry_ignores_entries_without_an_approver(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fp.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump([{"path": "app.py", "rule": "B311", "approved_by": "", "reason": "x"},
                           {"path": "app.py", "rule": "B608", "approved_by": "Roaa", "reason": "constant query"}], fh)
            entries = load_approved_false_positives(path)
        self.assertEqual([e["rule"] for e in entries], ["B608"])


class CorrelationTests(unittest.TestCase):
    def test_same_file_and_line_are_merged(self):
        findings = [
            {"scanner": "bandit", "file": "app.py", "line": 5, "rule": "B608", "title": "sql",
             "message": "m1", "severity": "medium", "confidence": "high"},
            {"scanner": "semgrep", "file": "app.py", "line": 5, "rule": "rules.sql-inj", "title": "sql-inj",
             "message": "m2", "severity": "high", "confidence": "medium"},
        ]
        groups = correlate(findings)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["sources"], ["bandit", "semgrep"])
        self.assertEqual(groups[0]["severity"], "high")
        self.assertEqual(groups[0]["confidence"], "high")


class ReportTests(unittest.TestCase):
    def test_findings_outside_changed_lines_are_excluded_and_skips_are_reported(self):
        changed = {"app.py": {5}}
        raw = [
            {"scanner": "bandit", "file": "app.py", "line": 5, "rule": "B201", "title": "debug",
             "message": "debug on", "severity": "high", "confidence": "high"},
            {"scanner": "bandit", "file": "app.py", "line": 99, "rule": "B201", "title": "debug",
             "message": "elsewhere", "severity": "high", "confidence": "high"},
        ]
        statuses = [scanners.ScanStatus("bandit", "ran", "2 raw results"),
                    scanners.ScanStatus("semgrep", "not_installed", "semgrep is not on PATH")]
        report = build_report("origin/main", "HEAD", changed, statuses, raw, [])
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["raw_outside_changed_lines"], 1)
        self.assertTrue(any(item.startswith("semgrep: not_installed") for item in report["not_scanned"]))
        self.assertEqual(report["findings"][0]["human_review_status"], "pending")
        self.assertIn("Human review", to_markdown(report))


class ScannerGracefulFailureTests(unittest.TestCase):
    def test_missing_bandit_is_reported_not_raised(self):
        original = scanners.shutil.which
        scanners.shutil.which = lambda name: None
        try:
            findings, status = scanners.run_bandit(["app.py"])
        finally:
            scanners.shutil.which = original
        self.assertEqual(findings, [])
        self.assertEqual(status.status, "not_installed")

    def test_no_python_files_is_skipped(self):
        _, status = scanners.run_semgrep([], "p/python")
        self.assertEqual(status.status, "skipped")


class ContextValidationTests(unittest.TestCase):
    def test_placeholder_query_is_a_likely_false_positive_with_a_reason(self):
        finding = {"file": "app.py", "line": 5, "rule": "B608", "severity": "medium", "confidence": "medium"}
        status, reason = validate_in_context(finding, 'db.execute("SELECT * FROM t WHERE id = ?", (cid,))')
        self.assertEqual(status, "likely_false_positive")
        self.assertIn("placeholders", reason)

    def test_string_built_query_stays_actionable(self):
        finding = {"file": "app.py", "line": 5, "rule": "B608", "severity": "medium", "confidence": "medium"}
        status, _ = validate_in_context(finding, 'db.execute(f"SELECT * FROM t WHERE id = {cid}")')
        self.assertEqual(status, "actionable")

    def test_assert_in_tests_is_not_actionable(self):
        finding = {"file": "tests/test_x.py", "line": 3, "rule": "B101", "severity": "low", "confidence": "high"}
        self.assertEqual(validate_in_context(finding, "assert x")[0], "likely_false_positive")

    def test_hardcoded_secret_read_from_environment_is_a_likely_false_positive(self):
        finding = {"file": "app.py", "line": 8, "rule": "B105", "severity": "low", "confidence": "medium"}
        status, _ = validate_in_context(finding, 'password = os.environ.get("PASSWORD")')
        self.assertEqual(status, "likely_false_positive")

    def test_forced_debug_mode_stays_actionable(self):
        finding = {"file": "app.py", "line": 9, "rule": "B201", "severity": "high", "confidence": "high"}
        self.assertEqual(validate_in_context(finding, "app.run(debug=True)")[0], "actionable")


class FalsePositiveScopeTests(unittest.TestCase):
    ENTRY = {"path": "app.py", "rule": "B311", "line": 10, "approved_by": "Roaa", "reason": "not a token"}

    def test_entry_scoped_to_a_line_does_not_hide_other_lines(self):
        other = {"file": "app.py", "line": 99, "rule": "B311", "severity": "high", "confidence": "high"}
        self.assertEqual(classify_with_reason(other, [self.ENTRY])[0], "actionable")
        same = dict(other, line=10)
        status, reason, _ = classify_with_reason(same, [self.ENTRY])
        self.assertEqual(status, "approved_false_positive")
        self.assertIn("Roaa", reason)

    def test_registry_ignores_entries_without_a_reason_or_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fp.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump([{"path": "app.py", "rule": "B311", "approved_by": "Roaa"},
                           {"rule": "B311", "approved_by": "Roaa", "reason": "x"},
                           self.ENTRY], fh)
            entries = load_approved_false_positives(path)
        self.assertEqual(len(entries), 1)

    def test_report_records_why_each_finding_was_classified(self):
        raw = [{"scanner": "bandit", "file": "app.py", "line": 5, "rule": "B201", "title": "debug",
                "message": "debug on", "severity": "high", "confidence": "high"}]
        report = build_report("a", "b", {"app.py": {5}}, [], raw, [])
        self.assertTrue(report["findings"][0]["validation_reason"])
        self.assertIn("Why:", to_markdown(report))


if __name__ == "__main__":
    unittest.main()
