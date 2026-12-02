#
# Copyright 2025 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
"""Tests for rolling baseline handling in the manager and JSON formatter."""
import io
import json
import os

import fixtures
import testtools

from bandit.core import config
from bandit.core import constants
from bandit.core import issue
from bandit.core import manager
from bandit.core import rolling_baseline
from bandit.formatters import json as b_json


def make_report(issues, test_ids, ignore_nosec=False, incomplete=None):
    return {
        "results": [],
        "errors": [],
        "incomplete": incomplete or [],
        "baseline_inventory": {
            "test_ids": test_ids,
            "ignore_nosec": ignore_nosec,
            "issues": issues,
        },
    }


def inventory_entry(filename, test_id="B101", lineno=1, **extra):
    entry = {
        "filename": filename,
        "test_name": "assert_used",
        "test_id": test_id,
        "issue_severity": "LOW",
        "issue_cwe": {},
        "issue_confidence": "HIGH",
        "issue_text": "issue text",
        "line_number": lineno,
        "line_range": [lineno],
        "col_offset": 0,
        "end_col_offset": 0,
    }
    entry.update(extra)
    return entry


class RollingBaselineManagerTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.temp_directory = self.useFixture(fixtures.TempDir()).path
        self.mgr = manager.BanditManager(
            config.BanditConfig(), "file", rolling_baseline=True
        )
        self.test_ids = self.mgr.get_baseline_test_ids()

    def _write_report(self, name, report):
        path = os.path.join(self.temp_directory, name)
        with open(path, "w") as fd:
            json.dump(report, fd)
        return path

    def _make_file(self, name="target.py", content="a()\n"):
        path = os.path.join(self.temp_directory, name)
        with open(path, "w") as fd:
            fd.write(content)
        return path

    def test_get_baseline_test_ids_is_sorted(self):
        self.assertEqual(sorted(self.test_ids), self.test_ids)
        # blacklist IDs are expanded rather than reported as B001
        self.assertNotIn("B001", self.test_ids)
        self.assertIn("B101", self.test_ids)

    def test_load_uses_entries_for_scanned_files_only(self):
        scanned = self._make_file("scanned.py")
        other = inventory_entry("/tmp/other.py")
        report = make_report([inventory_entry(scanned), other], self.test_ids)
        path = self._write_report("old.json", report)

        self.mgr.files_list = [scanned]
        self.mgr.load_rolling_baseline(path)

        self.assertEqual([scanned], [i.fname for i in self.mgr.baseline])
        # The preserved entry is spooled, not kept in memory.
        self.assertEqual([other], list(self.mgr.iter_inventory_issues()))
        self.mgr.cleanup()

    def test_invalid_rule_set_raises(self):
        path = self._write_report(
            "old.json", make_report([], ["B101", "B102"])
        )
        self.mgr.files_list = []
        with self.assertRaises(rolling_baseline.InventoryError):
            self.mgr.load_rolling_baseline(path)

    def test_invalid_report_leaves_no_temp_file(self):
        path = self._write_report(
            "old.json",
            make_report([], self.test_ids, incomplete=[{"filename": "x"}]),
        )
        self.mgr.files_list = []
        before = set(os.listdir(self.temp_directory))
        with self.assertRaises(rolling_baseline.InventoryError):
            self.mgr.load_rolling_baseline(path)
        self.assertEqual(before, set(os.listdir(self.temp_directory)))
        self.assertIsNone(self.mgr._preserved_inventory)

    def test_cleanup_removes_spool(self):
        path = self._write_report(
            "old.json",
            make_report([inventory_entry("/tmp/other.py")], self.test_ids),
        )
        self.mgr.files_list = []
        self.mgr.load_rolling_baseline(path)
        spool = self.mgr._preserved_inventory
        self.assertTrue(os.path.exists(spool))
        self.mgr.cleanup()
        self.assertFalse(os.path.exists(spool))
        self.assertIsNone(self.mgr._preserved_inventory)

    def test_iter_inventory_issues_reports_results_first(self):
        path = self._write_report(
            "old.json",
            make_report([inventory_entry("/tmp/old.py")], self.test_ids),
        )
        self.mgr.files_list = []
        self.mgr.load_rolling_baseline(path)

        result = issue.Issue(
            severity=constants.LOW,
            confidence=constants.HIGH,
            text="new issue",
        )
        result.fname = "/tmp/new.py"
        result.test = "assert_used"
        result.test_id = "B101"
        result.lineno = 2
        result.linerange = [2]
        self.mgr.results.append(result)

        entries = list(self.mgr.iter_inventory_issues())
        self.assertEqual("/tmp/new.py", entries[0]["filename"])
        self.assertNotIn("code", entries[0])
        self.assertEqual([inventory_entry("/tmp/old.py")], entries[1:])
        self.mgr.cleanup()

    def test_baseline_filters_results_for_rescanned_file(self):
        path = self._write_report(
            "old.json",
            make_report([inventory_entry("/tmp/old.py")], self.test_ids),
        )
        self.mgr.files_list = ["/tmp/old.py"]
        self.mgr.load_rolling_baseline(path)
        problem = issue.Issue(
            severity=constants.LOW,
            confidence=constants.HIGH,
            text="issue text",
        )
        problem.fname = "/tmp/old.py"
        problem.test = "assert_used"
        problem.test_id = "B101"
        problem.lineno = 1
        problem.linerange = [1]
        self.mgr.results.append(problem)
        # The known issue matches the inventory, so nothing is reported.
        self.assertEqual(0, len(self.mgr.get_issue_list()))
        self.mgr.cleanup()


class RollingBaselineFormatterTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.temp_directory = self.useFixture(fixtures.TempDir()).path
        self.manager = manager.BanditManager(
            config.BanditConfig(), "file", rolling_baseline=True
        )
        self.manager.metrics = __import__(
            "bandit.core.metrics", fromlist=["Metrics"]
        ).Metrics()
        self.tmp_fname = os.path.join(self.temp_directory, "report.json")

    def _report(self):
        with open(self.tmp_fname, "w") as tmp_file:
            b_json.report(self.manager, tmp_file, constants.LOW, constants.LOW)
        with open(self.tmp_fname) as fd:
            return json.load(fd)

    def test_inventory_is_written(self):
        data = self._report()
        inventory = data["baseline_inventory"]
        self.assertEqual(
            self.manager.get_baseline_test_ids(), inventory["test_ids"]
        )
        self.assertIs(False, inventory["ignore_nosec"])
        self.assertEqual([], inventory["issues"])
        # the rest of the report is unchanged
        self.assertIn("results", data)
        self.assertIn("metrics", data)

    def test_inventory_entries_are_cleaned(self):
        result = issue.Issue(
            severity=constants.LOW,
            confidence=constants.HIGH,
            text="issue text",
        )
        result.fname = "/tmp/x.py"
        result.test = "assert_used"
        result.test_id = "B101"
        result.lineno = 3
        result.linerange = [3]
        self.manager.results.append(result)

        entry = self._report()["baseline_inventory"]["issues"][0]
        for field in rolling_baseline.FORBIDDEN_ISSUE_FIELDS:
            self.assertNotIn(field, entry)
        self.assertEqual("/tmp/x.py", entry["filename"])

    def test_inventory_ignores_thresholds(self):
        result = issue.Issue(
            severity=constants.HIGH,
            confidence=constants.HIGH,
            text="issue text",
        )
        result.fname = "/tmp/x.py"
        result.test = "assert_used"
        result.test_id = "B101"
        result.lineno = 3
        result.linerange = [3]
        self.manager.results.append(result)

        with open(self.tmp_fname, "w") as tmp_file:
            b_json.report(
                self.manager, tmp_file, constants.HIGH, constants.HIGH
            )
        with open(self.tmp_fname) as fd:
            data = json.load(fd)
        self.assertEqual(1, len(data["baseline_inventory"]["issues"]))
        self.assertEqual(1, len(data["results"]))

        with open(self.tmp_fname, "w") as tmp_file:
            b_json.report(self.manager, tmp_file, "UNDEFINED", "UNDEFINED")
        with open(self.tmp_fname) as fd:
            data = json.load(fd)
        self.assertEqual(1, len(data["baseline_inventory"]["issues"]))

    def test_no_inventory_when_gaps_remain(self):
        self.manager.incomplete = [("/tmp/x.py", None, "read")]
        data = self._report()
        self.assertNotIn("baseline_inventory", data)
        self.assertEqual(
            [{"filename": "/tmp/x.py", "test_id": None, "stage": "read"}],
            data["incomplete"],
        )

    def test_inventory_absent_without_flag(self):
        manager_without = manager.BanditManager(config.BanditConfig(), "file")
        manager_without.metrics = self.manager.metrics
        with open(self.tmp_fname, "w") as tmp_file:
            b_json.report(
                manager_without, tmp_file, constants.LOW, constants.LOW
            )
        with open(self.tmp_fname) as fd:
            data = json.load(fd)
        self.assertNotIn("baseline_inventory", data)

    def test_non_seekable_output_works(self):
        self.manager.results.append(
            issue.Issue(
                severity=constants.LOW,
                confidence=constants.HIGH,
                text="issue text",
            )
        )
        self.manager.results[0].fname = "/tmp/x.py"
        self.manager.results[0].test = "assert_used"
        self.manager.results[0].test_id = "B101"
        self.manager.results[0].lineno = 3
        self.manager.results[0].linerange = [3]

        class NonSeekable(io.StringIO):
            name = "report"

            def seekable(self):
                return False

            def close(self):
                # std streams stay usable after the formatter's ``with``
                # block; the test inspects the buffer afterwards
                pass

        out = NonSeekable()
        b_json.report(self.manager, out, constants.LOW, constants.LOW)
        data = json.loads(out.getvalue())
        self.assertIn("baseline_inventory", data)

    def test_preserved_entries_are_emitted_verbatim(self):
        preserved = inventory_entry("/tmp/old.py", line_number=7, col_offset=4)
        spool = os.path.join(self.temp_directory, "spool.jsonl")
        with open(spool, "w", encoding="utf-8") as fd:
            fd.write(json.dumps(preserved, sort_keys=True) + "\n")
        self.manager._preserved_inventory = spool

        data = self._report()
        self.assertEqual([preserved], data["baseline_inventory"]["issues"])
