#
# Copyright 2025 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
"""Tests for the --repair-incomplete scan logic."""
import io
import json
import os
from unittest import mock

import fixtures
import testtools

from bandit.core import config
from bandit.core import constants
from bandit.core import issue
from bandit.core import manager


def make_plugin(name, test_id, checks, side_effect=None, issue_factory=None):
    """Build a minimal plugin-like function with bandit attributes."""

    def plugin(context, *args, **kwargs):
        plugin.calls += 1
        if side_effect is not None:
            side_effect(plugin.calls)
        if issue_factory is not None:
            return issue_factory()
        return None

    plugin.__name__ = name
    plugin._test_id = test_id
    plugin._checks = checks
    plugin.calls = 0
    return plugin


def install_fake_plugins(mgr, plugins):
    """Register plugin functions directly on a manager's test set."""
    mgr.b_ts.plugins = list(plugins)
    mgr.b_ts.tests = {}
    for plugin in plugins:
        for check in plugin._checks:
            mgr.b_ts.tests.setdefault(check, []).append(plugin)
    mgr._test_ids_by_name = {
        plugin.__name__: plugin._test_id for plugin in plugins
    }


def low_issue(text="found"):
    return issue.Issue(
        severity=constants.LOW,
        cwe=issue.Cwe.NOTSET,
        confidence=constants.LOW,
        text=text,
    )


class RepairManagerTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.temp_directory = self.useFixture(fixtures.TempDir()).path
        self.conf = config.BanditConfig()
        self.target = os.path.join(self.temp_directory, "target.py")
        with open(self.target, "w") as fd:
            fd.write("a()\nb()\n")

    def _manager(self):
        return manager.BanditManager(
            self.conf, "file", repair_incomplete=True
        )

    def _scan(self, mgr):
        mgr.discover_files([self.target], True)
        mgr.run_tests()

    def test_clean_scan_records_no_gaps(self):
        good = make_plugin(
            "good_rule", "B9001", ["Call"], issue_factory=low_issue
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [good])
        self._scan(mgr)

        self.assertEqual([], mgr.incomplete)
        self.assertEqual(2, len(mgr.results))
        self.assertEqual(2, good.calls)
        # loc is counted once, even though the source is visited twice
        self.assertEqual(2, mgr.metrics.data[self.target]["loc"])

    def test_failed_then_repaired_rule_keeps_repair_findings(self):
        def fail_first(call):
            if call == 1:
                raise RuntimeError("boom")

        flaky = make_plugin(
            "flaky_rule",
            "B9002",
            ["Call"],
            side_effect=fail_first,
            issue_factory=low_issue,
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [flaky])
        self._scan(mgr)

        self.assertEqual([], mgr.incomplete)
        # two calls in the initial scan, two again in the single repair pass
        self.assertEqual(4, flaky.calls)
        self.assertEqual(2, len(mgr.results))
        self.assertTrue(
            all(isinstance(r.fdata, io.BytesIO) for r in mgr.results)
        )

    def test_persistent_failure_records_single_incomplete_entry(self):
        def always_fail(call):
            raise RuntimeError("still broken")

        broken = make_plugin(
            "broken_rule", "B9003", ["Call"], side_effect=always_fail
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [broken])
        self._scan(mgr)

        self.assertEqual(
            [(self.target, "B9003", "plugin")], mgr.incomplete
        )
        self.assertEqual([], mgr.results)
        # one initial pass plus exactly one repair pass
        self.assertEqual(4, broken.calls)

    def test_exception_discards_every_finding_from_that_rule(self):
        def fail_on_second(call):
            if call == 2:
                raise RuntimeError("mid-file failure")

        partial = make_plugin(
            "partial_rule",
            "B9004",
            ["Call"],
            side_effect=fail_on_second,
            issue_factory=low_issue,
        )
        other = make_plugin(
            "other_rule", "B9005", ["Call"], issue_factory=low_issue
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [partial, other])
        self._scan(mgr)

        partial_ids = {r.test_id for r in mgr.results if r.test_id == "B9004"}
        other_ids = [r for r in mgr.results if r.test_id == "B9005"]
        # the initial partial finding was dropped; the clean repair
        # produced two findings instead
        self.assertEqual({"B9004"}, partial_ids)
        self.assertEqual(4, len([r for r in mgr.results]))
        self.assertEqual(2, len(other_ids))
        self.assertEqual([], mgr.incomplete)

    def test_other_rules_keep_their_initial_findings(self):
        def always_fail(call):
            raise RuntimeError("nope")

        broken = make_plugin(
            "broken_rule", "B9006", ["Call"], side_effect=always_fail
        )
        good = make_plugin(
            "good_rule", "B9007", ["Call"], issue_factory=low_issue
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [broken, good])
        self._scan(mgr)

        self.assertEqual(
            [(self.target, "B9006", "plugin")], mgr.incomplete
        )
        self.assertEqual(
            ["B9007", "B9007"],
            sorted(r.test_id for r in mgr.results),
        )

    def test_unreadable_file_records_read_gap(self):
        mgr = self._manager()
        mgr.files_list = [os.path.join(self.temp_directory, "missing.py")]
        mgr.run_tests()

        self.assertEqual(
            [
                (
                    os.path.join(self.temp_directory, "missing.py"),
                    None,
                    "read",
                )
            ],
            mgr.incomplete,
        )

    def test_unparseable_file_records_parse_gap_and_skips_repair(self):
        with open(self.target, "w") as fd:
            fd.write("def broken(\n")

        def always_fail(call):
            raise RuntimeError("must never run")

        broken = make_plugin(
            "broken_rule", "B9008", ["Call"], side_effect=always_fail
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [broken])
        self._scan(mgr)

        self.assertEqual([(self.target, None, "parse")], mgr.incomplete)
        self.assertEqual(0, broken.calls)
        self.assertIn(
            (self.target, "syntax error while parsing AST from file"),
            mgr.skipped,
        )

    def test_repair_uses_initial_source_snapshot(self):
        original = 'print("ORIGINAL")\n'
        rewritten = 'print("REWRITTEN")\n'
        with open(self.target, "w") as fd:
            fd.write(original)

        good = make_plugin(
            "good_rule", "B9009", ["Call"], issue_factory=low_issue
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [good])
        mgr.discover_files([self.target], True)

        original_parse = mgr._parse_file_repair

        def rewrite_after_initial(fname, source, new_files_list):
            result = original_parse(fname, source, new_files_list)
            with open(self.target, "w") as fd:
                fd.write(rewritten)
            return result

        with mock.patch.object(
            mgr, "_parse_file_repair", side_effect=rewrite_after_initial
        ):
            mgr.run_tests()

        self.assertEqual(1, len(mgr.results))
        code = mgr.results[0].get_code()
        self.assertIn("ORIGINAL", code)
        self.assertNotIn("REWRITTEN", code)

    def test_incomplete_entries_are_deduplicated(self):
        mgr = self._manager()
        mgr._record_incomplete("a.py", "B1", "plugin")
        mgr._record_incomplete("a.py", "B1", "plugin")
        mgr._record_incomplete("a.py", "B2", "plugin")
        self.assertEqual(
            [("a.py", "B1", "plugin"), ("a.py", "B2", "plugin")],
            mgr.incomplete,
        )

    def test_framework_exception_records_gap_and_skips_file(self):
        good = make_plugin(
            "good_rule", "B9013", ["Call"], issue_factory=low_issue
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [good])
        mgr.discover_files([self.target], True)

        with mock.patch(
            "bandit.core.node_visitor.BanditNodeVisitor.process",
            side_effect=ValueError("framework failure"),
        ):
            mgr.run_tests()

        self.assertEqual(
            [(self.target, None, "plugin")], mgr.incomplete
        )
        self.assertIn(
            (self.target, "exception while scanning file"), mgr.skipped
        )
        self.assertNotIn(self.target, mgr.files_list)
        self.assertEqual([], mgr.results)

    def test_repair_pass_failure_keeps_all_initial_gaps(self):
        def fail_first(call):
            if call == 1:
                raise RuntimeError("boom")

        flaky = make_plugin(
            "flaky_rule",
            "B9014",
            ["Call"],
            side_effect=fail_first,
            issue_factory=low_issue,
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [flaky])
        mgr.discover_files([self.target], True)

        from bandit.core import node_visitor

        real_process = node_visitor.BanditNodeVisitor.process
        calls = {"n": 0}

        def process_switch(self_visitor, data):
            calls["n"] += 1
            if calls["n"] == 2:
                # the repair visitor blows up at the framework level
                raise ValueError("repair framework failure")
            return real_process(self_visitor, data)

        with mock.patch.object(
            node_visitor.BanditNodeVisitor,
            "process",
            process_switch,
        ):
            mgr.run_tests()

        # the rule could not be repaired, so its gap remains and no
        # findings from the failed rule are kept
        self.assertEqual(
            [(self.target, "B9014", "plugin")], mgr.incomplete
        )
        self.assertEqual([], mgr.results)

    def test_metrics_count_only_retained_issues(self):
        def fail_on_second(call):
            if call == 2:
                raise RuntimeError("mid-file failure")

        partial = make_plugin(
            "partial_rule",
            "B9010",
            ["Call"],
            side_effect=fail_on_second,
            issue_factory=low_issue,
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [partial])
        self._scan(mgr)

        file_metrics = mgr.metrics.data[self.target]
        self.assertEqual(2, file_metrics["SEVERITY.LOW"])
        self.assertEqual(2, file_metrics["CONFIDENCE.LOW"])
        self.assertEqual(2, file_metrics["loc"])

    def test_nosec_metrics_come_from_initial_pass_only(self):
        nosec_target = os.path.join(self.temp_directory, "nosec.py")
        with open(nosec_target, "w") as fd:
            fd.write("a()  # nosec\n")

        suppressed = make_plugin(
            "suppressed_rule", "B9011", ["Call"], issue_factory=low_issue
        )
        mgr = self._manager()
        install_fake_plugins(mgr, [suppressed])
        mgr.ignore_nosec = False
        mgr.discover_files([nosec_target], True)
        mgr.run_tests()

        file_metrics = mgr.metrics.data[nosec_target]
        # one blanket nosec observed during the scan
        self.assertEqual(1, file_metrics["nosec"])
        self.assertEqual([], mgr.results)


class BaselineIncompleteTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.conf = config.BanditConfig()
        self.mgr = manager.BanditManager(self.conf, "file")

    def test_non_empty_incomplete_is_returned(self):
        data = json.dumps(
            {
                "results": [],
                "incomplete": [
                    {
                        "filename": "a.py",
                        "test_id": "B1",
                        "stage": "plugin",
                    }
                ],
            }
        )
        self.assertEqual(
            [
                {
                    "filename": "a.py",
                    "test_id": "B1",
                    "stage": "plugin",
                }
            ],
            self.mgr.populate_baseline_incomplete(data),
        )

    def test_empty_incomplete_is_accepted(self):
        data = json.dumps({"results": [], "incomplete": []})
        self.assertEqual([], self.mgr.populate_baseline_incomplete(data))

    def test_missing_incomplete_field_is_accepted(self):
        data = json.dumps({"results": []})
        self.assertIsNone(self.mgr.populate_baseline_incomplete(data))

    def test_unparseable_baseline_returns_none(self):
        self.assertIsNone(
            self.mgr.populate_baseline_incomplete("not json")
        )


class NonRepairModeTests(testtools.TestCase):
    def test_default_scan_path_is_unchanged(self):
        mgr = manager.BanditManager(config.BanditConfig(), "file")
        self.assertFalse(mgr.repair_incomplete)
        self.assertEqual([], mgr.incomplete)
        with mock.patch.object(
            manager.BanditManager, "_run_tests_with_repair"
        ) as repair_mock:
            mgr.files_list = []
            mgr.run_tests()
            repair_mock.assert_not_called()
