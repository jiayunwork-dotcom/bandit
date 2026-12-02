#
# Copyright 2026 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
"""Tests for the --waiver-policy loading and scan integration."""
import io
import json
import os

import fixtures
import testtools

from bandit.core import config
from bandit.core import constants
from bandit.core import issue
from bandit.core import manager
from bandit.core import waiver


def low_issue(text="found"):
    return issue.Issue(
        severity=constants.LOW,
        cwe=issue.Cwe.NOTSET,
        confidence=constants.LOW,
        text=text,
    )


def make_plugin(name, test_id, checks, issue_factory=None):
    """Build a minimal plugin-like function with bandit attributes."""

    def plugin(context, *args, **kwargs):
        plugin.calls += 1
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


class WaiverCommentParsingTests(testtools.TestCase):
    def test_exact_strict_comment_is_recognised(self):
        self.assertEqual(
            "W1", waiver.parse_waiver_comment("# nosec: waiver=W1")
        )
        self.assertEqual(
            "a-b_c-9",
            waiver.parse_waiver_comment("# nosec: waiver=a-b_c-9"),
        )

    def test_surrounding_whitespace_is_stripped(self):
        self.assertEqual(
            "W1",
            waiver.parse_waiver_comment("  # nosec: waiver=W1\t\n"),
        )
        self.assertEqual(
            "W1",
            waiver.parse_waiver_comment("\t# nosec: waiver=W1 "),
        )

    def test_near_miss_spellings_are_not_recognised(self):
        invalid_comments = [
            "#nosec: waiver=W1",  # no space after '#'
            "# nosec:  waiver=W1",  # two spaces after colon
            "# nosec: waiver=W1 # note",  # extra trailing comment
            "# nosec: waiver=",  # missing id
            "# nosec: waiver=bad id!",  # illegal id characters
            "# nosec waiver=W1",  # missing colon
            "# nosect: waiver=W1",  # different keyword
            "# nosec: waiver=W1\x00",  # stray control character
            "x = 1  # nosec: waiver=W1",  # code prefix never appears in token
        ]
        for comment in invalid_comments:
            self.assertIsNone(waiver.parse_waiver_comment(comment), comment)

    def test_trailing_whitespace_is_accepted(self):
        # token values may carry trailing spaces before the newline
        self.assertEqual(
            "W1", waiver.parse_waiver_comment("# nosec: waiver=W1   ")
        )

    def test_non_string_returns_none(self):
        self.assertIsNone(waiver.parse_waiver_comment(None))
        self.assertIsNone(waiver.parse_waiver_comment(123))


class WaiverPolicyLoadingTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.temp_directory = self.useFixture(fixtures.TempDir()).path

    def _write_policy(self, content, name="policy.json", binary=False):
        path = os.path.join(self.temp_directory, name)
        mode = "wb" if binary else "w"
        with open(path, mode) as fd:
            fd.write(content)
        return path

    def test_valid_policy(self):
        path = self._write_policy(json.dumps({"W-1": "B603", "W_2": "B602"}))
        policy = waiver.load_waiver_policy(path)
        self.assertEqual({"W-1": "B603", "W_2": "B602"}, policy.policy)

    def test_missing_file(self):
        self.assertRaises(
            waiver.WaiverPolicyError,
            waiver.load_waiver_policy,
            os.path.join(self.temp_directory, "missing.json"),
        )

    def test_directory_path(self):
        self.assertRaises(
            waiver.WaiverPolicyError,
            waiver.load_waiver_policy,
            self.temp_directory,
        )

    def test_invalid_json(self):
        path = self._write_policy("{not json")
        self.assertRaises(
            waiver.WaiverPolicyError, waiver.load_waiver_policy, path
        )

    def test_non_object_json(self):
        for content in ("[]", '"string"', "123", "null", "true"):
            path = self._write_policy(content, name=f"p_{content}.json")
            self.assertRaises(
                waiver.WaiverPolicyError,
                waiver.load_waiver_policy,
                path,
            )

    def test_duplicate_keys_rejected(self):
        path = self._write_policy('{"W1": "B603", "W1": "B602"}')
        error = self.assertRaises(
            waiver.WaiverPolicyError, waiver.load_waiver_policy, path
        )
        self.assertIn("duplicate key", str(error))

    def test_duplicate_nested_keys_rejected(self):
        path = self._write_policy('{"W1": "B603", "nested": {"a": 1, "a": 2}}')
        self.assertRaises(
            waiver.WaiverPolicyError, waiver.load_waiver_policy, path
        )

    def test_bad_key_pattern(self):
        for key in ("bad key", "W@1", "", "é", "a.b"):
            path = self._write_policy(
                json.dumps({key: "B603"}), name=f"key_{len(key)}.json"
            )
            self.assertRaises(
                waiver.WaiverPolicyError,
                waiver.load_waiver_policy,
                path,
            )

    def test_unregistered_rule_id(self):
        path = self._write_policy(json.dumps({"W1": "B9999"}))
        self.assertRaises(
            waiver.WaiverPolicyError, waiver.load_waiver_policy, path
        )

    def test_non_string_rule_id(self):
        path = self._write_policy(json.dumps({"W1": 603}))
        self.assertRaises(
            waiver.WaiverPolicyError, waiver.load_waiver_policy, path
        )

    def test_non_utf8_bytes(self):
        path = self._write_policy(b'{"W1": "B603"}\xff', binary=True)
        self.assertRaises(
            waiver.WaiverPolicyError, waiver.load_waiver_policy, path
        )


class WaiverStatusTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.policy = waiver.WaiverPolicy(
            {"A": "B603", "B": "B602", "C": "B101"}
        )

    def test_status_counts(self):
        occurrences = {
            "A": [("f.py", 1)],
            "B": [("f.py", 2), ("g.py", 3)],
            # C absent
        }
        self.assertEqual(
            {
                "A": waiver.STATUS_ACTIVE,
                "B": waiver.STATUS_DUPLICATE,
                "C": waiver.STATUS_UNUSED,
            },
            self.policy.statuses(occurrences),
        )

    def test_blocked_overrides_all_statuses(self):
        occurrences = {"A": [("f.py", 1)]}
        self.assertEqual(
            {
                "A": waiver.STATUS_BLOCKED,
                "B": waiver.STATUS_BLOCKED,
                "C": waiver.STATUS_BLOCKED,
            },
            self.policy.statuses(occurrences, blocked=True),
        )
        self.assertEqual(
            set(), self.policy.active_exemptions(occurrences, blocked=True)
        )

    def test_active_exemption_requires_matching_file_line_and_rule(self):
        occurrences = {"A": [("f.py", 7)]}
        exemptions = self.policy.active_exemptions(occurrences)
        self.assertEqual({("f.py", 7, "B603")}, exemptions)
        # a different file/line or rule is not exempted
        self.assertNotIn(("g.py", 7, "B603"), exemptions)
        self.assertNotIn(("f.py", 8, "B603"), exemptions)
        self.assertNotIn(("f.py", 7, "B602"), exemptions)

    def test_duplicate_key_never_exempts(self):
        occurrences = {"A": [("f.py", 1), ("g.py", 2)]}
        self.assertEqual(set(), self.policy.active_exemptions(occurrences))


class WaiverManagerIntegrationTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.temp_directory = self.useFixture(fixtures.TempDir()).path
        self.conf = config.BanditConfig()

    def _manager(self, policy_mapping=None, repair=False):
        policy = (
            waiver.WaiverPolicy(policy_mapping or {"W1": "B603"})
            if policy_mapping is not None
            else None
        )
        return manager.BanditManager(
            self.conf,
            "file",
            repair_incomplete=repair,
            waiver_policy=policy,
        )

    def _write(self, name, content):
        path = os.path.join(self.temp_directory, name)
        with open(path, "w") as fd:
            fd.write(content)
        return path

    def _scan(self, mgr, *paths):
        mgr.discover_files(list(paths), True)
        mgr.run_tests()

    def test_unique_waiver_removes_matching_issue_and_metrics(self):
        target = self._write(
            "unique.py",
            "a()  # nosec: waiver=W1\nb()\n",
        )
        rule = make_plugin("rule_a", "B603", ["Call"], low_issue)
        mgr = self._manager({"W1": "B603"})
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, target)

        self.assertEqual({"W1": "active"}, mgr.waiver_status)
        # the line-1 issue is waived; the line-2 issue remains
        self.assertEqual([2], [r.lineno for r in mgr.results])
        file_metrics = mgr.metrics.data[target]
        self.assertEqual(1, file_metrics["skipped_tests"])
        self.assertEqual(0, file_metrics["nosec"])
        self.assertEqual(1, file_metrics["SEVERITY.LOW"])
        self.assertEqual(1, file_metrics["CONFIDENCE.LOW"])
        totals = mgr.metrics.data["_totals"]
        self.assertEqual(1, totals["skipped_tests"])
        self.assertEqual(0, totals["nosec"])
        self.assertEqual(1, totals["SEVERITY.LOW"])

    def test_waiver_does_not_match_different_rule(self):
        target = self._write("other_rule.py", "a()  # nosec: waiver=W1\n")
        rule = make_plugin("rule_b", "B602", ["Call"], low_issue)
        mgr = self._manager({"W1": "B603"})
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, target)

        self.assertEqual({"W1": "active"}, mgr.waiver_status)
        # the marker maps to B603 but the finding is B602 -> kept
        self.assertEqual(1, len(mgr.results))
        self.assertEqual(0, mgr.metrics.data[target]["skipped_tests"])

    def test_duplicate_key_reports_all_occurrence_issues(self):
        first = self._write("copy_a.py", "a()  # nosec: waiver=WDUP\n")
        second = self._write("copy_b.py", "b()  # nosec: waiver=WDUP\n")
        rule = make_plugin("rule_d", "B603", ["Call"], low_issue)
        mgr = self._manager({"WDUP": "B603"})
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, first, second)

        self.assertEqual({"WDUP": "duplicate"}, mgr.waiver_status)
        self.assertEqual(2, len(mgr.results))
        self.assertEqual(0, mgr.metrics.data["_totals"]["skipped_tests"])

    def test_duplicate_key_with_alert_free_copy_still_reports(self):
        alerting = self._write("alerting.py", "a()  # nosec: waiver=WCOPY\n")
        # the copied marker sits on a comment-only line with no plugin hit
        inert = self._write(
            "inert.py",
            "# nosec: waiver=WCOPY\nprint('nothing relevant')\n",
        )
        rule = make_plugin("rule_c", "B603", ["Call"], low_issue)
        mgr = self._manager({"WCOPY": "B603"})
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, alerting, inert)

        self.assertEqual({"WCOPY": "duplicate"}, mgr.waiver_status)
        reported = [
            (r.fname, r.lineno) for r in mgr.results if r.test_id == "B603"
        ]
        self.assertIn((alerting, 1), reported)
        # the alerting line's issue was not waived
        self.assertEqual(0, mgr.metrics.data["_totals"]["skipped_tests"])

    def test_unused_key_keeps_issue(self):
        target = self._write("unused.py", "a()\n")
        rule = make_plugin("rule_u", "B603", ["Call"], low_issue)
        mgr = self._manager({"WUNUSED": "B603"})
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, target)

        self.assertEqual({"WUNUSED": "unused"}, mgr.waiver_status)
        self.assertEqual(1, len(mgr.results))
        self.assertEqual(0, mgr.metrics.data[target]["skipped_tests"])

    def test_legacy_nosec_comments_do_not_suppress_in_waiver_mode(self):
        target = self._write(
            "legacy.py",
            "a()  # nosec\nb()  # nosec B603\n",
        )
        rule = make_plugin("rule_n", "B603", ["Call"], low_issue)
        mgr = self._manager({"W1": "B603"})
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, target)

        self.assertEqual({"W1": "unused"}, mgr.waiver_status)
        self.assertEqual(2, len(mgr.results))
        file_metrics = mgr.metrics.data[target]
        self.assertEqual(0, file_metrics["nosec"])
        self.assertEqual(0, file_metrics["skipped_tests"])

    def test_tokenize_failure_blocks_all_waivers(self):
        good = self._write("good.py", "a()  # nosec: waiver=W1\n")
        broken = self._write(
            "broken.py",
            '# nosec: waiver=W2\nx = """unterminated\n',
        )
        rule = make_plugin("rule_t", "B603", ["Call"], low_issue)
        mgr = self._manager({"W1": "B603", "W2": "B603"})
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, good, broken)

        self.assertTrue(mgr.waiver_blocked)
        self.assertEqual({"W1": "blocked", "W2": "blocked"}, mgr.waiver_status)
        # the unique W1 waiver on good.py is invalidated: its issue stays
        good_issues = [r for r in mgr.results if r.fname == good]
        self.assertEqual(1, len(good_issues))
        self.assertEqual(0, mgr.metrics.data["_totals"]["skipped_tests"])
        self.assertIn(
            (broken, "syntax error while parsing AST from file"),
            mgr.skipped,
        )

    def test_unreadable_file_blocks_all_waivers(self):
        good = self._write("good.py", "a()  # nosec: waiver=W1\n")
        missing = os.path.join(self.temp_directory, "missing.py")
        rule = make_plugin("rule_r", "B603", ["Call"], low_issue)
        mgr = self._manager({"W1": "B603"})
        install_fake_plugins(mgr, [rule])
        mgr.files_list = [good, missing]
        mgr.run_tests()

        self.assertTrue(mgr.waiver_blocked)
        self.assertEqual({"W1": "blocked"}, mgr.waiver_status)
        self.assertEqual(1, len(mgr.results))
        self.assertTrue(any(fname == missing for fname, _ in mgr.skipped))

    def test_each_path_counted_once_for_duplicate_target(self):
        target = self._write("once.py", "a()  # nosec: waiver=W1\n")
        rule = make_plugin("rule_o", "B603", ["Call"], low_issue)
        mgr = self._manager({"W1": "B603"})
        install_fake_plugins(mgr, [rule])
        mgr.discover_files([target, target], True)
        self.assertEqual([target], mgr.files_list)
        mgr.run_tests()

        self.assertEqual({"W1": "active"}, mgr.waiver_status)
        self.assertEqual([(target, 1)], mgr.waiver_occurrences["W1"])
        self.assertEqual([], mgr.results)

    def test_repair_pass_does_not_recount_waivers(self):
        target = self._write(
            "repair.py",
            "a()  # nosec: waiver=W1\nb()\n",
        )

        def flaky_plugin(context, *args, **kwargs):
            flaky_plugin.calls += 1
            if flaky_plugin.calls == 1:
                raise RuntimeError("boom")
            return low_issue()

        flaky_plugin.__name__ = "flaky_rule"
        flaky_plugin._test_id = "B9002"
        flaky_plugin._checks = ["Call"]
        flaky_plugin.calls = 0

        mgr = self._manager({"W1": "B9002"}, repair=True)
        install_fake_plugins(mgr, [flaky_plugin])
        self._scan(mgr, target)

        # initial pass (2 calls) plus one repair pass (2 calls)
        self.assertEqual(4, flaky_plugin.calls)
        # the marker was extracted exactly once, during the initial pass
        self.assertEqual([(target, 1)], mgr.waiver_occurrences["W1"])
        self.assertEqual({"W1": "active"}, mgr.waiver_status)
        # the line-1 repaired issue is waived; line 2 remains
        self.assertEqual([2], [r.lineno for r in mgr.results])
        self.assertEqual(1, mgr.metrics.data[target]["skipped_tests"])
        self.assertEqual([], mgr.incomplete)

    def test_retained_code_uses_first_read_bytes_after_disk_change(self):
        target = self._write(
            "snapshot.py",
            'print("ORIGINAL-WAIVER-SNAPSHOT")\n',
        )
        rule = make_plugin("rule_s", "B603", ["Call"], low_issue)
        mgr = self._manager({"WUNUSED": "B603"})
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, target)

        self.assertEqual(1, len(mgr.results))
        result = mgr.results[0]
        self.assertIsInstance(result.fdata, io.BytesIO)
        # change the file after the scan; reported code must stay snapshotted
        with open(target, "w") as fd:
            fd.write('print("REWRITTEN-AFTER-SCAN")\n')
        code = result.get_code()
        self.assertIn("ORIGINAL-WAIVER-SNAPSHOT", code)
        self.assertNotIn("REWRITTEN-AFTER-SCAN", code)

    def test_disabled_feature_keeps_original_behavior(self):
        target = self._write("plain.py", "a()  # ordinary comment\n")
        rule = make_plugin("rule_p", "B603", ["Call"], low_issue)
        mgr = self._manager(policy_mapping=None)
        install_fake_plugins(mgr, [rule])
        self._scan(mgr, target)

        self.assertIsNone(mgr.waiver_status)
        # without the feature the scan pipeline is unchanged and the
        # unrelated comment does not suppress anything
        self.assertEqual(1, len(mgr.results))
        self.assertEqual(0, mgr.metrics.data[target]["nosec"])
        self.assertEqual(0, mgr.metrics.data[target]["skipped_tests"])


class WaiverJsonFormatterTests(testtools.TestCase):
    def test_formatter_emits_waiver_status(self):
        import tempfile

        from bandit.formatters import json as json_formatter

        conf = config.BanditConfig()
        mgr = manager.BanditManager(
            conf, "file", waiver_policy=waiver.WaiverPolicy({"W1": "B603"})
        )
        mgr.waiver_status = {"W1": "active"}
        mgr.results = []
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        tmp.close()
        try:
            with open(tmp.name, "w") as fd:
                json_formatter.report(mgr, fd, constants.LOW, constants.LOW)
            with open(tmp.name) as fd:
                data = json.load(fd)
            self.assertEqual({"W1": "active"}, data["waiver_status"])
        finally:
            os.unlink(tmp.name)

    def test_formatter_omits_waiver_status_without_policy(self):
        import tempfile

        from bandit.formatters import json as json_formatter

        conf = config.BanditConfig()
        mgr = manager.BanditManager(conf, "file")
        self.assertIsNone(mgr.waiver_status)
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        tmp.close()
        try:
            with open(tmp.name, "w") as fd:
                json_formatter.report(mgr, fd, constants.LOW, constants.LOW)
            with open(tmp.name) as fd:
                data = json.load(fd)
            self.assertNotIn("waiver_status", data)
        finally:
            os.unlink(tmp.name)
