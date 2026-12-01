#
# Copyright 2025 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import testtools

from bandit.core import constants
from bandit.core import issue
from bandit.core import metrics
from bandit.core import test_set
from bandit.core import tester


def _context():
    return {
        "filename": "sample.py",
        "lineno": 1,
        "linerange": [1],
        "col_offset": 0,
        "file_data": None,
    }


def _good_plugin(context):
    return issue.Issue(
        severity=constants.LOW,
        cwe=issue.Cwe.NOTSET,
        confidence=constants.LOW,
        text="found",
    )


_good_plugin.__name__ = "good_plugin"
_good_plugin._test_id = "B9100"


def _flaky_plugin(context):
    _flaky_plugin.calls += 1
    if _flaky_plugin.calls == 1:
        raise RuntimeError("boom")
    return None


_flaky_plugin.__name__ = "flaky_plugin"
_flaky_plugin._test_id = "B9101"
_flaky_plugin.calls = 0


def reset_flaky():
    _flaky_plugin.calls = 0


class FakeTestSet:
    def __init__(self, tests):
        self._tests = tests

    def get_tests(self, checktype):
        return self._tests.get(checktype, [])


class TesterRepairTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        reset_flaky()
        self.metrics = metrics.Metrics()
        self.metrics.begin("sample.py")

    def _tester(self, failed_tests=None, record_metrics=True):
        testset = FakeTestSet(
            {"Call": [_good_plugin, _flaky_plugin]}
        )
        return tester.BanditTester(
            testset,
            debug=False,
            nosec_lines={},
            metrics=self.metrics,
            failed_tests=failed_tests,
            record_metrics=record_metrics,
        )

    def test_failed_test_name_is_recorded(self):
        failed = set()
        t = self._tester(failed_tests=failed)
        t.run_tests(_context(), "Call")
        self.assertEqual({"flaky_plugin"}, failed)
        # the good rule still reported its issue
        self.assertEqual(1, len(t.results))

    def test_failed_tests_disabled_behaves_like_legacy(self):
        t = self._tester(failed_tests=None)
        # must not raise even though a plugin fails
        t.run_tests(_context(), "Call")
        self.assertEqual(1, len(t.results))

    def test_metrics_suppressed_in_repair_pass(self):
        t = self._tester(record_metrics=False)
        nosec_lines = {1: set()}
        t.nosec_lines = nosec_lines

        def nosec_plugin(context):
            result = _good_plugin(context)
            result.lineno = 1
            return result

        nosec_plugin.__name__ = "nosec_plugin"
        nosec_plugin._test_id = "B9102"
        testset = FakeTestSet({"Call": [nosec_plugin]})
        t.testset = testset
        t.run_tests(_context(), "Call")
        self.assertEqual(0, self.metrics.data["sample.py"]["nosec"])

    def test_debug_still_raises_without_catch_errors(self):
        testset = FakeTestSet({"Call": [_flaky_plugin]})
        t = tester.BanditTester(
            testset,
            debug=True,
            nosec_lines={},
            metrics=self.metrics,
            failed_tests=None,
            catch_errors=False,
        )
        self.assertRaises(
            RuntimeError, t.run_tests, _context(), "Call"
        )

    def test_debug_swallows_with_catch_errors(self):
        testset = FakeTestSet({"Call": [_flaky_plugin]})
        failed = set()
        t = tester.BanditTester(
            testset,
            debug=True,
            nosec_lines={},
            metrics=self.metrics,
            failed_tests=failed,
            catch_errors=True,
        )
        t.run_tests(_context(), "Call")
        self.assertEqual({"flaky_plugin"}, failed)


class RestrictedTestSetTests(testtools.TestCase):
    def test_restricted_keeps_only_named_tests(self):
        full_set = test_set.BanditTestSet.__new__(test_set.BanditTestSet)

        class Wrapper:
            def __init__(self, plugin):
                self.plugin = plugin

        def rule_a():
            pass

        rule_a.__name__ = "rule_a"

        def rule_b():
            pass

        rule_b.__name__ = "rule_b"

        full_set.plugins = [Wrapper(rule_a), Wrapper(rule_b)]
        full_set.tests = {"Call": [rule_a, rule_b]}

        restricted = full_set.restricted({"rule_b"})
        self.assertEqual(
            ["rule_b"],
            [p.plugin.__name__ for p in restricted.plugins],
        )
        self.assertEqual({"Call": [rule_b]}, restricted.tests)

    def test_restricted_drops_empty_check_types(self):
        full_set = test_set.BanditTestSet.__new__(test_set.BanditTestSet)

        def rule_a():
            pass

        rule_a.__name__ = "rule_a"
        full_set.plugins = []
        full_set.tests = {"Call": [rule_a]}

        restricted = full_set.restricted({"other_rule"})
        self.assertEqual({}, restricted.tests)
        self.assertEqual([], restricted.plugins)
