#
# Copyright 2026 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
"""Functional and end-to-end tests for ``--waiver-policy``.

These tests extend the repository's nosec fixtures: ``examples/nosec.py``
(the long-standing nosec fixture) and the dedicated
``examples/nosec_waiver.py`` fixture paired with
``examples/nosec_waiver_policy.json``.
"""
import json
import os
import subprocess
import sys
import tempfile

import fixtures
import testtools

from bandit.core import config as b_config
from bandit.core import manager as b_manager
from bandit.core import test_set as b_test_set
from bandit.core import waiver as b_waiver

REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), os.pardir, os.pardir)
)
EXAMPLES = os.path.join(REPO_ROOT, "examples")
WAIVER_FIXTURE = os.path.join(EXAMPLES, "nosec_waiver.py")
WAIVER_POLICY = os.path.join(EXAMPLES, "nosec_waiver_policy.json")
NOSEC_FIXTURE = os.path.join(EXAMPLES, "nosec.py")


class WaiverFixtureManagerTests(testtools.TestCase):
    """Exercise the manager/JSON path against the shipped fixtures."""

    def setUp(self):
        super().setUp()
        b_conf = b_config.BanditConfig()
        # Match tests.functional.test_functional.FunctionalTests: point the
        # test set at the in-tree plugins explicitly.
        b_conf._settings["plugins_dir"] = os.path.join(
            REPO_ROOT, "bandit", "plugins"
        )
        self.conf = b_conf
        self.policy = b_waiver.load_waiver_policy(WAIVER_POLICY)

    def _manager(self, policy=None):
        mgr = b_manager.BanditManager(
            self.conf, "file", waiver_policy=policy or self.policy
        )
        mgr.b_ts = b_test_set.BanditTestSet(config=self.conf)
        return mgr

    def test_waiver_fixture_statuses(self):
        mgr = self._manager()
        mgr.discover_files([WAIVER_FIXTURE], True)
        mgr.run_tests()

        self.assertEqual(
            {
                "W-UNIQUE": "active",
                "W-DUP": "duplicate",
                "W-UNUSED": "unused",
                "W-SHELL": "active",
            },
            mgr.waiver_status,
        )

    def test_waiver_fixture_keeps_and_removes_expected_alerts(self):
        mgr = self._manager()
        mgr.discover_files([WAIVER_FIXTURE], True)
        mgr.run_tests()

        reported = {(issue.lineno, issue.test_id) for issue in mgr.results}
        # The unique W-UNIQUE B603 on line 23 and the unique W-SHELL B602
        # on line 42 are waived.
        self.assertNotIn((23, "B603"), reported)
        self.assertNotIn((42, "B602"), reported)
        # The duplicated W-DUP markers (lines 26, 27) both report.
        self.assertIn((26, "B603"), reported)
        self.assertIn((27, "B603"), reported)
        # Unused key line 30, ordinary nosec lines 33/34 and the three
        # near-miss spellings on lines 37/38/39 all keep their B603.
        for line in (30, 33, 34, 37, 38, 39):
            self.assertIn((line, "B603"), reported)
        # The unrelated import blacklist finding on line 19 stays.
        self.assertIn((19, "B404"), reported)
        self.assertEqual(9, len(mgr.results))

        totals = mgr.metrics.data["_totals"]
        self.assertEqual(0, totals["nosec"])
        # one exemption for W-UNIQUE (B603) and one for W-SHELL (B602)
        self.assertEqual(2, totals["skipped_tests"])
        self.assertEqual(9, totals["SEVERITY.LOW"])
        self.assertEqual(9, totals["CONFIDENCE.HIGH"])

        file_metrics = mgr.metrics.data[WAIVER_FIXTURE]
        self.assertEqual(2, file_metrics["skipped_tests"])
        self.assertEqual(0, file_metrics["nosec"])

    def test_waiver_status_and_results_in_json_report(self):
        from bandit.formatters import json as json_formatter

        mgr = self._manager()
        mgr.discover_files([WAIVER_FIXTURE], True)
        mgr.run_tests()

        fd, report_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            with open(report_path, "w", encoding="utf-8") as out:
                json_formatter.report(mgr, out, "LOW", "LOW", lines=3)
            with open(report_path, encoding="utf-8") as out:
                report = json.load(out)
            self.assertEqual(
                {
                    "W-UNIQUE": "active",
                    "W-DUP": "duplicate",
                    "W-UNUSED": "unused",
                    "W-SHELL": "active",
                },
                report["waiver_status"],
            )
            lines = {
                (r["line_number"], r["test_id"]) for r in report["results"]
            }
            self.assertNotIn((23, "B603"), lines)
            self.assertNotIn((42, "B602"), lines)
            # code snippets come from the first-read snapshot bytes
            line_26 = next(
                r
                for r in report["results"]
                if r["line_number"] == 26 and r["test_id"] == "B603"
            )
            self.assertIn("nosec: waiver=W-DUP", line_26["code"])
        finally:
            os.unlink(report_path)

    def test_existing_nosec_fixture_ignores_legacy_nosec_under_policy(self):
        # The repository's original nosec fixture carries only legacy
        # comments; with a waiver policy enabled none of them suppress.
        policy = b_waiver.WaiverPolicy({"W-LEGACY": "B602"})
        mgr = self._manager(policy)
        mgr.discover_files([NOSEC_FIXTURE], True)
        mgr.run_tests()

        self.assertEqual({"W-LEGACY": "unused"}, mgr.waiver_status)
        # 20 findings are produced when legacy nosec is not honoured
        self.assertEqual(20, len(mgr.results))
        totals = mgr.metrics.data["_totals"]
        self.assertEqual(0, totals["nosec"])
        self.assertEqual(0, totals["skipped_tests"])
        reported = {(issue.lineno, issue.test_id) for issue in mgr.results}
        # findings normally hidden by # nosec are present again
        self.assertIn((1, "B404"), reported)
        self.assertIn((4, "B602"), reported)
        self.assertIn((13, "B602"), reported)


class WaiverCLITests(testtools.TestCase):
    """Run the real ``bandit`` CLI exactly as documented."""

    def _run_bandit(self, *args):
        env = dict(os.environ)
        env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
        process = subprocess.Popen(
            [sys.executable, "-m", "bandit", *args],
            cwd=REPO_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            close_fds=True,
        )
        stdout, stderr = process.communicate()
        return (
            process.returncode,
            stdout.decode("utf-8"),
            stderr.decode("utf-8"),
        )

    def test_documented_invocation_on_fixture(self):
        retcode, stdout, stderr = self._run_bandit(
            "--waiver-policy",
            WAIVER_POLICY,
            "-f",
            "json",
            WAIVER_FIXTURE,
        )
        self.assertEqual(1, retcode, stderr)
        report = json.loads(stdout)
        self.assertEqual(
            {
                "W-UNIQUE": "active",
                "W-DUP": "duplicate",
                "W-UNUSED": "unused",
                "W-SHELL": "active",
            },
            report["waiver_status"],
        )
        lines = {(r["line_number"], r["test_id"]) for r in report["results"]}
        self.assertNotIn((23, "B603"), lines)
        self.assertNotIn((42, "B602"), lines)
        self.assertIn((26, "B603"), lines)
        self.assertIn((27, "B603"), lines)
        self.assertEqual(2, report["metrics"]["_totals"]["skipped_tests"])
        self.assertEqual(0, report["metrics"]["_totals"]["nosec"])

    def test_blocked_scan_writes_json_and_exits_2_even_with_exit_zero(self):
        temp_directory = self.useFixture(fixtures.TempDir()).path
        good = os.path.join(temp_directory, "good.py")
        broken = os.path.join(temp_directory, "broken.py")
        policy_path = os.path.join(temp_directory, "policy.json")
        with open(good, "w", encoding="utf-8") as fd:
            fd.write(
                "import subprocess\n"
                'subprocess.call(["/bin/ls", "-l"])  '
                "# nosec: waiver=W1\n"
            )
        with open(broken, "w", encoding="utf-8") as fd:
            fd.write('# nosec: waiver=W2\nx = """unterminated\n')
        with open(policy_path, "w", encoding="utf-8") as fd:
            json.dump({"W1": "B603", "W2": "B603"}, fd)

        retcode, stdout, stderr = self._run_bandit(
            "--waiver-policy",
            policy_path,
            "-f",
            "json",
            "--exit-zero",
            good,
            broken,
        )
        self.assertEqual(2, retcode, stderr)
        report = json.loads(stdout)
        self.assertEqual(
            {"W1": "blocked", "W2": "blocked"},
            report["waiver_status"],
        )
        # the good file's waiver was invalidated and its B603 kept
        kept = [
            (r["filename"], r["line_number"], r["test_id"])
            for r in report["results"]
        ]
        self.assertIn((good, 2, "B603"), kept)

    def test_missing_policy_file_exits_2_before_scan(self):
        target = os.path.join(EXAMPLES, "okay.py")
        retcode, stdout, stderr = self._run_bandit(
            "--waiver-policy",
            os.path.join(REPO_ROOT, "does-not-exist-policy.json"),
            "-f",
            "json",
            target,
        )
        self.assertEqual(2, retcode)
        self.assertIn("could not open waiver policy", stderr)
        self.assertEqual("", stdout.strip())

    def test_waiver_requires_json_format(self):
        retcode, _stdout, stderr = self._run_bandit(
            "--waiver-policy",
            WAIVER_POLICY,
            "-f",
            "txt",
            WAIVER_FIXTURE,
        )
        self.assertEqual(2, retcode)
        self.assertIn("--waiver-policy can only be used", stderr)
