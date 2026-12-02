#
# Copyright 2025 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
"""Functional tests for --rolling-baseline."""
import json
import os
import subprocess

import fixtures
import testtools

CLEAN_CODE = "def f():\n    return 1\n"
ASSERT_CODE = "assert True\n"
TELNET_CODE = "import telnetlib\n"


class RollingBaselineFunctionalTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.temp_directory = self.useFixture(fixtures.TempDir()).path

    def _write(self, name, content):
        path = os.path.join(self.temp_directory, name)
        with open(path, "w") as fd:
            fd.write(content)
        return path

    def _run(self, argv):
        process = subprocess.Popen(
            ["bandit"] + argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
        stdout, stderr = process.communicate()
        return process.poll(), stdout.decode("utf-8"), stderr.decode("utf-8")

    def _scan_to(self, output, targets, extra=()):
        argv = (
            [
                "-f",
                "json",
                "--rolling-baseline",
                "--repair-incomplete",
                "-o",
                output,
            ]
            + list(extra)
            + targets
        )
        return_code, stdout, stderr = self._run(argv)
        with open(output) as fd:
            return return_code, json.load(fd), stdout, stderr

    def test_empty_scan_keeps_old_inventory_entries(self):
        """Re-scanning one clean file must not drop the other files' issues."""
        old_target = self._write("old.py", ASSERT_CODE)
        first = os.path.join(self.temp_directory, "first.json")
        rc, report, _, _ = self._scan_to(first, [old_target])
        self.assertEqual(1, rc)
        self.assertEqual(1, len(report["baseline_inventory"]["issues"]))

        clean = self._write("clean.py", CLEAN_CODE)
        second = os.path.join(self.temp_directory, "second.json")
        rc, report, _, _ = self._scan_to(second, [clean], ["-b", first])
        self.assertEqual(0, rc)
        self.assertEqual([], report["results"])
        inventory = report["baseline_inventory"]["issues"]
        self.assertEqual(1, len(inventory))
        with open(first) as fd:
            old_inventory = json.load(fd)["baseline_inventory"]["issues"]
        self.assertEqual(old_inventory[0], inventory[0])

    def test_full_library_scan_without_baseline(self):
        """A report of one clean file reused for a full scan reports all."""
        self._write("a.py", ASSERT_CODE)
        self._write("b.py", TELNET_CODE)
        first = os.path.join(self.temp_directory, "first.json")
        rc, report, _, _ = self._scan_to(
            first, [os.path.join(self.temp_directory, "a.py")]
        )
        self.assertEqual(1, rc)

        second = os.path.join(self.temp_directory, "second.json")
        rc, report, _, _ = self._scan_to(
            second, [self.temp_directory], ["-b", first, "-r"]
        )
        self.assertEqual(1, rc)
        found = sorted(
            (entry["filename"], entry["test_id"])
            for entry in report["results"]
        )
        self.assertEqual(
            sorted(
                [
                    (os.path.join(self.temp_directory, "b.py"), "B401"),
                ]
            ),
            found,
        )
        inventory = report["baseline_inventory"]["issues"]
        self.assertEqual(2, len(inventory))

    def test_inventory_entries_have_no_code_more_info_or_candidates(self):
        target = self._write("a.py", ASSERT_CODE)
        _, report, _, _ = self._scan_to(
            os.path.join(self.temp_directory, "out.json"), [target]
        )
        entry = report["baseline_inventory"]["issues"][0]
        for field in ("code", "more_info", "candidates"):
            self.assertNotIn(field, entry)

    def test_duplicate_findings_are_kept(self):
        target = self._write("dups.py", TELNET_CODE + TELNET_CODE)
        _, report, _, _ = self._scan_to(
            os.path.join(self.temp_directory, "out.json"), [target]
        )
        ids = [
            entry["test_id"]
            for entry in report["baseline_inventory"]["issues"]
        ]
        self.assertEqual(2, ids.count("B401"))

    def test_thresholds_do_not_change_the_inventory(self):
        target = self._write("a.py", ASSERT_CODE)
        inventories = []
        for extra in (
            [],
            ["--severity-level", "high", "--confidence-level", "high"],
        ):
            _, report, _, _ = self._scan_to(
                os.path.join(self.temp_directory, "out.json"),
                [target],
                extra,
            )
            inventories.append(report["baseline_inventory"]["issues"])
        self.assertEqual(inventories[0], inventories[1])

    def test_existing_entries_are_not_rescanned_for_output(self):
        """Old file contents must not be read to write the new report."""
        old_target = self._write("old.py", ASSERT_CODE)
        first = os.path.join(self.temp_directory, "first.json")
        self._scan_to(first, [old_target])
        os.unlink(old_target)

        clean = self._write("clean.py", CLEAN_CODE)
        second = os.path.join(self.temp_directory, "second.json")
        rc, report, _, _ = self._scan_to(second, [clean], ["-b", first])
        self.assertEqual(0, rc)
        self.assertEqual(1, len(report["baseline_inventory"]["issues"]))

    def test_gaps_omit_inventory_and_exit_2(self):
        missing = os.path.join(self.temp_directory, "missing.py")
        output = os.path.join(self.temp_directory, "out.json")
        rc, report, _, _ = self._scan_to(output, [missing])
        self.assertEqual(2, rc)
        self.assertNotIn("baseline_inventory", report)
        self.assertIn("incomplete", report)
        self.assertIn(
            {"filename": missing, "test_id": None, "stage": "read"},
            report["incomplete"],
        )

    def test_scan_can_write_to_stdout(self):
        target = self._write("a.py", ASSERT_CODE)
        rc, stdout, stderr = self._run(
            [
                "-f",
                "json",
                "--rolling-baseline",
                "--repair-incomplete",
                target,
            ]
        )
        self.assertEqual(1, rc)
        data = json.loads(stdout)
        self.assertIn("baseline_inventory", data)

    def test_missing_inventory_rejected_before_scan(self):
        no_inventory = self._write(
            "plain.json", json.dumps({"results": [], "incomplete": []})
        )
        target = self._write("a.py", ASSERT_CODE)
        rc, _, stderr = self._run(
            [
                "-f",
                "json",
                "--rolling-baseline",
                "--repair-incomplete",
                "-b",
                no_inventory,
                target,
            ]
        )
        self.assertEqual(2, rc)
        self.assertIn("baseline_inventory", stderr)

    def test_rule_set_mismatch_rejected(self):
        target = self._write("a.py", ASSERT_CODE)
        first = os.path.join(self.temp_directory, "first.json")
        self._scan_to(first, [target])
        rc, _, stderr = self._run(
            [
                "-f",
                "json",
                "--rolling-baseline",
                "--repair-incomplete",
                "-t",
                "B101",
                "-b",
                first,
                target,
            ]
        )
        self.assertEqual(2, rc)
        self.assertIn("different set of rules", stderr)

    def test_ignore_nosec_mismatch_rejected(self):
        target = self._write("a.py", ASSERT_CODE)
        first = os.path.join(self.temp_directory, "first.json")
        self._scan_to(first, [target])
        rc, _, stderr = self._run(
            [
                "-f",
                "json",
                "--rolling-baseline",
                "--repair-incomplete",
                "--ignore-nosec",
                "-b",
                first,
                target,
            ]
        )
        self.assertEqual(2, rc)
        self.assertIn("ignore_nosec", stderr)

    def test_incomplete_baseline_rejected(self):
        target = self._write("a.py", ASSERT_CODE)
        first = os.path.join(self.temp_directory, "first.json")
        self._scan_to(first, [target])
        with open(first) as fd:
            data = json.load(fd)
        data["incomplete"] = [
            {"filename": "gone.py", "test_id": None, "stage": "read"}
        ]
        bad = self._write("bad.json", json.dumps(data))
        rc, _, stderr = self._run(
            [
                "-f",
                "json",
                "--rolling-baseline",
                "--repair-incomplete",
                "-b",
                bad,
                target,
            ]
        )
        self.assertEqual(2, rc)
        self.assertIn("incomplete", stderr)

    def test_rolling_flags_are_enforced(self):
        target = self._write("a.py", ASSERT_CODE)
        rc, _, stderr = self._run(["-f", "json", "--rolling-baseline", target])
        self.assertEqual(2, rc)
        self.assertIn("--repair-incomplete", stderr)

    def test_rolling_baseline_requires_json_format(self):
        target = self._write("a.py", ASSERT_CODE)
        rc, _, stderr = self._run(
            [
                "-f",
                "txt",
                "--rolling-baseline",
                "--repair-incomplete",
                target,
            ]
        )
        self.assertEqual(2, rc)
        self.assertIn("--format json", stderr)

    def test_stdin_rejected(self):
        rc, _, stderr = self._run(
            [
                "-f",
                "json",
                "--rolling-baseline",
                "--repair-incomplete",
                "-",
            ]
        )
        self.assertEqual(2, rc)
        self.assertIn("standard input", stderr)

    def test_without_the_flag_nothing_changes(self):
        target = self._write("a.py", ASSERT_CODE)
        output = os.path.join(self.temp_directory, "out.json")
        rc, _, _ = self._run(["-f", "json", "-o", output, target])
        self.assertEqual(1, rc)
        with open(output) as fd:
            data = json.load(fd)
        self.assertNotIn("baseline_inventory", data)
        self.assertEqual(1, len(data["results"]))
