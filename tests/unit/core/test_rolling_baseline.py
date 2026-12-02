#
# Copyright 2025 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
"""Tests for the rolling baseline inventory helpers."""
import io
import json

import testtools

from bandit.core import rolling_baseline


def inventory_report(issues, test_ids=None, ignore_nosec=False, **extra):
    report = {
        "results": [],
        "errors": [],
        "incomplete": [],
        "baseline_inventory": {
            "test_ids": ["B101"] if test_ids is None else test_ids,
            "ignore_nosec": ignore_nosec,
            "issues": issues,
        },
    }
    report.update(extra)
    return json.dumps(report)


def inventory_issue(filename="/a.py", test_id="B101", **extra):
    entry = {
        "filename": filename,
        "test_name": "assert_used",
        "test_id": test_id,
        "issue_severity": "LOW",
        "issue_cwe": {"id": 703, "link": "https://example/703"},
        "issue_confidence": "HIGH",
        "issue_text": "Use of assert",
        "line_number": 3,
        "line_range": [3],
        "col_offset": 0,
        "end_col_offset": 10,
    }
    entry.update(extra)
    return entry


class ScannerTests(testtools.TestCase):
    """The scanner must cope with chunk boundaries and arbitrary layout."""

    def test_chunk_boundaries_do_not_matter(self):
        report = inventory_report([inventory_issue()] * 5)
        for chunk_size in (1, 2, 7, 100, 65536):
            stream = io.StringIO(report)
            events = list(
                rolling_baseline.iter_report_events(stream, chunk_size)
            )
            names = [name for name, _ in events]
            self.assertEqual(5, names.count("issue"), chunk_size)

    def test_skip_of_unknown_top_level_fields(self):
        report = inventory_report(
            [inventory_issue()],
            metrics={"loc": 10, "nested": [{"a": "b}]"}]},
            generated_at="2025-01-01T00:00:00Z",
        )
        issues = list(
            rolling_baseline.iter_inventory_issues(io.StringIO(report))
        )
        self.assertEqual(1, len(issues))

    def test_issue_inventory_entry_is_decoded(self):
        report = inventory_report([inventory_issue()])
        issues = list(
            rolling_baseline.iter_inventory_issues(io.StringIO(report))
        )
        self.assertEqual([inventory_issue()], issues)

    def test_empty_inventory_issues(self):
        report = inventory_report([])
        self.assertEqual(
            [],
            list(rolling_baseline.iter_inventory_issues(io.StringIO(report))),
        )

    def test_invalid_json_raises_inventory_error(self):
        for bad in (
            "",
            "{",
            '{"baseline_inventory": }',
            '{"baseline_inventory": {"issues": [}}',
            '{"baseline_inventory": {"issues": []}',
        ):
            with self.assertRaises(rolling_baseline.InventoryError):
                list(rolling_baseline.iter_inventory_issues(io.StringIO(bad)))


class ValidationTests(testtools.TestCase):
    def _validate(self, report, test_ids=("B101",), ignore_nosec=False):
        rolling_baseline.validate_inventory_report(
            io.StringIO(report), list(test_ids), ignore_nosec
        )

    def test_valid_report_passes(self):
        self._validate(inventory_report([inventory_issue()]))

    def test_missing_inventory_rejected(self):
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(json.dumps({"results": [], "incomplete": []}))

    def test_missing_issues_rejected(self):
        report = json.loads(inventory_report([]))
        del report["baseline_inventory"]["issues"]
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(json.dumps(report))

    def test_missing_test_ids_rejected(self):
        report = json.loads(inventory_report([]))
        del report["baseline_inventory"]["test_ids"]
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(json.dumps(report))

    def test_missing_ignore_nosec_rejected(self):
        report = json.loads(inventory_report([]))
        del report["baseline_inventory"]["ignore_nosec"]
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(json.dumps(report))

    def test_non_boolean_ignore_nosec_rejected(self):
        report = json.loads(inventory_report([]))
        report["baseline_inventory"]["ignore_nosec"] = "false"
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(json.dumps(report))

    def test_non_object_issue_rejected(self):
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(inventory_report(["not an object"]))

    def test_issue_missing_required_field_rejected(self):
        entry = inventory_issue()
        del entry["line_number"]
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(inventory_report([entry]))

    def test_issue_carrying_code_rejected(self):
        for field in rolling_baseline.FORBIDDEN_ISSUE_FIELDS:
            entry = inventory_issue(**{field: "value"})
            with self.assertRaises(rolling_baseline.InventoryError):
                self._validate(inventory_report([entry]))

    def test_non_string_test_ids_rejected(self):
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(inventory_report([], test_ids=["B101", 5]))

    def test_different_rule_set_rejected(self):
        report = inventory_report([], test_ids=["B101", "B102"])
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(report)

    def test_rule_order_does_not_matter(self):
        report = inventory_report([], test_ids=["B102", "B101"])
        self._validate(report, test_ids=["B101", "B102"])

    def test_different_ignore_nosec_rejected(self):
        report = inventory_report([], ignore_nosec=True)
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(report, ignore_nosec=False)

    def test_non_empty_incomplete_rejected(self):
        report = inventory_report(
            [],
            incomplete=[
                {"filename": "a.py", "test_id": None, "stage": "read"}
            ],
        )
        with self.assertRaises(rolling_baseline.InventoryError):
            self._validate(report)

    def test_empty_or_missing_incomplete_accepted(self):
        self._validate(inventory_report([]))
        report = json.loads(inventory_report([]))
        del report["incomplete"]
        self._validate(json.dumps(report))

    def test_issue_with_wrongly_typed_field_rejected(self):
        for field, value in (
            ("filename", 5),
            ("test_id", None),
            ("issue_text", []),
            ("issue_cwe", "CWE-1"),
            ("line_number", "1"),
            ("line_range", "1"),
            ("line_range", 1),
        ):
            entry = inventory_issue(**{field: value})
            with self.assertRaises(rolling_baseline.InventoryError):
                self._validate(inventory_report([entry]))

    def test_duplicate_issues_are_validated_separately(self):
        entry = inventory_issue()
        self._validate(inventory_report([entry, entry]))

    def test_clean_inventory_entry_drops_forbidden_fields(self):
        entry = inventory_issue(
            code="x", more_info="y", candidates=[{"a": "b"}]
        )
        cleaned = rolling_baseline.clean_inventory_entry(entry)
        self.assertEqual(inventory_issue(), cleaned)


class MemoryBoundedTests(testtools.TestCase):
    def test_validation_does_not_hold_all_entries(self):
        """A generator should hand out entries only as they are requested."""
        report = inventory_report([inventory_issue()] * 100)
        stream = io.StringIO(report)
        issues = rolling_baseline.iter_inventory_issues(stream, chunk_size=8)
        first = next(issues)
        self.assertEqual(inventory_issue(), first)
        # Only a small prefix of the document was consumed, so the parser
        # cannot have decoded the remaining entries.
        self.assertLess(stream.tell(), len(report) // 10)
        issues.close()

    def test_chunk_buffer_stays_bounded(self):
        """Parsing a big document must not retain more than one chunk."""
        report = inventory_report([inventory_issue()] * 200)
        reads = []

        class CountingStream(io.StringIO):
            def read(self, size=-1):
                data = super().read(size)
                reads.append(len(data))
                return data

        stream = CountingStream(report)
        for _ in rolling_baseline.iter_inventory_issues(stream, chunk_size=32):
            pass
        self.assertTrue(all(size <= 32 for size in reads))
