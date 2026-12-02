#
# Copyright 2025 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
"""Streaming helpers for the rolling baseline report inventory.

A rolling baseline report keeps every finding observed for the files that
were scanned, in the top-level ``baseline_inventory`` object.  Unlike the
``results`` array it is not affected by the severity/confidence thresholds of
the run that produced the report, so it can safely be fed back as the
baseline of a later run.

Inventory entries can be numerous and can refer to files that the current
run will not scan.  Those entries must be preserved in the new report
verbatim, which means the parser cannot simply :func:`json.load` the whole
document: that would hold every old entry in memory at once.  The scanner
below walks the JSON document incrementally and yields one inventory entry
at a time.  Memory use is therefore bounded by the size of a single
top-level value (and, for validated entries, a single issue), not by the
number of entries in the old report.
"""
import json

INVENTORY_KEY = "baseline_inventory"
INCOMPLETE_KEY = "incomplete"

# Fields that must be present on every inventory issue. They are the fields
# needed to match an issue against the current results; ``code``,
# ``more_info`` and ``candidates`` are deliberately not part of an
# inventory entry.
REQUIRED_ISSUE_FIELDS = (
    "filename",
    "test_name",
    "test_id",
    "issue_severity",
    "issue_cwe",
    "issue_confidence",
    "issue_text",
    "line_number",
    "line_range",
)

# Fields that never belong in an inventory entry, even when an old report
# happens to contain them.
FORBIDDEN_ISSUE_FIELDS = ("code", "more_info", "candidates")

_WHITESPACE = " \t\r\n"


class InventoryError(Exception):
    """Raised when a rolling baseline inventory cannot be used."""


class _JsonScanner:
    """A small incremental JSON scanner.

    It implements just enough of JSON to walk a report's top level, skip
    values without decoding them, and decode individual array elements.
    """

    def __init__(self, fileobj, chunk_size=65536):
        self._fileobj = fileobj
        self._chunk_size = chunk_size
        self._buffer = ""
        self._pos = 0
        self._eof = False

    def _read_more(self):
        if self._eof:
            return False
        chunk = self._fileobj.read(self._chunk_size)
        if not chunk:
            self._eof = True
            return False
        # Drop everything already consumed so the buffer stays bounded.
        consumed = self._pos
        self._buffer = self._buffer[consumed:] + chunk
        self._pos = 0
        return True

    def _ensure(self):
        while self._pos >= len(self._buffer):
            if not self._read_more():
                return False
        return True

    def peek(self):
        if not self._ensure():
            return ""
        return self._buffer[self._pos]

    def advance(self):
        self._pos += 1

    def read_char(self):
        if not self._ensure():
            raise InventoryError("unexpected end of JSON report")
        char = self._buffer[self._pos]
        self._pos += 1
        return char

    def skip_whitespace(self):
        while self._ensure() and self._buffer[self._pos] in _WHITESPACE:
            self._pos += 1

    def expect(self, char):
        self.skip_whitespace()
        if self.peek() != char:
            found = self.peek() or "end of file"
            raise InventoryError(
                f"malformed JSON report: expected {char!r}, found {found!r}"
            )
        self.advance()

    # -- decoding -----------------------------------------------------
    def read_string(self):
        """Read a JSON string token and return its decoded value."""
        self.skip_whitespace()
        if self.peek() != '"':
            raise InventoryError(
                "malformed JSON report: expected a string key or value"
            )
        parts = ['"']
        self.advance()
        while True:
            char = self.read_char()
            parts.append(char)
            if char == "\\":
                parts.append(self.read_char())
            elif char == '"':
                break
        try:
            return json.loads("".join(parts))
        except ValueError as exc:
            raise InventoryError(f"malformed JSON report: {exc}") from exc

    def read_raw_value(self):
        """Return the raw JSON text of the next value, consuming it."""
        self.skip_whitespace()
        char = self.peek()
        if not char:
            raise InventoryError("unexpected end of JSON report")
        if char == '"':
            return self._read_raw_string()
        if char in "[{":
            return self._read_raw_container()
        parts = []
        while True:
            char = self.peek()
            if not char or char in ",}]" or char in _WHITESPACE:
                break
            parts.append(char)
            self.advance()
        if not parts:
            raise InventoryError("malformed JSON report: expected a value")
        return "".join(parts)

    def _read_raw_string(self):
        parts = ['"']
        self.advance()
        while True:
            char = self.read_char()
            parts.append(char)
            if char == "\\":
                parts.append(self.read_char())
            elif char == '"':
                break
        return "".join(parts)

    def _read_raw_container(self):
        opening = self.read_char()
        parts = [opening]
        depth = 1
        while depth:
            char = self.read_char()
            parts.append(char)
            if char == '"':
                self._read_raw_string_tail(parts)
            elif char in "[{":
                depth += 1
            elif char in "]}":
                depth -= 1
        return "".join(parts)

    def _read_raw_string_tail(self, parts):
        """Append the rest of a string whose opening quote was consumed."""
        while True:
            char = self.read_char()
            parts.append(char)
            if char == "\\":
                parts.append(self.read_char())
            elif char == '"':
                return

    # -- skipping ------------------------------------------------------
    def skip_value(self):
        """Consume the next JSON value without decoding or retaining it."""
        self.skip_whitespace()
        char = self.peek()
        if not char:
            raise InventoryError("unexpected end of JSON report")
        if char == '"':
            self.advance()
            self._skip_string_tail()
        elif char in "[{":
            self.advance()
            self._skip_container_tail()
        else:
            while True:
                char = self.peek()
                if not char or char in ",}]" or char in _WHITESPACE:
                    break
                self.advance()

    def _skip_string_tail(self):
        while True:
            char = self.read_char()
            if char == "\\":
                self.read_char()
            elif char == '"':
                return

    def _skip_container_tail(self):
        depth = 1
        while depth:
            char = self.read_char()
            if char == '"':
                self._skip_string_tail()
            elif char in "[{":
                depth += 1
            elif char in "]}":
                depth -= 1


# -- report event iteration -----------------------------------------------
def _iter_issue_array(scanner):
    """Yield each decoded inventory issue from a JSON array."""
    scanner.expect("[")
    scanner.skip_whitespace()
    if scanner.peek() == "]":
        scanner.advance()
        return
    while True:
        raw = scanner.read_raw_value()
        try:
            entry = json.loads(raw)
        except ValueError as exc:
            raise InventoryError(
                f"malformed baseline inventory issue: {exc}"
            ) from exc
        yield entry
        scanner.skip_whitespace()
        char = scanner.peek()
        if char == ",":
            scanner.advance()
            scanner.skip_whitespace()
            continue
        scanner.expect("]")
        return


def _read_string_array(scanner):
    """Read a JSON array of strings."""
    scanner.expect("[")
    scanner.skip_whitespace()
    if scanner.peek() == "]":
        scanner.advance()
        return []
    values = []
    while True:
        values.append(scanner.read_string())
        scanner.skip_whitespace()
        char = scanner.peek()
        if char == ",":
            scanner.advance()
            scanner.skip_whitespace()
            continue
        scanner.expect("]")
        return values


def _read_bool(scanner):
    raw = scanner.read_raw_value()
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise InventoryError(f"malformed baseline inventory: {exc}") from exc
    if not isinstance(value, bool):
        raise InventoryError(
            "malformed baseline inventory: ignore_nosec is not a boolean"
        )
    return value


def _read_array_nonempty(scanner):
    """Consume an array and return whether it contains any element."""
    scanner.expect("[")
    scanner.skip_whitespace()
    if scanner.peek() == "]":
        scanner.advance()
        return False
    scanner._skip_container_tail()
    return True


def _iter_inventory_events(scanner):
    """Yield the events found inside the baseline_inventory object."""
    scanner.expect("{")
    yield ("inventory_start", None)
    scanner.skip_whitespace()
    if scanner.peek() == "}":
        scanner.advance()
        yield ("inventory_end", None)
        return
    while True:
        key = scanner.read_string()
        scanner.expect(":")
        if key == "test_ids":
            yield ("test_ids", _read_string_array(scanner))
        elif key == "ignore_nosec":
            yield ("ignore_nosec", _read_bool(scanner))
        elif key == "issues":
            yield ("issues_start", None)
            for entry in _iter_issue_array(scanner):
                yield ("issue", entry)
            yield ("issues_end", None)
        else:
            scanner.skip_value()
        scanner.skip_whitespace()
        char = scanner.peek()
        if char == ",":
            scanner.advance()
            scanner.skip_whitespace()
            continue
        scanner.expect("}")
        yield ("inventory_end", None)
        return


def _read_incomplete(scanner):
    """Return whether the report's ``incomplete`` field is non-empty.

    A missing field or an empty list is accepted; any other non-empty
    value marks the report as incomplete.
    """
    scanner.skip_whitespace()
    if scanner.peek() != "[":
        raw = scanner.read_raw_value()
        try:
            value = json.loads(raw)
        except ValueError:
            return True
        return bool(value)
    return _read_array_nonempty(scanner)


def iter_report_events(fileobj, chunk_size=65536):
    """Yield events describing a bandit JSON report's top level.

    Events are ``incomplete`` (bool: whether any gaps are recorded),
    ``inventory_start``/``inventory_end``, ``issues_start``/``issues_end``,
    ``test_ids`` (list), ``ignore_nosec`` (bool) and ``issue`` (dict).
    """
    scanner = _JsonScanner(fileobj, chunk_size)
    scanner.expect("{")
    scanner.skip_whitespace()
    if scanner.peek() == "}":
        scanner.advance()
        return
    while True:
        key = scanner.read_string()
        scanner.expect(":")
        if key == INVENTORY_KEY:
            yield from _iter_inventory_events(scanner)
        elif key == INCOMPLETE_KEY:
            yield ("incomplete", _read_incomplete(scanner))
        else:
            scanner.skip_value()
        scanner.skip_whitespace()
        char = scanner.peek()
        if char == ",":
            scanner.advance()
            scanner.skip_whitespace()
            continue
        scanner.expect("}")
        return


_STRING_FIELDS = (
    "filename",
    "test_name",
    "test_id",
    "issue_severity",
    "issue_confidence",
    "issue_text",
)


def _validate_inventory_issue(entry):
    if not isinstance(entry, dict):
        raise InventoryError(
            "malformed baseline inventory: every issue must be an object"
        )
    for field in FORBIDDEN_ISSUE_FIELDS:
        if field in entry:
            raise InventoryError(
                "malformed baseline inventory: issue must not contain "
                f"the {field!r} field"
            )
    for field in REQUIRED_ISSUE_FIELDS:
        if field not in entry:
            raise InventoryError(
                "malformed baseline inventory: issue is missing "
                f"the {field!r} field"
            )
    for field in _STRING_FIELDS:
        if not isinstance(entry[field], str):
            raise InventoryError(
                "malformed baseline inventory: issue "
                f"{field!r} is not a string"
            )
    if not isinstance(entry["issue_cwe"], dict):
        raise InventoryError(
            "malformed baseline inventory: issue 'issue_cwe' is not an "
            "object"
        )
    cwe_id = entry["issue_cwe"].get("id", 0)
    if not isinstance(cwe_id, (int, str)):
        raise InventoryError(
            "malformed baseline inventory: issue 'issue_cwe.id' is not "
            "an integer"
        )
    if not isinstance(entry["line_range"], list):
        raise InventoryError(
            "malformed baseline inventory: issue 'line_range' is not an "
            "array"
        )
    if entry["line_number"] is not None and not isinstance(
        entry["line_number"], int
    ):
        raise InventoryError(
            "malformed baseline inventory: issue 'line_number' is not an "
            "integer"
        )
    for field in ("col_offset", "end_col_offset"):
        if field in entry and not isinstance(entry[field], int):
            raise InventoryError(
                "malformed baseline inventory: issue "
                f"{field!r} is not an integer"
            )


def validate_inventory_report(fileobj, expected_test_ids, ignore_nosec):
    """Validate the inventory of an old rolling baseline report.

    The whole report is walked incrementally, so this never holds more than
    one inventory entry in memory at a time.

    :param fileobj: open file object positioned at the start of the report
    :param expected_test_ids: rule IDs expected for the current run
    :param ignore_nosec: expected ``ignore_nosec`` value for the current run
    :raises InventoryError: when the report cannot serve as a rolling
        baseline
    """
    seen_inventory = False
    seen_issues = False
    test_ids = None
    seen_nosec = False
    report_ignore_nosec = None
    incomplete_nonempty = False

    for event, value in iter_report_events(fileobj):
        if event == "inventory_start":
            if seen_inventory:
                raise InventoryError(
                    "malformed JSON report: duplicate baseline_inventory"
                )
            seen_inventory = True
        elif event == "issues_start":
            seen_issues = True
        elif event == "issue":
            _validate_inventory_issue(value)
        elif event == "test_ids":
            test_ids = value
        elif event == "ignore_nosec":
            seen_nosec = True
            report_ignore_nosec = value
        elif event == "incomplete":
            incomplete_nonempty = bool(value)

    if not seen_inventory:
        raise InventoryError(
            "baseline report has no baseline_inventory; only reports "
            "written with --rolling-baseline can be used"
        )
    if not seen_issues:
        raise InventoryError(
            "malformed baseline inventory: 'issues' is missing"
        )
    if test_ids is None:
        raise InventoryError(
            "malformed baseline inventory: 'test_ids' is missing"
        )
    if not seen_nosec:
        raise InventoryError(
            "malformed baseline inventory: 'ignore_nosec' is missing"
        )
    if incomplete_nonempty:
        raise InventoryError(
            "baseline report contains incomplete scan results; re-run the "
            "baseline scan to completion before using it"
        )
    if set(test_ids) != set(expected_test_ids):
        missing = sorted(set(expected_test_ids) - set(test_ids))
        extra = sorted(set(test_ids) - set(expected_test_ids))
        raise InventoryError(
            "baseline inventory was produced with a different set of rules "
            f"(missing: {missing}, unexpected: {extra})"
        )
    if report_ignore_nosec != bool(ignore_nosec):
        raise InventoryError(
            "baseline inventory was produced with a different "
            "ignore_nosec setting"
        )


def iter_inventory_issues(fileobj, chunk_size=65536):
    """Yield every inventory issue of a report, one decoded entry at a time."""
    for event, value in iter_report_events(fileobj, chunk_size):
        if event == "issue":
            yield value


def clean_inventory_entry(entry):
    """Return an inventory entry with non-inventory fields removed."""
    return {
        key: value
        for key, value in entry.items()
        if key not in FORBIDDEN_ISSUE_FIELDS
    }
