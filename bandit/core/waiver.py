#
# Copyright 2026 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
"""Waiver policy support for ``--waiver-policy``.

A waiver policy is a UTF-8 JSON object mapping waiver identifiers (keys
matching ``[A-Za-z0-9_-]+``) to registered Bandit rule IDs (for example
``B602``).  When the option is enabled, the only honoured suppression
comments are comments whose stripped text is exactly
``# nosec: waiver=<ID>`` where ``<ID>`` is one of the policy keys.

A waiver identifier suppresses the mapped rule on the same file and line
number only when the identifier occurs exactly once across every path
selected by the normal file discovery flow.  An identifier occurring zero
times is reported as ``unused``; one occurrence as ``active``; two or more
as ``duplicate``.  A read or tokenization failure on any selected file
invalidates every waiver and reports every identifier as ``blocked``.
"""
import json
import re

#: Policy identifiers and the ``ID`` in a waiver comment.
WAIVER_KEY_RE = re.compile(r"[A-Za-z0-9_-]+\Z")

#: The exact, strict shape of a recognised waiver comment.  The match is
#: performed against the comment after leading/trailing whitespace has been
#: removed, so internal spacing is fixed by this pattern.
WAIVER_COMMENT_RE = re.compile(r"# nosec: waiver=(?P<key>[A-Za-z0-9_-]+)\Z")

STATUS_UNUSED = "unused"
STATUS_ACTIVE = "active"
STATUS_DUPLICATE = "duplicate"
STATUS_BLOCKED = "blocked"

#: The four values emitted in the JSON ``waiver_status`` object.
WAIVER_STATUSES = (
    STATUS_UNUSED,
    STATUS_ACTIVE,
    STATUS_DUPLICATE,
    STATUS_BLOCKED,
)


class WaiverPolicyError(ValueError):
    """Raised when a waiver policy file cannot be loaded or is invalid."""


def parse_waiver_comment(comment):
    """Return the policy key of a strict waiver comment.

    Only a comment whose stripped value is exactly
    ``# nosec: waiver=<KEY>`` (with ``KEY`` matching the policy key
    grammar) is recognised.  Every other comment, including ordinary
    ``# nosec`` comments and near-miss spellings, returns ``None``.

    :param comment: A single tokenized COMMENT token value
    :return: The waiver key string, or ``None``
    """
    if not isinstance(comment, str):
        return None
    match = WAIVER_COMMENT_RE.fullmatch(comment.strip())
    if match is None:
        return None
    return match.group("key")


def _reject_duplicate_keys(pairs):
    """object_pairs_hook that rejects repeated JSON object keys."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise WaiverPolicyError(
                f"duplicate key {key!r} in waiver policy object"
            )
        obj[key] = value
    return obj


def load_waiver_policy(path, extension_manager=None):
    """Load and validate a waiver policy file.

    The file is read once as UTF-8 JSON before the scan starts.  Any of the
    following raises :class:`WaiverPolicyError`: the file cannot be opened
    or read, its bytes are not valid UTF-8, it is not a single JSON object,
    it contains duplicate keys, a key does not match
    ``[A-Za-z0-9_-]+``, or a value is not the ID of a registered rule.

    :param path: Path to the policy file
    :param extension_manager: Extension manager used to validate rule IDs;
                              defaults to the global Bandit extension manager
    :return: A validated :class:`WaiverPolicy`
    """
    if extension_manager is None:
        from bandit.core import extension_loader

        extension_manager = extension_loader.MANAGER

    try:
        with open(path, "rb") as policy_file:
            raw = policy_file.read()
    except OSError as exc:
        raise WaiverPolicyError(
            f"could not open waiver policy {path!r}: {exc.strerror or exc}"
        ) from exc

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WaiverPolicyError(
            f"waiver policy {path!r} is not valid UTF-8: {exc}"
        ) from exc

    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except WaiverPolicyError:
        raise
    except json.JSONDecodeError as exc:
        raise WaiverPolicyError(
            f"waiver policy {path!r} is not valid JSON: {exc.msg} at "
            f"line {exc.lineno} column {exc.colno}"
        ) from exc

    if not isinstance(data, dict):
        raise WaiverPolicyError(
            f"waiver policy {path!r} must contain a JSON object "
            f"mapping waiver IDs to rule IDs"
        )

    mapping = {}
    for key, rule_id in data.items():
        if not isinstance(key, str) or WAIVER_KEY_RE.fullmatch(key) is None:
            raise WaiverPolicyError(
                f"invalid waiver policy key {key!r}: keys must match "
                f"[A-Za-z0-9_-]+"
            )
        if not isinstance(rule_id, str) or not extension_manager.check_id(
            rule_id
        ):
            raise WaiverPolicyError(
                f"waiver policy key {key!r} maps to {rule_id!r}, which is "
                f"not a registered Bandit rule ID"
            )
        mapping[key] = rule_id

    return WaiverPolicy(mapping)


class WaiverPolicy:
    """A validated waiver policy together with per-run occurrence state.

    Instances are immutable with respect to the policy mapping; the scan
    manager records comment locations and asks :meth:`statuses` and
    :meth:`active_exemptions` once all selected files have been read.
    """

    def __init__(self, mapping):
        self.policy = dict(mapping)

    def __contains__(self, key):
        return key in self.policy

    def __iter__(self):
        return iter(self.policy)

    def items(self):
        return self.policy.items()

    def get(self, key, default=None):
        return self.policy.get(key, default)

    def statuses(self, occurrences, blocked=False):
        """Return the ``waiver_status`` mapping for this run.

        :param occurrences: Mapping of policy/comment key to a list of
                            ``(filename, line_number)`` locations where the
                            strict comment was found
        :param blocked: Whether any selected file failed a read or
                        tokenization
        :return: Ordered dict keyed by policy identifier with one of
                 ``unused``, ``active``, ``duplicate`` or ``blocked``
        """
        status = {}
        for key in self.policy:
            if blocked:
                status[key] = STATUS_BLOCKED
                continue
            count = len(occurrences.get(key, ()))
            if count == 0:
                status[key] = STATUS_UNUSED
            elif count == 1:
                status[key] = STATUS_ACTIVE
            else:
                status[key] = STATUS_DUPLICATE
        return status

    def active_exemptions(self, occurrences, blocked=False):
        """Return the set of ``(filename, line_number, rule_id)`` waived.

        Only identifiers with exactly one occurrence (and a successful,
        unblocked scan) contribute.  The location must match the issue's
        file and ``line_number`` and the issue's rule ID must equal the
        policy value for that identifier.
        """
        exemptions = set()
        if blocked:
            return exemptions
        for key, rule_id in self.policy.items():
            locations = occurrences.get(key) or ()
            if len(locations) == 1:
                fname, lineno = locations[0]
                exemptions.add((fname, lineno, rule_id))
        return exemptions
