#
# Copyright 2014 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast
import collections
import fnmatch
import io
import json
import logging
import os
import re
import sys
import tokenize
import traceback

from rich import progress

from bandit.core import constants as b_constants
from bandit.core import extension_loader
from bandit.core import issue
from bandit.core import meta_ast as b_meta_ast
from bandit.core import metrics
from bandit.core import node_visitor as b_node_visitor
from bandit.core import test_set as b_test_set
from bandit.core import waiver as b_waiver

LOG = logging.getLogger(__name__)
NOSEC_COMMENT = re.compile(r"#\s*nosec:?\s*(?P<tests>[^#]+)?#?")
NOSEC_COMMENT_TESTS = re.compile(r"(?:(B\d+|[a-z\d_]+),?)+", re.IGNORECASE)
PROGRESS_THRESHOLD = 50


class BanditManager:
    scope = []

    def __init__(
        self,
        config,
        agg_type,
        debug=False,
        verbose=False,
        quiet=False,
        profile=None,
        ignore_nosec=False,
        repair_incomplete=False,
        waiver_policy=None,
    ):
        """Get logger, config, AST handler, and result store ready

        :param config: config options object
        :type config: bandit.core.BanditConfig
        :param agg_type: aggregation type
        :param debug: Whether to show debug messages or not
        :param verbose: Whether to show verbose output
        :param quiet: Whether to only show output in the case of an error
        :param profile_name: Optional name of profile to use (from cmd line)
        :param ignore_nosec: Whether to ignore #nosec or not
        :param repair_incomplete: Whether to re-run rules that raised an
                                  exception during the initial scan
        :param waiver_policy: Optional validated
                              :class:`bandit.core.waiver.WaiverPolicy`
                              enabling strict ``# nosec: waiver=ID``
                              exemptions
        :return:
        """
        self.debug = debug
        self.verbose = verbose
        self.quiet = quiet
        if not profile:
            profile = {}
        self.ignore_nosec = ignore_nosec
        self.repair_incomplete = repair_incomplete
        self.waiver_policy = waiver_policy
        self.b_conf = config
        self.files_list = []
        self.excluded_files = []
        self.b_ma = b_meta_ast.BanditMetaAst()
        self.skipped = []
        self.results = []
        self.baseline = []
        self.agg_type = agg_type
        self.metrics = metrics.Metrics()
        self.b_ts = b_test_set.BanditTestSet(config, profile)
        self.scores = []
        # Outstanding scan gaps as (filename, test_id, stage) tuples.
        # test_id is None for read and parse stage gaps.
        self.incomplete = []
        # Maps a test function name to its reported test id, including the
        # B001 aggregate id used by the builtin blacklist test.
        self._test_ids_by_name = self._index_test_ids()
        # Waiver run state.  waiver_occurrences maps a policy identifier to
        # the (filename, line_number) locations of strict waiver comments;
        # each selected path contributes at most one extraction pass.
        self.waiver_occurrences = collections.defaultdict(list)
        # Set when any selected file could not be read fully or tokenized;
        # every waiver is then invalid for this run.
        self.waiver_blocked = False
        # Computed by _apply_waivers after all files have been scanned;
        # None when the waiver feature is not enabled.
        self.waiver_status = None

    def get_skipped(self):
        ret = []
        # "skip" is a tuple of name and reason, decode just the name
        for skip in self.skipped:
            if isinstance(skip[0], bytes):
                ret.append((skip[0].decode("utf-8"), skip[1]))
            else:
                ret.append(skip)
        return ret

    def get_issue_list(
        self, sev_level=b_constants.LOW, conf_level=b_constants.LOW
    ):
        return self.filter_results(sev_level, conf_level)

    def populate_baseline(self, data):
        """Populate a baseline set of issues from a JSON report

        This will populate a list of baseline issues discovered from a previous
        run of bandit. Later this baseline can be used to filter out the result
        set, see filter_results.
        """
        items = []
        try:
            jdata = json.loads(data)
            items = [issue.issue_from_dict(j) for j in jdata["results"]]
        except Exception as e:
            LOG.warning("Failed to load baseline data: %s", e)
        self.baseline = items

    def populate_baseline_incomplete(self, data):
        """Return the incomplete gaps recorded in a baseline JSON report.

        A missing ``incomplete`` field or an empty list is accepted. A
        non-empty list means the baseline scan itself did not finish and
        must not be used as a baseline.

        :param data: Raw contents of the baseline report
        :return: List of incomplete entries, or None when the field is
                 absent or the report cannot be parsed
        """
        try:
            jdata = json.loads(data)
        except Exception:
            return None
        return jdata.get("incomplete")

    def _index_test_ids(self):
        test_ids = {}
        for plugin in self.b_ts.plugins:
            test_ids[plugin.plugin.__name__] = getattr(
                plugin.plugin, "_test_id", None
            )
        return test_ids

    def _record_incomplete(self, fname, test_id, stage):
        """Record a single scan gap, de-duplicated per file/rule/stage."""
        entry = (fname, test_id, stage)
        if entry not in self.incomplete:
            self.incomplete.append(entry)

    def has_incomplete(self):
        """Whether any scan gaps remain after the initial and repair pass."""
        return bool(self.incomplete)

    def filter_results(self, sev_filter, conf_filter):
        """Returns a list of results filtered by the baseline

        This works by checking the number of results returned from each file we
        process. If the number of results is different to the number reported
        for the same file in the baseline, then we return all results for the
        file. We can't reliably return just the new results, as line numbers
        will likely have changed.

        :param sev_filter: severity level filter to apply
        :param conf_filter: confidence level filter to apply
        """

        results = [
            i for i in self.results if i.filter(sev_filter, conf_filter)
        ]

        if not self.baseline:
            return results

        unmatched = _compare_baseline_results(self.baseline, results)
        # if it's a baseline we'll return a dictionary of issues and a list of
        # candidate issues
        return _find_candidate_matches(unmatched, results)

    def results_count(
        self, sev_filter=b_constants.LOW, conf_filter=b_constants.LOW
    ):
        """Return the count of results

        :param sev_filter: Severity level to filter lower
        :param conf_filter: Confidence level to filter
        :return: Number of results in the set
        """
        return len(self.get_issue_list(sev_filter, conf_filter))

    def output_results(
        self,
        lines,
        sev_level,
        conf_level,
        output_file,
        output_format,
        template=None,
    ):
        """Outputs results from the result store

        :param lines: How many surrounding lines to show per result
        :param sev_level: Which severity levels to show (LOW, MEDIUM, HIGH)
        :param conf_level: Which confidence levels to show (LOW, MEDIUM, HIGH)
        :param output_file: File to store results
        :param output_format: output format plugin name
        :param template: Output template with non-terminal tags <N>
                         (default:  {abspath}:{line}:
                         {test_id}[bandit]: {severity}: {msg})
        :return: -
        """
        try:
            formatters_mgr = extension_loader.MANAGER.formatters_mgr
            if output_format not in formatters_mgr:
                output_format = (
                    "screen"
                    if (
                        sys.stdout.isatty()
                        and os.getenv("NO_COLOR") is None
                        and os.getenv("TERM") != "dumb"
                    )
                    else "txt"
                )

            formatter = formatters_mgr[output_format]
            report_func = formatter.plugin
            if output_format == "custom":
                report_func(
                    self,
                    fileobj=output_file,
                    sev_level=sev_level,
                    conf_level=conf_level,
                    template=template,
                )
            else:
                report_func(
                    self,
                    fileobj=output_file,
                    sev_level=sev_level,
                    conf_level=conf_level,
                    lines=lines,
                )

        except Exception as e:
            raise RuntimeError(
                f"Unable to output report using "
                f"'{output_format}' formatter: {str(e)}"
            )

    def discover_files(self, targets, recursive=False, excluded_paths=""):
        """Add tests directly and from a directory to the test set

        :param targets: The command line list of files and directories
        :param recursive: True/False - whether to add all files from dirs
        :return:
        """
        # We'll maintain a list of files which are added, and ones which have
        # been explicitly excluded
        files_list = set()
        excluded_files = set()

        excluded_path_globs = self.b_conf.get_option("exclude_dirs") or []
        included_globs = self.b_conf.get_option("include") or ["*.py"]

        # if there are command line provided exclusions add them to the list
        if excluded_paths:
            for path in excluded_paths.split(","):
                if os.path.isdir(path):
                    path = os.path.join(path, "*")

                excluded_path_globs.append(path)

        # build list of files we will analyze
        for fname in targets:
            # if this is a directory and recursive is set, find all files
            if os.path.isdir(fname):
                if recursive:
                    new_files, newly_excluded = _get_files_from_dir(
                        fname,
                        included_globs=included_globs,
                        excluded_path_strings=excluded_path_globs,
                    )
                    files_list.update(new_files)
                    excluded_files.update(newly_excluded)
                else:
                    LOG.warning(
                        "Skipping directory (%s), use -r flag to "
                        "scan contents",
                        fname,
                    )

            else:
                # if the user explicitly mentions a file on command line,
                # we'll scan it, regardless of whether it's in the included
                # file types list
                if _is_file_included(
                    fname,
                    included_globs,
                    excluded_path_globs,
                    enforce_glob=False,
                ):
                    if fname != "-":
                        fname = os.path.join(".", fname)
                    files_list.add(fname)
                else:
                    excluded_files.add(fname)

        self.files_list = sorted(files_list)
        self.excluded_files = sorted(excluded_files)

    def run_tests(self):
        """Runs through all files in the scope

        The selected files are scanned once with the standard pipeline or,
        when ``repair_incomplete`` is set, with the repair pipeline.  When
        a waiver policy is active the global occurrence counts are only
        known after every path has been read, so the waiver decision and
        the metrics/result reconciliation run as a final step.

        :return: -
        """
        if self.repair_incomplete:
            self._run_tests_with_repair()
        else:
            self._run_tests_standard()

        if self.waiver_policy is not None:
            self._apply_waivers()

    def _run_tests_standard(self):
        """Scan every selected file with the original single-pass pipeline."""
        # if we have problems with a file, we'll remove it from the files_list
        # and add it to the skipped list instead
        new_files_list = list(self.files_list)
        if (
            len(self.files_list) > PROGRESS_THRESHOLD
            and LOG.getEffectiveLevel() <= logging.INFO
        ):
            files = progress.track(self.files_list)
        else:
            files = self.files_list

        for count, fname in enumerate(files):
            LOG.debug("working on file : %s", fname)

            try:
                if fname == "-":
                    open_fd = os.fdopen(sys.stdin.fileno(), "rb", 0)
                    fdata = io.BytesIO(open_fd.read())
                    new_files_list = [
                        "<stdin>" if x == "-" else x for x in new_files_list
                    ]
                    self._parse_file("<stdin>", fdata, new_files_list)
                elif self.waiver_policy is not None:
                    # Read the bytes once and hand the same snapshot buffer
                    # to the parser, plugins and issue code snippets, so a
                    # file changed on disk mid-scan cannot alter any of
                    # them.  Only this one file's buffer is live at a time.
                    with open(fname, "rb") as fdata:
                        source = io.BytesIO(fdata.read())
                    self._parse_file(fname, source, new_files_list)
                else:
                    with open(fname, "rb") as fdata:
                        self._parse_file(fname, fdata, new_files_list)
            except OSError as e:
                self.skipped.append((fname, e.strerror))
                new_files_list.remove(fname)
                if self.waiver_policy is not None:
                    self.waiver_blocked = True

        # reflect any files which may have been skipped
        self.files_list = new_files_list

        # do final aggregation of metrics
        self.metrics.aggregate()

    def _collect_comment_tokens(self, fdata):
        """Tokenize one source buffer and classify its comments.

        In waiver mode the strict ``# nosec: waiver=ID`` markers are
        collected and legacy ``# nosec`` comments are ignored entirely;
        otherwise the legacy nosec line map is built as before.

        Tokenizer ``TokenError`` exceptions are recorded and swallowed so
        the caller can still attempt the AST parse, matching the historical
        nosec extraction behaviour.  Encoding/decoding failures
        (``SyntaxError``/``UnicodeError`` raised while tokenizing) are also
        tokenization failures for waiver blocking, but they are re-raised
        so the caller's existing file-level error handling and skip reasons
        stay unchanged.

        :return: ``(nosec_lines, waiver_markers, tokenize_failed)`` where
                 waiver_markers is a list of ``(line_number, key)`` and
                 tokenize_failed records a tokenizer failure that was
                 recovered from
        """
        nosec_lines = {}
        waiver_markers = []
        tokenize_failed = False
        try:
            fdata.seek(0)
            tokens = tokenize.tokenize(fdata.readline)

            for toktype, tokval, (lineno, _), _, _ in tokens:
                if toktype != tokenize.COMMENT:
                    continue
                if self.waiver_policy is not None:
                    key = b_waiver.parse_waiver_comment(tokval)
                    if key is not None:
                        waiver_markers.append((lineno, key))
                elif not self.ignore_nosec:
                    nosec_lines[lineno] = _parse_nosec_comment(tokval)
        except tokenize.TokenError:
            tokenize_failed = True
        except (SyntaxError, UnicodeError):
            # A bad encoding cookie or undecodable source bytes make the
            # file impossible to tokenize.  Record the waiver block before
            # letting the exception follow the original file-error path.
            if self.waiver_policy is not None:
                self.waiver_blocked = True
            raise

        return nosec_lines, waiver_markers, tokenize_failed

    def _record_waiver_markers(self, fname, markers):
        """Record strict waiver markers found on one selected path."""
        for lineno, key in markers:
            self.waiver_occurrences[key].append((fname, lineno))

    def _apply_waivers(self):
        """Resolve global waiver counts and reconcile results and metrics.

        This runs once after all selected paths have been scanned.  When any
        file failed a read or tokenization every policy identifier is
        ``blocked`` and no waiver is applied.  Otherwise an identifier with
        exactly one occurrence exempts the mapped rule on that exact
        ``(file, line_number)``; duplicated identifiers never exempt
        anything.  Every issue removed here adds one ``skipped_tests``
        metric, while the legacy ``nosec`` counter stays zero.
        """
        policy = self.waiver_policy
        self.waiver_status = policy.statuses(
            self.waiver_occurrences, blocked=self.waiver_blocked
        )

        if self.waiver_blocked:
            LOG.warning(
                "Waiver policy scan blocked: at least one selected file "
                "could not be read or tokenized; all waivers are disabled"
            )
            return

        exemptions = policy.active_exemptions(
            self.waiver_occurrences, blocked=False
        )

        kept_results = []
        waived_by_file = collections.Counter()
        for result in self.results:
            location = (result.fname, result.lineno, result.test_id)
            if location in exemptions:
                waived_by_file[result.fname] += 1
            else:
                kept_results.append(result)

        if not waived_by_file:
            return

        self.results = kept_results
        self._reconcile_waiver_metrics(waived_by_file)

        for fname, count in waived_by_file.items():
            LOG.debug(
                "waiver policy suppressed %d issue(s) on %s", count, fname
            )

    def _reconcile_waiver_metrics(self, waived_by_file):
        """Rebuild per-file and total issue metrics after waiver filtering.

        The scan-time metric counts include every plugin finding because the
        global waiver decision is only known after the full file set has
        been read.  Severity/confidence counts are therefore recomputed from
        the retained result set and each waiver removal contributes one
        ``skipped_tests`` entry for its file.  The ``nosec`` counter is not
        touched: waiver comments are not legacy nosec comments.
        """
        for fname, count in waived_by_file.items():
            file_metrics = self.metrics.data.get(fname)
            if file_metrics is not None:
                file_metrics["skipped_tests"] = (
                    file_metrics.get("skipped_tests", 0) + count
                )

        for fname, file_metrics in self.metrics.data.items():
            if fname == "_totals":
                continue
            for criteria, _ in b_constants.CRITERIA:
                for rank in b_constants.RANKING:
                    file_metrics[f"{criteria}.{rank}"] = 0

        for result in self.results:
            file_metrics = self.metrics.data.get(result.fname)
            if file_metrics is None:
                continue
            file_metrics[f"SEVERITY.{result.severity}"] += 1
            file_metrics[f"CONFIDENCE.{result.confidence}"] += 1

        totals = collections.Counter()
        for fname, file_metrics in self.metrics.data.items():
            if fname != "_totals":
                totals.update(file_metrics)
        self.metrics.data["_totals"] = dict(totals)

    def _run_tests_with_repair(self):
        """Scan every file once, then repair rules that failed per file.

        Each file is read at most twice worth of rule work: the initial
        pass and a single repair pass limited to the rules that raised an
        exception. Source bytes read during the initial pass are retained
        and reused, so a file changed on disk cannot influence the repair
        pass or the code snippets attached to issues.
        """
        new_files_list = list(self.files_list)
        if (
            len(self.files_list) > PROGRESS_THRESHOLD
            and LOG.getEffectiveLevel() <= logging.INFO
        ):
            files = progress.track(self.files_list)
        else:
            files = self.files_list

        for fname in files:
            LOG.debug("working on file : %s", fname)
            try:
                with open(fname, "rb") as fdata:
                    # keep the originally read bytes for repair and for the
                    # code snippets reported with issues
                    source = io.BytesIO(fdata.read())
            except OSError as e:
                self.skipped.append((fname, e.strerror))
                self._record_incomplete(fname, None, "read")
                new_files_list.remove(fname)
                if self.waiver_policy is not None:
                    self.waiver_blocked = True
                continue

            source.seek(0)
            (
                retained,
                failed_names,
                nosec_lines,
                removed,
            ) = self._parse_file_repair(fname, source, new_files_list)
            if removed:
                continue

            if failed_names:
                source.seek(0)
                retained, failed_names = self._repair_file(
                    fname,
                    source,
                    nosec_lines,
                    failed_names,
                    retained,
                )

            self.results.extend(retained)
            for failed_name in failed_names:
                self._record_incomplete(
                    fname, self._test_ids_by_name.get(failed_name), "plugin"
                )
            self.metrics.count_issue_objects(retained)

        self.files_list = new_files_list
        self.metrics.aggregate()

    def _parse_file_repair(self, fname, source, new_files_list):
        """Run the initial scan of one file in repair mode.

        :return: a tuple of (retained issues, failed test function names,
                 parsed nosec lines, removed_flag). The file is added to the
                 skipped list and removed from new_files_list on a parse
                 failure.
        """
        retained = []
        failed_names = set()
        nosec_lines = {}
        data = source.read()
        lines = data.splitlines()
        self.metrics.begin(fname)
        self.metrics.count_locs(lines)
        # Waiver markers are counted exactly once, from this initial read;
        # the later repair pass reuses the parsed nosec_lines and never
        # re-counts identifiers.
        nosec_lines, waiver_markers, tokenize_failed = (
            self._collect_comment_tokens(source)
        )
        if self.waiver_policy is not None:
            self._record_waiver_markers(fname, waiver_markers)
            if tokenize_failed:
                self.waiver_blocked = True

        try:
            ast.parse(data)
        except SyntaxError:
            self.skipped.append(
                (fname, "syntax error while parsing AST from file")
            )
            self._record_incomplete(fname, None, "parse")
            new_files_list.remove(fname)
            return retained, failed_names, nosec_lines, True

        visitor = b_node_visitor.BanditNodeVisitor(
            fname,
            source,
            self.b_ma,
            self.b_ts,
            self.debug,
            nosec_lines,
            self.metrics,
            failed_tests=failed_names,
            # the initial pass owns the file's nosec/skipped metrics;
            # only the subsequent repair pass must stay quiet
            record_metrics=True,
            catch_errors=True,
        )
        try:
            score = visitor.process(data)
        except KeyboardInterrupt:
            sys.exit(2)
        except Exception as e:
            LOG.error(
                "Exception occurred when executing tests against %s.", fname
            )
            if not LOG.isEnabledFor(logging.DEBUG):
                LOG.error(
                    'Run "bandit --debug %s" to see the full traceback.', fname
                )
            self.skipped.append((fname, "exception while scanning file"))
            # a failure outside the individual plugin checks leaves the
            # whole file's rule set untrusted
            self._record_incomplete(fname, None, "plugin")
            new_files_list.remove(fname)
            LOG.debug("  Exception string: %s", e)
            LOG.debug("  Exception traceback: %s", traceback.format_exc())
            return retained, failed_names, nosec_lines, True

        self.scores.append(score)
        retained = [
            result
            for result in visitor.tester.results
            if result.test not in failed_names
        ]
        return retained, failed_names, nosec_lines, False

    def _repair_file(self, fname, source, nosec_lines, failed_names, retained):
        """Re-run only the rules that failed during the initial scan.

        At most one repair pass is performed per file. Issues from a rule
        are only accepted when every call to that rule completes without
        raising.

        :return: (retained issues, still-failing test function names)
        """
        # Reuse the original test set's plugin objects rather than
        # rebuilding one from an id-based profile: the repair must run
        # exactly the rule instances that failed, including any custom
        # or directly configured tests.
        repair_set = self.b_ts.restricted(failed_names)
        repair_failed = set()
        visitor = b_node_visitor.BanditNodeVisitor(
            fname,
            source,
            self.b_ma,
            repair_set,
            self.debug,
            nosec_lines,
            self.metrics,
            failed_tests=repair_failed,
            record_metrics=False,
            catch_errors=True,
        )
        try:
            visitor.process(source.read())
        except KeyboardInterrupt:
            sys.exit(2)
        except Exception as e:
            LOG.error(
                "Exception occurred when repairing tests against %s.", fname
            )
            LOG.debug("  Exception string: %s", e)
            LOG.debug("  Exception traceback: %s", traceback.format_exc())
            # nothing from the repair pass can be trusted
            return retained, failed_names

        repaired = [
            result
            for result in visitor.tester.results
            if result.test not in repair_failed
        ]
        still_failing = failed_names & repair_failed
        succeeded_names = failed_names - repair_failed
        retained.extend(
            result for result in repaired if result.test in succeeded_names
        )
        return retained, still_failing

    def _parse_file(self, fname, fdata, new_files_list):
        try:
            # parse the current file
            data = fdata.read()
            lines = data.splitlines()
            self.metrics.begin(fname)
            self.metrics.count_locs(lines)
            # nosec_lines is a dict of line number -> set of tests to ignore
            #                                         for the line
            nosec_lines, waiver_markers, tokenize_failed = (
                self._collect_comment_tokens(fdata)
            )
            if self.waiver_policy is not None:
                self._record_waiver_markers(fname, waiver_markers)
                if tokenize_failed:
                    self.waiver_blocked = True
            score = self._execute_ast_visitor(fname, fdata, data, nosec_lines)
            self.scores.append(score)
            self.metrics.count_issues([score])
        except KeyboardInterrupt:
            sys.exit(2)
        except SyntaxError:
            self.skipped.append(
                (fname, "syntax error while parsing AST from file")
            )
            new_files_list.remove(fname)
        except Exception as e:
            LOG.error(
                "Exception occurred when executing tests against %s.", fname
            )
            if not LOG.isEnabledFor(logging.DEBUG):
                LOG.error(
                    'Run "bandit --debug %s" to see the full traceback.', fname
                )

            self.skipped.append((fname, "exception while scanning file"))
            new_files_list.remove(fname)
            LOG.debug("  Exception string: %s", e)
            LOG.debug("  Exception traceback: %s", traceback.format_exc())

    def _execute_ast_visitor(self, fname, fdata, data, nosec_lines):
        """Execute AST parse on each file

        :param fname: The name of the file being parsed
        :param data: Original file contents
        :param lines: The lines of code to process
        :return: The accumulated test score
        """
        score = []
        res = b_node_visitor.BanditNodeVisitor(
            fname,
            fdata,
            self.b_ma,
            self.b_ts,
            self.debug,
            nosec_lines,
            self.metrics,
        )

        score = res.process(data)
        self.results.extend(res.tester.results)
        return score


def _get_files_from_dir(
    files_dir, included_globs=None, excluded_path_strings=None
):
    if not included_globs:
        included_globs = ["*.py"]
    if not excluded_path_strings:
        excluded_path_strings = []

    files_list = set()
    excluded_files = set()

    for root, _, files in os.walk(files_dir):
        for filename in files:
            path = os.path.join(root, filename)
            if _is_file_included(path, included_globs, excluded_path_strings):
                files_list.add(path)
            else:
                excluded_files.add(path)

    return files_list, excluded_files


def _is_file_included(
    path, included_globs, excluded_path_strings, enforce_glob=True
):
    """Determine if a file should be included based on filename

    This utility function determines if a file should be included based
    on the file name, a list of parsed extensions, excluded paths, and a flag
    specifying whether extensions should be enforced.

    :param path: Full path of file to check
    :param parsed_extensions: List of parsed extensions
    :param excluded_paths: List of paths (globbing supported) from which we
        should not include files
    :param enforce_glob: Can set to false to bypass extension check
    :return: Boolean indicating whether a file should be included
    """
    return_value = False

    # if this is matches a glob of files we look at, and it isn't in an
    # excluded path
    if _matches_glob_list(path, included_globs) or not enforce_glob:
        if not _matches_glob_list(path, excluded_path_strings) and not any(
            x in path for x in excluded_path_strings
        ):
            return_value = True

    return return_value


def _matches_glob_list(filename, glob_list):
    for glob in glob_list:
        if fnmatch.fnmatch(filename, glob):
            return True
    return False


def _compare_baseline_results(baseline, results):
    """Compare a baseline list of issues to list of results

    This function compares a baseline set of issues to a current set of issues
    to find results that weren't present in the baseline.

    :param baseline: Baseline list of issues
    :param results: Current list of issues
    :return: List of unmatched issues
    """
    return [a for a in results if a not in baseline]


def _find_candidate_matches(unmatched_issues, results_list):
    """Returns a dictionary with issue candidates

    For example, let's say we find a new command injection issue in a file
    which used to have two.  Bandit can't tell which of the command injection
    issues in the file are new, so it will show all three.  The user should
    be able to pick out the new one.

    :param unmatched_issues: List of issues that weren't present before
    :param results_list: main list of current Bandit findings
    :return: A dictionary with a list of candidates for each issue
    """

    issue_candidates = collections.OrderedDict()

    for unmatched in unmatched_issues:
        issue_candidates[unmatched] = [
            i for i in results_list if unmatched == i
        ]

    return issue_candidates


def _find_test_id_from_nosec_string(extman, match):
    test_id = extman.check_id(match)
    if test_id:
        return match
    # Finding by short_id didn't work, let's check the test name
    test_id = extman.get_test_id(match)
    if not test_id:
        # Name and short id didn't work:
        LOG.warning(
            "Test in comment: %s is not a test name or id, ignoring", match
        )
    return test_id  # We want to return None or the string here regardless


def _parse_nosec_comment(comment):
    found_no_sec_comment = NOSEC_COMMENT.search(comment)
    if not found_no_sec_comment:
        # there was no nosec comment
        return None

    matches = found_no_sec_comment.groupdict()
    nosec_tests = matches.get("tests", set())

    # empty set indicates that there was a nosec comment without specific
    # test ids or names
    test_ids = set()
    if nosec_tests:
        extman = extension_loader.MANAGER
        # lookup tests by short code or name
        for test in NOSEC_COMMENT_TESTS.finditer(nosec_tests):
            test_match = test.group(1)
            test_id = _find_test_id_from_nosec_string(extman, test_match)
            if test_id:
                test_ids.add(test_id)

    return test_ids
