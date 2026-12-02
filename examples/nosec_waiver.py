"""Fixture for the ``--waiver-policy`` feature.

The companion ``nosec_waiver_policy.json`` maps the identifiers used in the
strict ``# nosec: waiver=ID`` comments below to registered rule IDs.  The
scenarios exercise the semantics of a waiver policy:

* ``W-UNIQUE`` appears exactly once and maps to B603, so the B603 finding
  on its line is waived.
* ``W-DUP`` is copied to two lines that both trigger B603; the identifier
  is duplicated, so both findings are reported.
* ``W-UNUSED`` is declared in the policy but never appears in a comment;
  its line is reported and the identifier status is ``unused``.
* Ordinary ``# nosec`` comments and near-miss waiver spellings are not
  recognised while a waiver policy is active, so those findings are kept.
* ``W-SHELL`` appears exactly once and maps to B602 on the shell=True line,
  so that B602 finding is waived.
"""

import subprocess


# W-UNIQUE occurs exactly once: this B603 alert is waived.
subprocess.call(["/bin/ls", "-l"])  # nosec: waiver=W-UNIQUE

# W-DUP is copied to two alerting lines: both B603 alerts are reported.
subprocess.call(["/bin/ls", "-l"])  # nosec: waiver=W-DUP
subprocess.call(["/bin/ls", "-l"])  # nosec: waiver=W-DUP

# W-UNUSED has no marker anywhere: this B603 alert is reported.
subprocess.call(["/bin/ls", "-l"])

# Legacy nosec comments do not suppress anything under a waiver policy.
subprocess.call(["/bin/ls", "-l"])  # nosec
subprocess.call(["/bin/ls", "-l"])  # nosec B603

# Near-miss spellings are not the exact strict comment form.
subprocess.call(["/bin/ls", "-l"])  # nosec:  waiver=W-UNIQUE
subprocess.call(["/bin/ls", "-l"])  #nosec: waiver=W-UNIQUE
subprocess.call(["/bin/ls", "-l"])  # nosec: waiver=W-UNIQUE # trailing

# W-SHELL occurs exactly once and maps to B602: this alert is waived.
subprocess.Popen("/bin/ls *", shell=True)  # nosec: waiver=W-SHELL
