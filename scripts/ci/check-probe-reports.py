#!/usr/bin/env python3
"""Checks the JSON reports of the TPM probes in CI. Standard library only.

  check-probe-reports.py linux-swtpm DIR
      DIR holds the three reports of spikes/linux-tpm/run-with-swtpm.sh. Applies the pass
      criteria of docs/m0/manual-tests.md, test L1:
        - every report is complete (no "partial": true) and no step has status "error";
        - probe:  summary.local_unlock.checks_passed is "6/6";
        - reboot (`reload --expect same --open DIR`): summary.reload.srk_name_matches_saved is
                  true; the checks srk_name_as_expected, dk_enc_blob_loads_and_works,
                  dk_sig_blob_loads_and_works, local_unlock_record_opens and
                  xos_messages_opened_in_tpm are all ok; and the outcome of each item
                  (summary.reload.dk_enc_blob, .dk_sig_blob, .local_unlock_record) is
                  "loaded_and_worked";
        - copy (`reload --expect other`): summary.reload.srk_name_matches_saved is false; the
                  checks srk_name_as_expected, dk_enc_blob_refused, dk_sig_blob_refused and
                  local_unlock_record_refused are all ok; and the outcome of each item is
                  "refused_by_tpm2_load" (the copy test: key files from one TPM are refused by
                  TPM2_Load on another).
        - either: any check whose name ends in "_refusal_inconclusive" fails (the probe writes
                  it, always false, when an item failed for a reason other than TPM2_Load's
                  refusal; spikes/linux-tpm/src/report.rs, reload_check).
      Everything else in the reports is a measurement, printed but not judged.

  check-probe-reports.py windows FILE [--exit-code N]
      FILE is the report of arg-windows-pcp-probe on a hosted runner, which has no TPM
      [unverified: GitHub does not document it]. A "no TPM" report is the expected result and
      passes. Fails only when the probe itself is broken: exit code other than 0 (0 means it
      ran to the end, whatever it found), an unfinished report, or a step with status "error"
      (a panic or output the probe could not parse).

Exit status 0 on pass, 1 on fail, 2 on bad usage. With GITHUB_STEP_SUMMARY set, a Markdown
summary is appended to that file.
"""

import json
import os
import pathlib
import sys

LINUX_REPORTS = {
    "probe": "arg-linux-tpm-swtpm-probe.json",
    "reboot": "arg-linux-tpm-swtpm-reboot.json",
    "copy": "arg-linux-tpm-swtpm-copy.json",
}
REBOOT_CHECKS = [
    "srk_name_as_expected",
    "dk_enc_blob_loads_and_works",
    "dk_sig_blob_loads_and_works",
    "local_unlock_record_opens",
    "xos_messages_opened_in_tpm",
]
COPY_CHECKS = ["srk_name_as_expected", "dk_enc_blob_refused", "dk_sig_blob_refused", "local_unlock_record_refused"]
# The items under summary.reload and the outcome each must have (spikes/linux-tpm/src/report.rs,
# ItemOutcome::as_str).
RELOAD_ITEMS = ["dk_enc_blob", "dk_sig_blob", "local_unlock_record"]
REBOOT_OUTCOME = "loaded_and_worked"
COPY_OUTCOME = "refused_by_tpm2_load"


class Result:
    def __init__(self, title):
        self.title = title
        self.lines = []
        self.failed = False

    def ok(self, msg):
        self.lines.append(("pass", msg))

    def fail(self, msg):
        self.lines.append(("FAIL", msg))
        self.failed = True

    def info(self, msg):
        self.lines.append(("info", msg))

    def emit(self):
        verdict = "FAILED" if self.failed else "passed"
        print(f"== {self.title}: {verdict}")
        for tag, msg in self.lines:
            print(f"  [{tag}] {msg}")
        path = os.environ.get("GITHUB_STEP_SUMMARY")
        if path:
            with open(path, "a", encoding="utf-8") as f:
                f.write(f"### {self.title}: {verdict}\n\n| | |\n|---|---|\n")
                for tag, msg in self.lines:
                    f.write(f"| {tag} | {msg.replace('|', '/')} |\n")
                f.write("\n")
        return 1 if self.failed else 0


def load(path, res):
    try:
        return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        res.fail(f"{path}: cannot read JSON ({e})")
        return None


def integrity(name, report, res):
    """Checks shared by every probe report: finished, and no step ended in "error"."""
    if report.get("partial") is True:
        res.fail(f"{name}: report is partial (the probe did not finish)")
    steps = report.get("steps")
    if not isinstance(steps, list) or not steps:
        res.fail(f"{name}: no steps array")
        return
    errors = [s for s in steps if s.get("status") == "error"]
    for s in errors:
        res.fail(f"{name}: step {s.get('id')} ({s.get('name')}) ended in error: {s.get('notes')}")
    counts = {}
    for s in steps:
        counts[s.get("status")] = counts.get(s.get("status"), 0) + 1
    res.info(f"{name}: step statuses " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=str)))
    if not errors:
        res.ok(f"{name}: no step ended in error")


def reload_checks(name, report, want_same_srk, names, want_outcome, res):
    reload = (report.get("summary") or {}).get("reload")
    if not isinstance(reload, dict):
        res.fail(f"{name}: summary.reload missing")
        return
    same = reload.get("srk_name_matches_saved")
    if same is want_same_srk:
        res.ok(f"{name}: srk_name_matches_saved is {str(same).lower()}")
    else:
        res.fail(f"{name}: srk_name_matches_saved is {same!r}, expected {want_same_srk!r}")
    got = {c.get("check"): c.get("ok") for c in reload.get("checks") or [] if isinstance(c, dict)}
    for n in names:
        if got.get(n) is True:
            res.ok(f"{name}: {n}")
        else:
            res.fail(f"{name}: {n} is {got.get(n)!r} (checks: {got})")
    for n in sorted(k for k in got if isinstance(k, str) and k.endswith("_refusal_inconclusive")):
        res.fail(f"{name}: {n} is {got[n]!r} (an item failed for a reason other than TPM2_Load's refusal)")
    for item in RELOAD_ITEMS:
        entry = reload.get(item)
        outcome = entry.get("outcome") if isinstance(entry, dict) else None
        if outcome == want_outcome:
            res.ok(f"{name}: {item} outcome {outcome}")
        else:
            res.fail(f"{name}: {item} outcome is {outcome!r}, expected {want_outcome!r}")


def linux_swtpm(directory):
    res = Result("Linux TPM probe against swtpm (manual test L1, automated)")
    d = pathlib.Path(directory)
    reports = {}
    for key, fname in LINUX_REPORTS.items():
        r = load(d / fname, res)
        if r is not None:
            reports[key] = r
            integrity(key, r, res)
    if "probe" in reports:
        summary = reports["probe"].get("summary") or {}
        lu = summary.get("local_unlock") or {}
        if lu.get("checks_passed") == "6/6":
            res.ok("probe: local_unlock checks_passed 6/6")
        else:
            res.fail(f"probe: local_unlock checks_passed is {lu.get('checks_passed')!r}, expected '6/6'")
        for k in ("ecdh_p256", "hpke_open_with_tpm_z", "ecdsa_p256", "parameter_encryption", "dictionary_attack"):
            if k in summary:
                res.info(f"probe: {k} = {json.dumps(summary[k], separators=(',', ':'))[:300]}")
    if "reboot" in reports:
        reload_checks("reboot", reports["reboot"], True, REBOOT_CHECKS, REBOOT_OUTCOME, res)
    if "copy" in reports:
        reload_checks("copy", reports["copy"], False, COPY_CHECKS, COPY_OUTCOME, res)
    return res.emit()


def windows(path, exit_code):
    res = Result("Windows PCP probe on a hosted runner")
    if exit_code is not None:
        if exit_code == 0:
            res.ok("probe exit code 0 (ran to the end)")
        else:
            res.fail(f"probe exit code {exit_code} (1: report not written; 2: bad arguments or not Windows)")
    report = load(path, res)
    if report is not None:
        integrity("report", report, res)
        summary = report.get("summary") or {}
        for k in ("tpm_version_from_tbs", "pcp_opened", "elevated", "tpm_manufacturer", "keys_deleted"):
            if k in summary:
                res.info(f"{k} = {json.dumps(summary[k], separators=(',', ':'))[:300]}")
        # The probe stores `true` when the Platform Crypto Provider opens, and the error object
        # when it does not (spikes/windows-pcp/src/win/mod.rs and steps.rs).
        if summary.get("pcp_opened") is not True:
            res.info("the Platform Crypto Provider did not open, so there is no usable TPM: "
                     "the expected result on a hosted runner")
        else:
            res.info("the Platform Crypto Provider opened: this runner exposes a TPM (record it in docs/m0/ci.md)")
    return res.emit()


def main(argv):
    if len(argv) == 3 and argv[1] == "linux-swtpm":
        return linux_swtpm(argv[2])
    if len(argv) >= 3 and argv[1] == "windows":
        code = None
        rest = argv[3:]
        if rest[:1] == ["--exit-code"] and len(rest) == 2:
            try:
                code = int(rest[1])
            except ValueError:
                rest = ["bad"]
            else:
                rest = []
        if not rest:
            return windows(argv[2], code)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
