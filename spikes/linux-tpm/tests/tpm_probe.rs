//! Runs the whole probe against a TPM: the machine's (`/dev/tpmrm0`) or the swtpm named by
//! `$TCTI` / `$TPM2TOOLS_TCTI`. Skipped unless `ARG_TEST_TPM=1`, because CI runners and this
//! development Mac have no TPM.
//!
//! The test checks the probe's own integrity, not the findings: no step may end in `error` (a
//! panic or unparseable output), and the probe must leave no files behind. It also requires
//! that the probe reached the TPM (`summary.tpm_reachable`) and created an SRK
//! (`summary.srk_created`): without them every later step is skipped and the run proves
//! nothing (a wrong TCTI, a missing libtss2-tcti-swtpm, swtpm not running). Those two are the
//! only findings it judges; whether ECDH, attestation or the lockout counter behave is what the
//! report is for.
//!
//! On a real TPM this adds one failure to the dictionary-attack counter (step 5), unless the
//! counter is so close to the limit that the probe skips that test.

#[test]
fn probe_runs_against_a_tpm() {
    if std::env::var("ARG_TEST_TPM").as_deref() != Ok("1") {
        eprintln!(
            "skipped: set ARG_TEST_TPM=1 to run the probe against this machine's TPM (or the swtpm in $TCTI)"
        );
        return;
    }
    run();
}

#[cfg(target_os = "linux")]
fn run() {
    use arg_spike_linux_tpm::report::Options;

    let dir = std::env::temp_dir().join(format!("arg-linux-tpm-test-{}", std::process::id()));
    let opts = Options {
        ecdh_rounds: 2,
        sign_rounds: 4,
        work_dir: Some(dir.display().to_string()),
        ..Options::default()
    };
    let report = arg_spike_linux_tpm::linux::probe(&opts);
    eprintln!(
        "{}",
        serde_json::to_string_pretty(&report["summary"]).expect("JSON")
    );
    let steps = report["steps"].as_array().expect("steps array");
    for s in steps {
        assert_ne!(s["status"], "error", "step {} ended in error: {s}", s["id"]);
    }
    assert_eq!(report["summary"]["files_left"], false, "files left behind");
    assert!(!dir.exists(), "work directory left behind");
    assert_eq!(
        report["summary"]["tpm_reachable"], true,
        "ARG_TEST_TPM=1 but the TPM was not reached: {}",
        report["steps"][1]
    );
    assert_eq!(
        report["summary"]["srk_created"], true,
        "the TPM was reached but no SRK was created: {}",
        report["steps"][2]
    );
}

#[cfg(not(target_os = "linux"))]
fn run() {
    panic!("ARG_TEST_TPM=1 is set, but this probe needs Linux with a TPM 2.0 or swtpm");
}
