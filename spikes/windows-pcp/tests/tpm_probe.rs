//! Runs the whole probe against the machine's TPM. Skipped unless `ARG_TEST_TPM=1`, because CI
//! runners are virtual machines without a TPM (or with a virtual one).
//!
//! The test checks the probe's own integrity, not the findings: no step may end in `error`
//! (a panic or unparseable output), and every key the probe created must be deleted. Whether
//! ECDH, attestation or the TBS queries work is what the report is for.

#[test]
fn probe_runs_against_the_real_tpm() {
    if std::env::var("ARG_TEST_TPM").as_deref() != Ok("1") {
        eprintln!("skipped: set ARG_TEST_TPM=1 to run the probe against this machine's TPM");
        return;
    }
    run();
}

#[cfg(windows)]
fn run() {
    use arg_spike_windows_pcp::report::Options;

    let opts = Options {
        ecdh_rounds: 4,
        sign_rounds: 8,
        ..Options::default()
    };
    let report = arg_spike_windows_pcp::win::probe(&opts);
    eprintln!(
        "{}",
        serde_json::to_string_pretty(&report["summary"]).expect("JSON")
    );
    let steps = report["steps"].as_array().expect("steps array");
    for s in steps {
        assert_ne!(s["status"], "error", "step {} ended in error: {s}", s["id"]);
    }
    assert_eq!(report["summary"]["keys_deleted"], "all", "keys left behind");
}

#[cfg(not(windows))]
fn run() {
    panic!("ARG_TEST_TPM=1 is set, but this probe needs Windows with a TPM 2.0");
}
