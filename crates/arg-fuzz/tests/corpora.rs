//! Replays fuzz/corpus/<target>/ through each target on the stable toolchain (DESIGN section
//! 8.4): seeds, and any input a fuzzing run found worth keeping or that once failed.

use std::path::PathBuf;

#[test]
fn every_corpus_file_runs_clean() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    for (name, target) in arg_fuzz::TARGETS {
        let dir = root.join(name);
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|e| e.expect("entry").path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        assert!(!files.is_empty(), "{name}: empty corpus");
        for f in &files {
            let data = std::fs::read(f).expect("read");
            let outcome = std::panic::catch_unwind(|| target(&data));
            assert!(outcome.is_ok(), "{name}: {} panics", f.display());
        }
        println!("{name}: {} inputs", files.len());
    }
}

/// The hand-made push seeds (M2 WP10) are real messages, so the fuzzer starts from valid ones.
#[test]
fn push_seeds_decode() {
    use arg_proto::Decode;
    use arg_proto::transport::{Alerts, PushMessage};
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/push");
    let (mut messages, mut lists, mut events) = (0, 0, 0);
    for f in std::fs::read_dir(dir).expect("push corpus") {
        let data = std::fs::read(f.expect("entry").path()).expect("read");
        messages += usize::from(PushMessage::from_bytes(&data).is_ok());
        lists += usize::from(Alerts::from_bytes(&data).is_ok());
        events += usize::from(std::str::from_utf8(&data).is_ok_and(arg_core::fuzzing::push));
    }
    assert_eq!((messages, lists, events), (2, 1, 2));
}

/// The seeds taken from the spec's vectors (M3 WP1) are real structures too.
#[test]
fn evidence_seeds_decode() {
    use arg_proto::Decode;
    use arg_proto::logs::{FingerprintInput, ForkEvidence};
    use arg_proto::platform::ActivationRecord;
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/proto");
    let (mut evidence, mut inputs, mut records) = (0, 0, 0);
    for f in std::fs::read_dir(dir).expect("proto corpus") {
        let data = std::fs::read(f.expect("entry").path()).expect("read");
        evidence += usize::from(ForkEvidence::from_bytes(&data).is_ok());
        inputs += usize::from(FingerprintInput::from_bytes(&data).is_ok());
        records += usize::from(ActivationRecord::from_bytes(&data).is_ok());
    }
    assert!(
        evidence >= 2 && inputs >= 1 && records >= 1,
        "{evidence} {inputs} {records}"
    );
}
