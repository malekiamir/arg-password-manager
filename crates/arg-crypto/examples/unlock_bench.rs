//! Unlock time (docs/m1/DESIGN.md, "Unlock time"; spec 02 section 6.4, question 2): Argon2id with
//! the ARG-S1 costs (64 MiB, t = 3, p = 4), the step that dominates an unlock. Run it with and
//! without argon2's `parallel` feature (the four lanes on four threads):
//!
//! ```text
//! cargo run --release --locked -p arg-crypto --example unlock_bench -- --label default
//! cargo run --release --locked -p arg-crypto --example unlock_bench \
//!     --features argon2/parallel -- --label parallel
//! ```
//!
//! The feature is chosen on the command line, so no product build gets it. Prints one line of
//! `key=value` pairs for docs/m1/REPORT.md. `first_ms` is the first run in the process, as an
//! unlock is; the others show the steady state.

use std::time::Instant;

use arg_crypto::argon::{M_COST_KIB, P_COST, T_COST, argon2id_s1};

/// DESIGN's proposed target for an unlock on the slowest supported machine.
const TARGET_MS: f64 = 1500.0;

fn main() {
    let mut runs = 7usize;
    let mut label = String::from("unlabelled");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--runs" => runs = args.next().and_then(|s| s.parse().ok()).expect("--runs N"),
            "--label" => label = args.next().expect("--label NAME"),
            other => panic!("unknown argument {other}; use --runs N and --label NAME"),
        }
    }
    let salt = [7u8; 16];
    let time = |pw: &[u8]| {
        let t = Instant::now();
        argon2id_s1(pw, &salt).expect("Argon2id with the ARG-S1 costs");
        t.elapsed().as_secs_f64() * 1000.0
    };
    let first = time(b"first");
    let mut ms: Vec<f64> = (0..runs)
        .map(|i| time(format!("password {i}").as_bytes()))
        .collect();
    ms.sort_by(f64::total_cmp);
    let median = ms[ms.len() / 2];
    println!(
        "argon2id m_kib={M_COST_KIB} t={T_COST} p={P_COST} label={label} os={} arch={} \
         threads={} runs={runs} first_ms={first:.0} median_ms={median:.0} min_ms={:.0} \
         max_ms={:.0} target_ms={TARGET_MS:.0} within_target={}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism().map_or(0, |n| n.get()),
        ms[0],
        ms[ms.len() - 1],
        first.max(median) <= TARGET_MS,
    );
}
