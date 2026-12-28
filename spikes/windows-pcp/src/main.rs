//! `arg-windows-pcp-probe`: run once on a Windows 10 or 11 machine with a TPM 2.0. See README.md.

use std::process::ExitCode;

use arg_spike_windows_pcp::report::{Mode, USAGE, parse_args};

fn main() -> ExitCode {
    let opts = match parse_args(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if opts.help {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    // `seal` is software only and runs on every OS.
    if let Mode::Seal { to, out_dir } = &opts.mode {
        return ExitCode::from(arg_spike_windows_pcp::xos_cli::run(to, out_dir));
    }
    run(&opts)
}

#[cfg(windows)]
fn run(opts: &arg_spike_windows_pcp::report::Options) -> ExitCode {
    ExitCode::from(arg_spike_windows_pcp::win::run(opts))
}

#[cfg(not(windows))]
fn run(_opts: &arg_spike_windows_pcp::report::Options) -> ExitCode {
    println!(
        "arg-windows-pcp-probe runs only on Windows: it probes the TPM through the Microsoft \
         Platform Crypto Provider and TPM Base Services. Build and run it on a Windows 10 or 11 \
         machine with a TPM 2.0 (see spikes/windows-pcp/README.md). Only `seal` runs elsewhere."
    );
    ExitCode::from(2)
}
