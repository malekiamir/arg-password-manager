//! `arg-linux-tpm-probe`: run on a Linux machine with a TPM 2.0, or against swtpm with
//! run-with-swtpm.sh. See README.md. The `seal` command is software only and runs anywhere.

use std::process::ExitCode;

use arg_spike_linux_tpm::report::{Mode, USAGE, parse_args};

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
    if let Mode::Seal { to, out_dir } = &opts.mode {
        return ExitCode::from(arg_spike_linux_tpm::xos_cli::run(to, out_dir));
    }
    run(&opts)
}

#[cfg(target_os = "linux")]
fn run(opts: &arg_spike_linux_tpm::report::Options) -> ExitCode {
    ExitCode::from(arg_spike_linux_tpm::linux::run(opts))
}

#[cfg(not(target_os = "linux"))]
fn run(_opts: &arg_spike_linux_tpm::report::Options) -> ExitCode {
    println!(
        "arg-linux-tpm-probe runs only on Linux: it talks to a TPM 2.0 through the tpm2-tss \
         libraries (/dev/tpmrm0, or swtpm through a TCP TCTI). Build and run it on a Linux \
         machine, or use spikes/linux-tpm/run-with-swtpm.sh there (see \
         spikes/linux-tpm/README.md). Only the seal command runs on other systems."
    );
    ExitCode::from(2)
}
