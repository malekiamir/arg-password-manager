# Arg

A zero-knowledge password manager for families and businesses, with desktop clients for Windows, macOS and Linux.

**Not for real passwords yet.** No outside reviewer has read the protocol or the code, and formats can still change.

**Status:** milestones M0 (feasibility and specification), M1 (core and personal vault) and M2 (accounts, sync and devices) are built and reviewed. Everything has run on one Mac. In CI, on virtual machines, the tests and the app's self-test also pass on Linux (with a software TPM) and on Windows (with software keys). Runs on real Windows and Linux hardware are pending. `docs/m2/REPORT.md` says what works, what is unproven and what is open. M3, the browser extension, is built and reviewed: it connects to Arg, and fills, saves and creates logins in Chrome and Firefox. It runs on a Mac, and in CI its tests also pass on Windows and Linux. You can connect your own browser (`apps/extension/README.md`). On the login pages of 30 real websites it filled 27 correctly; the other three ask whether the visitor is a robot (`docs/m3/TOP_SITES.md`). Its security review found seven faults, all fixed, but I also wrote the code, so an outside review is still needed (`docs/m3/SECURITY_REVIEW.md`). `docs/m3/REPORT.md` sums up M3. M4, sharing in a family, has begun: its design is approved (`docs/m4/DESIGN.md`). So far the device list has its new form, and the core can hold several vaults, which the app does not show yet. You cannot share anything yet.

| Path | What it holds |
|---|---|
| `crates/` | The product: encoding and cryptography (`arg-proto`, `arg-crypto`, `arg-secmem`), security chips (`arg-platform`), the client core (`arg-core`), the server (`arg-server`), the browser extension's channel (`arg-channel`, and `arg-channel-wasm` for the browser), its helper program (`arg-host`) and the app's end of it (`arg-connect`) |
| `apps/desktop/` | The desktop app (Tauri); its own Cargo workspace |
| `apps/extension/` | The browser extension (TypeScript) |
| `deploy/` | Running the server: container files, sample settings, a LAN script |
| `scripts/`, `fuzz/`, `tests/` | Development and CI scripts, fuzz targets, differential tests |
| `docs/PLAN.md` | The accepted product, security and delivery plan |
| `docs/DECISIONS.md` | Decisions in force, and the ones still open |
| `docs/spec/` | Protocol specification |
| `docs/THREAT_MODEL.md` | Threat model |
| `docs/m0/` to `docs/m3/` | Each milestone's design, report and hardware runbooks |
| `docs/research/` | Fact checks behind the plan and the spec, with sources |
| `spikes/` | Throwaway feasibility code (TPM, Secure Enclave, HPKE, Tauri) |

## Reading the documents

They are working papers. "You" is the project's owner, and "I" is Claude, the AI assistant that writes the code and the documents with them. This repository starts on 2026-12-28 with one commit, a copy of the work so far (`docs/DECISIONS.md` M3-69). Commit numbers and CI runs from before that date belong to an earlier repository, which is not public.

## Try it on a Mac

`scripts/dev-desktop.sh` starts PostgreSQL, the server and the app, with everything in `target/dev-desktop`. It also builds the browser extension; `apps/extension/README.md` says how to connect a browser. It needs Homebrew's PostgreSQL, npm and the toolchain below. `docs/m2/cross-machine.md` covers two machines on one network.

## Toolchain

Rust 1.100.0 is pinned in `rust-toolchain.toml`. On the development Mac it was installed without changing the shell profile, so put it on the path first:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
```

## Security problems

Please report them privately: on this repository's page on GitHub, open "Security" and choose "Report a vulnerability".

## Licence

No licence has been chosen yet (`docs/DECISIONS.md` D-08). You may read the code; for anything else, ask first. Data and test vectors by others have their own licences: see `crates/arg-core/data/README.md` and `crates/arg-crypto/tests/fixtures/`.
