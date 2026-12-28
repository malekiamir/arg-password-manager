//! Compiles swift/ArgSE.swift with `swiftc` (Command Line Tools, no Xcode) into a static library
//! and links it, with the Swift runtime, into this crate's binaries and tests.
//!
//! Link inputs, and why each is needed:
//! - `libArgSE.a` in OUT_DIR: the shim's object file. Its LC_LINKER_OPTION load commands ask the
//!   linker for the Swift libraries it uses (`-lswiftCore`, `-lswiftFoundation`, ...), and for the
//!   back-deployment archives `libswiftCompatibility*.a` when the deployment target is older than
//!   the Swift runtime in the OS.
//! - `<SDK>/usr/lib/swift`: the `.tbd` stubs for those Swift libraries. At run time they resolve
//!   to `/usr/lib/swift/*.dylib` in the OS (Swift is part of macOS since 10.14.4).
//! - `<toolchain>/usr/lib/swift/macosx`: the `libswiftCompatibility*.a` archives.
//! - `-rpath /usr/lib/swift`: for any Swift library whose install name is `@rpath/...` when
//!   back-deployed (for example `libswift_Concurrency` below macOS 12).
//! - The frameworks the shim imports, named explicitly instead of relying on autolinking.
//!
//! On targets other than macOS this script does nothing.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=swift/ArgSE.swift");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    println!("cargo:rerun-if-env-changed=SWIFTC");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => panic!("unsupported macOS architecture: {other:?}"),
    };
    // Match rustc's own deployment target so the linker sees one minimum OS version: rustc
    // defaults to 11.0 on arm64. CryptoKit's Secure Enclave API needs 10.15, so x86_64 uses that.
    let deployment = env::var("MACOSX_DEPLOYMENT_TARGET")
        .unwrap_or_else(|_| if arch == "arm64" { "11.0" } else { "10.15" }.to_string());

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let source = manifest_dir.join("swift").join("ArgSE.swift");
    let library = out_dir.join("libArgSE.a");

    let sdk = output_of("xcrun", &["--sdk", "macosx", "--show-sdk-path"]);
    let swiftc = env::var("SWIFTC").unwrap_or_else(|_| output_of("xcrun", &["--find", "swiftc"]));
    // <toolchain>/usr/bin/swiftc -> <toolchain>/usr/lib/swift/macosx
    let toolchain_lib = Path::new(&swiftc)
        .parent()
        .and_then(Path::parent)
        .expect("swiftc lives in <toolchain>/usr/bin")
        .join("lib/swift/macosx");

    let target = format!("{arch}-apple-macos{deployment}");
    let status = Command::new(&swiftc)
        .args(["-parse-as-library", "-emit-library", "-static"])
        .args(["-swift-version", "6", "-module-name", "ArgSE", "-O"])
        .args(["-target", &target, "-sdk", &sdk])
        .arg("-o")
        .arg(&library)
        .arg(&source)
        .status()
        .unwrap_or_else(|e| panic!("could not run {swiftc}: {e}"));
    assert!(status.success(), "swiftc failed with {status}");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=ArgSE");
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    println!("cargo:rustc-link-search=native={}", toolchain_lib.display());
    for framework in ["Foundation", "CryptoKit", "Security", "LocalAuthentication"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}

fn output_of(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("could not run {program}: {e}"));
    assert!(
        output.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("UTF-8 output")
        .trim()
        .to_string()
}
