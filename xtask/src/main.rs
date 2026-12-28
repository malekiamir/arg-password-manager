//! `cargo run -p xtask -- vectors` writes the spec vectors (docs/m1/DESIGN.md section 8.2) to
//! `docs/spec/vectors/`. A file whose content is unchanged apart from `generator.commit` is left
//! alone, so regenerating does not churn the history; a changed file gets the current `HEAD`.

use std::path::Path;
use std::process::{Command, ExitCode};

use serde_json::Value;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args != ["vectors"] {
        eprintln!("usage: cargo run -p xtask -- vectors");
        return ExitCode::FAILURE;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let commit = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let dir = root.join("docs/spec/vectors");
    let (mut written, mut kept) = (0, 0);
    for mut f in arg_core::vectors::all() {
        let path = dir.join(&f.path);
        let unchanged = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .is_some_and(|mut old| {
                old["generator"]["commit"] = Value::String(String::new());
                old == f.json
            });
        if unchanged {
            kept += 1;
            continue;
        }
        f.json["generator"]["commit"] = Value::String(commit.clone());
        let text = arg_core::vectors::render(&f.json);
        if let Err(e) = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&path, text))
        {
            eprintln!("{}: {e}", path.display());
            return ExitCode::FAILURE;
        }
        println!("wrote {}", f.path);
        written += 1;
    }
    println!("{written} written, {kept} unchanged");
    ExitCode::SUCCESS
}
