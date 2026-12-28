//! `arg-host`: the browser starts it for Arg's extension, and it passes sealed frames to the Arg
//! app and back (docs/spec/08-extension.md sections 3.1 and 3.2). It holds no key, starts nothing
//! and writes nothing down.

fn main() {
    arg_host::run(std::env::args(), std::io::stdin(), std::io::stdout());
    // The thread that reads from the browser may still wait: the end of the program ends it.
    std::process::exit(0);
}
