#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| arg_fuzz::local_unlock(data));
