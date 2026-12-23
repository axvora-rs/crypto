#![no_main]

use libfuzzer_sys::fuzz_target;

// The envelope header parser handles attacker-controlled bytes before any key
// provider is called. It must always return a typed error or a header with
// bounded fields; a panic, hang, or unbounded allocation is a bug.
fuzz_target!(|data: &[u8]| {
    let _ = axvora_crypto::envelope::fuzz_read_header(data);
});
