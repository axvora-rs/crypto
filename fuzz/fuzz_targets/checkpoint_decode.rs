#![no_main]

use axvora_crypto::migration::MigrationCheckpoint;
use libfuzzer_sys::fuzz_target;

// The durable checkpoint decoder reads persisted JSON from a store. Malformed
// input must be a typed serde error, and every accepted checkpoint must be
// stable under re-encoding (otherwise a resumed migration could lose state).
fuzz_target!(|data: &[u8]| {
    let Ok(checkpoint) = serde_json::from_slice::<MigrationCheckpoint>(data) else {
        return;
    };
    let encoded = serde_json::to_vec(&checkpoint).expect("accepted checkpoint re-encodes");
    let decoded = serde_json::from_slice::<MigrationCheckpoint>(&encoded)
        .expect("re-encoded checkpoint decodes");
    assert_eq!(
        decoded, checkpoint,
        "checkpoint is not stable under re-encoding"
    );
});
