//! Payload decoding never panics under any policy, for every action of 1.6, 2.0.1 and 2.1, and
//! whatever decodes normalises to a fixed point.
//!
//! Byte 0 picks the version (`% 3`) and direction (`/ 3 % 2`), byte 1 the action, the rest is
//! the payload. The custom mutator changes one JSON field half the time, so the fuzzer explores
//! values the decoder must judge instead of re-discovering JSON syntax.
//!
//! The property lives in `ocpp_kit::testkit::properties::payload`, which `tests/fuzz_regressions.rs`
//! also runs on stable over the corpus and every recorded crash.
#![no_main]

use ocpp_kit::testkit::properties;

libfuzzer_sys::fuzz_target!(|data: &[u8]| properties::payload(data));

libfuzzer_sys::fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    properties::mutate_payload(data, size, max_size, seed)
        .unwrap_or_else(|| libfuzzer_sys::fuzzer_mutate(data, size, max_size))
});
