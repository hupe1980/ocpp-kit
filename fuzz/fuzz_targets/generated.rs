//! Structure-aware: fuzzer bytes drive the message generator; a generated payload decodes strictly to
//! the identical text, and one field-aware mutation gets the decoder's verdict.
//!
//! The property lives in `ocpp_kit::testkit::properties::generated`, which `tests/fuzz_regressions.rs`
//! also runs on stable over the corpus and every recorded crash.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ocpp_kit::testkit::properties::generated(data));
