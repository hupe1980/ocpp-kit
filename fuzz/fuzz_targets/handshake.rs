//! Upgrade-request validation never panics, is deterministic, and refuses only with 400, 405 or 426.
//!
//! The property lives in `ocpp_kit::testkit::properties::handshake`, which `tests/fuzz_regressions.rs`
//! also runs on stable over the corpus and every recorded crash.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ocpp_kit::testkit::properties::handshake(data));
