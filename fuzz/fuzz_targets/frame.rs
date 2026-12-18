//! The OCPP-J frame parser never panics, and whatever it parses re-serializes to the same frame.
//!
//! The property lives in `ocpp_kit::testkit::properties::frame`, which `tests/fuzz_regressions.rs`
//! also runs on stable over the corpus and every recorded crash.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ocpp_kit::testkit::properties::frame(data));
