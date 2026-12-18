//! Station and CSMS engines of every version survive any frame sequence and emit only frames they parse.
//!
//! The property lives in `ocpp_kit::testkit::properties::engine`, which `tests/fuzz_regressions.rs`
//! also runs on stable over the corpus and every recorded crash.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ocpp_kit::testkit::properties::engine(data));
