//! The RFC 6455 codec never panics, never desynchronises, and round-trips what it decodes.
//!
//! The property lives in `ocpp_kit::testkit::properties::websocket`, which `tests/fuzz_regressions.rs`
//! also runs on stable over the corpus and every recorded crash.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ocpp_kit::testkit::properties::websocket(data));
