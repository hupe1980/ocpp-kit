//! Structure-aware: fuzzer bytes drive the message generator; a generated payload decodes strictly to
//! the identical text, and one field-aware mutation gets the decoder's verdict. The same bytes
//! then drive generated `TransactionEvent`s into the CSMS ledger, whose gap verdicts must hold.
//!
//! The properties live in `ocpp_kit::testkit::properties::{generated, ledger}`, which `tests/fuzz_regressions.rs`
//! also runs on stable over the corpus and every recorded crash.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ocpp_kit::testkit::properties::generated(data);
    ocpp_kit::testkit::properties::ledger(data);
});
