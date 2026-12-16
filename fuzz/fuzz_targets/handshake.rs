//! The upgrade-request parser must never panic on hostile input, and must refuse with one of
//! the three statuses the server answers with.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ocpp_kit::transport::ws_fuzz::upgrade_defect;

fuzz_target!(|data: &[u8]| {
    let defect = upgrade_defect(data);
    if let Some(defect) = defect {
        assert!(matches!(defect.status(), 400 | 405 | 426), "{defect:?}");
    }
    assert_eq!(defect, upgrade_defect(data), "parsing must be deterministic");
});
