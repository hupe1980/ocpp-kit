//! `testkit::Gen` against an oracle it does not share code with.
//!
//! The generator is emitted from the same constraints the decoder checks, so the decoder
//! accepting what it generates would be self-agreement. The schema validator in
//! `tests/support` reads the raw OCA schemas instead: every generated payload must pass it,
//! *and* decode strictly, *and* re-encode to the identical text. Mutation verdicts are checked
//! against a fresh strict decode.

mod support;

use std::collections::BTreeMap;

use ocpp_kit::decode::{DecodeError, DecodeOptions};
use ocpp_kit::testkit::{Gen, Verdict};
use ocpp_kit::{RawValue, Version};
use serde_json::Value;

use support::{schema_path, validate};

/// Seeds per action and direction.
const SEEDS: u64 = 64;

const VERSIONS: [Version; 3] = [Version::V1_6, Version::V2_0_1, Version::V2_1];

fn actions(version: Version) -> Vec<&'static str> {
    match version {
        Version::V1_6 => ocpp_kit::v1_6::Action::ALL
            .iter()
            .map(|a| a.as_str())
            .collect(),
        Version::V2_0_1 => ocpp_kit::v2_0_1::Action::ALL
            .iter()
            .map(|a| a.as_str())
            .collect(),
        _ => ocpp_kit::v2_1::Action::ALL
            .iter()
            .map(|a| a.as_str())
            .collect(),
    }
}

fn strict(
    version: Version,
    action: &str,
    response: bool,
    payload: &RawValue,
) -> Result<Box<RawValue>, DecodeError> {
    macro_rules! go {
        ($m:ident) => {{
            let action = ocpp_kit::$m::Action::from_wire(action).unwrap();
            if response {
                ocpp_kit::$m::transcode_response(action, payload, &DecodeOptions::strict())
            } else {
                ocpp_kit::$m::transcode_request(action, payload, &DecodeOptions::strict())
            }
        }};
    }
    match version {
        Version::V1_6 => go!(v1_6),
        Version::V2_0_1 => go!(v2_0_1),
        _ => go!(v2_1),
    }
}

fn schema(version: Version, action: &str, response: bool) -> Option<Value> {
    let path = schema_path(version, action, response)?;
    Some(serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap())
}

#[test]
fn every_generated_payload_is_schema_valid_strict_and_re_encodes_identically() {
    let mut checked = 0usize;
    for version in VERSIONS {
        for action in actions(version) {
            for response in [false, true] {
                let Some(schema) = schema(version, action, response) else {
                    continue;
                };
                for seed in 0..SEEDS {
                    let mut g = Gen::new(seed);
                    let payload = if response {
                        g.response(version, action)
                    } else {
                        g.request(version, action)
                    }
                    .unwrap_or_else(|| {
                        panic!("{version} {action} response={response}: nothing generated")
                    });
                    let label = format!("OCPP {version} {action} response={response} seed={seed}");

                    let value: Value = serde_json::from_str(payload.get()).unwrap();
                    let problems = validate(&schema, &value);
                    assert!(
                        problems.is_empty(),
                        "{label}: schema says {problems:?}\n{}",
                        payload.get()
                    );

                    let again = strict(version, action, response, &payload).unwrap_or_else(|e| {
                        panic!("{label}: strict decode failed: {e}\n{}", payload.get())
                    });
                    assert_eq!(
                        again.get(),
                        payload.get(),
                        "{label}: re-encoding changed the text"
                    );
                    checked += 1;
                }
            }
        }
    }
    println!("{checked} generated payloads checked");
    assert!(checked > 10_000);
}

#[test]
fn the_same_seed_gives_the_same_payload_and_unknown_actions_give_none() {
    for version in VERSIONS {
        for action in actions(version) {
            let a = Gen::new(42).request(version, action).unwrap();
            let b = Gen::new(42).request(version, action).unwrap();
            assert_eq!(a.get(), b.get());
        }
        assert!(Gen::new(1).request(version, "NoSuchAction").is_none());
    }
    // 2.1's `NotifyPeriodicEventStream` is a SEND: it has no response.
    assert!(
        Gen::new(1)
            .response(Version::V2_1, "NotifyPeriodicEventStream")
            .is_none()
    );
    assert!(
        Gen::new(1)
            .request(Version::V2_1, "NotifyPeriodicEventStream")
            .is_some()
    );
}

/// Boundary bias: across the seeds, strings reach their `maxLength` and lists their
/// `maxItems` (where that is within the cap). Planted check: a generator that never produced
/// a boundary value would fail here.
#[test]
fn boundaries_are_reached() {
    // `BootNotification` 2.1: chargingStation.model maxLength 20.
    let at_max = (0..SEEDS).any(|seed| {
        let payload = Gen::new(seed)
            .request(Version::V2_1, "BootNotification")
            .unwrap();
        let value: Value = serde_json::from_str(payload.get()).unwrap();
        value["chargingStation"]["model"]
            .as_str()
            .unwrap()
            .chars()
            .count()
            == 20
    });
    assert!(at_max, "no seed produced a model at its maxLength of 20");

    // 2.0.1 `SetVariables`: setVariableData has minItems 1 and no maxItems → capped at 8.
    let counts: Vec<usize> = (0..SEEDS)
        .map(|seed| {
            let payload = Gen::new(seed)
                .request(Version::V2_0_1, "SetVariables")
                .unwrap();
            let value: Value = serde_json::from_str(payload.get()).unwrap();
            value["setVariableData"].as_array().unwrap().len()
        })
        .collect();
    assert!(
        counts.contains(&1) && counts.contains(&(ocpp_kit::testkit::MAX_LIST_ITEMS as usize)),
        "{counts:?}"
    );

    // Multi-byte characters occur.
    let multibyte = (0..SEEDS).any(|seed| {
        let payload = Gen::new(seed)
            .request(Version::V1_6, "BootNotification")
            .unwrap();
        payload.get().chars().any(|c| c.len_utf8() > 1)
    });
    assert!(multibyte);
}

#[test]
fn a_typed_value_is_valid_by_construction() {
    use ocpp_kit::validate::Validate;
    for seed in 0..SEEDS {
        let value: ocpp_kit::v2_1::TransactionEventRequest = Gen::new(seed).value();
        assert!(
            value.validate().is_ok(),
            "seed {seed}: {:?}",
            value.validate()
        );
    }
}

/// SC-006: generating a payload takes well under a millisecond. Timed in every build, asserted
/// only in an optimised one.
#[test]
fn generation_is_fast() {
    let start = std::time::Instant::now();
    let mut n = 0u32;
    for seed in 0..32 {
        for action in actions(Version::V2_1) {
            let _ = Gen::new(seed).request(Version::V2_1, action);
            n += 1;
        }
    }
    let mean = start.elapsed() / n;
    println!("mean {mean:?} per generated payload");
    if !cfg!(debug_assertions) {
        assert!(mean < std::time::Duration::from_millis(1), "{mean:?}");
    }
}

// ---------------------------------------------------------------------------
// hostile payloads
// ---------------------------------------------------------------------------

#[test]
fn every_hostile_verdict_is_the_strict_decoders() {
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut invalid = 0usize;
    for version in VERSIONS {
        for action in actions(version) {
            for response in [false, true] {
                for seed in 0..SEEDS {
                    let mut g = Gen::new(seed);
                    let Some(hostile) = (if response {
                        g.hostile_response(version, action)
                    } else {
                        g.hostile_request(version, action)
                    }) else {
                        continue;
                    };
                    let label = format!(
                        "OCPP {version} {action} response={response} seed={seed} {:?}",
                        hostile.mutation
                    );
                    let fresh = strict(version, action, response, &hostile.payload);
                    match (&hostile.verdict, &fresh) {
                        (Verdict::Valid, Ok(_)) => {}
                        (Verdict::Invalid(reported), Err(actual)) => {
                            assert_eq!(reported, actual, "{label}");
                            invalid += 1;
                        }
                        _ => panic!(
                            "{label}: verdict {:?} but strict decode gives {fresh:?}\n{}",
                            hostile.verdict,
                            hostile.payload.get()
                        ),
                    }
                    *kinds
                        .entry(format!("{:?}", hostile.mutation.kind))
                        .or_default() += 1;
                }
            }
        }
    }
    println!("{invalid} invalid of hostile payloads; kinds {kinds:?}");
    assert!(invalid > 1000, "mutations must mostly break something");
    assert!(
        kinds.len() >= 10,
        "most mutation kinds must occur: {kinds:?}"
    );
}

/// The mutated payload differs from the original at the reported pointer and nowhere else.
#[test]
fn a_mutation_changes_exactly_the_reported_location() {
    for seed in 0..SEEDS * 4 {
        let original = Gen::new(seed)
            .request(Version::V2_1, "TransactionEvent")
            .unwrap();
        let (mutated, mutation) = Gen::new(seed ^ 0xdead).mutate(original.get()).unwrap();
        let before: Value = serde_json::from_str(original.get()).unwrap();
        let after: Value = serde_json::from_str(mutated.get()).unwrap();
        assert_ne!(before, after, "{mutation:?}");
        let mut b = before.clone();
        let mut a = after.clone();
        // Blank the reported location (and its parent's member for removals/additions) in
        // both; what is left must be equal.
        blank(&mut b, &mutation.pointer);
        blank(&mut a, &mutation.pointer);
        assert_eq!(a, b, "{mutation:?} changed more than {}", mutation.pointer);
    }
}

fn blank(value: &mut Value, pointer: &str) {
    if pointer.is_empty() {
        *value = Value::Null;
        return;
    }
    let (parent, last) = pointer.rsplit_once('/').unwrap();
    let last = last.replace("~1", "/").replace("~0", "~");
    match value.pointer_mut(parent) {
        Some(Value::Object(map)) => {
            map.remove(&last);
        }
        Some(Value::Array(items)) => {
            if let Ok(index) = last.parse::<usize>() {
                if index < items.len() {
                    items[index] = Value::Null;
                }
            }
        }
        _ => {}
    }
}

/// Planted: a string generated at its `maxLength`, lengthened by one, is a property
/// constraint violation (`chargingStation.model`, maxLength 20, in 2.1).
#[test]
fn lengthening_a_string_at_its_max_length_is_a_property_violation() {
    let payload = r#"{"chargingStation":{"model":"aaaaaaaaaaaaaaaaaaaa","vendorName":"v"},"reason":"PowerUp"}"#;
    let mut found = false;
    for seed in 0..512 {
        let (mutated, mutation) = Gen::new(seed).mutate(payload).unwrap();
        if mutation.pointer == "/chargingStation/model"
            && format!("{:?}", mutation.kind) == "Lengthened"
        {
            let verdict = strict(Version::V2_1, "BootNotification", false, &mutated);
            let error = verdict.expect_err("21 characters must be refused");
            assert_eq!(
                ocpp_kit::rpc::CallError::from(error).code,
                ocpp_kit::rpc::ErrorCode::PropertyConstraintViolation
            );
            found = true;
            break;
        }
    }
    assert!(found, "no seed lengthened /chargingStation/model");
}
