//! The properties the fuzz targets check, in one place.
//!
//! Each function is the whole body of the `fuzz/fuzz_targets/<name>.rs` of the same name, and
//! panics when its property fails. `tests/fuzz_regressions.rs` runs every committed corpus file
//! and every recorded crash through the same functions on stable Rust, so the two can never
//! drift apart. A downstream crate can run them too, over its own captured traffic.
//!
//! | Function | Input | Property |
//! |---|---|---|
//! | [`frame`] | one OCPP-J frame | parses under 1.6, 2.0.1, 2.1 without panicking; what parses re-serializes and re-parses to the same frame |
//! | [`payload`] | byte 0: version (`% 3`) and direction (`/ 3 % 2`); byte 1: action; rest: JSON | decoding never panics under strict, pedantic or lenient; what decodes normalises to a fixed point |
//! | [`engine`] | byte 0: version; rest: newline-separated frames | station and CSMS engines survive the sequence and emit only frames they parse |
//! | [`ledger`] | bytes driving [`Gen::from_bytes`] | generated 2.0.1/2.1 `TransactionEvent`s, ingested into one transaction, get gap verdicts that are sorted, disjoint, maximal ranges below the highest `seqNo` (feature `csms`) |
//! | [`generated`] | bytes driving [`Gen::from_bytes`] | a generated payload decodes strictly to the identical text; one mutation's verdict is the decoder's, and a still-valid mutation normalises to a fixed point |
//! | [`websocket`] | raw socket bytes | the RFC 6455 codec terminates, never panics, round-trips what it decodes (feature `tokio`) |
//! | [`handshake`] | an HTTP upgrade request | validation never panics, is deterministic, refuses only with 400, 405 or 426 (feature `tokio`) |

use alloc::boxed::Box;
use alloc::vec::Vec;

use serde_json::value::RawValue;

use super::{Gen, Verdict, verdict};
use crate::Version;
use crate::decode::{DecodeError, DecodeOptions};
use crate::engine::{Engine, EngineConfig, Input, Instant, Output, Role};
use crate::rpc::Frame;

const VERSIONS: [Version; 3] = [Version::V1_6, Version::V2_0_1, Version::V2_1];

fn actions(version: Version) -> Vec<&'static str> {
    match version {
        Version::V1_6 => crate::v1_6::Action::ALL
            .iter()
            .map(|a| a.as_str())
            .collect(),
        Version::V2_0_1 => crate::v2_0_1::Action::ALL
            .iter()
            .map(|a| a.as_str())
            .collect(),
        _ => crate::v2_1::Action::ALL
            .iter()
            .map(|a| a.as_str())
            .collect(),
    }
}

/// Decodes and re-encodes `payload` as `action`'s request or response; `None` when there is no
/// such action or no response.
fn transcode(
    version: Version,
    action: &str,
    response: bool,
    payload: &RawValue,
    options: &DecodeOptions,
) -> Option<Result<Box<RawValue>, DecodeError>> {
    macro_rules! go {
        ($module:ident) => {{
            let action = crate::$module::Action::from_wire(action)?;
            if response {
                if !action.has_response() {
                    return None;
                }
                Some(crate::$module::transcode_response(action, payload, options))
            } else {
                Some(crate::$module::transcode_request(action, payload, options))
            }
        }};
    }
    match version {
        Version::V1_6 => go!(v1_6),
        Version::V2_0_1 => go!(v2_0_1),
        _ => go!(v2_1),
    }
}

/// `fuzz/fuzz_targets/frame.rs`.
pub fn frame(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    for version in VERSIONS {
        match Frame::parse(text, version) {
            Ok(frame) => {
                // What parsed must serialize and parse back to the same frame: that is what
                // makes relaying safe. The one change allowed: a code the version lacks
                // (2.x-only codes on 1.6) is sent as `GenericError`.
                let json = frame.to_json(version).expect("a parsed frame serializes");
                let reparsed = Frame::parse(&json, version).expect("round trip");
                let mut expected = frame;
                if let Frame::CallError { error, .. } | Frame::CallResultError { error, .. } =
                    &mut expected
                {
                    error.code = crate::rpc::ErrorCode::parse(error.code.as_wire(version));
                }
                assert_eq!(expected, reparsed);
            }
            Err(error) => {
                // An error must always be able to say how to answer it.
                let _ = error.error_code();
                let _ = error.reply_id();
                let _ = error.is_ignorable();
            }
        }
    }
}

/// `fuzz/fuzz_targets/payload.rs`.
pub fn payload(data: &[u8]) {
    let [selector, action, rest @ ..] = data else {
        return;
    };
    let version = VERSIONS[usize::from(*selector % 3)];
    let response = (selector / 3) % 2 == 1;
    let names = actions(version);
    let action = names[usize::from(*action) % names.len()];
    let Ok(text) = core::str::from_utf8(rest) else {
        return;
    };
    let Ok(payload) = RawValue::from_string(text.into()) else {
        return;
    };
    for options in [
        DecodeOptions::strict(),
        DecodeOptions::pedantic(),
        DecodeOptions::lenient(),
    ] {
        let Some(Ok(normalized)) = transcode(version, action, response, &payload, &options) else {
            continue;
        };
        // What the types produce must decode again under the same policy, to the same text:
        // normalisation is a fixed point, or the types are not closed under their own output.
        // (Not under `strict()` for a lenient result: a lenient decode keeps an undefined enum
        // value by design, which strict refuses — tests/data/fuzz-regressions/payload/.)
        let again = transcode(version, action, response, &normalized, &options)
            .expect("same action")
            .expect("our own output decodes");
        assert_eq!(
            again.get(),
            normalized.get(),
            "OCPP {version} {action}: normalisation is not a fixed point"
        );
    }
}

/// `fuzz/fuzz_targets/engine.rs`.
pub fn engine(data: &[u8]) {
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    let version = VERSIONS[usize::from(*selector % 3)];
    let Ok(text) = core::str::from_utf8(rest) else {
        return;
    };
    for role in [Role::ChargingStation, Role::Csms] {
        let mut engine = Engine::new(EngineConfig::new(role, version));
        let mut clock = 0u64;
        engine.handle(Instant::from_millis(clock), Input::Connected { version });
        for line in text.lines() {
            engine.handle(Instant::from_millis(clock), Input::Received(line));
            clock = clock.wrapping_add(1_000);
            engine.handle(Instant::from_millis(clock), Input::Timeout);
            for output in engine.drain() {
                if let Output::Transmit(frame) = output {
                    Frame::parse(&frame, version).expect("the engine emits well-formed frames");
                }
            }
        }
        engine.handle(Instant::from_millis(clock), Input::Disconnected);
        let _ = engine.drain();
    }
}

/// `fuzz/fuzz_targets/generated.rs`.
pub fn generated(data: &[u8]) {
    let mut g = Gen::from_bytes(data);
    let version = *g.pick(&VERSIONS);
    let response = g.bool();
    let names = actions(version);
    let action = *g.pick(&names);
    let generated = if response {
        g.response(version, action)
    } else {
        g.request(version, action)
    };
    let Some(generated) = generated else {
        return;
    };

    // A generated payload is valid and is already in normal form.
    let strict = DecodeOptions::strict();
    let normalized = transcode(version, action, response, &generated, &strict)
        .expect("a generated action exists")
        .unwrap_or_else(|error| {
            panic!(
                "OCPP {version} {action}: generated payload refused: {error}\n{}",
                generated.get()
            )
        });
    assert_eq!(
        normalized.get(),
        generated.get(),
        "OCPP {version} {action}: encode after decode changed a generated payload"
    );

    // One mutation: its verdict is the decoder's, deterministically; if it is still valid,
    // its normal form is a fixed point.
    let Some((mutated, mutation)) = g.mutate(generated.get()) else {
        panic!("a generated payload is JSON");
    };
    let first = verdict(version, action, response, &mutated).expect("same action");
    let second = verdict(version, action, response, &mutated).expect("same action");
    assert_eq!(first, second, "{mutation:?}: verdicts differ");
    if first == Verdict::Valid {
        let once = transcode(version, action, response, &mutated, &strict)
            .expect("same action")
            .expect("valid");
        let twice = transcode(version, action, response, &once, &strict)
            .expect("same action")
            .expect("valid");
        assert_eq!(once.get(), twice.get(), "{mutation:?}: not a fixed point");
    }
}

/// Run by `fuzz/fuzz_targets/generated.rs` beside [`generated`]: up to 16 generated
/// `TransactionEvent`s, through the domain funnel into one ledger transaction. Every gap
/// verdict must be sorted, disjoint, maximal ranges below the highest `seqNo`. The generator
/// leans on integer extremes, so a `seqNo` of `i32::MAX` comes up quickly; the fuzzer's
/// per-input timeout is what bounds the time.
#[cfg(feature = "csms")]
pub fn ledger(data: &[u8]) {
    use alloc::collections::BTreeSet;

    use super::Generate as _;
    use crate::csms::events::{observe_v21, observe_v201, to_ledger_event};
    use crate::csms::ledger::{Ingested, Ledger};
    use crate::types::Identity;

    let mut g = Gen::from_bytes(data);
    let identity = Identity::new("CS-FUZZ").expect("a valid identity");
    let mut ledger = Ledger::new();
    let mut seen = BTreeSet::new();
    let count = 1 + g.below(16);
    for _ in 0..count {
        let observed = if g.bool() {
            let request = crate::v2_1::TransactionEventRequest::generate(&mut g);
            observe_v21(&crate::v2_1::CsRequest::TransactionEvent(request))
        } else {
            let request = crate::v2_0_1::TransactionEventRequest::generate(&mut g);
            observe_v201(&crate::v2_0_1::CsRequest::TransactionEvent(request))
        };
        let Some(mut event) = to_ledger_event(&identity, &observed) else {
            continue;
        };
        event.transaction_id = "tx".into();
        let new = seen.insert(event.seq_no);
        let verdict = ledger.ingest(&event);
        let record = ledger.transaction(&identity, "tx").expect("recorded");
        let missing = record.missing();
        match verdict {
            Ingested::Duplicate => {
                assert!(!new, "a first seqNo {} called a duplicate", event.seq_no);
            }
            Ingested::Applied => assert!(missing.is_empty(), "Applied with gaps {missing:?}"),
            Ingested::AppliedWithGap { missing: reported } => assert_eq!(reported, missing),
            _ => {}
        }
        let highest = seen.iter().next_back().copied().unwrap_or(-1);
        let mut previous_end = -2;
        for range in &missing {
            assert!(range.start() <= range.end(), "empty range {range:?}");
            assert!(
                *range.start() > previous_end + 1,
                "{missing:?} is not sorted and disjoint"
            );
            assert!(
                *range.end() < highest,
                "{range:?} reaches the highest seqNo {highest}"
            );
            assert!(
                *range.start() == 0 || seen.contains(&(range.start() - 1)),
                "{range:?} is not maximal"
            );
            assert!(
                seen.contains(&(range.end() + 1)),
                "{range:?} is not maximal"
            );
            assert!(
                seen.range(range.clone()).next().is_none(),
                "{range:?} holds a received seqNo"
            );
            previous_end = *range.end();
        }
    }
}

/// `fuzz/fuzz_targets/websocket.rs`.
#[cfg(feature = "tokio")]
pub fn websocket(data: &[u8]) {
    use crate::transport::ws_fuzz::{Config, Role, WsCodec, decode, encode};
    use bytes::BytesMut;

    // Both roles: the masking rules are mirror images, and each refuses what the other needs.
    for role in [Role::Client, Role::Server] {
        let mut codec = WsCodec::new(role, Config::default());
        let mut buffer = BytesMut::from(data);
        // Decoding terminates: messages until the buffer is short, or an error. Never a loop.
        for _ in 0..1024 {
            match decode(&mut codec, &mut buffer) {
                Ok(Some(message)) => {
                    let mut out = BytesMut::new();
                    let peer_role = match role {
                        Role::Client => Role::Server,
                        Role::Server => Role::Client,
                    };
                    let mut peer = WsCodec::new(peer_role, Config::default());
                    if encode(&mut peer, message.clone(), &mut out).is_ok() {
                        let mut back = WsCodec::new(role, Config::default());
                        if let Ok(Some(again)) = decode(&mut back, &mut out) {
                            assert_eq!(message, again, "a message did not survive a round trip");
                        }
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    }
}

/// `fuzz/fuzz_targets/handshake.rs`.
#[cfg(feature = "tokio")]
pub fn handshake(data: &[u8]) {
    use crate::transport::ws_fuzz::upgrade_defect;

    let defect = upgrade_defect(data);
    if let Some(defect) = &defect {
        assert!(matches!(defect.status(), 400 | 405 | 426), "{defect:?}");
    }
    assert_eq!(
        defect,
        upgrade_defect(data),
        "parsing must be deterministic"
    );
}

/// The `payload` target's custom mutator: half the time, one field-aware change to the JSON
/// after the two selector bytes, which keeps the input well-formed so the fuzzer explores what
/// the decoder does with *values* instead of re-discovering JSON syntax. `None` leaves the
/// input to libFuzzer's own byte mutation (not JSON, too long, or the other half).
#[must_use]
pub fn mutate_payload(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> Option<usize> {
    let head = 2;
    if size < head || size > data.len() {
        return None;
    }
    let mut g = Gen::new(u64::from(seed));
    if g.bool() {
        return None;
    }
    let text = core::str::from_utf8(&data[head..size]).ok()?;
    let (mutated, _) = g.mutate(text)?;
    let bytes = mutated.get().as_bytes();
    let end = head + bytes.len();
    if end > max_size || end > data.len() {
        return None;
    }
    data[head..end].copy_from_slice(bytes);
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_custom_mutator_keeps_json_and_the_selector() {
        let mut changed = 0;
        for seed in 0..64 {
            let mut original = vec![2u8, 7];
            original.extend_from_slice(
                br#"{"chargingStation":{"model":"m","vendorName":"v"},"reason":"PowerUp"}"#,
            );
            let mut data = [0u8; 512];
            data[..original.len()].copy_from_slice(&original);
            if let Some(size) = mutate_payload(&mut data, original.len(), 512, seed) {
                assert_eq!(&data[..2], &original[..2]);
                let text = core::str::from_utf8(&data[2..size]).unwrap();
                assert!(
                    serde_json::from_str::<serde_json::Value>(text).is_ok(),
                    "{text}"
                );
                changed += 1;
            }
        }
        assert!(changed > 10);
    }

    #[test]
    fn generated_holds_on_arbitrary_bytes() {
        let mut g = Gen::new(5);
        for _ in 0..256 {
            let data: Vec<u8> = (0..g.below(200))
                .map(|_| u8::try_from(g.below(256)).unwrap())
                .collect();
            generated(&data);
        }
    }
}
