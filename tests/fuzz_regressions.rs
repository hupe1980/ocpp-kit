//! The fuzz targets' properties, checked on stable Rust over every committed input.
//!
//! Each target is one call into `ocpp_kit::testkit::properties`, and so is each check here: the
//! property exists once, so the fuzzer and this suite cannot disagree about it. Two sets of
//! inputs go through each one:
//!
//! - `tests/data/fuzz-regressions/<target>/` — every crash a fuzzer has found. A file lands
//!   there the moment it is found, so the suite fails until the fix does;
//! - `fuzz/corpus/<target>/` — the committed seed corpus, so a change that makes an ordinary,
//!   real-shaped input panic fails here before anyone runs a fuzzer.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use ocpp_kit::testkit::properties;

const TARGETS: [&str; 6] = [
    "engine",
    "frame",
    "generated",
    "handshake",
    "payload",
    "websocket",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every regular file under `dir`, sorted; an absent directory is an empty set.
fn inputs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .map(|entry| entry.expect("readable directory entry").path())
        .filter(|path| path.is_file())
        .filter(|path| {
            // `.gitkeep` keeps an empty regression directory in git; it is not an input.
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            !name.starts_with('.')
        })
        .collect();
    files.sort();
    files
}

/// Runs `check` over every input for `target`, and fails naming each one that panicked.
fn replay(target: &str, check: fn(&[u8]), require_corpus: bool) {
    let corpus = inputs(&root().join("fuzz/corpus").join(target));
    let regressions = inputs(&root().join("tests/data/fuzz-regressions").join(target));
    if require_corpus {
        assert!(
            !corpus.is_empty(),
            "fuzz/corpus/{target}/ is empty — the seed corpus is part of the suite"
        );
    }

    let mut failures = Vec::new();
    for path in corpus.iter().chain(&regressions) {
        let data = std::fs::read(path).expect("readable input");
        if catch_unwind(AssertUnwindSafe(|| check(&data))).is_err() {
            failures.push(
                path.strip_prefix(root())
                    .unwrap_or(path)
                    .display()
                    .to_string(),
            );
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} `{target}` input(s) panicked:\n  {}",
        failures.len(),
        corpus.len() + regressions.len(),
        failures.join("\n  ")
    );
}

#[test]
fn frame_inputs_hold_the_frame_property() {
    replay("frame", properties::frame, true);
}

#[test]
fn payload_inputs_hold_the_payload_property() {
    replay("payload", properties::payload, true);
}

#[test]
fn engine_inputs_hold_the_engine_property() {
    replay("engine", properties::engine, true);
}

#[test]
fn websocket_inputs_hold_the_websocket_property() {
    replay("websocket", properties::websocket, true);
}

#[test]
fn handshake_inputs_hold_the_handshake_property() {
    replay("handshake", properties::handshake, true);
}

#[test]
fn generated_inputs_hold_the_generated_property() {
    replay("generated", properties::generated, true);
}

#[test]
fn generated_inputs_hold_the_ledger_property() {
    replay("generated", properties::ledger, true);
}

#[test]
fn the_targets_are_the_ones_replayed() {
    let mut found: Vec<String> = inputs(&root().join("fuzz/fuzz_targets"))
        .iter()
        .filter_map(|path| path.file_stem()?.to_str().map(str::to_owned))
        .collect();
    found.sort();
    assert_eq!(
        found, TARGETS,
        "a fuzz target was added or removed: replay it here"
    );
    for target in TARGETS {
        assert!(
            root()
                .join("tests/data/fuzz-regressions")
                .join(target)
                .is_dir(),
            "tests/data/fuzz-regressions/{target}/ is missing"
        );
    }
}

/// The replay itself must be able to fail, or the corpus tests above prove nothing.
#[test]
fn a_panicking_input_is_reported() {
    fn always_panics(_: &[u8]) {
        panic!("planted");
    }
    let outcome = catch_unwind(|| replay("frame", always_panics, true));
    assert!(outcome.is_err());
}
