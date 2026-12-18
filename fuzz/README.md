# Fuzzing

Six `cargo fuzz` targets over the code that faces hostile input. Every target covers OCPP 1.6,
2.0.1 and 2.1; CI runs each for 60 seconds on every push and pull request.

| Target | Input | Property |
|---|---|---|
| `frame` | one OCPP-J frame (UTF-8) | parses under 1.6, 2.0.1 and 2.1 without panicking; anything parsed re-serializes and re-parses to the same frame |
| `payload` | byte 0: version (`% 3`) and direction (`/ 3 % 2`); byte 1: action index; rest: JSON | decoding never panics under strict, pedantic or lenient; whatever decodes normalises to a fixed point |
| `generated` | bytes that drive the message generator's choices | a generated payload decodes strictly to the identical text; one field-aware mutation of it gets a deterministic verdict, and a still-valid one normalises to a fixed point; generated `TransactionEvent`s get consistent CSMS ledger gap verdicts |
| `engine` | byte 0: version (`% 3`); rest: newline-separated frames | a station engine and a CSMS engine survive the sequence and only emit frames they can parse |
| `websocket` | raw bytes off the socket | the RFC 6455 codec (both roles, no deflate) terminates, never panics, round-trips what it decodes |
| `handshake` | an HTTP upgrade request | the server's request validation never panics, is deterministic, and refuses only with 400, 405 or 426 |

`payload` has a custom mutator: half the time it applies one of the generator's field-aware
mutations (a string past its `maxLength`, an enum in the wrong case, an integer at an extreme,
a member removed, …) to the JSON after the two selector bytes, so the fuzzer spends its budget
on values a decoder has to judge rather than on rediscovering JSON syntax. The other half is
libFuzzer's own byte mutation.

Each target is one line: the property bodies are `ocpp_kit::testkit::properties`, which the
stable test suite also runs.

## Layout

```text
fuzz/
├── fuzz_targets/<target>.rs   the targets: one call into ocpp_kit::testkit::properties
├── corpus/<target>/           committed, minimised seed corpus (read-only for a run)
├── seeds/generate.py          writes the raw seeds the corpus was minimised from
├── target/corpus/<target>/    what a run discovers (gitignored)
└── artifacts/<target>/        crash inputs libFuzzer writes (gitignored)
```

Crashes are kept as regressions under `tests/data/fuzz-regressions/<target>/`. On stable Rust,
`cargo test --features tokio,testkit --test fuzz_regressions` runs every regression **and**
every corpus file through the same property, so a recorded crash fails the normal test suite
until it is fixed.

## Running

```sh
sh scripts/fuzz.sh                    # every target, 60 s each, in parallel
sh scripts/fuzz.sh 600 payload engine # ten minutes, two targets
```

The script needs a nightly toolchain and `cargo install cargo-fuzz`, and skips with a message
without them. It is what CI runs. An input that runs longer than 10 s fails like a crash. New inputs go to `fuzz/target/corpus/<target>/`, never into
the committed corpus — libFuzzer writes to the first corpus directory it is given — and each
target's log is `fuzz/target/fuzz-<target>.log`.

A crash lands in `fuzz/artifacts/<target>/crash-<sha1>` (CI uploads them). Reproduce with
`cargo +nightly fuzz run <target> fuzz/artifacts/<target>/crash-<sha1>`, then copy the file to
`tests/data/fuzz-regressions/<target>/` (a descriptive name is fine) and fix the bug.

## Growing or regenerating the corpus

Fold what a long run found back into the committed set, keeping only what adds coverage:

```sh
cd fuzz
for t in engine frame generated handshake payload websocket; do
  mkdir -p target/merged/$t
  cargo +nightly fuzz run $t target/merged/$t corpus/$t target/corpus/$t -- -merge=1
  rm -rf corpus/$t && mv target/merged/$t corpus/$t
done
```

To start over from the seeds, run `python3 -I fuzz/seeds/generate.py` (it writes
`fuzz/seeds/out/<target>/`) and merge from `seeds/out/$t` instead of `corpus/$t target/corpus/$t`.

The seed generator is standard-library Python and deterministic. Payload seeds are synthesised
from the vendored OCA schemas in `schemas/` for every version and both directions (required
members only, and every member); frames wrap them for all three versions, plus near-valid
frames that break one rule each; engine inputs are short sessions per version, including calls
whose action is an array, an object or a number and payloads nested 10 000 levels deep;
WebSocket inputs are masked client and unmasked server frames: fragmented, interleaved control
frames, close codes, all three length forms, and permessage-deflate (RSV1) frames, which the
target's no-extension codec must refuse. `generated` seeds are byte strings that steer the
generator to different versions and actions. Every identity in it is synthetic (`SYNTH-01`).

`-merge=1` keeps only inputs that add coverage, so the committed set is a subset of what it was
given; libFuzzer names merged files by the SHA-1 of their content.
