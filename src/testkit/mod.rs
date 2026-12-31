//! Test scaffolding for code built on this crate (feature `testkit`).
//!
//! What this crate tests itself with:
//!
//! * [`Sim`] — an [`Engine`](crate::engine::Engine) plus the clock a driver would own, so a
//!   test reads as a transcript: `connect`, `call`, `advance(Duration::from_secs(31))`.
//! * [`Recorder`] — the question-answering half of it, which lets a test ask what came out
//!   instead of matching over a `Vec<Output>` by hand.
//! * [`MockCsms`] and [`MockStation`] — a working peer on a loopback port, in one line, that
//!   records every action it was asked for.
//! * [`Ev`] and [`Wallbox`] — a vehicle on virtual time, and a station to plug it into, with a
//!   meter that signs if you give it a function.
//! * [`Gen`] — a schema-valid request or response for any action of any version, the same one
//!   for the same seed, leaning on the schema's boundaries; [`Generate`] does it for one
//!   typed message. [`Gen::mutate`] and [`Gen::hostile_request`] make it one reported
//!   mutation away from valid, with the [`Verdict`] this crate's strict decoder gives it.
//! * [`properties`] — the properties the fuzz targets check, callable on any input.
//!
//! # Not here
//!
//! No JSON Schema validator: the generator is code emitted from the schemas, checked against
//! them by an independent validator in this crate's tests, and a payload built out of the
//! generated types is conformant by construction. No scenario file format either — with
//! [`Sim`] a transcript is a handful of statements in a `#[test]`.
//!
//! Put `ocpp-kit` with `features = ["testkit"]` in `[dev-dependencies]`, not
//! `[dependencies]`.

mod ev;
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
mod generate;
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
mod mutate;
#[cfg(all(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
pub mod properties;
mod recorder;
mod sim;
#[cfg(all(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
mod wallbox;

pub use ev::{Command, Ev, EvBuilder, EvError, EvState, Limit, PhaseSwitching, Power, Reading};
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
pub use generate::{Gen, Generate, MAX_FREE_STRING, MAX_LIST_ITEMS};
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
pub use mutate::{Hostile, Mutation, MutationKind, NESTING, Verdict, verdict};
pub use recorder::Recorder;
pub use sim::Sim;
#[cfg(all(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
pub use wallbox::{ID_TAG, MeterReading, Outgoing, Wallbox};

#[cfg(feature = "tokio")]
mod mock;

#[cfg(feature = "tokio")]
pub use mock::{Exchange, MockCsms, MockCsmsBuilder, MockStation, MockStationBuilder};
