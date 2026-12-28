//! A deterministic generator of valid OCPP payloads.
//!
//! The per-type generation code is emitted by `cargo xtask codegen` next to the types
//! (`src/<version>/generate.rs`), from the same constraints the [`Validate`] impls are emitted
//! from, so the two cannot disagree. This module holds what that code calls: the source of
//! choices and the constrained primitives.
//!
//! [`Validate`]: crate::validate::Validate

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use serde::Serialize;
use serde_json::value::RawValue;

use crate::Version;
use crate::decimal::Decimal;
use crate::types::{CustomData, DateTime};

/// Most items a generated list holds, whatever its `maxItems`.
///
/// A `maxItems` of 1024 at its maximum, nested, would make megabyte payloads. A bound at or
/// below the cap is still reached exactly.
pub const MAX_LIST_ITEMS: u32 = 8;

/// Most characters a string without a `maxLength` gets. A `maxLength` is reached exactly.
pub const MAX_FREE_STRING: u32 = 32;

/// Characters strings are drawn from: ASCII, the two JSON escapes, and one character each of
/// two, three and four UTF-8 bytes — `maxLength` counts characters, and a peer that counts
/// bytes is wrong.
const ALPHABET: &[char] = &[
    'a', 'b', 'c', 'x', 'y', 'z', 'A', 'B', 'Z', '0', '1', '9', '-', '_', '.', ' ', '"', '\\', 'é',
    '€', '中', '𝄞',
];

/// A deterministic source of choices: seeded, or driven by fuzzer bytes.
///
/// The same seed, or the same bytes, give the same values on every platform and every run.
///
/// ```
/// use ocpp_kit::Version;
/// use ocpp_kit::testkit::Gen;
///
/// let boot = Gen::new(7).request(Version::V2_1, "BootNotification").unwrap();
/// assert_eq!(boot.get(), Gen::new(7).request(Version::V2_1, "BootNotification").unwrap().get());
/// assert!(Gen::new(7).request(Version::V1_6, "NotAnAction").is_none());
/// ```
#[derive(Clone, Debug)]
pub struct Gen {
    source: Source,
}

#[derive(Clone, Debug)]
enum Source {
    Seeded(u64),
    Bytes { data: Vec<u8>, position: usize },
}

/// A type the generator can produce, valid by construction.
///
/// Implemented for every payload, data type and enumeration of every enabled version, and for
/// the shared types they use. Enumerations never produce `UnknownValue`.
pub trait Generate: Sized {
    /// Draws one value from `g`.
    fn generate(g: &mut Gen) -> Self;
}

impl Gen {
    /// A generator seeded with `seed` (`SplitMix64`).
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            source: Source::Seeded(seed),
        }
    }

    /// A generator whose choices are read from `data`, for fuzzing: a fuzzer's mutation of the
    /// bytes becomes a change to one choice. Once the bytes run out every choice is the
    /// smallest, so generation always ends.
    #[must_use]
    pub fn from_bytes(data: &[u8]) -> Self {
        Self {
            source: Source::Bytes {
                data: data.to_vec(),
                position: 0,
            },
        }
    }

    /// A uniform choice in `0..bound`; `0` when `bound` is 0 or 1.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        match &mut self.source {
            Source::Seeded(state) => {
                *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = *state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                // Lemire's multiply-shift: unbiased enough for test data, and no division.
                let wide = u128::from(z) * u128::from(bound);
                u64::try_from(wide >> 64).unwrap_or(0)
            }
            Source::Bytes { data, position } => {
                // Only as many bytes as `bound` needs, so short fuzz inputs go a long way.
                let needed = (64 - (bound - 1).leading_zeros()).div_ceil(8) as usize;
                let mut value = 0u64;
                for _ in 0..needed {
                    let byte = data.get(*position).copied().unwrap_or(0);
                    *position = position.saturating_add(1);
                    value = (value << 8) | u64::from(byte);
                }
                value % bound
            }
        }
    }

    /// `true` or `false`, evenly.
    pub fn bool(&mut self) -> bool {
        self.below(2) == 1
    }

    /// One element of `items`.
    ///
    /// # Panics
    ///
    /// If `items` is empty.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let index = self.below(items.len() as u64);
        &items[usize::try_from(index).unwrap_or(0)]
    }

    /// A size in `min..=max`: the minimum a quarter of the time, the maximum a quarter, and
    /// uniform otherwise — boundaries are where peers disagree.
    fn size(&mut self, min: u64, max: u64) -> u64 {
        if max <= min {
            return min;
        }
        match self.below(4) {
            0 => min,
            1 => max,
            _ => min + self.below(max - min + 1),
        }
    }

    /// A value the caller would put in an optional member: present half the time.
    pub fn option<T>(&mut self, value: impl FnOnce(&mut Gen) -> T) -> Option<T> {
        self.bool().then(|| value(self))
    }

    /// An integer within the schema's bounds, and within `i32`, favouring the bounds.
    pub fn int(&mut self, min: Option<i64>, max: Option<i64>) -> i32 {
        let lo = min.unwrap_or(i64::from(i32::MIN)).max(i64::from(i32::MIN));
        let hi = max.unwrap_or(i64::from(i32::MAX)).min(i64::from(i32::MAX));
        let value = match (min, max, self.below(4)) {
            // Unbounded below and above: mostly small, sometimes an extreme.
            (None, None, 0) => *self.pick(&[i64::from(i32::MIN), i64::from(i32::MAX), 0]),
            (None, None, _) => i64::try_from(self.below(2001)).unwrap_or(0) - 1000,
            _ => {
                let span = u64::try_from(hi - lo).unwrap_or(0);
                lo + i64::try_from(self.size(0, span)).unwrap_or(0)
            }
        };
        i32::try_from(value.clamp(lo, hi)).unwrap_or(0)
    }

    /// An exact decimal within the schema's bounds, at a scale of 0 to 3, favouring the bounds.
    pub fn decimal(&mut self, min: Option<Decimal>, max: Option<Decimal>) -> Decimal {
        let scale = u8::try_from(self.below(4)).unwrap_or(0);
        let at_scale = |bound: Option<Decimal>, is_min: bool| -> Option<i64> {
            let bound = bound?;
            // A bound with more decimals than `scale` is moved inwards, never outwards:
            // truncation goes towards zero, which is outwards for a negative maximum and a
            // positive minimum, so step one unit back in where it went out.
            let rounded = bound.trunc_to(scale)?.rescale(scale)?;
            let rounded = if is_min && rounded.compare(bound).is_lt() {
                rounded.checked_add(Decimal::new(1, scale))?
            } else if !is_min && rounded.compare(bound).is_gt() {
                rounded.checked_sub(Decimal::new(1, scale))?
            } else {
                rounded
            };
            Some(rounded.rescale(scale)?.mantissa())
        };
        let free = 1_000_000_i64 * 10_i64.pow(u32::from(scale));
        let lo = at_scale(min, true).unwrap_or(-free);
        let hi = at_scale(max, false).unwrap_or(free);
        if hi < lo {
            return min.or(max).unwrap_or(Decimal::new(0, 0));
        }
        let span = u64::try_from(hi - lo).unwrap_or(0);
        let mantissa = lo + i64::try_from(self.size(0, span)).unwrap_or(0);
        Decimal::new(mantissa, scale)
    }

    /// A whole number of `step`s.
    pub fn multiple_of(&mut self, step: Decimal) -> Decimal {
        step.checked_mul(Decimal::from(self.int(None, None)))
            .unwrap_or(step)
    }

    /// A string of `min..=max` characters (`max` capped at [`MAX_FREE_STRING`] only when the
    /// schema gives none), including escapes and multi-byte characters.
    pub fn string(&mut self, min: Option<u32>, max: Option<u32>) -> String {
        let min = u64::from(min.unwrap_or(0));
        let max = u64::from(max.unwrap_or(MAX_FREE_STRING)).max(min);
        // Very long bounds (a certificate's 10 000 characters) are reached at the boundary,
        // but a uniform length below them stays short.
        let length = match self.below(4) {
            0 => min,
            1 => max,
            _ => min + self.below(max.min(min + u64::from(MAX_FREE_STRING)) - min + 1),
        };
        (0..length).map(|_| *self.pick(ALPHABET)).collect()
    }

    /// A list of `min..=max` items (`max` capped at [`MAX_LIST_ITEMS`]).
    pub fn list<T>(
        &mut self,
        min: Option<u32>,
        max: Option<u32>,
        mut item: impl FnMut(&mut Gen) -> T,
    ) -> Vec<T> {
        let min = u64::from(min.unwrap_or(0));
        let cap = u64::from(MAX_LIST_ITEMS).max(min);
        let max = u64::from(max.unwrap_or(MAX_LIST_ITEMS)).min(cap).max(min);
        let length = self.size(min, max);
        (0..length).map(|_| item(self)).collect()
    }

    /// A timestamp between 2000 and 2099, whole seconds or milliseconds, in UTC.
    pub fn datetime(&mut self) -> DateTime {
        const START: i128 = 946_684_800; // 2000-01-01T00:00:00Z
        const SPAN: u64 = 3_155_760_000; // a hundred years of seconds
        let seconds = START + i128::from(self.below(SPAN));
        let millis = if self.bool() {
            i128::from(self.below(1000))
        } else {
            0
        };
        DateTime::from_unix_nanos(seconds * 1_000_000_000 + millis * 1_000_000)
            .expect("2000–2099 is representable")
    }

    /// A small, well-formed JSON value, for members the schema leaves untyped.
    pub fn json(&mut self) -> serde_json::Value {
        match self.below(4) {
            0 => serde_json::Value::Bool(self.bool()),
            1 => serde_json::Value::from(self.int(Some(-1000), Some(1000))),
            2 => serde_json::Value::String(self.string(None, Some(8))),
            _ => {
                let mut map = serde_json::Map::new();
                map.insert(
                    "k".into(),
                    serde_json::Value::String(self.string(None, Some(8))),
                );
                serde_json::Value::Object(map)
            }
        }
    }

    /// A typed value of any [`Generate`] type.
    pub fn value<T: Generate>(&mut self) -> T {
        T::generate(self)
    }

    /// A schema-valid request payload of `action` in `version`, as exact JSON (decimals keep
    /// their scale), or `None` if `version` has no such action or is not enabled.
    pub fn request(&mut self, version: Version, action: &str) -> Option<Box<RawValue>> {
        self.payload(version, action, false)
    }

    /// A schema-valid response payload of `action` in `version`, or `None` if there is no such
    /// action, it has no response (a `SEND`), or the version is not enabled.
    pub fn response(&mut self, version: Version, action: &str) -> Option<Box<RawValue>> {
        self.payload(version, action, true)
    }

    fn payload(&mut self, version: Version, action: &str, response: bool) -> Option<Box<RawValue>> {
        macro_rules! dispatch {
            ($module:ident) => {{
                let action = crate::$module::Action::from_wire(action)?;
                if response {
                    crate::$module::generate::response(action, self)
                } else {
                    Some(crate::$module::generate::request(action, self))
                }
            }};
        }
        match version {
            #[cfg(feature = "v1_6")]
            Version::V1_6 => dispatch!(v1_6),
            #[cfg(feature = "v2_0_1")]
            Version::V2_0_1 => dispatch!(v2_0_1),
            #[cfg(feature = "v2_1")]
            Version::V2_1 => dispatch!(v2_1),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Generates a `T` and serializes it: the generated dispatch calls this.
    pub(crate) fn json_of<T: Generate + Serialize>(&mut self) -> Box<RawValue> {
        let value = T::generate(self);
        serde_json::value::to_raw_value(&value).expect("generated payloads serialize")
    }
}

impl Generate for bool {
    fn generate(g: &mut Gen) -> Self {
        g.bool()
    }
}

impl Generate for i32 {
    fn generate(g: &mut Gen) -> Self {
        g.int(None, None)
    }
}

impl Generate for String {
    fn generate(g: &mut Gen) -> Self {
        g.string(None, None)
    }
}

impl Generate for Decimal {
    fn generate(g: &mut Gen) -> Self {
        g.decimal(None, None)
    }
}

impl Generate for DateTime {
    fn generate(g: &mut Gen) -> Self {
        g.datetime()
    }
}

impl Generate for serde_json::Value {
    fn generate(g: &mut Gen) -> Self {
        g.json()
    }
}

impl Generate for CustomData {
    /// `vendorId` of up to 255 characters, sometimes one vendor member besides.
    fn generate(g: &mut Gen) -> Self {
        let data = CustomData::new(g.string(Some(1), Some(255)));
        if g.bool() {
            let value = g.json();
            data.with("vendorMember", value)
        } else {
            data
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_gives_the_same_choices() {
        let draw = |seed| {
            let mut g = Gen::new(seed);
            (0..64).map(|_| g.below(1_000_003)).collect::<Vec<_>>()
        };
        assert_eq!(draw(1), draw(1));
        assert_ne!(draw(1), draw(2));
    }

    #[test]
    fn exhausted_bytes_choose_the_smallest() {
        let mut g = Gen::from_bytes(&[]);
        assert_eq!(g.below(10), 0);
        assert_eq!(g.string(Some(2), Some(5)).chars().count(), 2);
        assert_eq!(g.list(None, Some(4), Gen::bool), Vec::<bool>::new());
    }

    #[test]
    fn bounds_are_respected_and_reached() {
        let mut g = Gen::new(9);
        let (mut at_max, mut at_min) = (false, false);
        for _ in 0..400 {
            let text = g.string(Some(1), Some(20));
            let n = text.chars().count();
            assert!((1..=20).contains(&n));
            at_max |= n == 20;
            at_min |= n == 1;
            let v = g.int(Some(0), Some(3));
            assert!((0..=3).contains(&v));
            let d = g.decimal(Some(Decimal::new(-15, 1)), Some(Decimal::new(25, 1)));
            assert!(
                d.compare(Decimal::new(-15, 1)).is_ge() && d.compare(Decimal::new(25, 1)).is_le()
            );
            let items = g.list(Some(1), Some(1024), Gen::bool);
            assert!((1..=MAX_LIST_ITEMS as usize).contains(&items.len()));
        }
        assert!(at_max && at_min);
    }

    #[test]
    fn a_long_max_length_is_reached_exactly() {
        let mut g = Gen::new(3);
        assert!((0..64).any(|_| g.string(None, Some(5500)).chars().count() == 5500));
    }
}
