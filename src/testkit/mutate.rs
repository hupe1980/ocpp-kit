//! One field-aware change to a payload, and the answer the kit gives to it.
//!
//! A hostile test wants a payload broken in exactly one place and the answer a conforming peer
//! must give. The change is chosen by the JSON kind of one node — a string is lengthened by a
//! character, a number pushed to an extreme, a member removed or given another type — and the
//! answer is the kit's own strict decoder. Strings the generator made at their `maxLength`,
//! lengthened by one character, land exactly on the boundary.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde_json::Value;
use serde_json::value::RawValue;

use super::Gen;
use crate::Version;
use crate::decode::{DecodeError, DecodeOptions};
use crate::rpc::{CallError, ErrorCode};

/// How deep [`MutationKind::Nested`] wraps a value: past what a careless recursive decoder
/// survives, and below `serde_json`'s own limit of 128, so the result is still JSON a test can
/// read back.
pub const NESTING: usize = 64;

/// One change to one location of a payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mutation {
    /// RFC 6901 pointer to what changed; `""` is the whole payload. For
    /// [`MutationKind::Removed`] and [`MutationKind::UnknownMember`] it names the member that
    /// went or came.
    pub pointer: String,
    /// What was done there.
    pub kind: MutationKind,
}

/// The kinds of change [`Gen::mutate`] makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum MutationKind {
    /// An object member was removed.
    Removed,
    /// The value was replaced by one of another JSON type.
    Retyped,
    /// The value was replaced by `null`.
    Nulled,
    /// A string got one more character.
    Lengthened,
    /// A string was made eight times longer, plus one.
    Stretched,
    /// A string, array or object was emptied.
    Emptied,
    /// The ASCII letters of a string changed case (an enumeration value is then undefined).
    CaseFlipped,
    /// A number was replaced by one outside every OCPP range.
    Extreme,
    /// A number got a fractional part (an integer member then has the wrong type).
    Fractional,
    /// A number changed sign.
    Negated,
    /// An array was made more than twice as long.
    Grown,
    /// An object got a member no schema defines.
    UnknownMember,
    /// The value was wrapped in [`NESTING`] arrays.
    Nested,
}

/// What the kit's strict decoder says about a payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It decodes: a conforming peer accepts it.
    Valid,
    /// It does not; a conforming peer answers with this error.
    Invalid(DecodeError),
}

impl Verdict {
    /// Whether the payload decodes.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        matches!(self, Verdict::Valid)
    }

    /// The code a `CALLERROR` (`CALLRESULTERROR` for a response, on 2.1) carries.
    ///
    /// `ErrorCode` is the same across versions; the version's spelling (1.6
    /// `FormationViolation`) is applied when the frame is serialized.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Verdict::Valid => None,
            Verdict::Invalid(error) => Some(CallError::from(error.clone()).code),
        }
    }
}

/// A generated payload broken in one place, with the answer it must get.
#[derive(Clone, Debug)]
pub struct Hostile {
    /// The mutated payload.
    pub payload: Box<RawValue>,
    /// Where and how it was changed.
    pub mutation: Mutation,
    /// The kit's strict verdict on it.
    pub verdict: Verdict,
}

impl Gen {
    /// Changes one location of any JSON `payload`, chosen uniformly among all its values, in a
    /// way that fits that value's JSON kind. `None` if `payload` is not JSON.
    ///
    /// ```
    /// use ocpp_kit::testkit::Gen;
    ///
    /// let (changed, mutation) = Gen::new(1).mutate(r#"{"a":"b","c":[1,2]}"#).unwrap();
    /// assert_ne!(changed.get(), r#"{"a":"b","c":[1,2]}"#);
    /// println!("{} was {:?}", mutation.pointer, mutation.kind);
    /// ```
    pub fn mutate(&mut self, payload: &str) -> Option<(Box<RawValue>, Mutation)> {
        let mut value: Value = serde_json::from_str(payload).ok()?;
        let mut pointers = Vec::new();
        collect(&value, String::new(), &mut pointers);
        let pointer = self.pick(&pointers).clone();
        let kind = mutate_at(self, &mut value, &pointer)?;
        let pointer = match kind {
            MutationKind::UnknownMember => format!("{pointer}/{UNKNOWN_MEMBER}"),
            _ => pointer,
        };
        let text = serde_json::to_string(&value).ok()?;
        Some((
            RawValue::from_string(text).ok()?,
            Mutation { pointer, kind },
        ))
    }

    /// A valid request of `action`, mutated once, with the strict verdict. `None` as for
    /// [`Gen::request`].
    pub fn hostile_request(&mut self, version: Version, action: &str) -> Option<Hostile> {
        let payload = self.request(version, action)?;
        self.hostile(version, action, false, &payload)
    }

    /// A valid response of `action`, mutated once, with the strict verdict. `None` as for
    /// [`Gen::response`].
    pub fn hostile_response(&mut self, version: Version, action: &str) -> Option<Hostile> {
        let payload = self.response(version, action)?;
        self.hostile(version, action, true, &payload)
    }

    fn hostile(
        &mut self,
        version: Version,
        action: &str,
        response: bool,
        payload: &RawValue,
    ) -> Option<Hostile> {
        let (payload, mutation) = self.mutate(payload.get())?;
        let verdict = verdict(version, action, response, &payload)?;
        Some(Hostile {
            payload,
            mutation,
            verdict,
        })
    }
}

/// The kit's strict verdict on `payload` as the request (or response) of `action`; `None` if
/// the version has no such action or is not enabled.
#[must_use]
pub fn verdict(
    version: Version,
    action: &str,
    response: bool,
    payload: &RawValue,
) -> Option<Verdict> {
    let options = DecodeOptions::strict();
    macro_rules! decode {
        ($module:ident) => {{
            let action = crate::$module::Action::from_wire(action)?;
            if response {
                crate::$module::transcode_response(action, payload, &options)
            } else {
                crate::$module::transcode_request(action, payload, &options)
            }
        }};
    }
    let result = match version {
        #[cfg(feature = "v1_6")]
        Version::V1_6 => decode!(v1_6),
        #[cfg(feature = "v2_0_1")]
        Version::V2_0_1 => decode!(v2_0_1),
        #[cfg(feature = "v2_1")]
        Version::V2_1 => decode!(v2_1),
        #[allow(unreachable_patterns)]
        _ => return None,
    };
    Some(match result {
        Ok(_) => Verdict::Valid,
        Err(error) => Verdict::Invalid(error),
    })
}

const UNKNOWN_MEMBER: &str = "unknownMember";

fn collect(value: &Value, pointer: String, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let escaped = key.replace('~', "~0").replace('/', "~1");
                collect(child, format!("{pointer}/{escaped}"), out);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                collect(child, format!("{pointer}/{index}"), out);
            }
        }
        _ => {}
    }
    out.push(pointer);
}

fn mutate_at(g: &mut Gen, root: &mut Value, pointer: &str) -> Option<MutationKind> {
    use MutationKind as K;
    let in_object = pointer
        .rsplit_once('/')
        .and_then(|(parent, _)| root.pointer(parent))
        .is_some_and(Value::is_object);
    let target = root.pointer_mut(pointer)?;

    let mut kinds: Vec<K> = Vec::new();
    match target {
        Value::String(_) => kinds.extend([
            K::Lengthened,
            K::Lengthened,
            K::Stretched,
            K::Emptied,
            K::CaseFlipped,
        ]),
        Value::Number(_) => kinds.extend([K::Extreme, K::Fractional, K::Negated]),
        Value::Array(_) => kinds.extend([K::Emptied, K::Grown]),
        Value::Object(_) => kinds.extend([K::UnknownMember, K::Emptied]),
        Value::Bool(_) | Value::Null => {}
    }
    kinds.extend([K::Retyped, K::Nulled, K::Nested]);
    if in_object {
        kinds.extend([K::Removed, K::Removed]);
    }
    let kind = *g.pick(&kinds);

    if kind == K::Removed {
        let (parent, key) = pointer.rsplit_once('/')?;
        let key = key.replace("~1", "/").replace("~0", "~");
        root.pointer_mut(parent)?.as_object_mut()?.remove(&key);
        return Some(kind);
    }

    let before = target.clone();
    apply(g, target, kind);
    if *target == before {
        // A change that changed nothing (case-flipping "123", emptying "") becomes a retype,
        // so a mutation always mutates.
        apply(g, target, K::Retyped);
        return Some(K::Retyped);
    }
    Some(kind)
}

fn apply(g: &mut Gen, target: &mut Value, kind: MutationKind) {
    use MutationKind as K;
    match (kind, &mut *target) {
        (K::Lengthened, Value::String(s)) => s.push('x'),
        (K::Stretched, Value::String(s)) => {
            let unit = if s.is_empty() {
                "x".to_string()
            } else {
                s.clone()
            };
            *s = unit.repeat(8);
            s.push('x');
        }
        (K::Emptied, Value::String(s)) => s.clear(),
        (K::CaseFlipped, Value::String(s)) => {
            *s = s
                .chars()
                .map(|c| {
                    if c.is_ascii_lowercase() {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    }
                })
                .collect();
        }
        (K::Extreme, Value::Number(_)) => {
            *target = g
                .pick(&[
                    Value::from(i64::MAX),
                    Value::from(i64::MIN),
                    Value::from(2_147_483_648_i64),
                    Value::from(-2_147_483_649_i64),
                    Value::from(1e300),
                ])
                .clone();
        }
        (K::Fractional, Value::Number(n)) => {
            let base = n.as_f64().unwrap_or(0.0);
            *target = Value::from(base.trunc() + 0.5);
        }
        (K::Negated, Value::Number(n)) => {
            *target = if let Some(i) = n.as_i64() {
                Value::from(if i == 0 { -1 } else { i.saturating_neg() })
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                Value::from(if f == 0.0 { -1.0 } else { -f })
            };
        }
        (K::Emptied, Value::Array(items)) => items.clear(),
        (K::Grown, Value::Array(items)) => {
            let fill = items.last().cloned().unwrap_or(Value::Null);
            let target_len = items.len() * 2 + 1;
            items.resize(target_len.max(9), fill);
        }
        (K::Emptied, Value::Object(map)) => map.clear(),
        (K::UnknownMember, Value::Object(map)) => {
            map.insert(UNKNOWN_MEMBER.into(), Value::from(1));
        }
        (K::Nulled, _) => *target = Value::Null,
        (K::Nested, _) => {
            let mut value = core::mem::take(target);
            for _ in 0..NESTING {
                value = Value::Array(alloc::vec![value]);
            }
            *target = value;
        }
        (_, _) => {
            // Retyped, and any kind that does not fit the value it landed on.
            *target = match target {
                Value::String(_) => Value::from(1),
                Value::Number(_) => Value::from("1"),
                Value::Bool(_) => Value::from("true"),
                Value::Array(_) => Value::Object(serde_json::Map::new()),
                Value::Object(_) => Value::Array(Vec::new()),
                Value::Null => Value::from(0),
            };
        }
    }
}
