//! Names OCPP compares without case.

use core::cmp::Ordering;
use core::hash::{Hash, Hasher};

/// Orders two names as if both were lower case (ASCII, which is all these fields hold).
pub(super) fn compare(a: &str, b: &str) -> Ordering {
    a.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(b.bytes().map(|byte| byte.to_ascii_lowercase()))
}

/// As [`compare`], for an optional name; `None` sorts first.
pub(super) fn compare_optional(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => compare(a, b),
        _ => a.is_some().cmp(&b.is_some()),
    }
}

/// Hashes a name so that names [`compare`] calls equal hash alike.
pub(super) fn hash<H: Hasher>(name: &str, state: &mut H) {
    for byte in name.bytes() {
        byte.to_ascii_lowercase().hash(state);
    }
    0xff_u8.hash(state);
}

/// Implements `Eq`, `Ord` and `Hash` from a `compare(&self, &Self)` and the parts to hash.
macro_rules! caseless {
    ($type:ident, |$value:ident, $state:ident| $hash:block) => {
        impl PartialEq for $type {
            fn eq(&self, other: &Self) -> bool {
                self.compare(other).is_eq()
            }
        }

        impl Eq for $type {}

        impl PartialOrd for $type {
            fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for $type {
            fn cmp(&self, other: &Self) -> core::cmp::Ordering {
                self.compare(other)
            }
        }

        impl core::hash::Hash for $type {
            fn hash<H: core::hash::Hasher>(&self, $state: &mut H) {
                let $value = self;
                $hash
            }
        }
    };
}
pub(super) use caseless;
