//! Charging profiles and the composite schedule (functional block K).
//!
//! Smart charging is the one part of OCPP where the protocol hands you a *calculation*
//! rather than a state machine: several profiles apply at once, they stack by purpose and by
//! stack level, they can recur daily or weekly, and `GetCompositeSchedule` asks for the
//! single schedule that results. That calculation is what this module does.
//!
//! The rules it implements are Part 2 §3.5 "Stacking charging profiles" and §3.6 "Combining
//! Charging Profile Purposes", which say different things and are easy to conflate:
//!
//! * **Within one purpose**, the *leading* schedule is the one that "has a schedule period
//!   defined for that time and … belongs to a charging profile with the highest stack level
//!   that is valid at that time". Both qualifications matter: a stack level 3 profile that
//!   is outside its validity window, or whose schedule has nothing to say about this
//!   instant, does not shadow stack level 2 — it is simply not leading here.
//! * **Across purposes**, the composite is "the lowest charging limit … among the leading
//!   profiles of the different purposes". `ChargingStationMaxProfile` and
//!   `ChargingStationExternalConstraints` are two of those purposes, not post-hoc ceilings.
//! * `TxProfile` **replaces** `TxDefaultProfile` for the transaction it names, and
//!   `PriorityCharging` overrules both — the three occupy one purpose slot between them.
//! * `LocalGeneration` is **added on top** of the result, not minimised with it. It is
//!   capacity the site produces; treating it as a limit would turn a solar array into a cap.
//!   Where nothing else constrains the EVSE there is nothing to add it to.
//! * A profile outside its `validFrom` / `validTo`, or past its schedule's `duration`,
//!   contributes nothing.
//!
//! One thing it deliberately does not do: §3.6's note that "the limit value of
//! `ChargingStationMaxProfile` for EVSE 0 is the limit for all EVSEs **combined**". That is an
//! allocation problem across simultaneously charging EVSEs, not a property of one EVSE's
//! schedule, and it belongs to whatever in the station arbitrates between them.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::types::{DateTime, Decimal};

#[cfg(feature = "v2_1")]
pub mod der;
#[cfg(any(feature = "v2_0_1", feature = "v2_1"))]
mod needs;
mod plan;
mod store;
#[cfg(feature = "v2_1")]
pub mod v2x;
mod wire;

#[cfg(any(feature = "v2_0_1", feature = "v2_1"))]
pub use needs::EvNeeds;
pub use plan::{Ceiling, ChargingPlan, PlanError, Planned, RateUnits, StationLimits, Target};
pub use store::{
    ActiveTransaction, ClearCriteria, CompositePeriod, CompositeSchedule, MAX_COMPOSITE_PERIODS,
    ProfileStore, SetRefusal,
};
pub use wire::ConversionError;

/// The scale a limit converted from watts to amperes is cut to.
///
/// Amperes and watts convert by multiplying or dividing by `voltage × phases`, and division
/// is the one operation with no exact answer in base ten — 1000 W over 230 V and three phases
/// is 1.449275… A. Three decimals is a milliampere, which is four orders of magnitude finer
/// than any charging station resolves, and rounding there is what keeps the calculation
/// exact everywhere else.
pub const CONVERSION_SCALE: u8 = 3;

/// The unit a limit is expressed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateUnit {
    /// Watts.
    W,
    /// Amperes, per phase.
    A,
}

impl fmt::Display for RateUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RateUnit::W => "W",
            RateUnit::A => "A",
        })
    }
}

/// What a profile is for, in the order that decides precedence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Purpose {
    /// The station's own ceiling, installed on EVSE 0. Never exceeded.
    ChargingStationMaxProfile,
    /// The default for any transaction at this EVSE.
    TxDefaultProfile,
    /// A profile for one specific transaction; replaces the default while it applies.
    TxProfile,
    /// A limit imposed from outside the CSMS — a DSO, or a local controller.
    ChargingStationExternalConstraints,
    /// Priority charging for one transaction (2.1).
    PriorityCharging,
    /// Local generation (2.1).
    LocalGeneration,
}

impl Purpose {
    /// Whether a CSMS may install a profile of this purpose with `SetChargingProfile`.
    ///
    /// No for `ChargingStationExternalConstraints` (K01.FR.62, 2.0.1 edition 4 and 2.1
    /// edition 2 errata) and `LocalGeneration` (K01.FR.64, 2.1): both are set locally — by an
    /// energy manager or the station's own metering — and a `SetChargingProfileRequest`
    /// carrying one is answered `Rejected` with `reasonCode` `UnsupportedPurpose`, which is what
    /// [`ProfileStore::set`] does.
    #[must_use]
    pub const fn settable_by_csms(self) -> bool {
        !matches!(
            self,
            Purpose::ChargingStationExternalConstraints | Purpose::LocalGeneration
        )
    }
}

/// How a profile's schedule is anchored in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileKind {
    /// `startSchedule` is an absolute instant.
    Absolute,
    /// `startSchedule` is the first occurrence; it repeats.
    Recurring,
    /// The schedule starts when the transaction starts.
    Relative,
}

/// How often a recurring profile repeats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recurrency {
    /// Every 24 hours.
    Daily,
    /// Every 7 days.
    Weekly,
}

impl Recurrency {
    const fn seconds(self) -> i64 {
        match self {
            Recurrency::Daily => 86_400,
            Recurrency::Weekly => 604_800,
        }
    }
}

/// One step of a schedule.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Period {
    /// Seconds after the schedule's start at which this step begins.
    pub start_period: i64,
    /// The limit, in the schedule's `RateUnit`.
    pub limit: Decimal,
    /// How many phases may be used.
    pub number_phases: Option<i32>,
    /// Which phase to use when only one is allowed.
    pub phase_to_use: Option<i32>,
}

impl Period {
    /// A step with no phase constraints.
    #[must_use]
    pub const fn new(start_period: i64, limit: Decimal) -> Self {
        Self {
            start_period,
            limit,
            number_phases: None,
            phase_to_use: None,
        }
    }

    /// Sets the phase count.
    #[must_use]
    pub const fn phases(mut self, phases: i32) -> Self {
        self.number_phases = Some(phases);
        self
    }
}

/// A profile's schedule.
#[derive(Clone, Debug, PartialEq)]
pub struct Schedule {
    /// The schedule id.
    pub id: i32,
    /// When the schedule starts. 2.x requires it for `Absolute` and `Recurring`; without it a
    /// 1.6 schedule starts with the transaction.
    pub start: Option<DateTime>,
    /// How long the schedule lasts, in seconds. `None` means "until the profile stops being
    /// valid".
    pub duration: Option<i64>,
    /// The unit the limits are in.
    pub rate_unit: RateUnit,
    /// The steps, which must be ordered by `start_period`.
    pub periods: Vec<Period>,
    /// The lowest rate the EV can usefully take.
    pub min_charging_rate: Option<Decimal>,
}

impl Schedule {
    /// A schedule with the given steps.
    #[must_use]
    pub fn new(id: i32, rate_unit: RateUnit, mut periods: Vec<Period>) -> Self {
        periods.sort_by_key(|period| period.start_period);
        Self {
            id,
            start: None,
            duration: None,
            rate_unit,
            periods,
            min_charging_rate: None,
        }
    }

    /// Sets the absolute start.
    #[must_use]
    pub fn starting(mut self, start: DateTime) -> Self {
        self.start = Some(start);
        self
    }

    /// Sets the duration in seconds.
    #[must_use]
    pub fn lasting(mut self, seconds: i64) -> Self {
        self.duration = Some(seconds);
        self
    }

    /// The step in effect `offset` seconds after the schedule started.
    #[must_use]
    pub fn period_at(&self, offset: i64) -> Option<&Period> {
        if offset < 0 || self.duration.is_some_and(|duration| offset >= duration) {
            return None;
        }
        let after = self
            .periods
            .partition_point(|period| period.start_period <= offset);
        self.periods.get(after.checked_sub(1)?)
    }
}

/// A charging profile as installed by `SetChargingProfile`.
#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    /// `chargingProfileId`.
    pub id: i32,
    /// Higher wins within a purpose.
    pub stack_level: i32,
    /// What the profile is for.
    pub purpose: Purpose,
    /// How its schedule is anchored.
    pub kind: ProfileKind,
    /// How often it repeats, for `Recurring`.
    pub recurrency: Option<Recurrency>,
    /// Not in effect before this instant.
    pub valid_from: Option<DateTime>,
    /// Not in effect from this instant on.
    pub valid_to: Option<DateTime>,
    /// The transaction a `TxProfile` belongs to.
    pub transaction_id: Option<String>,
    /// The EVSE it was installed on; `0` means the whole Charging Station.
    pub evse_id: u32,
    /// Its schedules. Only the first is used by the composite calculation, as 1.6 and the
    /// common 2.x case have exactly one.
    pub schedules: Vec<Schedule>,
}

impl Profile {
    /// A profile with one schedule.
    #[must_use]
    pub fn new(
        id: i32,
        stack_level: i32,
        purpose: Purpose,
        kind: ProfileKind,
        schedule: Schedule,
    ) -> Self {
        Self {
            id,
            stack_level,
            purpose,
            kind,
            recurrency: None,
            valid_from: None,
            valid_to: None,
            transaction_id: None,
            evse_id: 0,
            schedules: alloc::vec![schedule],
        }
    }

    /// Installs the profile on one EVSE.
    #[must_use]
    pub fn on_evse(mut self, evse_id: u32) -> Self {
        self.evse_id = evse_id;
        self
    }

    /// Binds the profile to one transaction.
    #[must_use]
    pub fn for_transaction(mut self, transaction_id: impl Into<String>) -> Self {
        self.transaction_id = Some(transaction_id.into());
        self
    }

    /// Sets the validity window.
    #[must_use]
    pub fn valid(mut self, from: Option<DateTime>, to: Option<DateTime>) -> Self {
        self.valid_from = from;
        self.valid_to = to;
        self
    }

    /// Makes the profile repeat.
    #[must_use]
    pub fn recurring(mut self, recurrency: Recurrency) -> Self {
        self.kind = ProfileKind::Recurring;
        self.recurrency = Some(recurrency);
        self
    }
}

/// The phase count assumed for a period without `numberPhases`.
///
/// K01.FR.49: "The Charging Station SHALL assume numberPhases = 3 as a default value", with
/// the edition 4 note that "regions with a single phase network should always provide
/// numberPhases = 1, otherwise 3 phases will be assumed". It is the CSMS's to say, not the
/// station's to configure.
pub const DEFAULT_PHASES: i32 = 3;

/// The supply parameters needed to convert between amperes and watts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Supply {
    /// Nominal line voltage, in volts: "not the measured voltage, but the set voltage for the
    /// area (for example, 230 or 110 V)" (K01.FR.50).
    pub voltage: Decimal,
}

impl Default for Supply {
    /// 230 V — the European default.
    fn default() -> Self {
        Self::new(Decimal::from(230))
    }
}

impl Supply {
    /// A supply at the given nominal voltage.
    #[must_use]
    pub const fn new(voltage: Decimal) -> Self {
        Self { voltage }
    }

    /// Converts a limit into `to`.
    ///
    /// Amperes to watts is exact. Watts to amperes is a division, cut to [`CONVERSION_SCALE`] —
    /// a milliampere — towards zero, so a converted limit is never above the original.
    ///
    /// `None` means the conversion has no representable answer: a zero voltage or phase
    /// count, or a limit so large that `limit × voltage × phases` needs more than 19 digits.
    /// Neither happens for a real supply, and a caller that hits one is better off seeing it
    /// than being handed a number that is wrong.
    #[must_use]
    pub fn convert(
        self,
        limit: Decimal,
        from: RateUnit,
        to: RateUnit,
        phases: Option<i32>,
    ) -> Option<Decimal> {
        if from == to {
            return Some(limit);
        }
        // K01.FR.50: "Current per phase = limit / (Line Voltage * numberPhases)", with
        // numberPhases from the period, or 3 when it has none (K01.FR.49).
        let phases = Decimal::from(phases.unwrap_or(DEFAULT_PHASES).max(1));
        let factor = self.voltage.checked_mul(phases)?;
        match (from, to) {
            (RateUnit::A, RateUnit::W) => limit.checked_mul(factor),
            (RateUnit::W, RateUnit::A) => {
                let rounded = limit.checked_div(factor, CONVERSION_SCALE)?;
                // `checked_div` rounds half to even; one step back where that went outwards.
                let back = rounded.checked_mul(factor)?;
                let step = Decimal::new(1, CONVERSION_SCALE);
                if limit.signum() >= 0 && back > limit {
                    rounded.checked_sub(step)
                } else if limit.signum() < 0 && back < limit {
                    rounded.checked_add(step)
                } else {
                    Some(rounded)
                }
            }
            _ => Some(limit),
        }
    }
}

/// Seconds since the Unix epoch.
fn epoch(at: DateTime) -> i64 {
    at.timestamp().as_second()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decimal;

    /// K01.FR.62/64: two purposes are the station's own to set.
    #[test]
    fn external_constraints_and_local_generation_are_not_the_csmss_to_set() {
        assert!(!Purpose::ChargingStationExternalConstraints.settable_by_csms());
        assert!(!Purpose::LocalGeneration.settable_by_csms());
        for purpose in [
            Purpose::ChargingStationMaxProfile,
            Purpose::TxDefaultProfile,
            Purpose::TxProfile,
            Purpose::PriorityCharging,
        ] {
            assert!(purpose.settable_by_csms(), "{purpose:?}");
        }
    }

    /// K01.FR.49: a period without `numberPhases` converts with three phases.
    #[test]
    fn an_absent_phase_count_converts_as_three_k01_fr_49() {
        let supply = Supply::default();
        assert_eq!(
            supply.convert(decimal!(6900), RateUnit::W, RateUnit::A, None),
            Some(decimal!(10.000))
        );
        assert_eq!(
            supply.convert(decimal!(2300), RateUnit::W, RateUnit::A, Some(1)),
            Some(decimal!(10.000))
        );
    }

    /// A converted limit is a limit: it may give up a milliampere, never add one.
    #[test]
    fn watts_become_amperes_without_going_above_the_limit() {
        let supply = Supply::default();
        for (watts, amps) in [
            (decimal!(7400), decimal!(10.724)), // 10.724637…
            (decimal!(1000), decimal!(1.449)),  // 1.449275…
            (decimal!(-7400), decimal!(-10.724)),
        ] {
            assert_eq!(
                supply.convert(watts, RateUnit::W, RateUnit::A, Some(3)),
                Some(amps)
            );
        }
    }
}
