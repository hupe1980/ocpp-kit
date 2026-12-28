//! The installed profiles, and the composite calculation over them.

use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt;

use super::{Profile, ProfileKind, Purpose, RateUnit, Schedule, Supply, epoch};
use crate::types::{DateTime, Decimal};
use crate::version::Version;

/// The most steps one composite schedule holds: the `maxItems` of `chargingSchedulePeriod`.
pub const MAX_COMPOSITE_PERIODS: usize = 1024;

/// The most instants one composite calculation examines. Profiles that change without changing
/// the result produce no step, so the number of steps alone does not bound the work.
const MAX_INSTANTS: usize = 16_384;

/// Why a `SetChargingProfile` is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetRefusal {
    /// The purpose, or the profile with this id, is the station's own (K01.FR.05/62/64).
    UnsupportedPurpose,
    /// The profile contradicts itself: a `ChargingStationMaxProfile` that is `Relative` or on an
    /// EVSE, a `TxProfile` on EVSE 0 or (2.x) without a transaction, a `Recurring` one without a
    /// recurrency (K01.FR.03/16/38/60).
    InvalidProfile,
    /// The schedule cannot be applied: no periods, (2.x) a first period that does not start at 0
    /// or no `startSchedule` where the kind needs one, a duration on a `PriorityCharging`
    /// profile (K01.FR.31/40/70), or (2.x) schedules that do not pair up by id with those of the
    /// transaction's `TxProfile`s at other stack levels (K15.FR.23/25, K18.FR.25/27).
    InvalidSchedule,
    /// A `TxProfile` for a transaction that is not running at the EVSE (K01.FR.09/33).
    TxNotFound,
    /// 2.x: another profile already holds this stack level for the purpose (K01.FR.06/39/52/53).
    DuplicateProfile,
}

impl SetRefusal {
    /// The `reasonCode` for the 2.x `statusInfo`. 1.6 has only the status `Rejected`.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::UnsupportedPurpose => "UnsupportedPurpose",
            Self::InvalidProfile => "InvalidProfile",
            Self::InvalidSchedule => "InvalidSchedule",
            Self::TxNotFound => "TxNotFound",
            Self::DuplicateProfile => "DuplicateProfile",
        }
    }
}

impl fmt::Display for SetRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedPurpose => "the purpose is not the CSMS's to set",
            Self::InvalidProfile => "the profile contradicts itself",
            Self::InvalidSchedule => "the schedule cannot be applied",
            Self::TxNotFound => "the transaction is not running at this EVSE",
            Self::DuplicateProfile => "another profile holds this stack level",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SetRefusal {}

/// What a `ClearChargingProfile` asks for. A field left `None` does not narrow the match.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClearCriteria {
    /// `chargingProfileId`. When given, it alone decides (K10.FR.03).
    pub id: Option<i32>,
    /// `evseId`, or the 1.6 `connectorId`; `0` is the profiles installed on the whole station.
    pub evse_id: Option<u32>,
    /// `chargingProfilePurpose`.
    pub purpose: Option<Purpose>,
    /// `stackLevel`.
    pub stack_level: Option<i32>,
}

impl ClearCriteria {
    /// Whether a CSMS clearing by these criteria removes `profile`. Never for a purpose the
    /// CSMS may not set.
    fn matches(&self, profile: &Profile) -> bool {
        if !profile.purpose.settable_by_csms() {
            return false;
        }
        if let Some(id) = self.id {
            return profile.id == id;
        }
        self.evse_id.is_none_or(|evse| profile.evse_id == evse)
            && self.purpose.is_none_or(|p| profile.purpose == p)
            && self.stack_level.is_none_or(|l| profile.stack_level == l)
    }
}

/// The transaction running at the EVSE a composite schedule is computed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActiveTransaction<'a> {
    /// Its id, which selects the `TxProfile`.
    pub id: &'a str,
    /// Where a `Relative` schedule starts.
    pub start: DateTime,
    /// Whether priority charging is active: a `PriorityCharging` profile is installed ahead of
    /// time and applies only once the driver or the CSMS activates it (K21).
    pub priority: bool,
}

impl<'a> ActiveTransaction<'a> {
    /// A transaction without priority charging.
    #[must_use]
    pub const fn new(id: &'a str, start: DateTime) -> Self {
        Self {
            id,
            start,
            priority: false,
        }
    }

    /// Whether priority charging is active.
    #[must_use]
    pub const fn priority(mut self, active: bool) -> Self {
        self.priority = active;
        self
    }
}

/// One step of a computed composite schedule.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CompositePeriod {
    /// Seconds after the requested start.
    pub start_period: i64,
    /// The effective limit, or `None` when no profile constrains this stretch at all.
    ///
    /// Carrying the previous step's limit through the gap would report a constraint that no
    /// installed profile imposes. [`CompositeSchedule::fill_gaps`] puts the EVSE's rated maximum
    /// here, which a `GetCompositeScheduleResponse` needs.
    pub limit: Option<Decimal>,
    /// The lowest phase count any applicable period asked for (K01.FR.140); `None` when none
    /// said, which means [`DEFAULT_PHASES`](super::DEFAULT_PHASES).
    pub number_phases: Option<i32>,
}

/// The answer to `GetCompositeSchedule`.
#[derive(Clone, Debug, PartialEq)]
pub struct CompositeSchedule {
    /// The EVSE it was computed for.
    pub evse_id: u32,
    /// When the schedule starts.
    pub start: DateTime,
    /// How long it covers, in seconds: what was asked for, unless
    /// [`truncated`](Self::truncated).
    pub duration: i64,
    /// Whether the schedule covers less than was asked for, because it would have needed more
    /// than [`MAX_COMPOSITE_PERIODS`] steps or an unreasonable amount of work. Every step
    /// within [`duration`](Self::duration) is right; ask again from its end for the rest.
    pub truncated: bool,
    /// The unit the limits are in.
    pub rate_unit: RateUnit,
    /// The steps, the first at 0, merged so that no two consecutive steps say the same.
    pub periods: Vec<CompositePeriod>,
}

impl CompositeSchedule {
    /// Replaces every unconstrained stretch with `rated_maximum`, in this schedule's
    /// [`rate_unit`](Self::rate_unit).
    ///
    /// `ChargingSchedulePeriodType.limit` is mandatory in 1.6 and 2.0.1, so a
    /// `GetCompositeScheduleResponse` has to name a number for a stretch that no profile
    /// constrains. The only honest number is what the EVSE can actually deliver, which the
    /// protocol never tells the station — hence a parameter rather than a guess.
    #[must_use]
    pub fn fill_gaps(mut self, rated_maximum: impl Into<Decimal>) -> Self {
        let rated_maximum = rated_maximum.into();
        for period in &mut self.periods {
            if period.limit.is_none() {
                period.limit = Some(rated_maximum);
            }
        }
        self.periods
            .dedup_by(|next, previous| same_step(*previous, *next));
        self
    }

    /// Whether any stretch of this schedule is left unconstrained.
    #[must_use]
    pub fn has_gaps(&self) -> bool {
        self.periods.iter().any(|period| period.limit.is_none())
    }
}

/// The installed profiles, and the composite calculation over them.
///
/// What the CSMS sends goes through [`set`](Self::set) and [`clear`](Self::clear), which apply
/// the rules of the version the station speaks and say what to answer. The station's own sources
/// — an energy manager's external constraints, local generation — use
/// [`install`](Self::install) and [`remove`](Self::remove).
#[derive(Clone, Debug)]
pub struct ProfileStore {
    version: Version,
    profiles: Vec<Profile>,
    /// The supply parameters used when a unit conversion is needed.
    pub supply: Supply,
}

impl ProfileStore {
    /// An empty store applying the rules of `version`, at 230 V.
    #[must_use]
    pub fn new(version: Version) -> Self {
        Self {
            version,
            profiles: Vec::new(),
            supply: Supply::default(),
        }
    }

    /// Installs a profile from the station's own sources, replacing any with the same id.
    /// Nothing is checked; for a `SetChargingProfile`, use [`set`](Self::set).
    pub fn install(&mut self, mut profile: Profile) {
        for schedule in &mut profile.schedules {
            schedule.periods.sort_by_key(|period| period.start_period);
        }
        self.profiles.retain(|existing| existing.id != profile.id);
        self.profiles.push(profile);
    }

    /// Removes one profile, whoever installed it.
    pub fn remove(&mut self, id: i32) -> Option<Profile> {
        let index = self.profiles.iter().position(|p| p.id == id)?;
        Some(self.profiles.remove(index))
    }

    /// Applies a `SetChargingProfile`: `Ok` is `Accepted`, an error is `Rejected` and leaves the
    /// store as it was.
    ///
    /// `running` is the transaction at the profile's EVSE. A profile replaces the one with its
    /// id. In 1.6 it also replaces the one with its purpose and stack level on the same connector
    /// — for a `TxProfile`, the same transaction; in 2.x that is a
    /// [`DuplicateProfile`](SetRefusal::DuplicateProfile) where their validity overlaps.
    ///
    /// A 1.6 `TxProfile` without a transaction id is bound to `running`, so it ends with it.
    ///
    /// ```
    /// use ocpp_kit::Version;
    /// use ocpp_kit::smart_charging::{
    ///     Period, Profile, ProfileKind, ProfileStore, Purpose, RateUnit, Schedule, SetRefusal,
    /// };
    /// use ocpp_kit::types::Decimal;
    ///
    /// let schedule = Schedule::new(1, RateUnit::A, vec![Period::new(0, Decimal::from(16))]);
    /// let profile = Profile::new(1, 0, Purpose::TxProfile, ProfileKind::Relative, schedule)
    ///     .on_evse(1)
    ///     .for_transaction("tx-1");
    ///
    /// let mut store = ProfileStore::new(Version::V2_0_1);
    /// assert_eq!(store.set(profile.clone(), None), Err(SetRefusal::TxNotFound));
    /// assert_eq!(store.set(profile, Some("tx-1")), Ok(()));
    /// ```
    ///
    /// # Errors
    ///
    /// [`SetRefusal`], whose [`reason_code`](SetRefusal::reason_code) goes in the 2.x answer.
    pub fn set(&mut self, mut profile: Profile, running: Option<&str>) -> Result<(), SetRefusal> {
        let v16 = self.version == Version::V1_6;
        self.check(&profile)?;
        if profile.purpose == Purpose::TxProfile {
            let running = running.ok_or(SetRefusal::TxNotFound)?;
            match profile.transaction_id.as_deref() {
                Some(id) if id != running => return Err(SetRefusal::TxNotFound),
                Some(_) => {}
                None => profile.transaction_id = Some(running.to_string()),
            }
        }
        if v16 {
            self.profiles.retain(|p| {
                !(p.purpose == profile.purpose
                    && p.stack_level == profile.stack_level
                    && p.evse_id == profile.evse_id
                    && p.transaction_id == profile.transaction_id)
            });
        } else if self.profiles.iter().any(|p| conflicts(p, &profile)) {
            return Err(SetRefusal::DuplicateProfile);
        } else if self.profiles.iter().any(|p| !pairs_up(p, &profile)) {
            return Err(SetRefusal::InvalidSchedule);
        }
        self.install(profile);
        Ok(())
    }

    /// What a profile from the CSMS has to satisfy on its own.
    fn check(&self, profile: &Profile) -> Result<(), SetRefusal> {
        let v2 = self.version != Version::V1_6;
        let owned_by_the_station =
            |p: &Profile| p.id == profile.id && !p.purpose.settable_by_csms();
        if !profile.purpose.settable_by_csms() || self.profiles.iter().any(owned_by_the_station) {
            return Err(SetRefusal::UnsupportedPurpose);
        }
        let invalid = match profile.purpose {
            Purpose::ChargingStationMaxProfile => {
                profile.evse_id != 0 || profile.kind == ProfileKind::Relative
            }
            Purpose::TxProfile => profile.evse_id == 0 || (v2 && profile.transaction_id.is_none()),
            _ => false,
        } || (profile.kind == ProfileKind::Recurring && profile.recurrency.is_none());
        if invalid {
            return Err(SetRefusal::InvalidProfile);
        }
        let schedule_is_valid = |schedule: &Schedule| {
            let first = schedule.periods.iter().map(|p| p.start_period).min();
            let anchored = profile.kind == ProfileKind::Relative || schedule.start.is_some();
            first.is_some_and(|first| first == 0 || (!v2 && first > 0))
                && (!v2 || anchored)
                && !(profile.purpose == Purpose::PriorityCharging && schedule.duration.is_some())
        };
        if profile.schedules.is_empty() || !profile.schedules.iter().all(schedule_is_valid) {
            return Err(SetRefusal::InvalidSchedule);
        }
        Ok(())
    }

    /// Every installed profile.
    #[must_use]
    pub fn profiles(&self) -> &[Profile] {
        &self.profiles
    }

    /// Applies a `ClearChargingProfile`. Returns how many profiles went; none is `Unknown`, any
    /// is `Accepted` (K10.FR.01).
    ///
    /// Empty criteria clear everything the CSMS may set; external constraints and local
    /// generation stay.
    pub fn clear(&mut self, criteria: &ClearCriteria) -> usize {
        let before = self.profiles.len();
        self.profiles.retain(|profile| !criteria.matches(profile));
        before - self.profiles.len()
    }

    /// Removes every profile bound to a transaction that has ended.
    pub fn clear_transaction(&mut self, transaction_id: &str) -> usize {
        let before = self.profiles.len();
        self.profiles
            .retain(|profile| profile.transaction_id.as_deref() != Some(transaction_id));
        before - self.profiles.len()
    }

    /// Computes the composite schedule for `evse_id`.
    ///
    /// `transaction` is the one running at the EVSE. Without one, the answer is what a
    /// transaction starting at `from` would get from the default profiles (K08.FR.06).
    ///
    /// For 1.6, limits are cut to the one decimal its schema allows.
    #[must_use]
    pub fn composite(
        &self,
        evse_id: u32,
        from: DateTime,
        duration: i64,
        rate_unit: RateUnit,
        transaction: Option<ActiveTransaction<'_>>,
    ) -> CompositeSchedule {
        let start = epoch(from);
        let end = start.saturating_add(duration.max(0));
        let transaction_start = transaction.map_or(start, |tx| epoch(tx.start));

        // Profiles on EVSE 0 apply to every EVSE; the ceiling always lives there.
        let applicable: Vec<&Profile> = self
            .profiles
            .iter()
            .filter(|profile| profile.evse_id == 0 || profile.evse_id == evse_id)
            .filter(|profile| {
                let names_it = |tx: ActiveTransaction<'_>| {
                    profile
                        .transaction_id
                        .as_deref()
                        .is_none_or(|id| id == tx.id)
                };
                match profile.purpose {
                    Purpose::TxProfile => transaction.is_some_and(names_it),
                    Purpose::PriorityCharging => {
                        transaction.is_some_and(|tx| tx.priority && names_it(tx))
                    }
                    _ => true,
                }
            })
            .collect();

        let mut periods: Vec<CompositePeriod> = Vec::new();
        let mut covered = end;
        let mut at = start;
        for examined in 0.. {
            if examined == MAX_INSTANTS {
                covered = at;
                break;
            }
            let effective = self.limit_at(&applicable, at, rate_unit, transaction_start);
            let step = CompositePeriod {
                start_period: at - start,
                limit: effective.map(|(limit, _)| limit),
                number_phases: effective.and_then(|(_, phases)| phases),
            };
            if !periods.last().is_some_and(|last| same_step(*last, step)) {
                if periods.len() == MAX_COMPOSITE_PERIODS {
                    covered = at;
                    break;
                }
                periods.push(step);
            }
            let next = applicable
                .iter()
                .filter_map(|profile| profile.next_change(at, transaction_start))
                .min();
            match next {
                Some(next) if next < end => at = next,
                _ => break,
            }
        }

        CompositeSchedule {
            evse_id,
            start: from,
            duration: covered - start,
            truncated: covered < end,
            rate_unit,
            periods,
        }
    }

    /// The effective limit at one instant, per Part 2 §3.6 "Combining Charging Profile
    /// Purposes".
    fn limit_at(
        &self,
        profiles: &[&Profile],
        at: i64,
        rate_unit: RateUnit,
        transaction_start: i64,
    ) -> Option<(Decimal, Option<i32>)> {
        // §3.6: "the leading charging schedule for that purpose is the charging schedule that
        // **has a schedule period defined for that time** and that belongs to a charging
        // profile with the highest stack level **that is valid at that time**". Both
        // qualifications are part of the selection, so a higher stack level that says nothing
        // about this instant does not shadow a lower one that does — it simply is not
        // leading here. At one stack level, the profile for this EVSE goes before the one for
        // all of them (1.6 §3.13.1).
        let leading = |purpose: Purpose| -> Option<(Decimal, Option<i32>)> {
            profiles
                .iter()
                .filter(|profile| profile.purpose == purpose)
                .filter_map(|profile| {
                    profile
                        .limit_at(at, transaction_start)
                        .map(|limit| ((profile.stack_level, profile.evse_id != 0), limit))
                })
                .max_by_key(|(rank, _)| *rank)
                .and_then(|(_, (limit, unit, phases))| {
                    // A limit with no representable value in the requested unit constrains
                    // nothing it can be trusted to constrain; see `Supply::convert`.
                    Some((self.supply.convert(limit, unit, rate_unit, phases)?, phases))
                })
        };

        // §3.6: a PriorityCharging profile "will overrule the TxDefaultProfile or TxProfile",
        // and a TxProfile in turn overrules the TxDefaultProfile (figure 122). These three
        // are one purpose slot, not three.
        let session = leading(Purpose::PriorityCharging)
            .or_else(|| leading(Purpose::TxProfile))
            .or_else(|| leading(Purpose::TxDefaultProfile));
        let generation = leading(Purpose::LocalGeneration);

        // §3.6: "the lowest charging limit … among the leading profiles of the different
        // purposes". Without any there is no composite for generation to be added to.
        let constraints = [
            session,
            leading(Purpose::ChargingStationMaxProfile),
            leading(Purpose::ChargingStationExternalConstraints),
        ];
        let lowest = constraints
            .iter()
            .flatten()
            .map(|(limit, _)| *limit)
            .min()?;
        // K01.FR.140 (2.1 edition 2): "at each point in time use the lowest value of
        // numberPhases for that point in time in all applicable chargingSchedulePeriods" — a
        // station maximum of one phase and a TxProfile of three is one phase. 2.0.1 does not
        // say; the lowest is the reading that never exceeds a profile.
        let phases = constraints
            .iter()
            .chain([&generation])
            .flatten()
            .filter_map(|(_, phases)| *phases)
            .min();
        // §3.6: "If a charging profile of chargingProfilePurpose = LocalGeneration is active
        // for the EVSE, then this capacity is **added on top** of the calculated composite
        // schedule." The sum overflows only past 19 digits; the constraint stands then.
        let limit = generation
            .and_then(|(generation, _)| lowest.checked_add(generation))
            .unwrap_or(lowest);
        let limit = if self.version == Version::V1_6 {
            limit.trunc_to(1).unwrap_or(limit)
        } else {
            limit
        };
        Some((limit, phases))
    }
}

/// Whether a 2.x store refuses `new` because `existing` holds its place under another id.
fn conflicts(existing: &Profile, new: &Profile) -> bool {
    if existing.id == new.id
        || existing.purpose != new.purpose
        || existing.stack_level != new.stack_level
    {
        return false;
    }
    // K01.FR.52/53: a default for all EVSEs against one for a single EVSE, whenever they apply.
    if new.purpose == Purpose::TxDefaultProfile && (existing.evse_id == 0) != (new.evse_id == 0) {
        return true;
    }
    let same_place = if new.purpose == Purpose::TxProfile {
        existing.transaction_id == new.transaction_id
    } else {
        existing.evse_id == new.evse_id
    };
    let before = |to: Option<DateTime>, from: Option<DateTime>| {
        to.zip(from)
            .is_some_and(|(to, from)| epoch(to) <= epoch(from))
    };
    same_place
        && !before(existing.valid_to, new.valid_from)
        && !before(new.valid_to, existing.valid_from)
}

/// Whether the schedules of two `TxProfile`s can be combined: a station offers the vehicle the
/// first of each stack level together, then the second, so once there is a choice the ids have to
/// match in number and order.
fn pairs_up(existing: &Profile, new: &Profile) -> bool {
    let stacked = existing.id != new.id
        && existing.purpose == Purpose::TxProfile
        && new.purpose == Purpose::TxProfile
        && existing.transaction_id == new.transaction_id
        && existing.stack_level != new.stack_level;
    let choice = existing.schedules.len() > 1 || new.schedules.len() > 1;
    let ids = |profile: &Profile| -> Vec<i32> {
        profile
            .schedules
            .iter()
            .map(|schedule| schedule.id)
            .collect()
    };
    !stacked || !choice || ids(existing) == ids(new)
}

/// Whether two consecutive steps say the same thing, and so merge into one.
fn same_step(previous: CompositePeriod, next: CompositePeriod) -> bool {
    previous.limit == next.limit && previous.number_phases == next.number_phases
}

impl Profile {
    fn valid_at(&self, at: i64) -> bool {
        self.valid_from.is_none_or(|from| epoch(from) <= at)
            && self.valid_to.is_none_or(|to| at < epoch(to))
    }

    /// Where the occurrence of the schedule that covers `at` started, or the first one when that
    /// is still to come.
    fn anchor(&self, schedule: &Schedule, at: i64, transaction_start: i64) -> Option<i64> {
        // 1.6 §7.13: without `startSchedule` "the schedule will be relative to start of
        // charging".
        let first = match self.kind {
            ProfileKind::Relative => transaction_start,
            _ => schedule.start.map_or(transaction_start, epoch),
        };
        if self.kind == ProfileKind::Recurring && at > first {
            let every = self.recurrency?.seconds();
            return Some(at - (at - first) % every);
        }
        Some(first)
    }

    /// The limit this profile imposes at `at`, in its own unit.
    fn limit_at(
        &self,
        at: i64,
        transaction_start: i64,
    ) -> Option<(Decimal, RateUnit, Option<i32>)> {
        if !self.valid_at(at) {
            return None;
        }
        let schedule = self.schedules.first()?;
        let offset = at.checked_sub(self.anchor(schedule, at, transaction_start)?)?;
        let period = schedule.period_at(offset)?;
        Some((period.limit, schedule.rate_unit, period.number_phases))
    }

    /// The next instant after `at` at which what this profile says could change.
    fn next_change(&self, at: i64, transaction_start: i64) -> Option<i64> {
        if let Some(from) = self.valid_from.map(epoch).filter(|from| *from > at) {
            return Some(from);
        }
        let until = self.valid_to.map(epoch);
        if until.is_some_and(|until| until <= at) {
            return None;
        }
        let schedule = self.schedules.first()?;
        let anchor = self.anchor(schedule, at, transaction_start)?;
        let offset = at.saturating_sub(anchor);
        let step = if offset < 0 {
            Some(anchor)
        } else {
            let index = schedule
                .periods
                .partition_point(|p| p.start_period <= offset);
            let within = schedule
                .periods
                .get(index)
                .map(|p| p.start_period)
                .into_iter()
                .chain(schedule.duration.filter(|duration| *duration > offset))
                .min()
                // Past its duration a schedule has nothing more to say.
                .filter(|next| schedule.duration.is_none_or(|duration| *next <= duration))
                .map(|next| anchor.saturating_add(next));
            let again = (self.kind == ProfileKind::Recurring)
                .then_some(self.recurrency)
                .flatten()
                .map(|every| anchor.saturating_add(every.seconds()));
            within.into_iter().chain(again).min()
        };
        step.into_iter().chain(until).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decimal;
    use crate::smart_charging::{Period, Recurrency};

    fn at(text: &str) -> DateTime {
        DateTime::parse(text).unwrap()
    }

    fn schedule(rate_unit: RateUnit, steps: &[(i64, Decimal)]) -> Schedule {
        Schedule::new(
            1,
            rate_unit,
            steps
                .iter()
                .map(|(start, limit)| Period::new(*start, *limit))
                .collect(),
        )
    }

    /// K01.FR.140: the composite's phase count is the lowest any applicable period asks for,
    /// not the winning limit's — a one-phase station maximum keeps a three-phase `TxProfile`
    /// on one phase even where the `TxProfile` limit is the lower.
    #[test]
    fn the_composite_uses_the_lowest_phase_count_k01_fr_140() {
        let start = at("2024-01-01T00:00:00Z");
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(Profile::new(
            1,
            0,
            Purpose::ChargingStationMaxProfile,
            ProfileKind::Absolute,
            Schedule::new(
                1,
                RateUnit::A,
                alloc::vec![Period::new(0, decimal!(32.0)).phases(1)],
            )
            .starting(start),
        ));
        store.install(Profile::new(
            2,
            0,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            Schedule::new(
                1,
                RateUnit::A,
                alloc::vec![Period::new(0, decimal!(16.0)).phases(3)],
            )
            .starting(start),
        ));
        let composite = store.composite(1, start, 60, RateUnit::A, None);
        assert_eq!(
            composite.periods,
            alloc::vec![CompositePeriod {
                start_period: 0,
                limit: Some(decimal!(16.0)),
                number_phases: Some(1)
            }]
        );
    }

    #[test]
    fn a_single_absolute_profile_becomes_its_own_composite() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(Profile::new(
            1,
            0,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, decimal!(16.0)), (3600, decimal!(10.0))])
                .starting(at("2024-01-01T00:00:00Z")),
        ));

        let composite = store.composite(1, at("2024-01-01T00:00:00Z"), 7200, RateUnit::A, None);
        assert_eq!(
            composite.periods,
            alloc::vec![
                CompositePeriod {
                    start_period: 0,
                    limit: Some(decimal!(16.0)),
                    number_phases: None
                },
                CompositePeriod {
                    start_period: 3600,
                    limit: Some(decimal!(10.0)),
                    number_phases: None
                },
            ]
        );
    }

    #[test]
    fn the_highest_stack_level_wins_within_a_purpose() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(Profile::new(
            1,
            0,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, decimal!(32.0))]).starting(at("2024-01-01T00:00:00Z")),
        ));
        store.install(Profile::new(
            2,
            5,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, decimal!(6.0))]).starting(at("2024-01-01T00:00:00Z")),
        ));

        let composite = store.composite(1, at("2024-01-01T00:00:00Z"), 60, RateUnit::A, None);
        assert_eq!(composite.periods[0].limit, Some(decimal!(6.0)));
    }

    #[test]
    fn the_station_maximum_is_a_ceiling_over_the_session_profile() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(Profile::new(
            1,
            0,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, decimal!(32.0))]).starting(at("2024-01-01T00:00:00Z")),
        ));
        store.install(Profile::new(
            2,
            0,
            Purpose::ChargingStationMaxProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, decimal!(20.0)), (1800, decimal!(40.0))])
                .starting(at("2024-01-01T00:00:00Z")),
        ));

        let composite = store.composite(1, at("2024-01-01T00:00:00Z"), 3600, RateUnit::A, None);
        // First the ceiling binds, then the session profile does.
        assert_eq!(composite.periods[0].limit, Some(decimal!(20.0)));
        assert_eq!(composite.periods[1].start_period, 1800);
        assert_eq!(composite.periods[1].limit, Some(decimal!(32.0)));
    }

    /// §3.6: the leading schedule is the highest stack level "**that is valid at that
    /// time**" and "**has a schedule period defined for that time**". A higher stack level
    /// that says nothing about this instant is not leading, and must not shadow one that
    /// does — otherwise a holiday exception profile would blank out the weekly default it
    /// was layered on top of, and the EVSE would be left unconstrained.
    #[test]
    fn a_higher_stack_level_outside_its_window_does_not_shadow_a_lower_one() {
        let mut store = ProfileStore::new(Version::V2_1);
        // The weekly default: always applicable.
        store.install(Profile::new(
            1,
            0,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, decimal!(32.0))]).starting(at("2024-01-01T00:00:00Z")),
        ));
        // The exception: higher stack level, but only in effect for one hour.
        store.install(
            Profile::new(
                2,
                5,
                Purpose::TxDefaultProfile,
                ProfileKind::Absolute,
                schedule(RateUnit::A, &[(0, decimal!(6.0))]).starting(at("2024-01-01T00:00:00Z")),
            )
            .valid(None, Some(at("2024-01-01T01:00:00Z"))),
        );

        let composite = store.composite(1, at("2024-01-01T00:00:00Z"), 7200, RateUnit::A, None);
        assert_eq!(
            composite.periods[0].limit,
            Some(decimal!(6.0)),
            "inside the exception's window it leads"
        );
        assert_eq!(
            composite.periods.last().and_then(|period| period.limit),
            Some(decimal!(32.0)),
            "outside it, the weekly default leads again: {:?}",
            composite.periods
        );
    }

    /// §3.6: "If a charging profile of `chargingProfilePurpose` = `LocalGeneration` is active
    /// the EVSE, then this capacity is **added on top** of the calculated composite
    /// schedule." Minimising with it instead would let a solar array *reduce* what the EVSE
    /// may draw.
    #[test]
    fn local_generation_is_added_on_top_rather_than_minimised() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(Profile::new(
            1,
            0,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::W, &[(0, decimal!(11_000.0))]).starting(at("2024-01-01T00:00:00Z")),
        ));
        store.install(Profile::new(
            2,
            0,
            Purpose::LocalGeneration,
            ProfileKind::Absolute,
            schedule(RateUnit::W, &[(0, decimal!(4_000.0))]).starting(at("2024-01-01T00:00:00Z")),
        ));

        let composite = store.composite(1, at("2024-01-01T00:00:00Z"), 60, RateUnit::W, None);
        assert_eq!(composite.periods[0].limit, Some(decimal!(15_000.0)));
    }

    #[test]
    fn a_tx_profile_replaces_the_default_rather_than_combining_with_it() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(Profile::new(
            1,
            9,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, decimal!(6.0))]).starting(at("2024-01-01T00:00:00Z")),
        ));
        store.install(
            Profile::new(
                2,
                0,
                Purpose::TxProfile,
                ProfileKind::Absolute,
                schedule(RateUnit::A, &[(0, decimal!(32.0))]).starting(at("2024-01-01T00:00:00Z")),
            )
            .for_transaction("tx-1"),
        );

        // Without the transaction, the TxProfile does not apply at all.
        let without = store.composite(1, at("2024-01-01T00:00:00Z"), 60, RateUnit::A, None);
        assert_eq!(without.periods[0].limit, Some(decimal!(6.0)));

        // With it, it replaces the default even though its stack level is lower.
        let with = store.composite(
            1,
            at("2024-01-01T00:00:00Z"),
            60,
            RateUnit::A,
            Some(ActiveTransaction::new("tx-1", at("2024-01-01T00:00:00Z"))),
        );
        assert_eq!(with.periods[0].limit, Some(decimal!(32.0)));
    }

    #[test]
    fn a_recurring_profile_repeats_within_the_window() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(
            Profile::new(
                1,
                0,
                Purpose::TxDefaultProfile,
                ProfileKind::Recurring,
                schedule(RateUnit::A, &[(0, decimal!(6.0)), (43_200, decimal!(32.0))])
                    .starting(at("2024-01-01T00:00:00Z")),
            )
            .recurring(Recurrency::Daily),
        );

        let composite = store.composite(1, at("2024-01-03T00:00:00Z"), 172_800, RateUnit::A, None);
        let limits: Vec<Option<Decimal>> = composite.periods.iter().map(|p| p.limit).collect();
        // Cheap overnight, expensive by day, twice over two days.
        assert_eq!(
            limits,
            alloc::vec![
                Some(decimal!(6.0)),
                Some(decimal!(32.0)),
                Some(decimal!(6.0)),
                Some(decimal!(32.0))
            ]
        );
        assert_eq!(composite.periods[1].start_period, 43_200);
        assert_eq!(composite.periods[2].start_period, 86_400);
    }

    #[test]
    fn a_validity_window_bounds_a_profile() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(
            Profile::new(
                1,
                0,
                Purpose::TxDefaultProfile,
                ProfileKind::Absolute,
                schedule(RateUnit::A, &[(0, decimal!(16.0))]).starting(at("2024-01-01T00:00:00Z")),
            )
            .valid(None, Some(at("2024-01-01T01:00:00Z"))),
        );
        let composite = store.composite(1, at("2024-01-01T00:00:00Z"), 7200, RateUnit::A, None);
        // One step while the profile is valid, then an explicit gap. The second step is the
        // point: after `validTo` nothing constrains the EVSE, and carrying 16 A through the
        // rest of the window would report a limit that no installed profile imposes.
        assert_eq!(composite.periods.len(), 2, "{:?}", composite.periods);
        assert_eq!(composite.periods[0].limit, Some(decimal!(16.0)));
        assert_eq!(composite.periods[1].start_period, 3600);
        assert_eq!(composite.periods[1].limit, None);
        assert!(composite.has_gaps());

        // `GetCompositeSchedule` has to name a number, so the caller supplies the EVSE's
        // rated maximum for the stretch nothing constrains.
        let filled = composite.fill_gaps(decimal!(32.0));
        assert_eq!(filled.periods[1].limit, Some(decimal!(32.0)));
        assert!(!filled.has_gaps());
    }

    #[test]
    fn limits_convert_between_amperes_and_watts() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.supply = Supply::new(decimal!(230.0));
        store.install(Profile::new(
            1,
            0,
            Purpose::TxDefaultProfile,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, decimal!(16.0))]).starting(at("2024-01-01T00:00:00Z")),
        ));
        let composite = store.composite(1, at("2024-01-01T00:00:00Z"), 60, RateUnit::W, None);
        // Exactly 11040 W, not 11039.999999999998: the conversion is a decimal
        // multiplication, so there is nothing to compare with a tolerance.
        assert_eq!(composite.periods[0].limit, Some(decimal!(11040)));
    }

    #[test]
    fn clearing_by_criteria_removes_only_what_matches() {
        let mut store = ProfileStore::new(Version::V2_1);
        for id in 1..=3 {
            store.install(
                Profile::new(
                    id,
                    id,
                    Purpose::TxDefaultProfile,
                    ProfileKind::Absolute,
                    schedule(RateUnit::A, &[(0, decimal!(16.0))])
                        .starting(at("2024-01-01T00:00:00Z")),
                )
                .on_evse(u32::try_from(id).unwrap()),
            );
        }
        assert_eq!(
            store.clear(&ClearCriteria {
                evse_id: Some(2),
                ..ClearCriteria::default()
            }),
            1
        );
        assert_eq!(store.profiles().len(), 2);
        assert_eq!(
            store.clear(&ClearCriteria::default()),
            2,
            "no criteria clears everything"
        );
    }

    #[test]
    fn an_ended_transaction_takes_its_profile_with_it() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(
            Profile::new(
                1,
                0,
                Purpose::TxProfile,
                ProfileKind::Absolute,
                schedule(RateUnit::A, &[(0, decimal!(32.0))]).starting(at("2024-01-01T00:00:00Z")),
            )
            .for_transaction("tx-1"),
        );
        assert_eq!(store.clear_transaction("tx-2"), 0);
        assert_eq!(store.clear_transaction("tx-1"), 1);
        assert!(store.profiles().is_empty(), "{:?}", store.profiles());
    }

    const START: &str = "2024-01-01T00:00:00Z";

    /// A profile limiting to `amps` from `START` on.
    fn limiting(id: i32, purpose: Purpose, stack_level: i32, amps: i64) -> Profile {
        Profile::new(
            id,
            stack_level,
            purpose,
            ProfileKind::Absolute,
            schedule(RateUnit::A, &[(0, Decimal::from(amps))]).starting(at(START)),
        )
    }

    fn ids(store: &ProfileStore) -> Vec<i32> {
        store.profiles().iter().map(|profile| profile.id).collect()
    }

    fn first_limit(store: &ProfileStore, tx: Option<ActiveTransaction<'_>>) -> Option<Decimal> {
        store.composite(1, at(START), 60, RateUnit::A, tx).periods[0].limit
    }

    #[test]
    fn the_csms_cannot_touch_what_the_station_installed() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(limiting(
            7,
            Purpose::ChargingStationExternalConstraints,
            0,
            10,
        ));
        store.install(limiting(8, Purpose::LocalGeneration, 0, 5));
        for profile in [
            limiting(9, Purpose::ChargingStationExternalConstraints, 0, 32),
            limiting(9, Purpose::LocalGeneration, 0, 32),
            // K01.FR.05: nor replace it by its id.
            limiting(7, Purpose::TxDefaultProfile, 0, 32),
        ] {
            assert_eq!(
                store.set(profile, None),
                Err(SetRefusal::UnsupportedPurpose)
            );
        }
        assert_eq!(store.clear(&ClearCriteria::default()), 0);
        let by_id = ClearCriteria {
            id: Some(7),
            ..ClearCriteria::default()
        };
        assert_eq!(store.clear(&by_id), 0);
        assert_eq!(ids(&store), [7, 8]);
        assert_eq!(store.remove(7).map(|profile| profile.id), Some(7));
    }

    /// K10.FR.03: with an id, the other criteria do not narrow.
    #[test]
    fn a_profile_id_alone_decides_what_is_cleared() {
        let mut store = ProfileStore::new(Version::V2_0_1);
        assert_eq!(
            store.set(limiting(1, Purpose::TxDefaultProfile, 0, 16), None),
            Ok(())
        );
        let criteria = ClearCriteria {
            id: Some(1),
            evse_id: Some(2),
            purpose: Some(Purpose::ChargingStationMaxProfile),
            stack_level: Some(9),
        };
        assert_eq!(store.clear(&criteria), 1);
    }

    #[test]
    fn a_tx_profile_needs_its_transaction_to_be_running() {
        let tx = |id: i32| limiting(id, Purpose::TxProfile, 0, 16).on_evse(1);
        let mut store = ProfileStore::new(Version::V2_0_1);
        let named = tx(1).for_transaction("a");
        assert_eq!(store.set(named.clone(), None), Err(SetRefusal::TxNotFound));
        assert_eq!(
            store.set(named.clone(), Some("b")),
            Err(SetRefusal::TxNotFound)
        );
        assert_eq!(store.set(named, Some("a")), Ok(()));
        // K01.FR.03: 2.x names the transaction.
        assert_eq!(store.set(tx(2), Some("a")), Err(SetRefusal::InvalidProfile));

        // 1.6 need not, and the profile still ends with the transaction it was set in.
        let mut store = ProfileStore::new(Version::V1_6);
        assert_eq!(store.set(tx(2), Some("41")), Ok(()));
        assert_eq!(store.clear_transaction("41"), 1);
    }

    #[test]
    fn a_profile_that_cannot_apply_is_refused() {
        use Purpose::{ChargingStationMaxProfile, PriorityCharging, TxDefaultProfile, TxProfile};
        let relative = |mut profile: Profile| {
            profile.kind = ProfileKind::Relative;
            profile
        };
        let with = |change: fn(&mut Schedule)| {
            let mut profile = limiting(1, TxDefaultProfile, 0, 16);
            change(&mut profile.schedules[0]);
            profile
        };
        let recurring = {
            let mut profile = limiting(1, TxDefaultProfile, 0, 16);
            profile.kind = ProfileKind::Recurring;
            profile
        };
        let priority = {
            let mut profile = limiting(1, PriorityCharging, 0, 16);
            profile.schedules[0].duration = Some(60);
            profile
        };
        for (profile, refusal) in [
            (
                limiting(1, ChargingStationMaxProfile, 0, 16).on_evse(1),
                SetRefusal::InvalidProfile,
            ),
            (
                relative(limiting(1, ChargingStationMaxProfile, 0, 16)),
                SetRefusal::InvalidProfile,
            ),
            (
                limiting(1, TxProfile, 0, 16).for_transaction("a"),
                SetRefusal::InvalidProfile,
            ),
            (recurring, SetRefusal::InvalidProfile),
            (priority, SetRefusal::InvalidSchedule),
            (with(|s| s.periods.clear()), SetRefusal::InvalidSchedule),
            (with(|s| s.start = None), SetRefusal::InvalidSchedule),
            (
                with(|s| s.periods[0].start_period = 5),
                SetRefusal::InvalidSchedule,
            ),
        ] {
            let mut store = ProfileStore::new(Version::V2_1);
            assert_eq!(
                store.set(profile.clone(), Some("a")),
                Err(refusal),
                "{profile:?}"
            );
            assert_eq!(store.profiles(), []);
        }
    }

    #[test]
    fn two_x_refuses_a_second_profile_at_one_stack_level() {
        let mut store = ProfileStore::new(Version::V2_1);
        let default = |id| limiting(id, Purpose::TxDefaultProfile, 0, 16);
        assert_eq!(store.set(default(1).on_evse(1), None), Ok(()));
        // The same id replaces.
        assert_eq!(store.set(default(1).on_evse(1), None), Ok(()));
        let duplicate = Err(SetRefusal::DuplicateProfile);
        assert_eq!(store.set(default(2).on_evse(1), None), duplicate);
        // K01.FR.52: a default for the station against one for an EVSE.
        assert_eq!(store.set(default(2), None), duplicate);
        assert_eq!(store.set(default(2).on_evse(2), None), Ok(()));
        // K01.FR.06: only where the validity overlaps.
        let mut store = ProfileStore::new(Version::V2_1);
        let noon = Some(at("2024-01-01T12:00:00Z"));
        assert_eq!(store.set(default(1).valid(None, noon), None), Ok(()));
        assert_eq!(store.set(default(2).valid(noon, None), None), Ok(()));
        assert_eq!(store.set(default(3), None), duplicate);
        assert_eq!(ids(&store), [1, 2]);
    }

    /// 1.6 §3.13.2: the same stack level and purpose replace, whatever the id.
    #[test]
    fn one_six_replaces_the_profile_at_the_same_stack_level() {
        let mut store = ProfileStore::new(Version::V1_6);
        let default = |id| limiting(id, Purpose::TxDefaultProfile, 0, 16);
        assert_eq!(store.set(default(1).on_evse(1), None), Ok(()));
        assert_eq!(store.set(default(2).on_evse(1), None), Ok(()));
        assert_eq!(ids(&store), [2]);
        // Another connector is another profile, and the more specific one leads.
        assert_eq!(
            store.set(limiting(3, Purpose::TxDefaultProfile, 0, 6), None),
            Ok(())
        );
        assert_eq!(ids(&store), [2, 3]);
        assert_eq!(first_limit(&store, None), Some(decimal!(16)));
    }

    /// K15.FR.23/25: with a choice of schedules, every stack level offers the same ids.
    #[test]
    fn stacked_tx_profiles_offer_the_same_schedules() {
        let offering = |id, level, schedules: &[i32]| {
            let mut profile = limiting(id, Purpose::TxProfile, level, 16)
                .on_evse(1)
                .for_transaction("tx-1");
            let template = profile.schedules[0].clone();
            profile.schedules = schedules
                .iter()
                .map(|id| Schedule {
                    id: *id,
                    ..template.clone()
                })
                .collect();
            profile
        };
        let mut store = ProfileStore::new(Version::V2_1);
        let running = Some("tx-1");
        assert_eq!(store.set(offering(1, 0, &[1, 2]), running), Ok(()));
        for wrong in [&[1][..], &[2, 1], &[1, 2, 3]] {
            assert_eq!(
                store.set(offering(2, 1, wrong), running),
                Err(SetRefusal::InvalidSchedule)
            );
        }
        assert_eq!(store.set(offering(2, 1, &[1, 2]), running), Ok(()));
        // One schedule each leaves nothing to pair, whatever its id.
        let mut store = ProfileStore::new(Version::V2_1);
        assert_eq!(store.set(offering(1, 0, &[1]), running), Ok(()));
        assert_eq!(store.set(offering(2, 1, &[2]), running), Ok(()));
    }

    /// K21: the profile is installed ahead of time and applies once activated.
    #[test]
    fn priority_charging_waits_for_its_activation() {
        let mut store = ProfileStore::new(Version::V2_1);
        assert_eq!(
            store.set(limiting(1, Purpose::TxDefaultProfile, 0, 6), None),
            Ok(())
        );
        assert_eq!(
            store.set(limiting(2, Purpose::PriorityCharging, 0, 32), None),
            Ok(())
        );
        let tx = ActiveTransaction::new("a", at(START));
        assert_eq!(first_limit(&store, Some(tx)), Some(decimal!(6)));
        assert_eq!(
            first_limit(&store, Some(tx.priority(true))),
            Some(decimal!(32))
        );
        assert_eq!(first_limit(&store, None), Some(decimal!(6)));
    }

    /// K08.FR.06: without a transaction, the answer is for one that starts now.
    #[test]
    fn a_relative_default_applies_before_a_transaction() {
        let mut store = ProfileStore::new(Version::V2_1);
        let profile = Profile::new(
            1,
            0,
            Purpose::TxDefaultProfile,
            ProfileKind::Relative,
            schedule(RateUnit::A, &[(0, decimal!(6)), (30, decimal!(16))]),
        );
        assert_eq!(store.set(profile, None), Ok(()));
        let composite = store.composite(1, at(START), 60, RateUnit::A, None);
        let steps: Vec<_> = composite
            .periods
            .iter()
            .map(|p| (p.start_period, p.limit))
            .collect();
        assert_eq!(steps, [(0, Some(decimal!(6))), (30, Some(decimal!(16)))]);
    }

    /// Generation is added to a constraint; without one it is not a limit.
    #[test]
    fn local_generation_alone_constrains_nothing() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(limiting(1, Purpose::LocalGeneration, 0, 10));
        assert_eq!(first_limit(&store, None), None);
    }

    #[test]
    fn an_unconstrained_start_is_a_step_of_its_own() {
        let mut store = ProfileStore::new(Version::V2_1);
        let composite = store.composite(1, at(START), 60, RateUnit::A, None);
        assert_eq!(composite.periods.len(), 1);
        assert!(composite.has_gaps());

        let mut later = limiting(1, Purpose::TxDefaultProfile, 0, 16);
        later.schedules[0].start = Some(at("2024-01-01T00:00:30Z"));
        store.install(later);
        let composite = store
            .composite(1, at(START), 60, RateUnit::A, None)
            .fill_gaps(32);
        let steps: Vec<_> = composite
            .periods
            .iter()
            .map(|p| (p.start_period, p.limit))
            .collect();
        assert_eq!(steps, [(0, Some(decimal!(32))), (30, Some(decimal!(16)))]);
    }

    #[test]
    fn a_long_composite_is_cut_and_says_so() {
        let mut store = ProfileStore::new(Version::V2_1);
        store.install(
            Profile::new(
                1,
                0,
                Purpose::TxDefaultProfile,
                ProfileKind::Recurring,
                schedule(RateUnit::A, &[(0, decimal!(6)), (43_200, decimal!(16))])
                    .starting(at(START)),
            )
            .recurring(Recurrency::Daily),
        );
        let composite = store.composite(1, at(START), i64::MAX, RateUnit::A, None);
        assert_eq!(composite.periods.len(), MAX_COMPOSITE_PERIODS);
        assert!(composite.truncated);
        assert_eq!(composite.duration, 512 * 86_400);

        // The work is bounded too where the result never changes.
        let mut flat = limiting(1, Purpose::TxDefaultProfile, 0, 16);
        flat = flat.recurring(Recurrency::Daily);
        store.install(flat);
        let composite = store.composite(1, at(START), i64::MAX, RateUnit::A, None);
        assert_eq!(composite.periods.len(), 1);
        assert!(composite.truncated);

        let composite = store.composite(1, at(START), 86_400, RateUnit::A, None);
        assert!(!composite.truncated);
        assert_eq!(composite.duration, 86_400);
    }

    /// 1.6 §7.13: "at most one digit fraction".
    #[test]
    fn one_six_limits_have_one_decimal() {
        for (version, limit) in [
            (Version::V1_6, decimal!(10.7)),
            (Version::V2_0_1, decimal!(10.724)),
        ] {
            let mut store = ProfileStore::new(version);
            let mut profile = limiting(1, Purpose::TxDefaultProfile, 0, 7400);
            profile.schedules[0].rate_unit = RateUnit::W;
            store.install(profile);
            assert_eq!(first_limit(&store, None), Some(limit));
        }
    }
}
