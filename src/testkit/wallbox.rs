//! One simulated EVSE that holds an [`Ev`] and speaks OCPP.

use std::string::{String, ToString};
use std::sync::Arc;
use std::time::Duration;
use std::vec::Vec;

use serde_json::value::RawValue;

use super::ev::{Command, Ev, EvError, EvState, Power, Reading};
use crate::decode;
use crate::engine::IncomingRequest;
use crate::metering::SignedMeterValue;
use crate::rpc::CallError;
use crate::smart_charging::{
    ActiveTransaction, ClearCriteria, Profile, ProfileStore, Purpose, RateUnit, Supply,
};
use crate::types::{DateTime, Decimal, IdToken};
use crate::version::Version;

/// One message the wallbox would send to its CSMS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    /// The action.
    pub action: &'static str,
    /// The payload, as JSON text.
    pub payload: String,
}

impl Outgoing {
    fn new(action: &'static str, payload: &impl serde::Serialize) -> Self {
        Self {
            action,
            // A generated type serializes to an object; there is no failure to report.
            payload: serde_json::to_string(payload).unwrap_or_default(),
        }
    }
}

/// What the wallbox's meter signs: both registers at one instant, as the plain samples beside
/// the record report them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MeterReading {
    /// Counts the signed readings of this wallbox, from 1 — the pagination of an OCMF record.
    pub number: u64,
    /// When it was read.
    pub at: DateTime,
    /// `Transaction.Begin`, `Sample.Clock` or `Transaction.End`.
    pub context: &'static str,
    /// `Energy.Active.Import.Register`, in Wh. Whole Wh on 1.6.
    pub import: Decimal,
    /// `Energy.Active.Export.Register`, in Wh. Whole Wh on 1.6.
    pub export: Decimal,
}

/// The function that signs, shared by the clones of a wallbox.
#[derive(Clone)]
struct Signer(Arc<dyn Fn(&MeterReading) -> SignedMeterValue + Send + Sync>);

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer")
    }
}

/// A transaction as the wallbox runs it.
#[derive(Clone, Debug)]
struct Tx {
    /// 2.x: generated here. 1.6: assigned by the CSMS in the `StartTransaction` answer.
    id: Option<String>,
    start: DateTime,
    seq: i32,
    /// 1.6: the opening reading. `StartTransaction` has nowhere to put it.
    opening: Vec<Sample>,
    /// 1.6: unplugged before the CSMS assigned the id — when, and the closing reading.
    held_stop: Option<(DateTime, Vec<Sample>)>,
}

/// A 2.1 profile with V2X periods, which the ceiling calculation does not model.
#[cfg(feature = "v2_1")]
#[derive(Clone, Debug)]
struct V2xProfile {
    profile: crate::v2_1::ChargingProfile,
    /// The same profile as a plain ceiling: what the rules for setting and clearing look at.
    outline: Profile,
    /// Installation, or the last `UpdateDynamicSchedule`: where a `Dynamic` profile's fallback
    /// time runs from (K28.FR.13).
    refreshed: DateTime,
}

/// A wallbox: one EVSE with one connector, a vehicle when one is plugged in, and the charging
/// profiles a CSMS installed — on virtual time, without I/O.
///
/// It needs the three version features, which are the default.
///
/// It is the station half of a test of a CSMS or an energy manager. It answers
/// `SetChargingProfile`, `ClearChargingProfile` and (2.1) `UpdateDynamicSchedule` with
/// [`handle`](Self::handle), evaluates the installed profiles with the crate's own composite
/// calculation every [`step`](Self::step), hands the result to the vehicle, and returns what a
/// station would send: `StatusNotification`, `TransactionEvent` with meter values (1.6:
/// `StartTransaction`, `MeterValues`, `StopTransaction`) and `NotifyEVChargingNeeds`. Carrying
/// those to the CSMS under test is the caller's — through [`Sim`](super::Sim), a
/// [`MockStation`](super::MockStation), or its own transport.
///
/// Charging is free: the transaction starts when the vehicle plugs in. A 1.6 transaction id is
/// the one the CSMS assigns; samples before [`answered`](Self::answered) hands it over are
/// skipped, never sent with an invented id.
///
/// ```
/// use std::time::Duration;
/// use ocpp_kit::Version;
/// use ocpp_kit::testkit::{Ev, Wallbox};
/// use ocpp_kit::types::Decimal;
///
/// let mut wallbox = Wallbox::new(Version::V2_0_1, "2026-11-20T18:00:00Z".parse()?);
/// let sent = wallbox.plug_in(Ev::builder().soc(30).build())?;
/// let actions: Vec<_> = sent.iter().map(|o| o.action).collect();
/// assert_eq!(actions, ["StatusNotification", "TransactionEvent", "NotifyEVChargingNeeds"]);
///
/// // The energy manager allows 6 A from now on.
/// let answer = wallbox.handle("SetChargingProfile", r#"{"evseId":1,"chargingProfile":{
///     "id":1,"stackLevel":0,"chargingProfilePurpose":"TxDefaultProfile",
///     "chargingProfileKind":"Relative","chargingSchedule":[{"id":1,"chargingRateUnit":"A",
///     "chargingSchedulePeriod":[{"startPeriod":0,"limit":6}]}]}}"#);
/// assert!(answer.unwrap()?.contains("Accepted"));
///
/// wallbox.advance(Duration::from_secs(3600));
/// assert_eq!(wallbox.ev().unwrap().reading().current, Decimal::from(6));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Wallbox {
    version: Version,
    evse_id: u32,
    now: DateTime,
    step: Duration,
    sample_every: Option<Duration>,
    since_sample: Duration,
    clock_every: Option<Duration>,
    signer: Option<Signer>,
    signed: u64,
    id_token: Option<IdToken>,
    supply: Supply,
    max_current: Decimal,
    profiles: ProfileStore,
    #[cfg(feature = "v2_1")]
    v2x: Vec<V2xProfile>,
    ev: Option<Ev>,
    tx: Option<Tx>,
    transactions: u64,
    last_command: Option<Command>,
    last_state: Option<&'static str>,
    register: Decimal,
    export_register: Decimal,
    at_plug: (Decimal, Decimal),
    /// Whether the vehicle of this session can feed back.
    bidirectional: bool,
    out: Vec<Outgoing>,
}

/// A day, which the clock-aligned intervals divide (2.1 §2.8.17).
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// The id tag a 1.6 wallbox starts its transactions with unless
/// [`Wallbox::id_token`] sets another.
pub const ID_TAG: &str = "SIMULATED";

impl Wallbox {
    /// A wallbox speaking `version`, its clock at `now`; EVSE 1, a 1 s step, a sample every
    /// 60 s, 230 V, 32 A.
    ///
    /// # Panics
    ///
    /// If the crate was built without `version`'s feature.
    #[must_use]
    pub fn new(version: Version, now: DateTime) -> Self {
        let compiled = match version {
            Version::V1_6 => cfg!(feature = "v1_6"),
            Version::V2_0_1 => cfg!(feature = "v2_0_1"),
            Version::V2_1 => cfg!(feature = "v2_1"),
        };
        assert!(compiled, "ocpp-kit was built without OCPP {version}");
        Self {
            version,
            evse_id: 1,
            now,
            step: Duration::from_secs(1),
            sample_every: Some(Duration::from_secs(60)),
            since_sample: Duration::ZERO,
            clock_every: None,
            signer: None,
            signed: 0,
            id_token: None,
            supply: Supply::default(),
            max_current: Decimal::from(32),
            profiles: ProfileStore::new(version),
            #[cfg(feature = "v2_1")]
            v2x: Vec::new(),
            ev: None,
            tx: None,
            transactions: 0,
            last_command: None,
            last_state: None,
            register: Decimal::ZERO,
            export_register: Decimal::ZERO,
            at_plug: (Decimal::ZERO, Decimal::ZERO),
            bidirectional: false,
            out: Vec::new(),
        }
    }

    /// The EVSE id (the 1.6 connector id). Default 1.
    #[must_use]
    pub fn evse(mut self, id: u32) -> Self {
        self.evse_id = id.max(1);
        self
    }

    /// How finely [`advance`](Self::advance) evaluates profiles and integrates. Default 1 s.
    #[must_use]
    pub fn step(mut self, step: Duration) -> Self {
        self.step = step.max(Duration::from_millis(1));
        self
    }

    /// How often a transaction reports meter values; `None` for never. Default 60 s.
    #[must_use]
    pub fn sample_every(mut self, every: Option<Duration>) -> Self {
        self.sample_every = every.filter(|every| !every.is_zero());
        self
    }

    /// How often a transaction reports clock-aligned meter values (`Sample.Clock`), counted from
    /// midnight UTC: every 900 s is 00:00, 00:15, 00:30 … Default `None`, never.
    #[must_use]
    pub fn clock_every(mut self, every: Option<Duration>) -> Self {
        self.clock_every = every.filter(|every| every.as_millis() > 0);
        self
    }

    /// Gives the wallbox a meter that signs. `sign` gets the registers at the start, at every
    /// [`clock_every`](Self::clock_every) boundary and at the end of a transaction, and what it
    /// returns goes out with the import register of that instant: as `signedMeterValue` on 2.x,
    /// as a `SignedData` sample on 1.6, where the start and the end both arrive in
    /// `StopTransaction.transactionData`. Periodic samples stay unsigned.
    ///
    /// The format and the key are yours:
    ///
    /// ```
    /// use std::time::Duration;
    /// use ocpp_kit::Version;
    /// use ocpp_kit::metering::SignedMeterValue;
    /// use ocpp_kit::testkit::{Ev, Wallbox};
    ///
    /// let mut wallbox = Wallbox::new(Version::V2_1, "2026-10-05T08:07:00Z".parse()?)
    ///     .clock_every(Some(Duration::from_secs(900)))
    ///     .sign_with(|reading| {
    ///         let record = format!("{}|{}|{}", reading.number, reading.import, reading.export);
    ///         SignedMeterValue::new(record).with_encoding_method("MY-METER")
    ///     });
    /// let mut sent = wallbox.plug_in(Ev::builder().soc(80).bidirectional(10_000).build())?;
    /// sent.extend(wallbox.advance(Duration::from_secs(1800)));
    /// sent.extend(wallbox.unplug()?.0);
    /// let signed = sent.iter().filter(|out| out.payload.contains("signedMeterValue"));
    /// assert_eq!(signed.count(), 4); // the start, 08:15, 08:30 and the end
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Panics
    ///
    /// The wallbox panics when it is to send a record its version cannot carry: 2.x requires the
    /// encoding method, 2.0.1 the signing method and the public key as well.
    #[must_use]
    pub fn sign_with(
        mut self,
        sign: impl Fn(&MeterReading) -> SignedMeterValue + Send + Sync + 'static,
    ) -> Self {
        self.signer = Some(Signer(Arc::new(sign)));
        self
    }

    /// Where the meter's registers stand, in Wh. Default 0 and 0.
    #[must_use]
    pub fn meter_start(mut self, import: impl Into<Decimal>, export: impl Into<Decimal>) -> Self {
        self.register = import.into();
        self.export_register = export.into();
        self
    }

    /// The token presented at the start of every transaction. Default: none on 2.x, [`ID_TAG`]
    /// on 1.6. A token without a type is sent as `Central` on 2.x.
    #[must_use]
    pub fn id_token(mut self, token: IdToken) -> Self {
        self.id_token = Some(token);
        self
    }

    /// The supply, for converting a profile in W to amperes. Default 230 V.
    #[must_use]
    pub fn supply(mut self, supply: Supply) -> Self {
        self.supply = supply;
        self.profiles.supply = supply;
        self
    }

    /// The most current per phase the wallbox delivers without any profile. Default 32 A.
    #[must_use]
    pub fn max_current(mut self, amps: impl Into<Decimal>) -> Self {
        self.max_current = amps.into();
        self
    }

    /// The wallbox clock.
    #[must_use]
    pub fn now(&self) -> DateTime {
        self.now
    }

    /// The vehicle, when one is plugged in.
    #[must_use]
    pub fn ev(&self) -> Option<&Ev> {
        self.ev.as_ref()
    }

    /// The running transaction's id, once it has one.
    #[must_use]
    pub fn transaction_id(&self) -> Option<&str> {
        self.tx.as_ref().and_then(|tx| tx.id.as_deref())
    }

    /// The installed ceiling profiles.
    #[must_use]
    pub fn profiles(&self) -> &ProfileStore {
        &self.profiles
    }

    /// The command the vehicle was last given.
    #[must_use]
    pub fn command(&self) -> Option<Command> {
        self.last_command
    }

    /// Plugs `ev` in and starts a transaction.
    ///
    /// On 1.6, hand over the previous session's `StartTransaction` answer first: a vehicle
    /// unplugged before it arrived holds its `StopTransaction` until it does.
    ///
    /// # Errors
    ///
    /// [`EvError::AlreadyPlugged`] while another vehicle is plugged in.
    pub fn plug_in(&mut self, mut ev: Ev) -> Result<Vec<Outgoing>, EvError> {
        if self.ev.is_some() {
            return Err(EvError::AlreadyPlugged);
        }
        if !ev.is_plugged() {
            ev.plug_in()?;
        }
        let reading = ev.reading();
        self.at_plug = (reading.imported, reading.exported);
        self.bidirectional = ev.max_discharge_power().is_some();
        self.ev = Some(ev);
        self.transactions += 1;
        self.since_sample = Duration::ZERO;
        self.last_command = None;
        let id = (self.version != Version::V1_6).then(|| format!("SIM-{}", self.transactions));
        self.tx = Some(Tx {
            id,
            start: self.now,
            seq: 0,
            opening: Vec::new(),
            held_stop: None,
        });
        self.last_state = Some(self.state_name());
        self.emit_plug_in();
        self.tick();
        Ok(std::mem::take(&mut self.out))
    }

    /// Unplugs the vehicle and ends the transaction. Returns what was sent and the vehicle.
    ///
    /// # Errors
    ///
    /// [`EvError::NotPlugged`] without a vehicle.
    pub fn unplug(&mut self) -> Result<(Vec<Outgoing>, Ev), EvError> {
        let Some(mut ev) = self.ev.take() else {
            return Err(EvError::NotPlugged);
        };
        let reading = ev.reading();
        (self.register, self.export_register) = self.register_at(&reading);
        ev.unplug()?;
        self.emit_unplug();
        if let Some(id) = self.tx.as_ref().and_then(|tx| tx.id.clone()) {
            // K08 / 1.6 §3.13.4: a TxProfile ends with its transaction.
            self.profiles.clear_transaction(&id);
            #[cfg(feature = "v2_1")]
            self.v2x
                .retain(|p| p.profile.transaction_id.as_deref() != Some(id.as_str()));
        }
        if self.tx.as_ref().is_some_and(|tx| tx.id.is_some()) {
            self.tx = None;
        }
        self.last_command = None;
        self.last_state = None;
        Ok((std::mem::take(&mut self.out), ev))
    }

    /// Lets `by` pass: profiles are evaluated and the vehicle advanced every step, and what the
    /// station would send meanwhile is returned.
    pub fn advance(&mut self, by: Duration) -> Vec<Outgoing> {
        let mut left = by;
        while !left.is_zero() {
            let to_clock = self.until_clock();
            let step = to_clock.map_or(left.min(self.step), |due| due.min(left).min(self.step));
            self.tick();
            if let Some(ev) = &mut self.ev {
                ev.advance(step);
            }
            self.now = DateTime::from_timestamp(
                self.now
                    .timestamp()
                    .checked_add(jiff::SignedDuration::from_millis(
                        i64::try_from(step.as_millis()).unwrap_or(i64::MAX),
                    ))
                    .unwrap_or(self.now.timestamp()),
            );
            left -= step;
            self.after_step(step, to_clock == Some(step));
        }
        self.tick();
        std::mem::take(&mut self.out)
    }

    /// Answers a request from the CSMS: `SetChargingProfile`, `ClearChargingProfile`, and in 2.1
    /// `UpdateDynamicSchedule`. Returns `None` for any other action — it is the caller's.
    ///
    /// A payload that does not decode is a [`CallError`] with the code the specification
    /// prescribes; a profile the wallbox cannot apply is answered `Rejected`.
    pub fn handle(&mut self, action: &str, payload: &str) -> Option<Result<String, CallError>> {
        match self.version {
            #[cfg(feature = "v1_6")]
            Version::V1_6 => v16::handle(self, action, payload),
            #[cfg(feature = "v2_0_1")]
            Version::V2_0_1 => v201::handle(self, action, payload),
            #[cfg(feature = "v2_1")]
            Version::V2_1 => v21::handle(self, action, payload),
            #[allow(unreachable_patterns, clippy::allow_attributes)]
            _ => None,
        }
    }

    /// [`handle`](Self::handle) for a request from the engine or a transport handler.
    pub fn answer(
        &mut self,
        request: &IncomingRequest,
    ) -> Option<Result<Box<RawValue>, CallError>> {
        self.handle(&request.action, request.payload.get())
            .map(|answer| {
                answer.and_then(|text| {
                    RawValue::from_string(text)
                        .map_err(|error| CallError::internal(error.to_string()))
                })
            })
    }

    /// Hands the wallbox the CSMS's answer to one of its own calls. Only the 1.6
    /// `StartTransaction` answer matters: it assigns the transaction id, and a `StopTransaction`
    /// held for it is sent now.
    pub fn answered(&mut self, action: &str, payload: &str) -> Vec<Outgoing> {
        #[cfg(feature = "v1_6")]
        if self.version == Version::V1_6 && action == "StartTransaction" {
            v16::answered(self, payload);
        }
        let _ = (action, payload);
        std::mem::take(&mut self.out)
    }

    /// How long until the next clock-aligned reading of the transaction. Never zero.
    fn until_clock(&self) -> Option<Duration> {
        let every = i64::try_from(self.clock_every?.as_millis()).unwrap_or(DAY_MS);
        self.ev.as_ref()?;
        let into_day = self.now.timestamp().as_millisecond().rem_euclid(DAY_MS);
        let due = (into_day / every + 1).saturating_mul(every).min(DAY_MS);
        Some(Duration::from_millis((due - into_day).unsigned_abs()))
    }

    /// The registers at `reading`: import and export, in Wh.
    fn register_at(&self, reading: &Reading) -> (Decimal, Decimal) {
        (
            self.register + (reading.imported - self.at_plug.0),
            self.export_register + (reading.exported - self.at_plug.1),
        )
    }

    /// The vehicle's state as the version names it.
    fn state_name(&self) -> &'static str {
        let state = self.ev.as_ref().map_or(EvState::Unplugged, Ev::state);
        let v16 = self.version == Version::V1_6;
        match state {
            EvState::Unplugged => {
                if v16 {
                    "Available"
                } else {
                    "Idle"
                }
            }
            EvState::Connected => {
                if v16 {
                    "Preparing"
                } else {
                    "EVConnected"
                }
            }
            EvState::Charging | EvState::Discharging => "Charging",
            EvState::SuspendedEv | EvState::Faulted => "SuspendedEV",
            _ => "SuspendedEVSE",
        }
    }

    /// Gives the vehicle what the installed profiles allow now, if that changed.
    fn tick(&mut self) {
        if self.ev.is_none() {
            return;
        }
        let command = self.command_now();
        if self.last_command == Some(command) {
            return;
        }
        let changed = self.last_command.is_some();
        self.last_command = Some(command);
        if let Some(ev) = &mut self.ev {
            ev.command(command);
        }
        if changed && self.version != Version::V1_6 {
            self.emit_tx_update("ChargingRateChanged");
        }
    }

    fn after_step(&mut self, step: Duration, clock: bool) {
        if self.ev.is_none() {
            return;
        }
        let state = self.state_name();
        if self.last_state != Some(state) {
            self.last_state = Some(state);
            match self.version {
                Version::V1_6 => {
                    #[cfg(feature = "v1_6")]
                    v16::status(self, state);
                }
                _ => self.emit_tx_update("ChargingStateChanged"),
            }
        }
        if let Some(every) = self.sample_every {
            self.since_sample += step;
            if self.since_sample >= every {
                self.since_sample -= every;
                self.emit_sample("MeterValuePeriodic", "Sample.Periodic");
            }
        }
        if clock {
            self.emit_sample("MeterValueClock", "Sample.Clock");
        }
    }

    fn emit_sample(&mut self, trigger: &'static str, context: &'static str) {
        match self.version {
            Version::V1_6 => {
                #[cfg(feature = "v1_6")]
                v16::meter_values(self, context);
            }
            _ => self.emit_tx(TxEvent::Updated {
                trigger,
                context: Some(context),
            }),
        }
    }

    /// What the installed profiles allow at this instant.
    fn command_now(&self) -> Command {
        let transaction = self
            .tx
            .as_ref()
            // Before a 1.6 CSMS assigns the id, a TxDefaultProfile still applies; no TxProfile can.
            .map(|tx| ActiveTransaction::new(tx.id.as_deref().unwrap_or(""), tx.start));
        let composite =
            self.profiles
                .composite(self.evse_id, self.now, 1, RateUnit::A, transaction);
        let here = composite.periods.iter().find(|p| p.start_period == 0);
        let amps = here
            .and_then(|p| p.limit)
            .map_or(self.max_current, |limit| limit.min(self.max_current))
            .max(Decimal::ZERO);
        let phases = here
            .and_then(|p| p.number_phases)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| (1..=3).contains(n));
        let mut command = Command::amps(amps);
        if let Some(n) = phases {
            command = command.phases(n);
        }
        #[cfg(feature = "v2_1")]
        if let Some(v2x) = self.v2x_command(amps, phases) {
            return v2x;
        }
        command
    }

    /// The 2.1 V2X profile leading now, as a command under the `amps` ceiling.
    #[cfg(feature = "v2_1")]
    fn v2x_command(&self, amps: Decimal, phases: Option<u8>) -> Option<Command> {
        use crate::v2_1::{
            ChargingProfileKind, ChargingProfilePurpose, ChargingRateUnit, OperationMode,
        };
        let tx = self.tx.as_ref()?;
        let tx_id = tx.id.as_deref();
        let at = self.now.timestamp().as_second();
        let leading = self
            .v2x
            .iter()
            .filter(|p| p.outline.evse_id == 0 || p.outline.evse_id == self.evse_id)
            .filter(|p| match p.profile.charging_profile_purpose {
                ChargingProfilePurpose::TxProfile => {
                    p.profile.transaction_id.is_none()
                        || p.profile.transaction_id.as_deref() == tx_id
                }
                ChargingProfilePurpose::TxDefaultProfile => true,
                _ => false,
            })
            .filter(|p| {
                p.profile
                    .valid_from
                    .is_none_or(|from| from.timestamp().as_second() <= at)
                    && p.profile
                        .valid_to
                        .is_none_or(|to| at < to.timestamp().as_second())
            })
            .filter_map(|p| {
                let schedule = p.profile.charging_schedule.first()?;
                let anchor = match p.profile.charging_profile_kind {
                    ChargingProfileKind::Dynamic => p.refreshed,
                    ChargingProfileKind::Relative => tx.start,
                    _ => schedule.start_schedule.unwrap_or(p.refreshed),
                }
                .timestamp()
                .as_second();
                let offset = at - anchor;
                // K28.FR.13: past `duration` without an update, the profile no longer applies.
                if offset < 0 || schedule.duration.is_some_and(|d| offset >= i64::from(d)) {
                    return None;
                }
                let period = schedule
                    .charging_schedule_period
                    .iter()
                    .rfind(|period| i64::from(period.start_period) <= offset)?;
                let rank = (
                    p.profile.charging_profile_purpose == ChargingProfilePurpose::TxProfile,
                    p.profile.stack_level,
                );
                Some((rank, schedule.charging_rate_unit.clone(), period))
            })
            .max_by_key(|(rank, _, _)| *rank)?;
        let (_, unit, period) = leading;
        let used = period
            .number_phases
            .and_then(|n| u8::try_from(n).ok())
            .or(phases)
            .unwrap_or(3);
        let watts = |value: Decimal| match unit {
            ChargingRateUnit::A => value
                .checked_mul(self.supply.voltage)
                .and_then(|w| w.checked_mul(Decimal::from(used)))
                .unwrap_or(value),
            _ => value,
        };
        let ceiling_w = amps
            .checked_mul(self.supply.voltage)
            .and_then(|w| w.checked_mul(Decimal::from(used)))
            .unwrap_or(Decimal::ZERO);
        let limit = period
            .limit
            .map_or(ceiling_w, |l| watts(l).min(ceiling_w))
            .max(Decimal::ZERO);
        let mut command = Command::watts(limit);
        if let Some(n) = phases.or_else(|| period.number_phases.and_then(|n| u8::try_from(n).ok()))
        {
            if (1..=3).contains(&n) {
                command = command.phases(n);
            }
        }
        if let Some(discharge) = period.discharge_limit {
            command =
                command.discharge_at_most(watts(discharge).checked_abs().unwrap_or(Decimal::ZERO));
        }
        let mode = period
            .operation_mode
            .clone()
            .unwrap_or(OperationMode::ChargingOnly);
        match mode {
            OperationMode::Idle => Some(Command::watts(0)),
            OperationMode::CentralSetpoint | OperationMode::ExternalSetpoint => {
                // The wire's sign says the direction; the vehicle takes a magnitude.
                let setpoint = watts(period.setpoint.unwrap_or(Decimal::ZERO));
                let magnitude = setpoint.checked_abs().unwrap_or(Decimal::ZERO);
                let target = if setpoint.signum() < 0 {
                    Power::Discharge(magnitude)
                } else {
                    Power::Charge(magnitude)
                };
                Some(command.target(target))
            }
            // ChargingOnly, ExternalLimits, LocalLoadBalancing and the frequency modes: charging
            // under the limit, which is what a station does without a local measurement.
            _ => Some(command),
        }
    }

    /// The registers now, signed if the meter signs readings of this `context`: import, and
    /// export when the vehicle can feed back.
    fn registers(&mut self, context: &'static str) -> Vec<Sample> {
        let (mut import, mut export) = self
            .ev
            .as_ref()
            // Unplugged: where the registers stopped.
            .map_or((self.register, self.export_register), |ev| {
                self.register_at(&ev.reading())
            });
        #[cfg(feature = "v1_6")]
        if self.version == Version::V1_6 {
            (import, export) = (v16::whole_wh(import), v16::whole_wh(export));
        }
        let mut samples = vec![Sample::new(
            "Energy.Active.Import.Register",
            None,
            import,
            "Wh",
            context,
        )];
        if let Some(Signer(sign)) = self
            .signer
            .as_ref()
            .filter(|_| context != "Sample.Periodic")
        {
            self.signed += 1;
            samples[0].signed = Some(sign(&MeterReading {
                number: self.signed,
                at: self.now,
                context,
                import: import.normalized(),
                export: export.normalized(),
            }));
        }
        if self.bidirectional {
            samples.push(Sample::new(
                "Energy.Active.Export.Register",
                None,
                export,
                "Wh",
                context,
            ));
        }
        samples
    }

    /// The registers, and what the vehicle does right now.
    fn samples(&mut self, context: &'static str) -> Vec<Sample> {
        let mut samples = self.registers(context);
        let Some(ev) = &self.ev else {
            return samples;
        };
        let reading = ev.reading();
        let power = reading.power;
        samples.push(Sample::new(
            "Power.Active.Import",
            None,
            power.max(Decimal::ZERO),
            "W",
            context,
        ));
        for phase in ["L1", "L2", "L3"]
            .into_iter()
            .take(usize::from(reading.phases))
        {
            samples.push(Sample::new(
                "Current.Import",
                Some(phase),
                reading.current,
                "A",
                context,
            ));
        }
        if self.bidirectional {
            samples.push(Sample::new(
                "Power.Active.Export",
                None,
                (-power).max(Decimal::ZERO),
                "W",
                context,
            ));
        }
        samples.push(Sample::new("SoC", None, reading.soc, "Percent", context));
        samples
    }

    fn emit_plug_in(&mut self) {
        match self.version {
            #[cfg(feature = "v1_6")]
            Version::V1_6 => v16::plug_in(self),
            #[cfg(feature = "v2_0_1")]
            Version::V2_0_1 => {
                v201::status(self, "Occupied");
                self.emit_tx_started();
                v201::needs(self);
            }
            #[cfg(feature = "v2_1")]
            Version::V2_1 => {
                v21::status(self, "Occupied");
                self.emit_tx_started();
                v21::needs(self);
            }
            #[allow(unreachable_patterns, clippy::allow_attributes)]
            _ => {}
        }
    }

    fn emit_unplug(&mut self) {
        match self.version {
            #[cfg(feature = "v1_6")]
            Version::V1_6 => v16::unplug(self),
            #[cfg(feature = "v2_0_1")]
            Version::V2_0_1 => {
                self.emit_tx(TxEvent::Ended);
                v201::status(self, "Available");
            }
            #[cfg(feature = "v2_1")]
            Version::V2_1 => {
                self.emit_tx(TxEvent::Ended);
                v21::status(self, "Available");
            }
            #[allow(unreachable_patterns, clippy::allow_attributes)]
            _ => {}
        }
    }

    fn emit_tx_started(&mut self) {
        self.emit_tx(TxEvent::Started);
    }

    fn emit_tx_update(&mut self, trigger: &'static str) {
        self.emit_tx(TxEvent::Updated {
            trigger,
            context: None,
        });
    }

    fn emit_tx(&mut self, event: TxEvent) {
        let Some(tx) = &mut self.tx else {
            return;
        };
        let seq = tx.seq;
        tx.seq += 1;
        let id = tx.id.clone().unwrap_or_default();
        let (kind, trigger, state, stopped, samples) = match event {
            TxEvent::Started => (
                "Started",
                "CablePluggedIn",
                "EVConnected",
                None,
                self.registers("Transaction.Begin"),
            ),
            TxEvent::Updated { trigger, context } => (
                "Updated",
                trigger,
                self.state_name(),
                None,
                context.map_or_else(Vec::new, |context| self.samples(context)),
            ),
            TxEvent::Ended => (
                "Ended",
                "EVCommunicationLost",
                "Idle",
                Some("EVDisconnected"),
                self.registers("Transaction.End"),
            ),
        };
        let event = TxEventIn {
            kind,
            trigger,
            seq,
            id: &id,
            state,
            stopped,
            samples: &samples,
            token: self.id_token.as_ref().filter(|_| kind == "Started"),
            at: self.now,
            evse: self.evse_id,
        };
        let outgoing = match self.version {
            #[cfg(feature = "v2_0_1")]
            Version::V2_0_1 => v201::tx_event(&event),
            #[cfg(feature = "v2_1")]
            Version::V2_1 => v21::tx_event(&event),
            #[allow(unreachable_patterns, clippy::allow_attributes)]
            _ => return,
        };
        self.out.push(outgoing);
    }

    /// Applies a ceiling profile from the CSMS, or says with a `reasonCode` why not.
    fn set(&mut self, profile: Profile) -> Result<(), &'static str> {
        self.check(&profile)?;
        #[cfg(feature = "v2_1")]
        let id = profile.id;
        let running = self.tx.as_ref().and_then(|tx| tx.id.as_deref());
        self.profiles
            .set(profile, running)
            .map_err(crate::smart_charging::SetRefusal::reason_code)?;
        #[cfg(feature = "v2_1")]
        self.v2x.retain(|p| p.profile.id != id);
        Ok(())
    }

    /// Whether `profile` may be set beside everything installed, ceilings and V2X alike.
    fn check(&self, profile: &Profile) -> Result<(), &'static str> {
        if profile.evse_id != 0 && profile.evse_id != self.evse_id {
            return Err("UnknownEvse");
        }
        let mut all = self.profiles.clone();
        #[cfg(feature = "v2_1")]
        for v2x in &self.v2x {
            all.install(v2x.outline.clone());
        }
        all.set(profile.clone(), self.transaction_id())
            .map_err(crate::smart_charging::SetRefusal::reason_code)
    }

    fn clear(&mut self, criteria: &ClearCriteria) -> bool {
        let mut cleared = self.profiles.clear(criteria);
        #[cfg(feature = "v2_1")]
        {
            let mut left = ProfileStore::new(self.version);
            for v2x in &self.v2x {
                left.install(v2x.outline.clone());
            }
            cleared += left.clear(criteria);
            self.v2x
                .retain(|p| left.profiles().iter().any(|q| q.id == p.profile.id));
        }
        cleared > 0
    }
}

#[derive(Clone, Copy)]
enum TxEvent {
    Started,
    Updated {
        trigger: &'static str,
        /// Of the samples it carries, if any.
        context: Option<&'static str>,
    },
    Ended,
}

/// A transaction event, before it is spelled in a version.
struct TxEventIn<'a> {
    kind: &'static str,
    trigger: &'static str,
    seq: i32,
    id: &'a str,
    state: &'static str,
    stopped: Option<&'static str>,
    samples: &'a [Sample],
    token: Option<&'a IdToken>,
    at: DateTime,
    evse: u32,
}

/// One sampled value, before it is spelled in a version.
#[derive(Clone, Debug)]
struct Sample {
    measurand: &'static str,
    phase: Option<&'static str>,
    value: Decimal,
    unit: &'static str,
    context: &'static str,
    /// The meter's record of this instant, on the import register.
    signed: Option<SignedMeterValue>,
}

impl Sample {
    fn new(
        measurand: &'static str,
        phase: Option<&'static str>,
        value: Decimal,
        unit: &'static str,
        context: &'static str,
    ) -> Self {
        Self {
            measurand,
            phase,
            value,
            unit,
            context,
            signed: None,
        }
    }
}

/// A record in the shape a version has for it, or a panic that names what the test left out.
fn carried<T>(record: Result<T, crate::metering::MissingField>) -> T {
    record.unwrap_or_else(|missing| panic!("the wallbox's meter signed without it: {missing}"))
}

/// A purpose as any version spells it.
fn purpose_from(text: &str) -> Option<Purpose> {
    Some(match text {
        "ChargePointMaxProfile" | "ChargingStationMaxProfile" => Purpose::ChargingStationMaxProfile,
        "TxDefaultProfile" => Purpose::TxDefaultProfile,
        "TxProfile" => Purpose::TxProfile,
        "ChargingStationExternalConstraints" => Purpose::ChargingStationExternalConstraints,
        "PriorityCharging" => Purpose::PriorityCharging,
        "LocalGeneration" => Purpose::LocalGeneration,
        _ => return None,
    })
}

/// The criteria of a `ClearChargingProfile`, or `None` when one of them names something no
/// profile has: dropping it would clear more than was asked for.
fn criteria(
    id: Option<i32>,
    evse_id: Option<i32>,
    purpose: Option<&str>,
    stack_level: Option<i32>,
) -> Option<ClearCriteria> {
    Some(ClearCriteria {
        id,
        evse_id: match evse_id {
            Some(evse) => Some(u32::try_from(evse).ok()?),
            None => None,
        },
        purpose: match purpose {
            Some(text) => Some(purpose_from(text)?),
            None => None,
        },
        stack_level,
    })
}

/// The AC transfer mode for a phase count.
fn ac_mode(phases: u8) -> &'static str {
    match phases {
        1 => "AC_single_phase",
        2 => "AC_two_phase",
        _ => "AC_three_phase",
    }
}

fn json(value: &impl serde::Serialize) -> Result<String, CallError> {
    serde_json::to_string(value).map_err(|error| CallError::internal(error.to_string()))
}

fn int(value: Decimal) -> i32 {
    value
        .round_to(0)
        .and_then(|v| i32::try_from(v.mantissa()).ok())
        .unwrap_or(i32::MAX)
}

#[cfg(feature = "v1_6")]
mod v16 {
    use super::{
        CallError, DateTime, Decimal, ID_TAG, Outgoing, Profile, Sample, String, ToString, Vec,
        Wallbox, criteria, decode, int, json,
    };
    use crate::v1_6 as w;

    pub(super) fn handle(
        wb: &mut Wallbox,
        action: &str,
        payload: &str,
    ) -> Option<Result<String, CallError>> {
        Some(match action {
            "SetChargingProfile" => set(wb, payload),
            "ClearChargingProfile" => clear(wb, payload),
            _ => return None,
        })
    }

    fn set(wb: &mut Wallbox, payload: &str) -> Result<String, CallError> {
        let request: w::SetChargingProfileRequest = decode::from_str(payload)?;
        let accepted = u32::try_from(request.connector_id)
            .ok()
            .and_then(|connector| Profile::from_v1_6(&request.cs_charging_profiles, connector).ok())
            .is_some_and(|profile| wb.set(profile).is_ok());
        let status = if accepted {
            w::ChargingProfileStatus::Accepted
        } else {
            w::ChargingProfileStatus::Rejected
        };
        json(&w::SetChargingProfileResponse::new(status))
    }

    fn clear(wb: &mut Wallbox, payload: &str) -> Result<String, CallError> {
        let request: w::ClearChargingProfileRequest = decode::from_str(payload)?;
        let cleared = criteria(
            request.id,
            request.connector_id,
            request
                .charging_profile_purpose
                .as_ref()
                .map(w::ChargingProfilePurpose::as_str),
            request.stack_level,
        )
        .is_some_and(|criteria| wb.clear(&criteria));
        json(&w::ClearChargingProfileResponse::new(if cleared {
            w::ClearChargingProfileStatus::Accepted
        } else {
            w::ClearChargingProfileStatus::Unknown
        }))
    }

    pub(super) fn status(wb: &mut Wallbox, status: &str) {
        let mut request = w::StatusNotificationRequest::new(
            connector(wb),
            w::ChargePointErrorCode::NoError,
            w::ChargePointStatus::from_wire(status),
        );
        request.timestamp = Some(wb.now);
        wb.out.push(Outgoing::new("StatusNotification", &request));
    }

    /// 1.6 §6.45/§6.49: `meterStart` and `meterStop` are integers in Wh, so every register the
    /// station reports is whole Wh — truncated, as a register counts: a Wh appears once it is
    /// complete, and a billable figure never runs ahead of the energy delivered.
    pub(super) fn whole_wh(register: Decimal) -> Decimal {
        register.trunc_to(0).unwrap_or(register)
    }

    /// `meterStart` or `meterStop`: the import register, which leads every reading.
    fn meter(reading: &[Sample]) -> i32 {
        reading.first().map_or(0, |import| int(import.value))
    }

    fn connector(wb: &Wallbox) -> i32 {
        i32::try_from(wb.evse_id).unwrap_or(1)
    }

    fn id_tag(wb: &Wallbox) -> String {
        wb.id_token
            .as_ref()
            .map_or_else(|| ID_TAG.into(), |token| token.value.clone())
    }

    pub(super) fn plug_in(wb: &mut Wallbox) {
        status(wb, "Preparing");
        let opening = wb.registers("Transaction.Begin");
        let start =
            w::StartTransactionRequest::new(connector(wb), id_tag(wb), meter(&opening), wb.now);
        wb.out.push(Outgoing::new("StartTransaction", &start));
        if let Some(tx) = &mut wb.tx {
            tx.opening = opening;
        }
    }

    pub(super) fn answered(wb: &mut Wallbox, payload: &str) {
        let Ok(response) = decode::from_str::<w::StartTransactionResponse>(payload) else {
            return;
        };
        let Some(tx) = wb.tx.as_mut().filter(|tx| tx.id.is_none()) else {
            return;
        };
        tx.id = Some(response.transaction_id.to_string());
        if let Some((at, closing)) = tx.held_stop.take() {
            stop(wb, at, &closing);
            wb.tx = None;
        }
    }

    fn sampled(samples: &[Sample]) -> Vec<w::SampledValue> {
        samples
            .iter()
            .flat_map(|s| {
                let mut value = w::SampledValue::new(s.value.to_string());
                value.unit = Some(w::UnitOfMeasure::from_wire(s.unit));
                let signed = s.signed.as_ref().map(w::SampledValue::signed);
                [Some(value), signed]
                    .into_iter()
                    .flatten()
                    .map(|mut value| {
                        value.measurand = Some(w::Measurand::from_wire(s.measurand));
                        value.phase = s.phase.map(w::Phase::from_wire);
                        value.context = Some(w::ReadingContext::from_wire(s.context));
                        value
                    })
            })
            .collect()
    }

    pub(super) fn meter_values(wb: &mut Wallbox, context: &'static str) {
        // Never with an id the CSMS did not assign: before the answer, the sample is skipped.
        let Some(id) = wb
            .tx
            .as_ref()
            .and_then(|tx| tx.id.as_deref()?.parse::<i32>().ok())
        else {
            return;
        };
        let values = sampled(&wb.samples(context));
        let mut request =
            w::MeterValuesRequest::new(connector(wb), vec![w::MeterValue::new(wb.now, values)]);
        request.transaction_id = Some(id);
        wb.out.push(Outgoing::new("MeterValues", &request));
    }

    /// `StopTransaction` as of `at`, with the registers as they stood then.
    ///
    /// `transactionData` carries both ends when they say more than `meterStart` and `meterStop`:
    /// a signature (*Signed Meter Values in OCPP* §3.2.1), or an export register.
    fn stop(wb: &mut Wallbox, at: DateTime, closing: &[Sample]) {
        let Some(tx) = &wb.tx else { return };
        let Some(id) = tx.id.as_deref().and_then(|id| id.parse::<i32>().ok()) else {
            return;
        };
        let mut request = w::StopTransactionRequest::new(meter(closing), at, id);
        request.reason = Some(w::Reason::EVDisconnected);
        request.id_tag = Some(id_tag(wb));
        if closing.len() > 1 || closing.iter().any(|s| s.signed.is_some()) {
            request.transaction_data = Some(vec![
                w::MeterValue::new(tx.start, sampled(&tx.opening)),
                w::MeterValue::new(at, sampled(closing)),
            ]);
        }
        wb.out.push(Outgoing::new("StopTransaction", &request));
    }

    pub(super) fn unplug(wb: &mut Wallbox) {
        status(wb, "Finishing");
        let (at, closing) = (wb.now, wb.registers("Transaction.End"));
        match wb.tx.as_mut() {
            Some(tx) if tx.id.is_none() => tx.held_stop = Some((at, closing)),
            Some(_) => stop(wb, at, &closing),
            None => {}
        }
        status(wb, "Available");
    }
}

/// The 2.x messages, spelled once for two type sets that share their shape.
macro_rules! wallbox_2x {
    ($module:ident, $version:ident, $v2x:path, $token_type:path) => {
        mod $module {
            use super::{
                CallError, FromWire, Outgoing, Profile, Sample, String, TxEventIn, Wallbox,
                criteria, decode, json,
            };
            use crate::$version as w;

            pub(super) fn status(wb: &mut Wallbox, status: &str) {
                let request = w::StatusNotificationRequest::new(
                    wb.now,
                    w::ConnectorStatus::from_wire(status),
                    i32::try_from(wb.evse_id).unwrap_or(1),
                    1,
                );
                wb.out.push(Outgoing::new("StatusNotification", &request));
            }

            pub(super) fn sampled(samples: &[Sample]) -> Vec<w::SampledValue> {
                samples
                    .iter()
                    .map(|s| {
                        let mut value = w::SampledValue::new(s.value);
                        value.measurand = Some(w::Measurand::from_wire(s.measurand));
                        value.phase = s.phase.map(w::Phase::from_wire);
                        value.context = Some(w::ReadingContext::from_wire(s.context));
                        let mut unit = w::UnitOfMeasure::new();
                        unit.unit = Some(s.unit.into());
                        value.unit_of_measure = Some(unit);
                        value.signed_meter_value = s
                            .signed
                            .as_ref()
                            .map(|record| super::carried(record.try_into()));
                        value
                    })
                    .collect()
            }

            pub(super) fn tx_event(event: &TxEventIn<'_>) -> Outgoing {
                let mut info = w::Transaction::new(event.id);
                info.charging_state = Some(w::ChargingState::from_wire(event.state));
                info.stopped_reason = event.stopped.map(w::Reason::from_wire);
                let mut request = w::TransactionEventRequest::new(
                    w::TransactionEventEnum::from_wire(event.kind),
                    event.at,
                    w::TriggerReason::from_wire(event.trigger),
                    event.seq,
                    info,
                );
                request.id_token = event.token.map(|token| {
                    let kind = token.kind.as_deref().unwrap_or("Central");
                    w::IdToken::new(token.value.clone(), $token_type(kind))
                });
                if event.kind == "Started" {
                    let mut evse = w::EVSE::new(i32::try_from(event.evse).unwrap_or(1));
                    evse.connector_id = Some(1);
                    request.evse = Some(evse);
                }
                if !event.samples.is_empty() {
                    request.meter_value =
                        Some(vec![w::MeterValue::new(sampled(event.samples), event.at)]);
                }
                Outgoing::new("TransactionEvent", &request)
            }

            pub(super) fn set(wb: &mut Wallbox, payload: &str) -> Result<String, CallError> {
                let request: w::SetChargingProfileRequest = decode::from_str(payload)?;
                let profile = &request.charging_profile;
                let outcome = u32::try_from(request.evse_id)
                    .map_err(|_| "UnknownEvse")
                    .and_then(|evse| match Profile::from_wire(profile, evse) {
                        Ok(domain) => wb.set(domain),
                        Err(_) => $v2x(wb, profile, evse),
                    });
                let mut response = w::SetChargingProfileResponse::new(match outcome {
                    Ok(()) => w::ChargingProfileStatus::Accepted,
                    Err(_) => w::ChargingProfileStatus::Rejected,
                });
                response.status_info = outcome.err().map(w::StatusInfo::new);
                json(&response)
            }

            pub(super) fn clear(wb: &mut Wallbox, payload: &str) -> Result<String, CallError> {
                let request: w::ClearChargingProfileRequest = decode::from_str(payload)?;
                let asked = request.charging_profile_criteria.as_ref();
                let cleared = criteria(
                    request.charging_profile_id,
                    asked.and_then(|c| c.evse_id),
                    asked
                        .and_then(|c| c.charging_profile_purpose.as_ref())
                        .map(w::ChargingProfilePurpose::as_str),
                    asked.and_then(|c| c.stack_level),
                )
                .is_some_and(|criteria| wb.clear(&criteria));
                json(&w::ClearChargingProfileResponse::new(if cleared {
                    w::ClearChargingProfileStatus::Accepted
                } else {
                    w::ClearChargingProfileStatus::Unknown
                }))
            }
        }
    };
}

/// `Profile::from_v2_0_1` / `from_v2_1` under one name for the macro.
trait FromWire<P> {
    fn from_wire(wire: &P, evse: u32) -> Result<Profile, crate::smart_charging::ConversionError>;
}

#[cfg(feature = "v2_0_1")]
impl FromWire<crate::v2_0_1::ChargingProfile> for Profile {
    fn from_wire(
        wire: &crate::v2_0_1::ChargingProfile,
        evse: u32,
    ) -> Result<Self, crate::smart_charging::ConversionError> {
        Self::from_v2_0_1(wire, evse)
    }
}

#[cfg(feature = "v2_1")]
impl FromWire<crate::v2_1::ChargingProfile> for Profile {
    fn from_wire(
        wire: &crate::v2_1::ChargingProfile,
        evse: u32,
    ) -> Result<Self, crate::smart_charging::ConversionError> {
        Self::from_v2_1(wire, evse)
    }
}

#[cfg(feature = "v2_0_1")]
wallbox_2x!(
    v201_common,
    v2_0_1,
    super::install_v2x_201,
    w::IdTokenEnum::from_wire
);

#[cfg(feature = "v2_1")]
wallbox_2x!(v21_common, v2_1, super::v21::install, String::from);

#[cfg(feature = "v2_0_1")]
mod v201 {
    use super::v201_common::{clear, set};
    pub(super) use super::v201_common::{status, tx_event};
    use super::{CallError, Outgoing, String, Wallbox, int};
    use crate::v2_0_1 as w;

    pub(super) fn handle(
        wb: &mut Wallbox,
        action: &str,
        payload: &str,
    ) -> Option<Result<String, CallError>> {
        Some(match action {
            "SetChargingProfile" => set(wb, payload),
            "ClearChargingProfile" => clear(wb, payload),
            _ => return None,
        })
    }

    pub(super) fn needs(wb: &mut Wallbox) {
        let Some(ev) = &wb.ev else { return };
        let (min, max) = ev.current_range();
        let mode = w::EnergyTransferMode::from_wire(super::ac_mode(ev.phases()));
        let mut needs = w::ChargingNeeds::new(mode);
        needs.ac_charging_parameters = Some(w::ACChargingParameters::new(
            int(ev.energy_request()),
            int(min),
            int(max),
            int(ev.voltage()),
        ));
        needs.departure_time = ev.departure();
        let request =
            w::NotifyEVChargingNeedsRequest::new(needs, i32::try_from(wb.evse_id).unwrap_or(1));
        wb.out
            .push(Outgoing::new("NotifyEVChargingNeeds", &request));
    }
}

#[cfg(feature = "v2_0_1")]
fn install_v2x_201(
    _: &mut Wallbox,
    _: &crate::v2_0_1::ChargingProfile,
    _: u32,
) -> Result<(), &'static str> {
    Err("InvalidProfile")
}

#[cfg(feature = "v2_1")]
mod v21 {
    use super::v21_common::{clear, set};
    pub(super) use super::v21_common::{status, tx_event};
    use super::{CallError, Decimal, Outgoing, Profile, String, V2xProfile, Wallbox, decode, json};
    use crate::v2_1 as w;

    pub(super) fn handle(
        wb: &mut Wallbox,
        action: &str,
        payload: &str,
    ) -> Option<Result<String, CallError>> {
        Some(match action {
            "SetChargingProfile" => set(wb, payload),
            "ClearChargingProfile" => clear(wb, payload),
            "UpdateDynamicSchedule" => update(wb, payload),
            _ => return None,
        })
    }

    /// A profile `Profile::from_v2_1` refused because it carries V2X periods or is `Dynamic`.
    pub(super) fn install(
        wb: &mut Wallbox,
        profile: &w::ChargingProfile,
        evse: u32,
    ) -> Result<(), &'static str> {
        let v2x = profile.charging_profile_kind == w::ChargingProfileKind::Dynamic
            || profile
                .charging_schedule
                .iter()
                .flat_map(|s| &s.charging_schedule_period)
                .any(|p| {
                    p.operation_mode
                        .as_ref()
                        .is_some_and(|m| *m != w::OperationMode::ChargingOnly)
                        || p.setpoint.is_some()
                        || p.discharge_limit.is_some()
                });
        if !v2x {
            return Err("InvalidProfile");
        }
        if profile.charging_profile_kind == w::ChargingProfileKind::Recurring {
            return Err("UnsupportedKind");
        }
        if !matches!(
            profile.charging_profile_purpose,
            w::ChargingProfilePurpose::TxProfile | w::ChargingProfilePurpose::TxDefaultProfile
        ) {
            return Err("UnsupportedPurpose");
        }
        let outline = outline(profile, evse)?;
        wb.check(&outline)?;
        wb.profiles.remove(profile.id);
        wb.v2x.retain(|p| p.profile.id != profile.id);
        wb.v2x.push(V2xProfile {
            profile: profile.clone(),
            outline,
            refreshed: wb.now,
        });
        Ok(())
    }

    /// `profile` with every period a plain ceiling.
    fn outline(profile: &w::ChargingProfile, evse: u32) -> Result<Profile, &'static str> {
        let mut plain = profile.clone();
        if plain.charging_profile_kind == w::ChargingProfileKind::Dynamic {
            plain.charging_profile_kind = w::ChargingProfileKind::Relative;
        }
        for schedule in &mut plain.charging_schedule {
            for period in &mut schedule.charging_schedule_period {
                let limit = period.limit.unwrap_or(Decimal::ZERO);
                *period = w::ChargingSchedulePeriod::new(period.start_period);
                period.limit = Some(limit);
            }
        }
        Profile::from_v2_1(&plain, evse).map_err(|_| "InvalidSchedule")
    }

    fn update(wb: &mut Wallbox, payload: &str) -> Result<String, CallError> {
        let request: w::UpdateDynamicScheduleRequest = decode::from_str(payload)?;
        let now = wb.now;
        let target = wb.v2x.iter_mut().find(|p| {
            p.profile.id == request.charging_profile_id
                && p.profile.charging_profile_kind == w::ChargingProfileKind::Dynamic
        });
        let status = match target.and_then(|p| {
            p.refreshed = now;
            p.profile
                .charging_schedule
                .first_mut()?
                .charging_schedule_period
                .first_mut()
        }) {
            Some(period) => {
                let update = &request.schedule_update;
                let set = |field: &mut Option<Decimal>, value: Option<Decimal>| {
                    if value.is_some() {
                        *field = value;
                    }
                };
                set(&mut period.limit, update.limit);
                set(&mut period.discharge_limit, update.discharge_limit);
                set(&mut period.setpoint, update.setpoint);
                w::ChargingProfileStatus::Accepted
            }
            None => w::ChargingProfileStatus::Rejected,
        };
        json(&w::UpdateDynamicScheduleResponse::new(status))
    }

    pub(super) fn needs(wb: &mut Wallbox) {
        let Some(ev) = &wb.ev else { return };
        let (min, max) = ev.current_range();
        let mode = w::EnergyTransferMode::from_wire(if ev.max_discharge_power().is_some() {
            "AC_BPT"
        } else {
            super::ac_mode(ev.phases())
        });
        let mut needs = w::ChargingNeeds::new(mode);
        needs.ac_charging_parameters = Some(w::ACChargingParameters::new(
            ev.energy_request(),
            min,
            max,
            ev.voltage(),
        ));
        if let Some(discharge) = ev.max_discharge_power() {
            let mut v2x = w::V2XChargingParameters::new();
            v2x.max_charge_power = Some(ev.max_charge_power());
            v2x.max_discharge_power = Some(discharge);
            v2x.ev_target_energy_request = Some(ev.energy_request());
            v2x.target_so_c = Some(super::int(ev.target_soc()));
            needs.v2x_charging_parameters = Some(v2x);
        }
        needs.departure_time = ev.departure();
        let mut request =
            w::NotifyEVChargingNeedsRequest::new(i32::try_from(wb.evse_id).unwrap_or(1), needs);
        request.timestamp = Some(wb.now);
        wb.out
            .push(Outgoing::new("NotifyEVChargingNeeds", &request));
    }
}
