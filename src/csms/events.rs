//! Version-agnostic domain events.
//!
//! A CSMS that supports 1.6, 2.0.1 and 2.1 does not want three copies of its business logic.
//! What it actually reacts to — a station booted, a connector became occupied, a transaction
//! started, a card was presented — is the same in all three, even though the messages that
//! carry it are not.
//!
//! [`DomainEvent`] is that common model. It is **deliberately lossy**: it keeps what almost
//! every CSMS needs and drops the rest, which is why every conversion hands back the typed
//! original alongside it. Reach for the original whenever the detail matters.

#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use super::ledger::EventKind;
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
use super::telemetry::Measurement;
use super::telemetry::Measurements;
use crate::metering::SignedMeterValue;
use crate::types::{DateTime, Decimal, IdToken};
use crate::version::Version;

/// What a Charging Station told the CSMS, in version-neutral terms.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum DomainEvent {
    /// The station booted and is asking to be accepted.
    Booted {
        /// Vendor name (1.6 `chargePointVendor`, 2.x `chargingStation.vendorName`).
        vendor: String,
        /// Model name.
        model: String,
        /// Serial number, when the station reports one.
        serial_number: Option<String>,
        /// Firmware version.
        firmware_version: Option<String>,
        /// Why it booted. 1.6 does not say, so this is `None` there.
        reason: Option<String>,
    },
    /// A heartbeat.
    Heartbeat,
    /// A connector changed state.
    StatusChanged {
        /// The EVSE. `None` in 1.6, which has only connectors.
        evse_id: Option<i32>,
        /// The connector.
        connector_id: Option<i32>,
        /// The new status.
        status: String,
        /// Whether energy is flowing, when the status says so: 1.6 reports `Charging`,
        /// `SuspendedEV` and `SuspendedEVSE` here rather than on the transaction. `None` for
        /// every other status, and in 2.x.
        charging_state: Option<ChargingState>,
        /// The 1.6 `errorCode`; 2.x reports faults through `NotifyEvent` instead.
        error_code: Option<String>,
        /// When it changed.
        timestamp: Option<DateTime>,
    },
    /// A token was presented and the station is asking whether it may charge.
    AuthorizeRequested {
        /// The token.
        id_token: IdToken,
    },
    /// A transaction started, changed or ended.
    Transaction(TransactionReport),
    /// Metering samples arrived outside a transaction event.
    MeterValues {
        /// The EVSE. 1.6 has no EVSEs; see
        /// [`connector_id`](Self::MeterValues::connector_id).
        evse_id: Option<i32>,
        /// The connector. 1.6's `MeterValues.connectorId` is mandatory, so this is always set
        /// there; 2.x's `MeterValuesRequest` names an EVSE and no connector.
        connector_id: Option<i32>,
        /// The transaction, when the samples belong to one.
        transaction_id: Option<String>,
        /// Every sampled value, with the specification's defaults applied — the telemetry
        /// half beside [`energy`](Self::MeterValues::energy). See
        /// [`telemetry`](super::telemetry).
        measurements: Measurements,
        /// The energy register, when one of the samples carried it.
        energy: Option<EnergyReading>,
        /// Every signed meter value the message carried, in the order they arrived.
        signed: Vec<SignedReading>,
        /// When the last set of samples was taken.
        ///
        /// `MeterValues` carries a timestamp per group of samples rather than one for the
        /// message, so this is the latest of them — the instant the reading in
        /// [`energy`](Self::MeterValues::energy) belongs to.
        timestamp: Option<DateTime>,
    },
    /// A security event.
    SecurityEvent {
        /// The event type, from the standard list in the specification's appendix.
        event_type: String,
        /// When it happened.
        timestamp: DateTime,
        /// Free-form detail.
        info: Option<String>,
    },
    /// A firmware update moved on.
    FirmwareStatus {
        /// The new status.
        status: String,
    },
    /// The message carries no event this model covers. Use the typed original.
    Other {
        /// The action name.
        action: String,
    },
}

impl DomainEvent {
    /// The transaction report, when this is one.
    #[must_use]
    pub const fn transaction(&self) -> Option<&TransactionReport> {
        match self {
            Self::Transaction(report) => Some(report),
            _ => None,
        }
    }

    /// Whether energy is flowing, wherever the version says it: on the transaction in 2.x, in
    /// the connector's status in 1.6. `None` means this message does not say, so the last state
    /// still holds.
    #[must_use]
    pub const fn charging_state(&self) -> Option<&ChargingState> {
        match self {
            Self::Transaction(report) => report.charging_state.as_ref(),
            Self::StatusChanged { charging_state, .. } => charging_state.as_ref(),
            _ => None,
        }
    }

    /// The sampled values this event carried; empty for an event that carries none.
    #[must_use]
    pub fn measurements(&self) -> &Measurements {
        static NONE: Measurements = Measurements(Vec::new());
        match self {
            Self::Transaction(report) => &report.measurements,
            Self::MeterValues { measurements, .. } => measurements,
            _ => &NONE,
        }
    }
}

/// What one message says about one transaction.
///
/// Its start, its updates and its end have the same fields; [`kind`](Self::kind) tells them
/// apart. A 2.x station sends most optional fields only once or when they change, so `None`
/// means *not in this message*, not *unknown*.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct TransactionReport {
    /// Whether the transaction started, changed or ended.
    pub kind: EventKind,
    /// The transaction id. Absent only from a 1.6 start: 1.6 assigns it in the *response*, see
    /// [`to_ledger_event_with_id`].
    pub transaction_id: Option<String>,
    /// The EVSE the transaction is at. 1.6 has no EVSEs; see
    /// [`connector_id`](Self::connector_id).
    pub evse_id: Option<i32>,
    /// The connector. Always set on a 1.6 start, and never on a 1.6 stop, which names none.
    pub connector_id: Option<i32>,
    /// Whether energy is flowing and, if not, which side holds it back.
    ///
    /// The one fact a meter reading cannot supply, and it decides money: a fast charger may add
    /// an occupancy fee for the time a vehicle is connected and *not* charging
    /// (AFIR Art. 5(4)). A register standing still is a taper if the station says `Charging`
    /// and an occupancy if it says `SuspendedEV`.
    ///
    /// Sent when it changes, so keep the last one. `None` in 1.6, which says it through
    /// `StatusNotification`; [`DomainEvent::charging_state`] reads both.
    pub charging_state: Option<ChargingState>,
    /// The message's position in the transaction; 1.6 has none.
    pub seq_no: Option<i32>,
    /// The token that authorized the transaction, on the message that reports it: an update
    /// when the cable came first. Never the token that stopped it, which may be another one of
    /// the same group.
    pub id_token: Option<IdToken>,
    /// Whether the station was offline when it happened; 1.6 does not say, so `false`.
    pub offline: bool,
    /// The energy register: the opening reading on a start, the closing one on an end, the
    /// latest otherwise.
    pub energy: Option<EnergyReading>,
    /// Every signed meter value the message carried, in the order they arrived.
    ///
    /// In 1.6 a whole transaction's signed records turn up at once, in
    /// `StopTransaction.transactionData`: the start has nowhere to carry one.
    pub signed: Vec<SignedReading>,
    /// Every sampled value the message carried — current, power, voltage per phase — with the
    /// specification's defaults applied. See [`telemetry`](super::telemetry).
    pub measurements: Measurements,
    /// Why it stopped. A 2.x station may leave it out when the reason is `Local`.
    pub stopped_reason: Option<String>,
    /// When it happened.
    pub timestamp: DateTime,
}

impl TransactionReport {
    /// A report that says nothing beyond its kind and time; set the fields it needs.
    #[must_use]
    pub fn new(kind: EventKind, timestamp: DateTime) -> Self {
        Self {
            kind,
            transaction_id: None,
            evse_id: None,
            connector_id: None,
            charging_state: None,
            seq_no: None,
            id_token: None,
            offline: false,
            energy: None,
            signed: Vec::new(),
            measurements: Measurements::default(),
            stopped_reason: None,
            timestamp,
        }
    }
}

ocpp_enum! {
    /// Whether energy is flowing between station and vehicle (`ChargingStateEnumType`).
    ///
    /// An occupancy fee turns on the difference between the two suspended states: `SuspendedEV`
    /// is the vehicle's doing, `SuspendedEVSE` the operator's.
    ChargingState {
        /// The vehicle is connected; charging has not been authorized or has not begun.
        EVConnected = "EVConnected",
        /// The contactor is closed and energy flows.
        Charging = "Charging",
        /// The station offers energy and the vehicle takes none.
        SuspendedEV = "SuspendedEV",
        /// The station offers no energy, for example under a charging profile.
        SuspendedEVSE = "SuspendedEVSE",
        /// No vehicle is connected.
        Idle = "Idle",
    }
}

/// A domain event together with the version it came from and anything that could not be
/// carried across.
#[derive(Clone, Debug, PartialEq)]
pub struct Observed {
    /// The version-neutral view.
    pub event: DomainEvent,
    /// Which version produced it, so a handler can reach for the right typed original.
    pub version: Version,
    /// What the message said that this view could not carry.
    ///
    /// Usually empty. When it is not, the station sent something it should not have, and the
    /// failure is one of the quiet kind — see [`Warning`].
    pub warnings: Vec<Warning>,
}

impl Observed {
    // Only the per-version conversions build one, and each is behind its version's feature.
    #[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
    fn new(version: Version, event: DomainEvent, warnings: Vec<Warning>) -> Self {
        Self {
            event,
            version,
            warnings,
        }
    }
}

/// Something a station sent that the version-neutral view could not carry.
///
/// The model is [deliberately lossy](self), and most of what it drops is detail a CSMS does
/// not need. These are different: each is a station saying something malformed, or leaving out
/// something required, about a value that decides money, and each otherwise fails silently — a station
/// that claims to send signed meter data and sends something unparseable looks, through the
/// funnel alone, exactly like one sending none.
///
/// Log them. They are rare enough that a line per occurrence costs nothing, and each names a
/// station that needs a firmware fix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    /// What went wrong.
    pub kind: WarningKind,
    /// What the station actually sent, so the log line is actionable.
    pub detail: String,
}

impl Warning {
    #[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
    fn new(kind: WarningKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl core::fmt::Display for Warning {
    /// One line: the detail is whatever the station sent, so its control characters are
    /// escaped rather than allowed to start a forged log line.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: ", self.kind.as_str())?;
        for c in self.detail.chars() {
            if c.is_control() {
                write!(f, "{}", c.escape_debug())?;
            } else {
                core::fmt::Write::write_char(f, c)?;
            }
        }
        Ok(())
    }
}

/// Which kind of thing a [`Warning`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum WarningKind {
    /// A sampled value declared `format: SignedData` — so it claims to carry the record a
    /// customer may be billed for — and the document in it does not parse. 1.6 only; 2.x has
    /// a typed field that cannot be malformed this way.
    UnreadableSignedData,
    /// A sampled value is not a number. 1.6 spells a reading as a string, so this is what a
    /// station sending anything else looks like.
    UnreadableReading,
    /// An energy register arrived in a unit that is not an energy unit, so it could not be
    /// converted to Wh. Assuming Wh would be a factor-1000 error in someone's invoice.
    UnknownEnergyUnit,
    /// An energy register, or its `multiplier`, puts the value outside what a
    /// [`Decimal`] can hold. A meter reading needs 19 digits only if something is wrong.
    UnrepresentableReading,
    /// Energy registers arrived and none is the connector's total: they are of another
    /// location, of the neutral, or of a pair of phases. No register is reported rather than a
    /// part of one.
    UnattributableReading,
    /// A sampled value that is not an energy register arrived in a unit the kit does not know.
    /// It is still carried, in that unit and unconverted — never assumed to be W or A.
    UnknownUnit,
    /// A 2.x station reported a change of the charging state — its trigger is `CablePluggedIn`
    /// or `ChargingStateChanged` — without the state, which E01.FR.18 and E02.FR.13 require.
    /// Whether the time from here on is charging or occupancy cannot be told.
    MissingChargingState,
}

impl WarningKind {
    /// A short stable name, for a log line or a metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            WarningKind::UnreadableSignedData => "unreadable signed data",
            WarningKind::UnreadableReading => "unreadable reading",
            WarningKind::UnknownEnergyUnit => "unknown energy unit",
            WarningKind::UnrepresentableReading => "unrepresentable reading",
            WarningKind::UnattributableReading => "unattributable reading",
            WarningKind::UnknownUnit => "unknown unit",
            WarningKind::MissingChargingState => "missing charging state",
        }
    }
}

impl core::fmt::Display for WarningKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One energy-register reading, as a station reported it.
///
/// The register is an exact [`Decimal`] at the resolution the meter wrote: `2935.600` kWh claims
/// three decimals.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EnergyReading {
    /// The register, in **Wh**, converted exactly.
    ///
    /// Both the 2.x `unitOfMeasure.multiplier` (a power of ten) and a `kWh` unit are applied
    /// by moving the decimal point, so the conversion cannot introduce a rounding error the
    /// way multiplying by `1000.0` can.
    pub wh: Decimal,
    /// The sample's `context` — `Transaction.Begin`, `Sample.Periodic`, … — when it named one.
    pub context: Option<String>,
    /// The signed form of *this* reading, when the same sample carried one.
    ///
    /// The event's own `signed` list is the complete set; this is the one attached to the
    /// sample the register was taken from, which is usually but not always the same thing.
    ///
    /// Always `None` in 1.6, where a signed record is not attached to a measurement but *is*
    /// the sample — see [`metering`](crate::metering). Read the event's list there.
    pub signed: Option<SignedMeterValue>,
}

/// A signed meter value, together with what the sample that carried it said about it.
///
/// The [`value`](Self::value) is carried through **verbatim** — the signature covers those
/// exact bytes, so nothing here decodes, re-encodes or normalizes them. The `context` comes
/// with it because it is what tells a begin record from an end one, and in 1.6 both arrive on
/// the same message.
///
/// See [`metering`](crate::metering) for why this, and not the protocol's own numbers, is the
/// value a customer may be billed for.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct SignedReading {
    /// The signed record, exactly as it arrived.
    pub value: SignedMeterValue,
    /// The sample's `context` — `Transaction.Begin`, `Transaction.End`, … — when it named one.
    pub context: Option<String>,
    /// The sample's `measurand`, when it named one.
    pub measurand: Option<String>,
}

/// One sampled value, reduced to the parts the energy extraction looks at.
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
struct Sample<'a> {
    /// The index of the meter value — the group of samples taken at one instant — it is in.
    entry: usize,
    measurand: Option<&'a str>,
    unit: Option<&'a str>,
    multiplier: Option<i32>,
    context: Option<&'a str>,
    value: Option<Decimal>,
    /// The text of a measurement that is not a number. 1.6 spells a reading as a string, so
    /// this is the only version where it can happen — and it is worth reporting rather than
    /// dropping, which is why it is kept apart from `value: None` ("no measurement here").
    unreadable_value: Option<&'a str>,
    signed: Option<Result<SignedMeterValue, crate::metering::SignedDataError>>,
    phase: Option<&'a str>,
    location: Option<&'a str>,
    /// The timestamp of the group of samples this one came with.
    timestamp: DateTime,
}

/// Which of several matching samples to take.
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
#[derive(Clone, Copy, PartialEq, Eq)]
// Only the 2.x conversions ask for `First`: 1.6 has no message carrying both ends of a
// transaction, so a build with 1.6 alone never constructs it.
#[cfg_attr(
    not(any(feature = "v2_0_1", feature = "v2_1")),
    allow(dead_code, clippy::allow_attributes)
)]
enum Prefer {
    /// The first — the opening reading of a transaction.
    First,
    /// The last — the closing reading. A `TransactionEvent` may carry several `meterValue`
    /// entries, and taking the first would bill the wrong end of the transaction.
    Last,
}

/// The measurand every version reports an energy register under, and the one assumed when a
/// sample names none (both schemas default to it).
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
const ENERGY_REGISTER: &str = "Energy.Active.Import.Register";

/// Collects every signed meter value out of a set of samples, in arrival order.
///
/// Untouched, and unfiltered: a signed record is the billable value whatever measurand or
/// context the sample around it names, so nothing is selected away here the way the energy
/// extraction selects a register.
///
/// A 1.6 `SignedData` sample whose document does not parse cannot be carried — but it is not
/// dropped in silence either: it raises a [`WarningKind::UnreadableSignedData`], because a
/// station that claims to send the billable record and sends something unparseable is
/// otherwise indistinguishable from one that sends none.
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
fn signed_from_samples<'a>(
    samples: impl Iterator<Item = Sample<'a>>,
    warnings: &mut Vec<Warning>,
) -> Vec<SignedReading> {
    let mut out = Vec::new();
    for sample in samples {
        match sample.signed {
            Some(Ok(value)) => out.push(SignedReading {
                value,
                context: sample.context.map(alloc::string::ToString::to_string),
                measurand: sample.measurand.map(alloc::string::ToString::to_string),
            }),
            Some(Err(error)) => warnings.push(Warning::new(
                WarningKind::UnreadableSignedData,
                error.reason(),
            )),
            None => {}
        }
    }
    out
}

/// Every sampled value as a [`Measurement`], with the specification's defaults applied.
///
/// The energy register's own problems are reported by [`energy_from_samples`], so a sample of
/// that measurand raises nothing here; every other measurand raises its unreadable,
/// unrepresentable and unknown-unit warnings here, because this is where it is carried.
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
fn measurements_from_samples<'a>(
    samples: impl Iterator<Item = Sample<'a>>,
    warnings: &mut Vec<Warning>,
) -> Measurements {
    use super::telemetry::{Location, NormalizeProblem, Phase, normalize};
    use alloc::string::ToString as _;

    let mut out = Vec::new();
    for sample in samples {
        let measurand = sample.measurand.unwrap_or(ENERGY_REGISTER);
        let report = measurand != ENERGY_REGISTER;
        let Some(value) = sample.value else {
            if let (Some(text), true) = (sample.unreadable_value, report) {
                warnings.push(Warning::new(WarningKind::UnreadableReading, text));
            }
            continue;
        };
        let Ok((normalized, unit, problem)) =
            normalize(value, sample.unit, sample.multiplier, measurand)
        else {
            if report {
                warnings.push(Warning::new(
                    WarningKind::UnrepresentableReading,
                    alloc::format!(
                        "{measurand} {value} with multiplier {}",
                        sample.multiplier.unwrap_or(0)
                    ),
                ));
            }
            continue;
        };
        if let (Some(NormalizeProblem::UnknownUnit), true) = (problem, report) {
            warnings.push(Warning::new(
                WarningKind::UnknownUnit,
                alloc::format!("{measurand} in {}", sample.unit.unwrap_or_default()),
            ));
        }
        let value = normalized;
        out.push(Measurement {
            measurand: measurand.to_string(),
            phase: sample.phase.map(Phase::parse),
            location: Location::parse(sample.location),
            context: sample.context.unwrap_or("Sample.Periodic").to_string(),
            value,
            unit,
            timestamp: Some(sample.timestamp),
        });
    }
    Measurements(out)
}

/// Extracts the energy register, in Wh, from a set of sampled values.
///
/// Four things routinely go wrong here and all four are handled:
///
/// * **The unit.** Both versions allow `kWh`, and 2.x adds a `multiplier` exponent on top.
///   Missing either is a factor-1000 bug in someone's invoice. Both are applied as decimal
///   point shifts, which are exact. A unit that is not an energy unit at all raises a
///   [`WarningKind::UnknownEnergyUnit`] rather than being assumed to be Wh.
/// * **Which sample.** An event may carry several readings — a `Transaction.Begin` and a
///   `Sample.Periodic`, say. `context` decides when it is stated, and `prefer` decides
///   otherwise; taking whichever came first is only right for the start of a transaction.
/// * **Which part of the register.** Only the outlet's register is the transaction's; the inlet
///   counts the station's own losses too. The reading without a phase is the total. A station
///   that reports the lines only has its total summed from the lines of one instant and context
///   — all of them or none, because a sum that misses one bills too little.
/// * **An unparseable value.** 1.6 spells the reading as a *string*, so it can be anything.
///   Such a sample is skipped — never turned into a `NaN` that poisons every sum it reaches —
///   and raises a [`WarningKind::UnreadableReading`].
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
fn energy_from_samples<'a>(
    samples: impl Iterator<Item = Sample<'a>>,
    prefer: Prefer,
    preferred_context: Option<&str>,
    warnings: &mut Vec<Warning>,
) -> Option<EnergyReading> {
    // In arrival order, with an index so a message of many contexts stays linear.
    let mut groups: Vec<EnergyGroup> = Vec::new();
    let mut index: BTreeMap<(usize, &str), usize> = BTreeMap::new();
    let mut unattributable: Option<String> = None;

    for sample in samples {
        if sample.measurand.unwrap_or(ENERGY_REGISTER) != ENERGY_REGISTER {
            continue;
        }
        let line = match sample.phase {
            None => None,
            Some("L1" | "L1-N") => Some(0),
            Some("L2" | "L2-N") => Some(1),
            Some("L3" | "L3-N") => Some(2),
            Some(phase) => {
                unattributable.get_or_insert_with(|| alloc::format!("phase {phase}"));
                continue;
            }
        };
        if let Some(location) = sample.location.filter(|location| *location != "Outlet") {
            unattributable.get_or_insert_with(|| alloc::format!("location {location}"));
            continue;
        }
        let context = sample.context.unwrap_or("Sample.Periodic");
        let slot = *index.entry((sample.entry, context)).or_insert_with(|| {
            groups.push(EnergyGroup::default());
            groups.len() - 1
        });
        let reading = energy_in_wh(&sample, warnings).map(|wh| EnergyReading {
            wh,
            context: sample.context.map(alloc::string::ToString::to_string),
            signed: sample.signed.and_then(Result::ok),
        });
        groups[slot].add(line, reading, prefer);
    }

    let readings: Vec<EnergyReading> = groups.into_iter().filter_map(EnergyGroup::total).collect();
    if let (true, Some(what)) = (readings.is_empty(), unattributable) {
        warnings.push(Warning::new(WarningKind::UnattributableReading, what));
    }
    let pick = |candidates: &mut dyn DoubleEndedIterator<Item = &EnergyReading>| {
        match prefer {
            Prefer::First => candidates.next(),
            Prefer::Last => candidates.next_back(),
        }
        .cloned()
    };
    preferred_context
        .and_then(|wanted| {
            pick(
                &mut readings
                    .iter()
                    .filter(|reading| reading.context.as_deref() == Some(wanted)),
            )
        })
        .or_else(|| pick(&mut readings.iter()))
}

/// The energy registers of one instant and context: the total, and the lines it is made of.
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
#[derive(Default)]
struct EnergyGroup {
    total: Option<EnergyReading>,
    lines: [Option<EnergyReading>; 3],
    /// A line was reported that could not be read, so the lines do not add up to the total.
    incomplete: bool,
}

#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
impl EnergyGroup {
    fn add(&mut self, line: Option<usize>, reading: Option<EnergyReading>, prefer: Prefer) {
        self.incomplete |= line.is_some() && reading.is_none();
        let slot = line.map_or(&mut self.total, |line| &mut self.lines[line]);
        if reading.is_some() && (slot.is_none() || prefer == Prefer::Last) {
            *slot = reading;
        }
    }

    fn total(self) -> Option<EnergyReading> {
        if self.total.is_some() || self.incomplete {
            return self.total;
        }
        self.lines
            .into_iter()
            .flatten()
            .map(Some)
            .reduce(|sum, line| {
                let (sum, line) = (sum?, line?);
                Some(EnergyReading {
                    wh: sum.wh.checked_add(line.wh)?,
                    context: sum.context,
                    // A signed record of one line is not the signed form of their sum.
                    signed: None,
                })
            })
            .flatten()
    }
}

/// One sample's register in Wh, or `None` with a warning when it cannot be read.
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
fn energy_in_wh(sample: &Sample<'_>, warnings: &mut Vec<Warning>) -> Option<Decimal> {
    let Some(value) = sample.value else {
        if let Some(text) = sample.unreadable_value {
            warnings.push(Warning::new(WarningKind::UnreadableReading, text));
        }
        return None;
    };
    let Some(exponent) = unit_exponent(sample.unit) else {
        warnings.push(Warning::new(
            WarningKind::UnknownEnergyUnit,
            sample.unit.unwrap_or_default(),
        ));
        return None;
    };
    // The multiplier scales the measurand; the unit is a separate conversion. Part 2 says so
    // explicitly, and applying them in the other order gives the same answer only because both
    // are powers of ten.
    let converted = value
        .checked_pow10(sample.multiplier.unwrap_or(0))
        .and_then(|scaled| scaled.checked_pow10(exponent));
    if converted.is_none() {
        warnings.push(Warning::new(
            WarningKind::UnrepresentableReading,
            alloc::format!("{value} with multiplier {}", sample.multiplier.unwrap_or(0)),
        ));
    }
    converted
}

/// How many powers of ten separate a unit from Wh, or `None` when the unit is not an energy
/// unit at all — at which point guessing would be worse than reporting nothing.
///
/// An absent unit means Wh: that is the schema default for an energy measurand in every
/// version. The comparison is case-insensitive because the field is free text in 2.x and
/// stations spell it `KWH`.
#[cfg(any(feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
fn unit_exponent(unit: Option<&str>) -> Option<i32> {
    match unit {
        None => Some(0),
        Some(unit) if unit.eq_ignore_ascii_case("wh") => Some(0),
        Some(unit) if unit.eq_ignore_ascii_case("kwh") => Some(3),
        Some(unit) if unit.eq_ignore_ascii_case("mwh") => Some(6),
        Some(_) => None,
    }
}

#[cfg(feature = "v1_6")]
mod v16_conversion {
    use super::{
        ChargingState, DomainEvent, EnergyReading, EventKind, Observed, Prefer, Sample,
        TransactionReport, energy_from_samples, measurements_from_samples, signed_from_samples,
    };
    use crate::types::{Decimal, IdToken};
    use crate::v1_6;
    use crate::version::Version;
    use alloc::string::ToString;
    use alloc::vec::Vec;

    /// The meter values a `StopTransaction` carries. 1.6 puts a whole transaction's signed
    /// records here, because there is no start message to put the begin one on.
    fn transaction_data(stop: &v1_6::StopTransactionRequest) -> &[v1_6::MeterValue] {
        stop.transaction_data.as_deref().unwrap_or_default()
    }

    /// 1.6 spells a sampled value as a *string*, so both of the things a sample can carry are
    /// parsed rather than decoded:
    ///
    /// * a measurement, which is a number in a string — one that is not a number yields no
    ///   reading at all, because the alternative, a `NaN`, poisons every total it reaches;
    /// * a signed meter value, which with `format: SignedData` is a whole JSON document in
    ///   that same string (OCA SMV §3.2.1).
    fn samples(values: &[v1_6::MeterValue]) -> impl Iterator<Item = Sample<'_>> {
        values.iter().enumerate().flat_map(|(index, entry)| {
            entry.sampled_value.iter().map(move |sample| {
                let signed = sample.signed_meter_value();
                // A `SignedData` sample's `value` is a JSON document by design: not an
                // unreadable measurement, but not a measurement at all.
                let measurement = signed.is_none().then(|| sample.value.parse::<Decimal>());
                Sample {
                    entry: index,
                    measurand: sample.measurand.as_ref().map(v1_6::Measurand::as_str),
                    unit: sample.unit.as_ref().map(v1_6::UnitOfMeasure::as_str),
                    multiplier: None,
                    context: sample.context.as_ref().map(v1_6::ReadingContext::as_str),
                    value: measurement.and_then(Result::ok),
                    unreadable_value: matches!(measurement, Some(Err(_)))
                        .then_some(sample.value.as_str()),
                    signed,
                    phase: sample.phase.as_ref().map(v1_6::Phase::as_str),
                    location: sample.location.as_ref().map(v1_6::Location::as_str),
                    timestamp: entry.timestamp,
                }
            })
        })
    }

    /// Maps an OCPP 1.6 station-originated request onto the common model.
    #[must_use]
    pub fn observe(request: &v1_6::CsRequest) -> Observed {
        let mut warnings = Vec::new();
        let event = match request {
            v1_6::CsRequest::BootNotification(boot) => DomainEvent::Booted {
                vendor: boot.charge_point_vendor.clone(),
                model: boot.charge_point_model.clone(),
                serial_number: boot
                    .charge_point_serial_number
                    .clone()
                    .or_else(|| boot.charge_box_serial_number.clone()),
                firmware_version: boot.firmware_version.clone(),
                reason: None,
            },
            v1_6::CsRequest::Heartbeat(_) => DomainEvent::Heartbeat,
            v1_6::CsRequest::StatusNotification(status) => DomainEvent::StatusChanged {
                evse_id: None,
                connector_id: Some(status.connector_id),
                status: status.status.as_str().to_string(),
                // The three statuses §7.7 defines in the words of the 2.x charging states. The
                // others are outside a transaction or say nothing about its energy.
                charging_state: match status.status {
                    v1_6::ChargePointStatus::Charging => Some(ChargingState::Charging),
                    v1_6::ChargePointStatus::SuspendedEV => Some(ChargingState::SuspendedEV),
                    v1_6::ChargePointStatus::SuspendedEVSE => Some(ChargingState::SuspendedEVSE),
                    _ => None,
                },
                error_code: Some(status.error_code.as_str().to_string()),
                timestamp: status.timestamp,
            },
            v1_6::CsRequest::Authorize(authorize) => DomainEvent::AuthorizeRequested {
                id_token: IdToken::tag(authorize.id_tag.clone()),
            },
            v1_6::CsRequest::StartTransaction(start) => {
                DomainEvent::Transaction(TransactionReport {
                    // 1.6 has connectors, not EVSEs, and says so rather than reporting one as
                    // the other: a CSMS addressing a 2.x-shaped inventory would otherwise aim
                    // at the wrong outlet.
                    connector_id: Some(start.connector_id),
                    id_token: Some(IdToken::tag(start.id_tag.clone())),
                    // 1.6 states meterStart and meterStop as whole Wh, so they are exact as
                    // they stand — there is no resolution claim to lose.
                    energy: Some(EnergyReading {
                        wh: Decimal::from(start.meter_start),
                        context: Some("Transaction.Begin".to_string()),
                        signed: None,
                    }),
                    ..TransactionReport::new(EventKind::Started, start.timestamp)
                })
            }
            v1_6::CsRequest::StopTransaction(stop) => DomainEvent::Transaction(TransactionReport {
                transaction_id: Some(stop.transaction_id.to_string()),
                stopped_reason: stop
                    .reason
                    .as_ref()
                    .map(|reason| reason.as_str().to_string()),
                // `meterStop` is the meter's own register, which in the OCA's example
                // message is its *lifetime* total while the signed record beside it reports
                // the session. They are not the same quantity; see `crate::metering`.
                energy: Some(EnergyReading {
                    wh: Decimal::from(stop.meter_stop),
                    context: Some("Transaction.End".to_string()),
                    signed: None,
                }),
                signed: signed_from_samples(samples(transaction_data(stop)), &mut warnings),
                measurements: measurements_from_samples(
                    samples(transaction_data(stop)),
                    &mut warnings,
                ),
                ..TransactionReport::new(EventKind::Ended, stop.timestamp)
            }),
            v1_6::CsRequest::MeterValues(values) => DomainEvent::MeterValues {
                evse_id: None,
                connector_id: Some(values.connector_id),
                transaction_id: values.transaction_id.map(|id| id.to_string()),
                measurements: measurements_from_samples(
                    samples(&values.meter_value),
                    &mut warnings,
                ),
                energy: energy_from_samples(
                    samples(&values.meter_value),
                    Prefer::Last,
                    None,
                    &mut warnings,
                ),
                signed: signed_from_samples(samples(&values.meter_value), &mut warnings),
                timestamp: values.meter_value.iter().map(|entry| entry.timestamp).max(),
            },
            v1_6::CsRequest::SecurityEventNotification(security) => DomainEvent::SecurityEvent {
                event_type: security.r#type.clone(),
                timestamp: security.timestamp,
                info: security.tech_info.clone(),
            },
            v1_6::CsRequest::FirmwareStatusNotification(status) => DomainEvent::FirmwareStatus {
                status: status.status.as_str().to_string(),
            },
            other => DomainEvent::Other {
                action: other.action().as_str().to_string(),
            },
        };
        Observed::new(Version::V1_6, event, warnings)
    }
}

#[cfg(feature = "v1_6")]
pub use v16_conversion::observe as observe_v16;

/// Generates the 2.x conversions, which differ only in the module they name.
#[cfg(any(feature = "v2_0_1", feature = "v2_1"))]
macro_rules! observe_2x {
    // The two expansions are otherwise identical, so each gets a module of its own rather
    // than a set of names spelled twice.
    ($module:ident, $version:expr, $wrapper:ident, $name:ident) => {
        mod $wrapper {
            use super::{
                ChargingState, DomainEvent, EventKind, Observed, Prefer, Sample, TransactionReport,
                Warning, WarningKind, energy_from_samples, measurements_from_samples,
                signed_from_samples,
            };
            use crate::types::IdToken;
            use crate::version::Version;
            use alloc::vec::Vec;

            /// One sampled value of this version, reduced to what the energy extraction reads.
            fn samples(values: &[crate::$module::MeterValue]) -> impl Iterator<Item = Sample<'_>> {
                use crate::$module as v;
                values.iter().enumerate().flat_map(|(index, entry)| {
                    entry.sampled_value.iter().map(move |sample| Sample {
                        entry: index,
                        measurand: sample.measurand.as_ref().map(v::Measurand::as_str),
                        unit: sample
                            .unit_of_measure
                            .as_ref()
                            .and_then(|unit| unit.unit.as_deref()),
                        multiplier: sample
                            .unit_of_measure
                            .as_ref()
                            .and_then(|unit| unit.multiplier),
                        context: sample.context.as_ref().map(v::ReadingContext::as_str),
                        value: Some(sample.value),
                        // 2.x types a measurement as a JSON number, so there is no such
                        // thing as one that does not parse.
                        unreadable_value: None,
                        signed: sample
                            .signed_meter_value
                            .as_ref()
                            .map(|value| Ok(value.into())),
                        phase: sample.phase.as_ref().map(v::Phase::as_str),
                        location: sample.location.as_ref().map(v::Location::as_str),
                        timestamp: entry.timestamp,
                    })
                })
            }

            fn id_token(token: &crate::$module::IdToken) -> IdToken {
                IdToken::new(token.id_token.clone(), token.r#type.as_str())
            }

            /// Maps a station-originated request onto the common model.
            #[must_use]
            #[allow(clippy::too_many_lines)]
            pub fn observe(request: &crate::$module::CsRequest) -> Observed {
                use crate::$module as v;
                use alloc::string::ToString as _;
                let mut warnings = Vec::new();
                let event = match request {
                    v::CsRequest::BootNotification(boot) => DomainEvent::Booted {
                        vendor: boot.charging_station.vendor_name.clone(),
                        model: boot.charging_station.model.clone(),
                        serial_number: boot.charging_station.serial_number.clone(),
                        firmware_version: boot.charging_station.firmware_version.clone(),
                        reason: Some(boot.reason.as_str().to_string()),
                    },
                    v::CsRequest::Heartbeat(_) => DomainEvent::Heartbeat,
                    v::CsRequest::StatusNotification(status) => DomainEvent::StatusChanged {
                        evse_id: Some(status.evse_id),
                        connector_id: Some(status.connector_id),
                        status: status.connector_status.as_str().to_string(),
                        charging_state: None,
                        error_code: None,
                        timestamp: Some(status.timestamp),
                    },
                    v::CsRequest::Authorize(authorize) => DomainEvent::AuthorizeRequested {
                        id_token: id_token(&authorize.id_token),
                    },
                    v::CsRequest::TransactionEvent(event) => {
                        let entries: &[v::MeterValue] =
                            event.meter_value.as_deref().unwrap_or_default();
                        let info = &event.transaction_info;
                        // Which reading an event means depends on which end of the transaction it
                        // is: an `Ended` event carrying both a periodic sample and the closing
                        // one must bill the closing one.
                        let (kind, prefer, context) = match event.event_type {
                            v::TransactionEventEnum::Started => {
                                (EventKind::Started, Prefer::First, Some("Transaction.Begin"))
                            }
                            v::TransactionEventEnum::Ended => {
                                (EventKind::Ended, Prefer::Last, Some("Transaction.End"))
                            }
                            _ => (EventKind::Updated, Prefer::Last, None),
                        };
                        let trigger = &event.trigger_reason;
                        // Any other message may leave the state out: it is unchanged, or there is
                        // no cable yet and so no state.
                        if info.charging_state.is_none()
                            && matches!(
                                trigger,
                                v::TriggerReason::CablePluggedIn
                                    | v::TriggerReason::ChargingStateChanged
                            )
                        {
                            warnings.push(Warning::new(
                                WarningKind::MissingChargingState,
                                trigger.as_str(),
                            ));
                        }
                        let stopping = kind == EventKind::Ended
                            || *trigger == v::TriggerReason::StopAuthorized;
                        DomainEvent::Transaction(TransactionReport {
                            transaction_id: Some(info.transaction_id.clone()),
                            evse_id: event.evse.as_ref().map(|evse| evse.id),
                            connector_id: event.evse.as_ref().and_then(|evse| evse.connector_id),
                            charging_state: info
                                .charging_state
                                .as_ref()
                                .map(|state| ChargingState::from_wire(state.as_str())),
                            seq_no: Some(event.seq_no),
                            id_token: event.id_token.as_ref().filter(|_| !stopping).map(id_token),
                            offline: event.offline.unwrap_or(false),
                            energy: energy_from_samples(
                                samples(entries),
                                prefer,
                                context,
                                &mut warnings,
                            ),
                            signed: signed_from_samples(samples(entries), &mut warnings),
                            measurements: measurements_from_samples(
                                samples(entries),
                                &mut warnings,
                            ),
                            stopped_reason: info
                                .stopped_reason
                                .as_ref()
                                .map(|reason| reason.as_str().to_string()),
                            ..TransactionReport::new(kind, event.timestamp)
                        })
                    }
                    v::CsRequest::MeterValues(values) => {
                        DomainEvent::MeterValues {
                            evse_id: Some(values.evse_id),
                            // 2.x's `MeterValuesRequest` names an EVSE and no connector.
                            connector_id: None,
                            transaction_id: None,
                            measurements: measurements_from_samples(
                                samples(&values.meter_value),
                                &mut warnings,
                            ),
                            energy: energy_from_samples(
                                samples(&values.meter_value),
                                Prefer::Last,
                                None,
                                &mut warnings,
                            ),
                            signed: signed_from_samples(
                                samples(&values.meter_value),
                                &mut warnings,
                            ),
                            timestamp: values.meter_value.iter().map(|entry| entry.timestamp).max(),
                        }
                    }
                    v::CsRequest::SecurityEventNotification(security) => {
                        DomainEvent::SecurityEvent {
                            event_type: security.r#type.clone(),
                            timestamp: security.timestamp,
                            info: security.tech_info.clone(),
                        }
                    }
                    v::CsRequest::FirmwareStatusNotification(status) => {
                        DomainEvent::FirmwareStatus {
                            status: status.status.as_str().to_string(),
                        }
                    }
                    other => DomainEvent::Other {
                        action: other.action().as_str().to_string(),
                    },
                };
                Observed::new($version, event, warnings)
            }
        }

        pub use $wrapper::observe as $name;
    };
}

#[cfg(feature = "v2_0_1")]
observe_2x!(v2_0_1, Version::V2_0_1, v201_conversion, observe_v201);
#[cfg(feature = "v2_1")]
observe_2x!(v2_1, Version::V2_1, v21_conversion, observe_v21);

/// Turns a domain event into the ledger's neutral shape, when it is transaction-related.
///
/// The bridge between [`DomainEvent`] and [`Ledger`](super::ledger::Ledger): one call, and a
/// CSMS has an idempotent transaction record regardless of which version the station speaks.
/// Every version reaches the ledger through this one funnel, which is why supporting a fourth
/// would not mean a fourth copy of the accounting.
#[must_use]
pub fn to_ledger_event(
    identity: &crate::types::Identity,
    observed: &Observed,
) -> Option<super::ledger::TransactionEvent> {
    to_ledger_event_inner(identity, observed, None)
}

/// [`to_ledger_event`], supplying the transaction id the CSMS itself assigned.
///
/// OCPP 1.6 assigns the transaction id in `StartTransaction.conf` — *after* the request has
/// been observed — so the start event carries none, and with it the meter register the
/// transaction began at cannot be placed. A 1.6 CSMS calls this from the handler that chose
/// the id.
///
/// It matters more than it looks. Without the start event, the first periodic `MeterValues`
/// becomes the ledger's start reading, and every 1.6 session is billed from a register taken
/// minutes after the car began charging. On 2.x the id is already in the event and this
/// behaves exactly like [`to_ledger_event`].
#[must_use]
pub fn to_ledger_event_with_id(
    identity: &crate::types::Identity,
    observed: &Observed,
    transaction_id: &str,
) -> Option<super::ledger::TransactionEvent> {
    to_ledger_event_inner(identity, observed, Some(transaction_id))
}

fn to_ledger_event_inner(
    identity: &crate::types::Identity,
    observed: &Observed,
    assigned: Option<&str>,
) -> Option<super::ledger::TransactionEvent> {
    use super::ledger::TransactionEvent;

    match &observed.event {
        DomainEvent::Transaction(report) => {
            let id = report.transaction_id.as_deref().or(assigned)?;
            Some(TransactionEvent {
                evse_id: report.evse_id,
                connector_id: report.connector_id,
                offline: report.offline,
                meter_wh: report.energy.as_ref().map(|reading| reading.wh),
                signed: report.signed.clone(),
                id_token: report.id_token.clone(),
                stopped_reason: report.stopped_reason.clone(),
                ..TransactionEvent::new(
                    identity.clone(),
                    id,
                    report.seq_no.unwrap_or(0),
                    report.kind,
                    report.timestamp,
                )
            })
        }
        // 1.6 reports mid-transaction readings as `MeterValues` with a `transactionId`: it has
        // no other message for them. A 2.x `MeterValues` names no transaction and stays out.
        DomainEvent::MeterValues {
            transaction_id: Some(id),
            evse_id,
            connector_id,
            energy,
            signed,
            timestamp: Some(timestamp),
            ..
        } => Some(TransactionEvent {
            evse_id: *evse_id,
            connector_id: *connector_id,
            meter_wh: energy.as_ref().map(|reading| reading.wh),
            signed: signed.clone(),
            ..TransactionEvent::new(
                identity.clone(),
                id.as_str(),
                0,
                EventKind::Updated,
                *timestamp,
            )
        }),
        _ => None,
    }
}

/// Every action that maps to something other than [`DomainEvent::Other`].
///
/// Checked rather than asserted: `tests/domain_events.rs` generates a schema-valid request for
/// every action of every version and confirms that it maps to a modelled event exactly when
/// this list says it does, so an action the code generator adds cannot quietly go unmodelled.
pub const COVERED_ACTIONS: &[&str] = &[
    "Authorize",
    "BootNotification",
    "FirmwareStatusNotification",
    "Heartbeat",
    "MeterValues",
    "SecurityEventNotification",
    "StartTransaction",
    "StatusNotification",
    "StopTransaction",
    "TransactionEvent",
];

#[cfg(all(test, feature = "v1_6", feature = "v2_0_1", feature = "v2_1"))]
mod tests {
    use super::*;
    use crate::decimal;
    use crate::{v1_6, v2_1};

    #[test]
    fn a_boot_looks_the_same_in_16_and_21() {
        let legacy = observe_v16(&v1_6::CsRequest::BootNotification(
            v1_6::BootNotificationRequest::new("ACME", "Model-1").with_firmware_version("1.2.3"),
        ));
        let modern = observe_v21(&v2_1::CsRequest::BootNotification(
            v2_1::BootNotificationRequest::new(
                v2_1::ChargingStation::new("Model-1", "ACME").with_firmware_version("1.2.3"),
                v2_1::BootReason::PowerUp,
            ),
        ));

        let DomainEvent::Booted {
            vendor,
            model,
            firmware_version,
            ..
        } = &legacy.event
        else {
            panic!("{:?}", legacy.event)
        };
        assert_eq!(vendor, "ACME");
        assert_eq!(model, "Model-1");
        assert_eq!(firmware_version.as_deref(), Some("1.2.3"));

        let DomainEvent::Booted {
            vendor,
            model,
            reason,
            ..
        } = &modern.event
        else {
            panic!("{:?}", modern.event)
        };
        assert_eq!(vendor, "ACME");
        assert_eq!(model, "Model-1");
        // 2.x adds the reason; 1.6 has none, and the model says so rather than inventing one.
        assert_eq!(reason.as_deref(), Some("PowerUp"));
        assert_eq!(legacy.version, Version::V1_6);
        assert_eq!(modern.version, Version::V2_1);
    }

    /// One kilowatt-hour is a thousand watt-hours and a `multiplier` of 3 is a thousand on
    /// top of that. Missing either is a factor-1000 error in someone's invoice, and both are
    /// applied by moving the decimal point, so the answer is exact.
    #[test]
    fn kwh_and_the_multiplier_are_both_applied_and_neither_rounds() {
        let sample = |value: crate::types::Decimal, unit: v2_1::UnitOfMeasure| {
            let request = v2_1::MeterValuesRequest::new(
                1,
                alloc::vec![v2_1::MeterValue::new(
                    alloc::vec![
                        v2_1::SampledValue::new(value)
                            .with_measurand(v2_1::Measurand::EnergyActiveImportRegister)
                            .with_unit_of_measure(unit)
                    ],
                    DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
                )],
            );
            let observed = observe_v21(&v2_1::CsRequest::MeterValues(request));
            let DomainEvent::MeterValues { energy, .. } = observed.event else {
                panic!("expected MeterValues")
            };
            energy
        };

        let kwh = v2_1::UnitOfMeasure::new().with_unit("kWh");
        let reading = sample(crate::decimal!(2935.600), kwh.clone()).expect("a reading");
        // 2935.600 kWh is 2935600 Wh exactly. The scale follows the point: three decimals
        // of a kilowatt-hour *are* whole watt-hours, so the resolution claim is carried
        // across the unit change rather than invented or lost.
        assert_eq!(reading.wh.to_string(), "2935600");

        // multiplier 3 on top of kWh: 1.5 → 1500 kWh → 1500000 Wh.
        let scaled = sample(
            crate::decimal!(1.5),
            v2_1::UnitOfMeasure::new()
                .with_unit("kWh")
                .with_multiplier(3),
        )
        .expect("a reading");
        assert_eq!(scaled.wh.to_string(), "1500000");

        // A unit that is not an energy unit at all yields nothing, rather than a number that
        // is silently a thousand times wrong.
        assert!(
            sample(
                crate::decimal!(1),
                v2_1::UnitOfMeasure::new().with_unit("A")
            )
            .is_none()
        );

        // …and it costs nothing else: a usable reading after an unusable one still arrives.
        let mixed = v2_1::MeterValuesRequest::new(
            1,
            alloc::vec![v2_1::MeterValue::new(
                alloc::vec![
                    v2_1::SampledValue::new(crate::decimal!(1))
                        .with_measurand(v2_1::Measurand::EnergyActiveImportRegister)
                        .with_unit_of_measure(v2_1::UnitOfMeasure::new().with_unit("A")),
                    v2_1::SampledValue::new(crate::decimal!(4500.5))
                        .with_measurand(v2_1::Measurand::EnergyActiveImportRegister),
                ],
                DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
            )],
        );
        let observed = observe_v21(&v2_1::CsRequest::MeterValues(mixed));
        let DomainEvent::MeterValues { energy, .. } = observed.event else {
            panic!("expected MeterValues")
        };
        assert_eq!(energy.unwrap().wh.to_string(), "4500.5");
    }

    /// An `Ended` event may carry a periodic sample as well as the closing one. Billing the
    /// first reading in the array would bill the wrong end of the transaction.
    #[test]
    fn the_closing_reading_wins_on_an_ended_event() {
        let reading = |value, context| {
            v2_1::SampledValue::new(value)
                .with_measurand(v2_1::Measurand::EnergyActiveImportRegister)
                .with_context(context)
        };
        let request = v2_1::TransactionEventRequest::new(
            v2_1::TransactionEventEnum::Ended,
            DateTime::parse("2024-01-01T01:00:00Z").unwrap(),
            v2_1::TriggerReason::StopAuthorized,
            2,
            v2_1::Transaction::new("tx-1"),
        )
        .with_meter_value(alloc::vec![v2_1::MeterValue::new(
            alloc::vec![
                reading(crate::decimal!(4100), v2_1::ReadingContext::SamplePeriodic),
                reading(
                    crate::decimal!(7300.250),
                    v2_1::ReadingContext::TransactionEnd
                ),
            ],
            DateTime::parse("2024-01-01T01:00:00Z").unwrap(),
        )]);

        let observed = observe_v21(&v2_1::CsRequest::TransactionEvent(request));
        let report = observed.event.transaction().unwrap();
        let reading = report.energy.as_ref().expect("a closing reading");
        assert_eq!(reading.wh.to_string(), "7300.250");
        assert_eq!(reading.context.as_deref(), Some("Transaction.End"));
    }

    /// 1.6 spells a sampled value as a string, so it can be anything at all. Turning an
    /// unparseable one into a `NaN` — the obvious shortcut — poisons every total it reaches
    /// and compares unequal to itself.
    #[test]
    fn an_unparseable_16_reading_is_skipped_rather_than_becoming_a_nan() {
        let values = alloc::vec![v1_6::MeterValue::new(
            DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
            alloc::vec![
                v1_6::SampledValue::new("not a number")
                    .with_measurand(v1_6::Measurand::EnergyActiveImportRegister),
                v1_6::SampledValue::new("4500.5")
                    .with_measurand(v1_6::Measurand::EnergyActiveImportRegister),
            ],
        )];
        let observed = observe_v16(&v1_6::CsRequest::MeterValues(
            v1_6::MeterValuesRequest::new(1, values),
        ));
        let DomainEvent::MeterValues {
            energy,
            measurements,
            ..
        } = &observed.event
        else {
            panic!("{:?}", observed.event)
        };
        // The unparseable one is not a measurement; it is a warning.
        assert_eq!(measurements.len(), 1);
        assert_eq!(energy.as_ref().unwrap().wh.to_string(), "4500.5");
    }

    /// 1.6 hands the transaction id back in `StartTransaction.conf`, so the start event —
    /// and the register the transaction began at — can only be placed once the CSMS has
    /// chosen one. Left unplaced, the first periodic `MeterValues` silently becomes the
    /// start reading and the session is billed from the wrong register.
    #[test]
    fn a_16_start_reaches_the_ledger_once_the_csms_has_assigned_an_id() {
        let identity = crate::types::Identity::new("CS-0001").unwrap();
        let start = v1_6::StartTransactionRequest::new(
            1,
            "CARD-1",
            2_935_600,
            DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
        );
        let observed = observe_v16(&v1_6::CsRequest::StartTransaction(start));

        // Without the id there is nothing to file the event under, and it says so.
        assert!(to_ledger_event(&identity, &observed).is_none());

        let event = to_ledger_event_with_id(&identity, &observed, "42").expect("a start event");
        let mut ledger = super::super::ledger::Ledger::new();
        let _ = ledger.ingest_unsequenced(&event);

        let stop = v1_6::StopTransactionRequest::new(
            2_952_100,
            DateTime::parse("2024-01-01T01:00:00Z").unwrap(),
            42,
        );
        let observed = observe_v16(&v1_6::CsRequest::StopTransaction(stop));
        let _ = ledger
            .ingest_unsequenced(&to_ledger_event(&identity, &observed).expect("a stop event"));

        let record = ledger.transaction(&identity, "42").unwrap();
        assert_eq!(
            record.energy().unwrap().unverified_wh().to_string(),
            "16500"
        );
    }

    /// The ledger's claim about 1.6 is that `StartTransaction` / `MeterValues` /
    /// `StopTransaction` fold into one shape. 1.6 has no transaction-event message, so a
    /// mid-transaction reading arrives as `MeterValues` naming a `transactionId` — and if the
    /// funnel drops it, the claim is not true and a session's periodic readings never reach
    /// the record.
    #[test]
    fn a_16_meter_values_message_naming_a_transaction_folds_into_the_ledger() {
        let identity = crate::types::Identity::new("CS-0001").unwrap();
        let mut ledger = super::super::ledger::Ledger::new();

        let start = observe_v16(&v1_6::CsRequest::StartTransaction(
            v1_6::StartTransactionRequest::new(
                1,
                "CARD-1",
                1_000,
                DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
            ),
        ));
        let _ =
            ledger.ingest_unsequenced(&to_ledger_event_with_id(&identity, &start, "42").unwrap());

        let periodic = observe_v16(&v1_6::CsRequest::MeterValues(
            v1_6::MeterValuesRequest::new(
                1,
                alloc::vec![v1_6::MeterValue::new(
                    DateTime::parse("2024-01-01T00:30:00Z").unwrap(),
                    alloc::vec![
                        v1_6::SampledValue::new("4500.5")
                            .with_measurand(v1_6::Measurand::EnergyActiveImportRegister),
                    ],
                )],
            )
            .with_transaction_id(42),
        ));
        let event = to_ledger_event(&identity, &periodic).expect("a mid-transaction reading");
        assert_eq!(event.kind, super::super::ledger::EventKind::Updated);
        let _ = ledger.ingest_unsequenced(&event);

        let record = ledger.transaction(&identity, "42").unwrap();
        assert_eq!(record.events(), 2);
        assert!(record.is_open());
        // The periodic reading is the running stop register until the real one arrives.
        assert_eq!(record.meter_stop_wh.unwrap().to_string(), "4500.5");
        assert_eq!(
            record.energy().unwrap().unverified_wh().to_string(),
            "3500.5"
        );

        // A 2.x `MeterValues` names no transaction and must stay out of the ledger — there is
        // no transaction it could belong to.
        let orphan = observe_v21(&v2_1::CsRequest::MeterValues(
            v2_1::MeterValuesRequest::new(
                1,
                alloc::vec![v2_1::MeterValue::new(
                    alloc::vec![v2_1::SampledValue::new(crate::decimal!(1))],
                    DateTime::parse("2024-01-01T00:30:00Z").unwrap(),
                )],
            ),
        ));
        assert!(to_ledger_event(&identity, &orphan).is_none());
    }

    /// The quietest failure in the stack: a station that *says* it is sending signed meter
    /// data and sends something unparseable looks, through the funnel alone, exactly like a
    /// station sending none — and the operator finds out when a month of sessions turns out
    /// to be unbillable. It is reported rather than dropped.
    #[test]
    fn a_station_that_claims_to_sign_and_does_not_is_reported() {
        let values = alloc::vec![v1_6::MeterValue::new(
            DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
            alloc::vec![
                v1_6::SampledValue::new("this is not a JSON document")
                    .with_format(v1_6::ValueFormat::SignedData)
                    .with_measurand(v1_6::Measurand::EnergyActiveImportRegister),
                v1_6::SampledValue::new("4500.5")
                    .with_measurand(v1_6::Measurand::EnergyActiveImportRegister),
            ],
        )];
        let observed = observe_v16(&v1_6::CsRequest::MeterValues(
            v1_6::MeterValuesRequest::new(1, values),
        ));

        // The good sample still gets through — one broken sample does not cost the message.
        let DomainEvent::MeterValues { energy, signed, .. } = &observed.event else {
            panic!("{:?}", observed.event)
        };
        assert_eq!(energy.as_ref().unwrap().wh.to_string(), "4500.5");
        assert!(signed.is_empty(), "{signed:?}");

        assert_eq!(observed.warnings.len(), 1);
        assert_eq!(observed.warnings[0].kind, WarningKind::UnreadableSignedData);
        assert!(
            observed.warnings[0]
                .to_string()
                .starts_with("unreadable signed data:")
        );
    }

    /// The other two quiet ones: a 1.6 reading that is not a number, and an energy register
    /// in a unit that is not an energy unit. Assuming Wh for the second would be a
    /// factor-1000 error in an invoice, so it is refused — and said out loud.
    #[test]
    fn a_malformed_reading_and_an_impossible_unit_are_both_reported() {
        let values = alloc::vec![v1_6::MeterValue::new(
            DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
            alloc::vec![
                v1_6::SampledValue::new("twelve")
                    .with_measurand(v1_6::Measurand::EnergyActiveImportRegister),
                v1_6::SampledValue::new("7")
                    .with_measurand(v1_6::Measurand::EnergyActiveImportRegister)
                    .with_unit(v1_6::UnitOfMeasure::A),
                // Not an energy register, but carried as a measurement — so reported too.
                v1_6::SampledValue::new("nonsense").with_measurand(v1_6::Measurand::Voltage),
            ],
        )];
        let observed = observe_v16(&v1_6::CsRequest::MeterValues(
            v1_6::MeterValuesRequest::new(1, values),
        ));

        let DomainEvent::MeterValues { energy, .. } = &observed.event else {
            panic!("{:?}", observed.event)
        };
        assert!(energy.is_none(), "neither sample yields a register");
        let kinds: Vec<WarningKind> = observed.warnings.iter().map(|w| w.kind).collect();
        assert_eq!(
            kinds,
            alloc::vec![
                // The voltage, from the measurements…
                WarningKind::UnreadableReading,
                // …then the two energy registers.
                WarningKind::UnreadableReading,
                WarningKind::UnknownEnergyUnit,
            ]
        );
        assert_eq!(observed.warnings[0].detail, "nonsense");
        assert_eq!(observed.warnings[1].detail, "twelve");
        assert_eq!(observed.warnings[2].detail, "A");
    }

    /// A conforming message raises nothing. The warnings are worth logging precisely because
    /// they are rare.
    #[test]
    fn a_well_formed_message_warns_about_nothing() {
        let observed = observe_v21(&v2_1::CsRequest::Heartbeat(v2_1::HeartbeatRequest::new()));
        assert!(observed.warnings.is_empty(), "{:?}", observed.warnings);
    }

    /// `chargingState` is the one fact a meter reading cannot supply, and it decides money: a
    /// register sitting at zero is a taper if the station says `Charging` and an occupancy fee
    /// if it says `SuspendedEV`. It has to survive the funnel, along with the EVSE the
    /// session is at — a CDR names the point it happened at.
    #[test]
    fn the_charging_state_and_the_evse_survive_the_funnel() {
        let request = v2_1::TransactionEventRequest::new(
            v2_1::TransactionEventEnum::Updated,
            DateTime::parse("2024-01-01T00:30:00Z").unwrap(),
            v2_1::TriggerReason::MeterValuePeriodic,
            3,
            v2_1::Transaction::new("tx-1").with_charging_state(v2_1::ChargingState::SuspendedEV),
        )
        .with_evse(v2_1::EVSE::new(2).with_connector_id(1));

        let observed = observe_v21(&v2_1::CsRequest::TransactionEvent(request));
        let report = observed.event.transaction().unwrap();
        assert_eq!(report.charging_state, Some(ChargingState::SuspendedEV));
        assert_eq!(report.evse_id, Some(2));
        assert_eq!(report.connector_id, Some(1));

        // 1.6 has connectors and no EVSEs, and reports that rather than passing one off as
        // the other — a CSMS addressing a 2.x inventory would aim at the wrong outlet.
        let start = observe_v16(&v1_6::CsRequest::StartTransaction(
            v1_6::StartTransactionRequest::new(
                2,
                "CARD-1",
                0,
                DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
            ),
        ));
        let report = start.event.transaction().unwrap();
        assert_eq!(report.evse_id, None);
        assert_eq!(report.connector_id, Some(2));
        assert_eq!(report.charging_state, None);

        // …and the point reaches the ledger, from whichever message named it.
        let identity = crate::types::Identity::new("CS-0001").unwrap();
        let mut ledger = super::super::ledger::Ledger::new();
        let _ =
            ledger.ingest_unsequenced(&to_ledger_event_with_id(&identity, &start, "42").unwrap());
        let record = ledger.transaction(&identity, "42").unwrap();
        assert_eq!(record.connector_id, Some(2));
        assert_eq!(record.evse_id, None);
    }

    /// The Open Charge Alliance's own example message, end to end.
    ///
    /// It is worth reading closely: `meterStop` is `108814` — the meter's **lifetime**
    /// register in Wh — while the signed records beside it report the transaction running
    /// `0.000 → 0.636` kWh. A CSMS billing `meterStop − meterStart` is not billing a slightly
    /// different number, it is billing a different register. Both reach the ledger, and they
    /// stay apart.
    #[test]
    fn the_oca_example_message_reaches_the_ledger_through_the_funnel() {
        const BEGIN: &str = "{\"signedMeterData\": \"T0NNRnx7IlJEIjpbeyJSViI6MC4wMDAsIlJJIjoiMS1iOjEuOC4wIn1dfQ==\", \"encodingMethod\": \"OCMF\", \"publicKey\": \"MzA1OTMwMTMwNjA3MkE4NjQ4Q0UzRDAyMDEwNjA4MkE4NjQ4Q0UzRDAzMDEwNw==\"}";
        const END: &str = "{\"signedMeterData\": \"T0NNRnx7IlJEIjpbeyJSViI6MC42MzYsIlJJIjoiMS1iOjEuOC4wIn1dfQ==\", \"encodingMethod\": \"OCMF\", \"publicKey\": \"MzA1OTMwMTMwNjA3MkE4NjQ4Q0UzRDAyMDEwNjA4MkE4NjQ4Q0UzRDAzMDEwNw==\"}";

        let signed = |document: &str, context| {
            v1_6::SampledValue::new(document)
                .with_format(v1_6::ValueFormat::SignedData)
                .with_measurand(v1_6::Measurand::EnergyActiveImportRegister)
                .with_context(context)
        };
        let stop = v1_6::StopTransactionRequest::new(
            108_814,
            DateTime::parse("2024-01-01T01:00:00Z").unwrap(),
            42,
        )
        .with_transaction_data(alloc::vec![v1_6::MeterValue::new(
            DateTime::parse("2024-01-01T01:00:00Z").unwrap(),
            alloc::vec![
                signed(BEGIN, v1_6::ReadingContext::TransactionBegin),
                signed(END, v1_6::ReadingContext::TransactionEnd),
            ],
        )]);

        let identity = crate::types::Identity::new("CS-0001").unwrap();
        let observed = observe_v16(&v1_6::CsRequest::StopTransaction(stop));
        let event = to_ledger_event(&identity, &observed).expect("a stop event");
        let mut ledger = super::super::ledger::Ledger::new();
        let _ = ledger.ingest_unsequenced(&event);
        let record = ledger.transaction(&identity, "42").unwrap();

        // 1.6 has no start message to carry a signed record, so both arrive here.
        assert_eq!(record.signed.len(), 2);
        let end = record
            .signed_with_context("Transaction.End")
            .next()
            .expect("the end record");
        assert_eq!(end.value.encoding_method.as_deref(), Some("OCMF"));
        assert_eq!(
            end.measurand.as_deref(),
            Some("Energy.Active.Import.Register")
        );
        // Verbatim: the signature covers these bytes, so nothing re-encoded them.
        assert_eq!(
            end.value.signed_meter_data,
            "T0NNRnx7IlJEIjpbeyJSViI6MC42MzYsIlJJIjoiMS1iOjEuOC4wIn1dfQ=="
        );
        // The key field is Base64 over uppercase hex, the shape the example message uses.
        let key = end.value.public_key().unwrap().unwrap();
        assert_eq!(key.shape, crate::metering::PublicKeyShape::PrintedHex);
        assert_eq!(&key.bytes[..2], &[0x30, 0x59]);

        // …and the protocol's own register is still there, still a different quantity.
        assert_eq!(record.meter_stop_wh.unwrap().to_string(), "108814");
    }

    /// A `SignedData` value is a JSON document, not a measurement. Reading it as one — which
    /// is what the field is for everywhere else — must not produce a number.
    #[test]
    fn a_signed_data_value_is_never_mistaken_for_a_reading() {
        let values = alloc::vec![v1_6::MeterValue::new(
            DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
            alloc::vec![
                v1_6::SampledValue::new("{\"signedMeterData\":\"T0NNRnw=\"}")
                    .with_format(v1_6::ValueFormat::SignedData)
                    .with_measurand(v1_6::Measurand::EnergyActiveImportRegister),
                v1_6::SampledValue::new("4500.5")
                    .with_measurand(v1_6::Measurand::EnergyActiveImportRegister),
            ],
        )];
        let observed = observe_v16(&v1_6::CsRequest::MeterValues(
            v1_6::MeterValuesRequest::new(1, values),
        ));
        let DomainEvent::MeterValues { energy, signed, .. } = &observed.event else {
            panic!("{:?}", observed.event)
        };
        assert_eq!(energy.as_ref().unwrap().wh.to_string(), "4500.5");
        assert_eq!(signed.len(), 1);
        assert_eq!(signed[0].value.signed_meter_data, "T0NNRnw=");
    }

    /// Where calibration law applies, the signed register is the billing basis. It reaches
    /// the ledger through the same funnel as everything else, untouched.
    #[test]
    fn a_signed_register_reaches_the_ledger_record() {
        let identity = crate::types::Identity::new("CS-0001").unwrap();
        let signed = v2_1::SignedMeterValue::new("BASE64-OCMF", "OCMF")
            .with_public_key("MzA1OQ==")
            .with_signing_method("ECDSA-secp256r1-SHA256");
        let request = v2_1::TransactionEventRequest::new(
            v2_1::TransactionEventEnum::Ended,
            DateTime::parse("2024-01-01T01:00:00Z").unwrap(),
            v2_1::TriggerReason::StopAuthorized,
            1,
            v2_1::Transaction::new("tx-1"),
        )
        .with_meter_value(alloc::vec![v2_1::MeterValue::new(
            alloc::vec![
                v2_1::SampledValue::new(crate::decimal!(7300.250))
                    .with_measurand(v2_1::Measurand::EnergyActiveImportRegister)
                    .with_context(v2_1::ReadingContext::TransactionEnd)
                    .with_signed_meter_value(signed)
            ],
            DateTime::parse("2024-01-01T01:00:00Z").unwrap(),
        )]);

        let observed = observe_v21(&v2_1::CsRequest::TransactionEvent(request));
        let event = to_ledger_event(&identity, &observed).expect("transaction event");
        let mut ledger = super::super::ledger::Ledger::new();
        let _ = ledger.ingest(&event);
        let record = ledger.transaction(&identity, "tx-1").unwrap();
        let signed = record
            .signed_with_context("Transaction.End")
            .next()
            .expect("the signed reading");
        assert_eq!(signed.value.signed_meter_data, "BASE64-OCMF");
        assert_eq!(signed.value.encoding_method.as_deref(), Some("OCMF"));
        assert_eq!(
            signed.value.signing_method.as_deref(),
            Some("ECDSA-secp256r1-SHA256")
        );
        // And the public-key field is readable rather than an opaque string.
        assert_eq!(
            signed.value.public_key_bytes().unwrap().unwrap(),
            alloc::vec![0x30, 0x59]
        );
        assert_eq!(record.meter_stop_wh.unwrap().to_string(), "7300.250");

        // The register on the sample is not the billable value; the record beside it is.
        // Both reach the ledger, and the ledger keeps them apart.
        assert_eq!(record.signed.len(), 1);
    }

    #[test]
    fn a_21_transaction_event_becomes_a_ledger_entry() {
        let identity = crate::types::Identity::new("CS-0001").unwrap();
        let request = v2_1::TransactionEventRequest::new(
            v2_1::TransactionEventEnum::Started,
            DateTime::parse("2024-01-01T00:00:00Z").unwrap(),
            v2_1::TriggerReason::Authorized,
            0,
            v2_1::Transaction::new("tx-1"),
        );
        let observed = observe_v21(&v2_1::CsRequest::TransactionEvent(request));
        let event = to_ledger_event(&identity, &observed).expect("transaction event");
        assert_eq!(event.transaction_id, "tx-1");
        assert_eq!(event.kind, super::super::ledger::EventKind::Started);

        // A heartbeat is not transaction-related, and says so.
        let observed = observe_v21(&v2_1::CsRequest::Heartbeat(v2_1::HeartbeatRequest::new()));
        assert!(to_ledger_event(&identity, &observed).is_none());
    }

    fn energy_event(
        kind: v2_1::TransactionEventEnum,
        trigger: v2_1::TriggerReason,
        samples: Vec<v2_1::SampledValue>,
    ) -> v2_1::TransactionEventRequest {
        let at = DateTime::parse("2024-01-01T00:30:00Z").unwrap();
        v2_1::TransactionEventRequest::new(kind, at, trigger, 1, v2_1::Transaction::new("tx-1"))
            .with_meter_value(alloc::vec![v2_1::MeterValue::new(samples, at)])
    }

    /// What an `Ended` event with these samples is billed by, and the warnings.
    fn closing(samples: Vec<v2_1::SampledValue>) -> (Option<Decimal>, Vec<WarningKind>) {
        let observed = observe_v21(&v2_1::CsRequest::TransactionEvent(energy_event(
            v2_1::TransactionEventEnum::Ended,
            v2_1::TriggerReason::EVCommunicationLost,
            samples,
        )));
        let energy = observed.event.transaction().unwrap().energy.as_ref();
        (
            energy.map(|reading| reading.wh),
            observed.warnings.iter().map(|w| w.kind).collect(),
        )
    }

    fn on(phase: &str, wh: i64) -> v2_1::SampledValue {
        v2_1::SampledValue::new(Decimal::from(wh)).with_phase(v2_1::Phase::from_wire(phase))
    }

    #[test]
    fn a_register_per_line_is_summed_and_a_reported_total_wins() {
        let total = || v2_1::SampledValue::new(Decimal::from(6001));
        let lines = || alloc::vec![on("L1", 1000), on("L2", 2000), on("L3-N", 3000)];
        assert_eq!(closing(lines()), (Some(decimal!(6000)), Vec::new()));
        assert_eq!(closing(alloc::vec![on("L1", 1000)]).0, Some(decimal!(1000)));
        let mut with_total = lines();
        with_total.insert(0, total());
        assert_eq!(closing(with_total).0, Some(decimal!(6001)));

        // A line that cannot be read makes the rest no total.
        let mut broken = lines();
        broken[1].unit_of_measure = Some(v2_1::UnitOfMeasure::new().with_unit("furlong"));
        assert_eq!(
            closing(broken),
            (None, alloc::vec![WarningKind::UnknownEnergyUnit])
        );
    }

    #[test]
    fn a_register_from_elsewhere_is_not_the_transactions() {
        let inlet =
            || v2_1::SampledValue::new(Decimal::from(9000)).with_location(v2_1::Location::Inlet);
        let outlet = v2_1::SampledValue::new(Decimal::from(8000));
        assert_eq!(
            closing(alloc::vec![outlet, inlet()]),
            (Some(decimal!(8000)), Vec::new())
        );
        for sample in [inlet(), on("N", 5), on("L1-L2", 5)] {
            assert_eq!(
                closing(alloc::vec![sample]),
                (None, alloc::vec![WarningKind::UnattributableReading])
            );
        }
    }

    /// The token arrives on an `Updated` when the cable came first, and any event may have
    /// happened offline.
    #[test]
    fn the_token_and_the_offline_flag_reach_the_ledger_from_every_event() {
        use v2_1::{TransactionEventEnum as Event, TriggerReason as Trigger};

        let identity = crate::types::Identity::new("CS-0001").unwrap();
        let ledger_event = |kind, trigger| {
            let mut request = energy_event(kind, trigger, Vec::new());
            request.meter_value = None;
            request.offline = Some(true);
            request.id_token = Some(v2_1::IdToken::new("CARD-1", "ISO14443"));
            let observed = observe_v21(&v2_1::CsRequest::TransactionEvent(request));
            to_ledger_event(&identity, &observed).unwrap()
        };
        let started = ledger_event(Event::Started, Trigger::Authorized);
        let updated = ledger_event(Event::Updated, Trigger::Authorized);
        let stopping = ledger_event(Event::Updated, Trigger::StopAuthorized);
        let ended = ledger_event(Event::Ended, Trigger::StopAuthorized);
        for event in [&started, &updated, &stopping, &ended] {
            assert!(event.offline, "{event:?}");
        }
        let card = Some(IdToken::new("CARD-1", "ISO14443"));
        assert_eq!(started.id_token, card);
        assert_eq!(updated.id_token, card);
        assert_ne!(started.id_token, Some(IdToken::new("CARD-1", "Local")));
        // Maybe another card of the group: not the one the transaction is billed to.
        assert_eq!(stopping.id_token, None);
        assert_eq!(ended.id_token, None);
        // …and the type is still there in what the CSMS bills from.
        let mut ledger = super::super::ledger::Ledger::new();
        let _ = ledger.ingest(&started);
        let record = ledger.transaction(&identity, "tx-1").unwrap();
        assert_eq!(record.id_token, card);
    }

    /// One JSON message as both 2.x versions read it.
    fn both(json: &serde_json::Value) -> [Observed; 2] {
        let event = |text: &str| -> [Observed; 2] {
            [
                super::observe_v201(&crate::v2_0_1::CsRequest::TransactionEvent(
                    serde_json::from_str(text).unwrap(),
                )),
                observe_v21(&v2_1::CsRequest::TransactionEvent(
                    serde_json::from_str(text).unwrap(),
                )),
            ]
        };
        event(&json.to_string())
    }

    fn message(kind: &str, trigger: &str, state: Option<&str>) -> serde_json::Value {
        let mut json = serde_json::json!({
            "eventType": kind,
            "timestamp": "2026-12-31T10:00:00Z",
            "triggerReason": trigger,
            "seqNo": 4,
            "offline": true,
            "transactionInfo": { "transactionId": "tx-1" },
            "evse": { "id": 2, "connectorId": 1 },
            "meterValue": [{ "timestamp": "2026-12-31T10:00:00Z",
                "sampledValue": [{ "value": 1500, "signedMeterValue": {
                    "signedMeterData": "T0NNRnw=", "signingMethod": "",
                    "encodingMethod": "OCMF", "publicKey": "" } }] }]
        });
        if let Some(state) = state {
            json["transactionInfo"]["chargingState"] = state.into();
        }
        json
    }

    /// SR-001. A fact is on the start, the update and the end alike; the start's charging state
    /// is the one nothing sends again.
    #[test]
    fn every_kind_of_event_reports_the_same_facts() {
        for (kind, expected) in [
            ("Started", EventKind::Started),
            ("Updated", EventKind::Updated),
            ("Ended", EventKind::Ended),
        ] {
            for state in ChargingState::VARIANTS {
                for observed in both(&message(kind, "CablePluggedIn", Some(state))) {
                    assert!(observed.warnings.is_empty(), "{:?}", observed.warnings);
                    assert_eq!(observed.event.charging_state().unwrap().as_str(), *state);
                    let report = observed.event.transaction().unwrap();
                    assert!(report.charging_state.as_ref().unwrap().is_known());
                    assert_eq!(report.kind, expected);
                    assert_eq!(report.transaction_id.as_deref(), Some("tx-1"));
                    assert_eq!((report.evse_id, report.connector_id), (Some(2), Some(1)));
                    assert_eq!(report.seq_no, Some(4));
                    assert!(report.offline);
                    assert_eq!(report.energy.as_ref().unwrap().wh, decimal!(1500));
                    assert_eq!(report.signed.len(), 1);
                    assert_eq!(report.measurements.len(), 1);
                }
            }
        }
        for observed in both(&message("Started", "CablePluggedIn", Some("Dreaming"))) {
            assert_eq!(
                observed.event.charging_state(),
                Some(&ChargingState::UnknownValue("Dreaming".into()))
            );
        }
    }

    /// 1.6 says it on the connector, in the same words (§7.7).
    #[test]
    fn a_16_status_answers_the_charging_state_when_it_is_one() {
        for status in v1_6::ChargePointStatus::VARIANTS {
            let observed = observe_v16(&v1_6::CsRequest::StatusNotification(
                v1_6::StatusNotificationRequest::new(
                    1,
                    v1_6::ChargePointErrorCode::NoError,
                    v1_6::ChargePointStatus::from_wire(status),
                ),
            ));
            let expected = match *status {
                "Charging" => Some(ChargingState::Charging),
                "SuspendedEV" => Some(ChargingState::SuspendedEV),
                "SuspendedEVSE" => Some(ChargingState::SuspendedEVSE),
                _ => None,
            };
            assert_eq!(
                observed.event.charging_state(),
                expected.as_ref(),
                "{status}"
            );
            assert_eq!(observed.warnings, []);
        }
    }

    /// SR-002. Only a trigger that reports a change of state makes a missing one a defect: a
    /// transaction may start before there is a cable, and an update repeats nothing.
    #[test]
    fn a_change_of_state_without_the_state_is_reported() {
        for kind in ["Started", "Updated", "Ended"] {
            for trigger in v2_1::TriggerReason::VARIANTS {
                let request: v2_1::TransactionEventRequest =
                    serde_json::from_value(message(kind, trigger, None)).unwrap();
                let observed = observe_v21(&v2_1::CsRequest::TransactionEvent(request));
                let expected = matches!(*trigger, "CablePluggedIn" | "ChargingStateChanged");
                let warned = observed
                    .warnings
                    .iter()
                    .filter(|w| w.kind == WarningKind::MissingChargingState && w.detail == *trigger)
                    .count();
                assert_eq!(warned, usize::from(expected), "{kind} {trigger}");
                assert_eq!(observed.warnings.len(), warned);
            }
        }
        for observed in both(&message("Started", "CablePluggedIn", None)) {
            assert_eq!(
                observed.warnings[0].to_string(),
                "missing charging state: CablePluggedIn"
            );
        }
    }
}
