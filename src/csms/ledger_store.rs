//! A [`Ledger`] that survives a CSMS restart.
//!
//! A restart is exactly when a station's retries arrive: it timed out waiting for the
//! answer to a `TransactionEvent` because the CSMS went away, reconnects, and sends the event
//! again. An in-memory ledger has forgotten it ever saw the first copy, so the retry is
//! billed twice and the gap state for every open transaction is gone.
//!
//! The ledger is a deterministic fold over the events it was given, so durability needs no
//! schema of its own: [`DurableLedger`] writes each input to a [`LedgerStore`] **before**
//! applying it, and rebuilding is a replay. A [`checkpoint`](DurableLedger::checkpoint)
//! replaces the journal with a [`LedgerSnapshot`]. Replaying an event the snapshot already
//! contains is harmless — it is a duplicate, and the ledger says so — which is what makes a
//! crash between writing a snapshot and clearing the journal safe.
//!
//! The trait has the shape of [`MessageStore`](crate::engine::MessageStore): three synchronous
//! methods, so a CSMS with a database implements it there and inherits real transactions.
//! [`MemLedgerStore`] is for tests; [`FileLedgerStore`] (with `std`) is an append-only
//! journal and a snapshot file, both written with `sync_data` and atomic renames.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use super::ledger::{Ingested, Ledger, LedgerSnapshot, TransactionEvent};
use crate::engine::StoreError;
use crate::types::DateTime;

/// One input to the ledger, as journaled.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[non_exhaustive]
pub enum JournalEntry {
    /// [`Ledger::ingest`].
    Ingest {
        /// The event.
        event: TransactionEvent,
    },
    /// [`Ledger::ingest_unsequenced`].
    IngestUnsequenced {
        /// The event.
        event: TransactionEvent,
    },
    /// [`Ledger::prune_ended_before`].
    PruneEndedBefore {
        /// The cutoff.
        cutoff: DateTime,
    },
}

impl JournalEntry {
    fn apply(&self, ledger: &mut Ledger) {
        match self {
            // Replay records without judging: the verdicts were given when the events arrived.
            JournalEntry::Ingest { event } => ledger.record(event),
            JournalEntry::IngestUnsequenced { event } => {
                let _ = ledger.ingest_unsequenced(event);
            }
            JournalEntry::PruneEndedBefore { cutoff } => {
                ledger.prune_ended_before(*cutoff);
            }
        }
    }
}

/// Where a [`DurableLedger`] keeps its state.
pub trait LedgerStore {
    /// Everything stored: the last checkpoint, if any, and every entry appended since, in
    /// order.
    ///
    /// # Errors
    ///
    /// The store could not be read, or what it holds is not a ledger.
    fn load(&mut self) -> Result<(Option<LedgerSnapshot>, Vec<JournalEntry>), StoreError>;

    /// Appends one entry. Returns only once it is durable.
    ///
    /// # Errors
    ///
    /// The entry could not be made durable; the ledger then does not apply it.
    fn append(&mut self, entry: &JournalEntry) -> Result<(), StoreError>;

    /// Replaces the stored state with `snapshot` and an empty journal.
    ///
    /// A crash part-way may leave the new snapshot *and* the old journal; replaying that is
    /// correct, because every old entry is then a duplicate.
    ///
    /// # Errors
    ///
    /// The snapshot could not be made durable.
    fn checkpoint(&mut self, snapshot: &LedgerSnapshot) -> Result<(), StoreError>;
}

/// A [`LedgerStore`] in memory: durable for exactly as long as the process. For tests, and
/// for showing what a real store has to do.
#[derive(Clone, Debug, Default)]
pub struct MemLedgerStore {
    snapshot: Option<LedgerSnapshot>,
    journal: Vec<JournalEntry>,
}

impl MemLedgerStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many entries have been appended since the last checkpoint.
    #[must_use]
    pub fn journal_len(&self) -> usize {
        self.journal.len()
    }
}

impl LedgerStore for MemLedgerStore {
    fn load(&mut self) -> Result<(Option<LedgerSnapshot>, Vec<JournalEntry>), StoreError> {
        Ok((self.snapshot.clone(), self.journal.clone()))
    }

    fn append(&mut self, entry: &JournalEntry) -> Result<(), StoreError> {
        self.journal.push(entry.clone());
        Ok(())
    }

    fn checkpoint(&mut self, snapshot: &LedgerSnapshot) -> Result<(), StoreError> {
        self.snapshot = Some(snapshot.clone());
        self.journal.clear();
        Ok(())
    }
}

/// A [`Ledger`] whose every input is made durable before it is applied.
///
/// ```
/// use ocpp_kit::csms::ledger::{EventKind, Ingested, TransactionEvent};
/// use ocpp_kit::csms::ledger_store::{DurableLedger, MemLedgerStore};
/// use ocpp_kit::types::{DateTime, Identity};
///
/// let station = Identity::new("CS-0001").unwrap();
/// let at = DateTime::parse("2026-11-07T10:00:00Z").unwrap();
/// let started = TransactionEvent::new(station, "tx-1", 0, EventKind::Started, at);
///
/// let mut ledger = DurableLedger::open(MemLedgerStore::new()).unwrap();
/// assert_eq!(ledger.ingest(&started).unwrap(), Ingested::Applied);
///
/// // The CSMS restarts. The store is all that survives — and it is enough.
/// let store = ledger.into_store();
/// let mut ledger = DurableLedger::open(store).unwrap();
/// assert_eq!(ledger.ingest(&started).unwrap(), Ingested::Duplicate);
/// ```
#[derive(Debug)]
pub struct DurableLedger<S> {
    ledger: Ledger,
    store: S,
}

impl<S: LedgerStore> DurableLedger<S> {
    /// Rebuilds the ledger from `store`: the last checkpoint, then every entry since.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    pub fn open(mut store: S) -> Result<Self, StoreError> {
        let (snapshot, journal) = store.load()?;
        let mut ledger = snapshot.map_or_else(Ledger::new, Ledger::from_snapshot);
        for entry in &journal {
            entry.apply(&mut ledger);
        }
        Ok(Self { ledger, store })
    }

    /// [`Ledger::ingest`], durably. A duplicate is answered without touching the store: it
    /// adds nothing to the state.
    ///
    /// # Errors
    ///
    /// The store refused the entry. Nothing was applied; answer the station with an error
    /// so it retries, rather than acknowledging an event that a restart would forget.
    pub fn ingest(&mut self, event: &TransactionEvent) -> Result<Ingested, StoreError> {
        if self.ledger.is_duplicate(event) {
            return Ok(Ingested::Duplicate);
        }
        self.store.append(&JournalEntry::Ingest {
            event: event.clone(),
        })?;
        Ok(self.ledger.ingest(event))
    }

    /// [`Ledger::ingest_unsequenced`], durably.
    ///
    /// # Errors
    ///
    /// As for [`ingest`](Self::ingest).
    pub fn ingest_unsequenced(&mut self, event: &TransactionEvent) -> Result<Ingested, StoreError> {
        if self.ledger.is_duplicate_unsequenced(event) {
            return Ok(Ingested::Duplicate);
        }
        self.store.append(&JournalEntry::IngestUnsequenced {
            event: event.clone(),
        })?;
        Ok(self.ledger.ingest_unsequenced(event))
    }

    /// [`Ledger::prune_ended_before`], durably.
    ///
    /// # Errors
    ///
    /// The store refused the entry; nothing was pruned.
    pub fn prune_ended_before(&mut self, cutoff: DateTime) -> Result<usize, StoreError> {
        self.store
            .append(&JournalEntry::PruneEndedBefore { cutoff })?;
        Ok(self.ledger.prune_ended_before(cutoff))
    }

    /// Writes the whole state as one snapshot and empties the journal, so the next
    /// [`open`](Self::open) replays nothing.
    ///
    /// # Errors
    ///
    /// The store could not write the snapshot; the journal is still intact.
    pub fn checkpoint(&mut self) -> Result<(), StoreError> {
        self.store.checkpoint(&self.ledger.snapshot())
    }

    /// The ledger, for reading.
    #[must_use]
    pub const fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// The store.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Gives the store back.
    #[must_use]
    pub fn into_store(self) -> S {
        self.store
    }
}

#[cfg(feature = "std")]
pub use file::FileLedgerStore;

#[cfg(feature = "std")]
mod file {
    use alloc::format;
    use alloc::vec::Vec;

    use std::path::{Path, PathBuf};

    use super::{JournalEntry, LedgerSnapshot, LedgerStore, StoreError};
    use crate::journal::{Journal, io, replace_file};

    /// A [`LedgerStore`] in a directory: `snapshot.json` and an append-only `journal.jsonl`.
    ///
    /// An append is on the device before it returns, and one that fails leaves nothing behind.
    /// A checkpoint replaces the snapshot atomically before it empties the journal, so a crash
    /// at any point leaves a state [`DurableLedger::open`] rebuilds correctly. A partial final
    /// journal line is discarded, since it was never reported as written; any other line that
    /// cannot be read is an error. One process per directory: opening it again makes the
    /// earlier opener's writes fail, or on Windows is refused.
    ///
    /// [`DurableLedger::open`]: super::DurableLedger::open
    #[derive(Debug)]
    pub struct FileLedgerStore {
        snapshot: PathBuf,
        journal: Journal,
    }

    impl FileLedgerStore {
        /// Opens (or creates) the store in `dir`, which must exist.
        ///
        /// # Errors
        ///
        /// The journal could not be opened.
        pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
            let dir = dir.as_ref();
            Ok(Self {
                snapshot: dir.join("snapshot.json"),
                journal: Journal::open(dir.join("journal.jsonl"))?,
            })
        }
    }

    impl LedgerStore for FileLedgerStore {
        fn load(&mut self) -> Result<(Option<LedgerSnapshot>, Vec<JournalEntry>), StoreError> {
            let snapshot = match std::fs::read(&self.snapshot) {
                Ok(bytes) => Some(serde_json::from_slice(&bytes).map_err(|error| {
                    StoreError::new(format!(
                        "{}: not a ledger snapshot: {error}",
                        self.snapshot.display()
                    ))
                })?),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(io(&self.snapshot, &error)),
            };
            Ok((snapshot, self.journal.records()?))
        }

        fn append(&mut self, entry: &JournalEntry) -> Result<(), StoreError> {
            self.journal.append(entry)
        }

        fn checkpoint(&mut self, snapshot: &LedgerSnapshot) -> Result<(), StoreError> {
            let bytes = serde_json::to_vec(snapshot)
                .map_err(|error| StoreError::new(format!("unserializable snapshot: {error}")))?;
            replace_file(&self.snapshot, &bytes)?;
            // Only now may the journal go: until the rename, it is what holds the state.
            self.journal.replace(core::iter::empty::<JournalEntry>())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csms::ledger::EventKind;
    use crate::decimal;
    use crate::types::Identity;

    fn station() -> Identity {
        Identity::new("CS-0001").unwrap()
    }

    fn at(text: &str) -> DateTime {
        DateTime::parse(text).unwrap()
    }

    fn session() -> [TransactionEvent; 3] {
        [
            TransactionEvent::new(
                station(),
                "tx-1",
                0,
                EventKind::Started,
                at("2026-11-07T10:00:00Z"),
            )
            .with_meter(decimal!(1000.0)),
            TransactionEvent::new(
                station(),
                "tx-1",
                1,
                EventKind::Updated,
                at("2026-11-07T10:30:00Z"),
            )
            .with_meter(decimal!(1500.0)),
            TransactionEvent::new(
                station(),
                "tx-1",
                2,
                EventKind::Ended,
                at("2026-11-07T11:00:00Z"),
            )
            .with_meter(decimal!(2100.0)),
        ]
    }

    #[test]
    fn a_journaled_far_seq_no_reopens_at_once() {
        let mut ledger = DurableLedger::open(MemLedgerStore::new()).unwrap();
        let far = TransactionEvent::new(
            station(),
            "tx-1",
            i32::MAX,
            EventKind::Updated,
            at("2026-11-07T10:00:00Z"),
        );
        let _ = ledger.ingest(&far).unwrap();
        let ledger = DurableLedger::open(ledger.into_store()).unwrap();
        let record = ledger.ledger().transaction(&station(), "tx-1").unwrap();
        assert_eq!(record.missing(), alloc::vec![0..=i32::MAX - 1]);
    }

    #[test]
    fn a_retry_after_a_restart_is_still_a_duplicate() {
        let mut ledger = DurableLedger::open(MemLedgerStore::new()).unwrap();
        for event in &session()[..2] {
            assert_eq!(ledger.ingest(event).unwrap(), Ingested::Applied);
        }
        let mut ledger = DurableLedger::open(ledger.into_store()).unwrap();
        assert_eq!(ledger.ingest(&session()[1]).unwrap(), Ingested::Duplicate);
        assert_eq!(ledger.ingest(&session()[2]).unwrap(), Ingested::Applied);
        let record = ledger.ledger().transaction(&station(), "tx-1").unwrap();
        assert_eq!(record.energy().unwrap().unverified_wh(), decimal!(1100.0));
    }

    /// SR-003. Tokens of different types are different tokens after a restart too, and a journal
    /// that holds one without its type is refused rather than read as something else.
    #[test]
    fn a_token_keeps_its_type_in_the_journal() {
        let token = crate::types::IdToken::new("CARD-1", "ISO14443");
        let event = session()[0].clone().with_id_token(token.clone());
        let mut ledger = DurableLedger::open(MemLedgerStore::new()).unwrap();
        let _ = ledger.ingest(&event).unwrap();
        let (_, journal) = ledger.into_store().load().unwrap();
        let text = serde_json::to_string(&journal[0]).unwrap();
        let mut ledger = DurableLedger::open(MemLedgerStore::new()).unwrap();
        let JournalEntry::Ingest { event } = serde_json::from_str(&text).unwrap() else {
            panic!("{text}")
        };
        let _ = ledger.ingest(&event).unwrap();
        let record = ledger.ledger().transaction(&station(), "tx-1").unwrap();
        assert_eq!(record.id_token, Some(token));

        let untyped = text.replace(r#"{"value":"CARD-1","kind":"ISO14443"}"#, r#""CARD-1""#);
        assert_ne!(untyped, text);
        assert!(serde_json::from_str::<JournalEntry>(&untyped).is_err());
        // Named without a type, as 1.6 has none, it is read.
        let tag = text.replace(r#","kind":"ISO14443""#, "");
        assert_ne!(tag, text);
        assert!(serde_json::from_str::<JournalEntry>(&tag).is_ok());
    }

    #[test]
    fn a_duplicate_is_not_journaled() {
        let mut ledger = DurableLedger::open(MemLedgerStore::new()).unwrap();
        let event = &session()[0];
        let _ = ledger.ingest(event).unwrap();
        let _ = ledger.ingest(event).unwrap();
        assert_eq!(ledger.store().journal_len(), 1);
    }

    #[test]
    fn replaying_the_journal_rebuilds_exactly_the_live_state() {
        let mut ledger = DurableLedger::open(MemLedgerStore::new()).unwrap();
        let unsequenced = TransactionEvent::new(
            station(),
            "tx-16",
            0,
            EventKind::Started,
            at("2026-11-07T09:00:00Z"),
        );
        let _ = ledger.ingest_unsequenced(&unsequenced).unwrap();
        for event in &session() {
            let _ = ledger.ingest(event).unwrap();
        }
        let _ = ledger
            .prune_ended_before(at("2026-11-07T10:30:00Z"))
            .unwrap();
        let live = ledger.ledger().clone();
        let rebuilt = DurableLedger::open(ledger.into_store()).unwrap();
        assert_eq!(rebuilt.ledger(), &live);
    }

    #[test]
    fn a_crash_between_snapshot_and_journal_truncation_replays_correctly() {
        // The new snapshot was written, the old journal was not yet cleared.
        let mut ledger = DurableLedger::open(MemLedgerStore::new()).unwrap();
        for event in &session() {
            let _ = ledger.ingest(event).unwrap();
        }
        let live = ledger.ledger().clone();
        let mut store = ledger.into_store();
        let (_, journal) = store.load().unwrap();
        store.checkpoint(&live.snapshot()).unwrap();
        for entry in &journal {
            store.append(entry).unwrap();
        }
        let rebuilt = DurableLedger::open(store).unwrap();
        assert_eq!(rebuilt.ledger(), &live);
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_file_store_survives_a_restart_a_checkpoint_and_a_torn_line() {
        let dir = std::env::temp_dir().join(format!(
            "ocpp-kit-ledger-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut ledger = DurableLedger::open(FileLedgerStore::open(&dir).unwrap()).unwrap();
        let _ = ledger.ingest(&session()[0]).unwrap();
        ledger.checkpoint().unwrap();
        let _ = ledger.ingest(&session()[1]).unwrap();
        drop(ledger);

        // A crash mid-append leaves half a line; it was never reported as written.
        let mut journal = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("journal.jsonl"))
            .unwrap();
        std::io::Write::write_all(&mut journal, br#"{"op":"ingest","event":{"ident"#).unwrap();
        drop(journal);

        let mut ledger = DurableLedger::open(FileLedgerStore::open(&dir).unwrap()).unwrap();
        assert_eq!(ledger.ingest(&session()[0]).unwrap(), Ingested::Duplicate);
        assert_eq!(ledger.ingest(&session()[1]).unwrap(), Ingested::Duplicate);
        assert_eq!(ledger.ingest(&session()[2]).unwrap(), Ingested::Applied);
        drop(ledger);

        // And what was appended after the torn line survives the *next* restart too.
        let mut ledger = DurableLedger::open(FileLedgerStore::open(&dir).unwrap()).unwrap();
        assert_eq!(ledger.ingest(&session()[2]).unwrap(), Ingested::Duplicate);
        let record = ledger.ledger().transaction(&station(), "tx-1").unwrap();
        assert!(!record.is_open());
        drop(ledger);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
