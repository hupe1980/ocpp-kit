//! An append-only file of JSON lines that survives a power cut, a full disk and a second
//! process: what [`FileStore`](crate::engine::FileStore) and the file ledger store share.

use alloc::format;
use alloc::vec::Vec;

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::engine::StoreError;

/// One JSON document per line, each on the device before [`append`](Self::append) returns.
#[derive(Debug)]
pub(crate) struct Journal {
    path: PathBuf,
    file: File,
    /// The length up to which every record was acknowledged.
    len: u64,
    /// An append failed and its remains could not be removed.
    broken: bool,
}

impl Journal {
    /// Opens (or creates) the journal at `path`, whose directory must exist.
    ///
    /// A final line without its newline is an append that was never acknowledged, and is cut
    /// off. The file is replaced by a fresh copy, so a process that still has the old one open
    /// notices on its next write instead of writing where nobody will read.
    pub(crate) fn open(path: PathBuf) -> Result<Self, StoreError> {
        let mut bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(io(&path, &error)),
        };
        let complete = bytes.iter().rposition(|byte| *byte == b'\n');
        bytes.truncate(complete.map_or(0, |at| at + 1));
        let (file, len) = install(&path, &bytes)?;
        Ok(Self {
            path,
            file,
            len,
            broken: false,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Every record, oldest first.
    ///
    /// A complete line that does not parse was written and acknowledged, then damaged. That is
    /// an error naming the line: stepping over it, or stopping there, would silently drop
    /// records someone was told are safe.
    pub(crate) fn records<T: DeserializeOwned>(&self) -> Result<Vec<T>, StoreError> {
        let bytes = std::fs::read(&self.path).map_err(|error| io(&self.path, &error))?;
        bytes
            .split(|byte| *byte == b'\n')
            .enumerate()
            .filter(|(_, line)| !line.trim_ascii().is_empty())
            .map(|(index, line)| {
                serde_json::from_slice(line).map_err(|error| {
                    StoreError::new(format!(
                        "{}: line {} is damaged ({error}); move the file aside to start empty",
                        self.path.display(),
                        index + 1,
                    ))
                })
            })
            .collect()
    }

    /// Appends one record. When this fails, the record is not in the journal.
    pub(crate) fn append(&mut self, record: &impl Serialize) -> Result<(), StoreError> {
        if self.broken {
            return Err(StoreError::new(format!(
                "{}: a failed write left an incomplete line that could not be removed",
                self.path.display()
            )));
        }
        self.check_owner()?;
        let line = encode(record)?;
        // The point of the type: what the caller is told is stored is on the device, not in a
        // page cache that a power cut discards.
        match self
            .file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
        {
            Ok(()) => {
                self.len += line.len() as u64;
                Ok(())
            }
            Err(error) => {
                // A half line would swallow the next record, and an unsynced whole one would
                // come back after a restart although its caller was told it failed.
                self.broken = self
                    .file
                    .set_len(self.len)
                    .and_then(|()| self.file.sync_data())
                    .is_err();
                Err(io(&self.path, &error))
            }
        }
    }

    /// Atomically replaces the whole content.
    pub(crate) fn replace<T: Serialize>(
        &mut self,
        records: impl IntoIterator<Item = T>,
    ) -> Result<(), StoreError> {
        self.check_owner()?;
        let mut bytes = Vec::new();
        for record in records {
            bytes.extend(encode(&record)?);
        }
        // Our own handle keeps everybody from replacing the file, us included.
        #[cfg(windows)]
        {
            self.file = File::open(&self.path).map_err(|error| io(&self.path, &error))?;
        }
        (self.file, self.len) = install(&self.path, &bytes)?;
        self.broken = false;
        Ok(())
    }

    /// Refuses to go on once another process has opened the same journal.
    #[cfg(unix)]
    fn check_owner(&self) -> Result<(), StoreError> {
        use std::os::unix::fs::MetadataExt;
        let ours = self
            .file
            .metadata()
            .map_err(|error| io(&self.path, &error))?;
        match std::fs::metadata(&self.path) {
            Ok(current) if (current.dev(), current.ino()) == (ours.dev(), ours.ino()) => Ok(()),
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(io(&self.path, &error))
            }
            _ => Err(StoreError::new(format!(
                "{}: another process has opened this journal or removed it. Give each process \
                 its own file.",
                self.path.display()
            ))),
        }
    }

    // On Windows the second open fails instead; see `install`.
    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    fn check_owner(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// Replaces the file at `path` so that a crash leaves the old content or the new, never a
/// mixture.
pub(crate) fn replace_file(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    // Appended to the whole name: `queue.a` and `queue.b` must not share a temporary file.
    let mut temporary = OsString::from(path.as_os_str());
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut file = File::create(&temporary).map_err(|error| io(&temporary, &error))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_data())
        .map_err(|error| io(&temporary, &error))?;
    drop(file);
    std::fs::rename(&temporary, path).map_err(|error| io(path, &error))?;
    sync_directory(path)
}

/// Makes a rename durable. Without it a power cut may bring the old file back, and with it
/// lose everything appended to the new one.
#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), StoreError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| io(parent, &error))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn sync_directory(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

fn install(path: &Path, bytes: &[u8]) -> Result<(File, u64), StoreError> {
    replace_file(path, bytes)?;
    let mut options = OpenOptions::new();
    options.append(true);
    // While we have it open, others may read the file but not write or replace it.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        options.share_mode(FILE_SHARE_READ);
    }
    let file = options.open(path).map_err(|error| io(path, &error))?;
    Ok((file, bytes.len() as u64))
}

fn encode(record: &impl Serialize) -> Result<Vec<u8>, StoreError> {
    let mut line = serde_json::to_vec(record)
        .map_err(|error| StoreError::new(format!("could not encode a journal record: {error}")))?;
    line.push(b'\n');
    Ok(line)
}

pub(crate) fn io(path: &Path, error: &std::io::Error) -> StoreError {
    StoreError::new(format!("{}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("ocpp-kit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn a_line_without_its_newline_was_never_acknowledged() {
        let path = fresh("newline.jsonl");
        std::fs::write(&path, b"1\n2").unwrap();
        let mut journal = Journal::open(path.clone()).unwrap();
        journal.append(&3).unwrap();
        journal.append(&4).unwrap();
        drop(journal);
        let journal = Journal::open(path.clone()).unwrap();
        assert_eq!(journal.records::<u8>().unwrap(), [1, 3, 4]);
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_damaged_line_is_an_error_not_the_end_of_the_journal() {
        let path = fresh("damaged.jsonl");
        std::fs::write(&path, b"1\n{oops\n3\n").unwrap();
        let journal = Journal::open(path.clone()).unwrap();
        let error = journal.records::<u8>().unwrap_err();
        assert!(error.reason.contains("line 2"), "{error}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"1\n{oops\n3\n",
            "kept as evidence"
        );
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_failed_append_does_not_damage_what_follows() {
        let path = fresh("failed.jsonl");
        let mut journal = Journal::open(path.clone()).unwrap();
        journal.append(&1).unwrap();
        // A handle that cannot write stands in for a full disk; it cannot truncate either.
        let writable = core::mem::replace(&mut journal.file, File::open(&path).unwrap());
        assert!(journal.append(&2).is_err());
        assert!(journal.broken);
        journal.file = writable;
        assert!(
            journal.append(&3).is_err(),
            "poisoned until it is rewritten"
        );
        journal.replace([1]).unwrap();
        journal.append(&4).unwrap();
        assert_eq!(journal.records::<u8>().unwrap(), [1, 4]);
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_older_of_two_openers_is_told() {
        let path = fresh("two.jsonl");
        let mut first = Journal::open(path.clone()).unwrap();
        first.append(&1).unwrap();
        let mut second = Journal::open(path.clone()).unwrap();
        assert!(
            first
                .append(&2)
                .unwrap_err()
                .reason
                .contains("another process")
        );
        assert!(first.replace([9]).is_err());
        second.append(&3).unwrap();
        assert_eq!(second.records::<u8>().unwrap(), [1, 3]);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_journal_in_use_cannot_be_opened_again() {
        let path = fresh("two.jsonl");
        let mut first = Journal::open(path.clone()).unwrap();
        first.append(&1).unwrap();
        assert!(Journal::open(path.clone()).is_err());
        first.replace([1, 2]).unwrap();
        assert!(Journal::open(path.clone()).is_err());
        first.append(&3).unwrap();
        assert_eq!(first.records::<u8>().unwrap(), [1, 2, 3]);
        drop(first);
        std::fs::remove_file(path).unwrap();
    }
}
