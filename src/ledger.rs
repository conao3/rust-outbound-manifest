//! An append-only JSON Lines ledger that records approvals and their single use.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    digest::Sha256Hex,
    error::{other, target, Error, Result},
    files,
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Approved,
    Used,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    event: Event,
    at: DateTime<Utc>,
    approval_id: String,
    content_sha256: String,
}

/// An entry that passed its checks. The ledger stays locked until it is committed or dropped.
#[must_use]
pub(crate) struct Pending {
    path: PathBuf,
    file: File,
    line: Vec<u8>,
}

fn failure(path: &Path, error: impl std::fmt::Display) -> Error {
    target(format!("{}: {error}", path.display()))
}

/// Opens, locks, and parses the ledger. The lock covers the read, the checks, and the append.
fn open(path: &Path, create: bool) -> Result<(File, u64, Vec<Entry>)> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(failure(
                path,
                "expected a regular file, not a symlink or special file",
            ));
        }
        Err(error) if !(create && error.kind() == io::ErrorKind::NotFound) => {
            return Err(failure(path, error));
        }
        _ => {}
    }
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| failure(path, error))?;
    let metadata = file.metadata().map_err(|error| failure(path, error))?;
    if !metadata.is_file() {
        return Err(failure(path, "expected a regular file"));
    }
    file.lock().map_err(|error| failure(path, error))?;
    let raw = files::read_bounded(&mut file, files::MAX_INPUT_BYTES)
        .and_then(files::utf8)
        .map_err(|error| failure(path, error))?;
    if !raw.is_empty() && !raw.ends_with('\n') {
        return Err(failure(path, "ledger ends with an incomplete entry"));
    }
    let entries = raw
        .lines()
        .enumerate()
        .map(|(index, line)| {
            serde_json::from_str(line).map_err(|error| {
                failure(path, format!("invalid ledger entry {}: {error}", index + 1))
            })
        })
        .collect::<Result<_>>()?;
    Ok((file, raw.len() as u64, entries))
}

/// Serializes an entry and checks that the ledger stays readable with it appended.
fn pending(path: &Path, file: File, size: u64, entry: &Entry) -> Result<Pending> {
    let mut line = serde_json::to_vec(entry).map_err(|error| other(error.to_string()))?;
    line.push(b'\n');
    if size + line.len() as u64 > files::MAX_INPUT_BYTES {
        return Err(failure(
            path,
            format!(
                "ledger has no room for another entry within the {}-byte limit",
                files::MAX_INPUT_BYTES
            ),
        ));
    }
    Ok(Pending {
        path: path.to_path_buf(),
        file,
        line,
    })
}

fn entry(event: Event, at: DateTime<Utc>, id: &Sha256Hex, content_sha256: &Sha256Hex) -> Entry {
    Entry {
        event,
        at,
        approval_id: id.to_string(),
        content_sha256: content_sha256.to_string(),
    }
}

/// Prepares to record a new approval, creating the ledger when it does not exist.
pub(crate) fn approve(path: &Path, id: &Sha256Hex, content_sha256: &Sha256Hex) -> Result<Pending> {
    approve_at(path, Utc::now, id, content_sha256)
}

fn approve_at(
    path: &Path,
    now: fn() -> DateTime<Utc>,
    id: &Sha256Hex,
    content_sha256: &Sha256Hex,
) -> Result<Pending> {
    let (file, size, entries) = open(path, true)?;
    if entries.iter().any(|entry| entry.approval_id == id.as_str()) {
        return Err(failure(path, "approval is already recorded"));
    }
    pending(
        path,
        file,
        size,
        &entry(Event::Approved, now(), id, content_sha256),
    )
}

/// Prepares to use a recorded approval, which succeeds once.
pub(crate) fn consume(path: &Path, id: &Sha256Hex, content_sha256: &Sha256Hex) -> Result<Pending> {
    consume_at(path, Utc::now, id, content_sha256)
}

fn consume_at(
    path: &Path,
    now: fn() -> DateTime<Utc>,
    id: &Sha256Hex,
    content_sha256: &Sha256Hex,
) -> Result<Pending> {
    let (file, size, entries) = open(path, false)?;
    let recorded = |event| {
        entries
            .iter()
            .any(|entry| entry.event == event && entry.approval_id == id.as_str())
    };
    if !recorded(Event::Approved) {
        return Err(failure(path, "approval is not recorded in the ledger"));
    }
    if recorded(Event::Used) {
        return Err(failure(path, "approval was already used"));
    }
    pending(
        path,
        file,
        size,
        &entry(Event::Used, now(), id, content_sha256),
    )
}

impl Pending {
    pub fn commit(mut self) -> Result<()> {
        self.file
            .write_all(&self.line)
            .and_then(|()| self.file.sync_all())
            .and_then(|()| File::open(files::parent_dir(&self.path))?.sync_all())
            .map_err(|error| failure(&self.path, error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_approval_is_used_once_and_only_after_it_is_recorded() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ledger.jsonl");
        let id = Sha256Hex::of(b"approval");
        let content = Sha256Hex::of(b"content");
        assert!(consume(&path, &id, &content).is_err());
        assert!(!path.exists());

        approve(&path, &id, &content).unwrap().commit().unwrap();
        assert!(approve(&path, &id, &content).is_err());
        let unknown = consume(&path, &content, &content).err().unwrap();
        assert!(unknown.message().contains("not recorded"));

        // Dropping a pending use leaves the approval usable.
        drop(consume(&path, &id, &content).unwrap());
        consume(&path, &id, &content).unwrap().commit().unwrap();
        let used = consume(&path, &id, &content).err().unwrap();
        assert!(used.message().contains("already used"));
        assert_eq!(used.exit_code(), 254);
    }

    #[test]
    fn an_entry_must_fit_within_the_read_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ledger.jsonl");
        let id = Sha256Hex::of(b"approval");
        let other = Sha256Hex::of(b"other");
        let at = DateTime::UNIX_EPOCH;
        let recorded = serde_json::to_string(&entry(Event::Approved, at, &id, &id)).unwrap();
        type Prepare = fn(&Path, fn() -> DateTime<Utc>, &Sha256Hex, &Sha256Hex) -> Result<Pending>;
        for (event, prepare, id, repeated) in [
            (
                Event::Approved,
                approve_at as Prepare,
                &other,
                "already recorded",
            ),
            (Event::Used, consume_at, &id, "already used"),
        ] {
            let line = serde_json::to_string(&entry(event, at, id, id)).unwrap();
            let room = files::MAX_INPUT_BYTES as usize - (line.len() + 1);
            let ledger =
                |size: usize| format!("{recorded}{}\n", " ".repeat(size - 1 - recorded.len()));

            let full = ledger(room + 1);
            fs::write(&path, &full).unwrap();
            let error = prepare(&path, || DateTime::UNIX_EPOCH, id, id)
                .err()
                .unwrap();
            assert!(error.message().contains("no room"), "{error}");
            assert_eq!(error.exit_code(), 254);
            assert!(fs::read_to_string(&path).unwrap() == full);

            fs::write(&path, ledger(room)).unwrap();
            prepare(&path, || DateTime::UNIX_EPOCH, id, id)
                .unwrap()
                .commit()
                .unwrap();
            assert_eq!(fs::metadata(&path).unwrap().len(), files::MAX_INPUT_BYTES);
            let error = prepare(&path, || DateTime::UNIX_EPOCH, id, id)
                .err()
                .unwrap();
            assert!(error.message().contains(repeated), "{error}");
        }
    }

    #[test]
    fn a_damaged_ledger_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ledger.jsonl");
        let id = Sha256Hex::of(b"approval");
        for (text, reason) in [
            ("{}\n", "invalid ledger entry 1"),
            ("{", "incomplete entry"),
        ] {
            fs::write(&path, text).unwrap();
            let error = approve(&path, &id, &id).err().unwrap();
            assert!(error.message().contains(reason), "{error}");
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
    }
}
