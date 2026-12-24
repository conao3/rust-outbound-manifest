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
    entry: Entry,
}

fn failure(path: &Path, error: impl std::fmt::Display) -> Error {
    target(format!("{}: {error}", path.display()))
}

/// Opens, locks, and parses the ledger. The lock covers the read, the checks, and the append.
fn open(path: &Path, create: bool) -> Result<(File, Vec<Entry>)> {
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
    Ok((file, entries))
}

fn pending(
    path: &Path,
    file: File,
    event: Event,
    id: &Sha256Hex,
    content_sha256: &Sha256Hex,
) -> Pending {
    Pending {
        path: path.to_path_buf(),
        file,
        entry: Entry {
            event,
            at: Utc::now(),
            approval_id: id.to_string(),
            content_sha256: content_sha256.to_string(),
        },
    }
}

/// Prepares to record a new approval, creating the ledger when it does not exist.
pub(crate) fn approve(path: &Path, id: &Sha256Hex, content_sha256: &Sha256Hex) -> Result<Pending> {
    let (file, entries) = open(path, true)?;
    if entries.iter().any(|entry| entry.approval_id == id.as_str()) {
        return Err(failure(path, "approval is already recorded"));
    }
    Ok(pending(path, file, Event::Approved, id, content_sha256))
}

/// Prepares to use a recorded approval, which succeeds once.
pub(crate) fn consume(path: &Path, id: &Sha256Hex, content_sha256: &Sha256Hex) -> Result<Pending> {
    let (file, entries) = open(path, false)?;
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
    Ok(pending(path, file, Event::Used, id, content_sha256))
}

impl Pending {
    pub fn commit(mut self) -> Result<()> {
        let mut line = serde_json::to_vec(&self.entry).map_err(|error| other(error.to_string()))?;
        line.push(b'\n');
        self.file
            .write_all(&line)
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
