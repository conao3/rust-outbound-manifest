//! Private copies of the verified body and attachments.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use crate::{
    digest::Sha256Hex,
    error::{target, Error, Result},
    files::{self, RegularFile, MAX_ATTACHMENT_BYTES},
};

const BODY_NAME: &str = "body.txt";

/// A complete export under a temporary name. Dropping it removes the copies.
pub(crate) struct Staged {
    staging: tempfile::TempDir,
    destination: PathBuf,
    attachments: Vec<PathBuf>,
}

pub(crate) struct Exported {
    pub body_file: PathBuf,
    pub attachments: Vec<PathBuf>,
}

fn failure(path: &Path, error: impl std::fmt::Display) -> Error {
    target(format!("{}: {error}", path.display()))
}

fn create_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)
        .map_err(|error| failure(path, error))
}

fn ensure_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(target(format!("{} already exists", path.display()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(failure(path, error)),
    }
}

impl Staged {
    pub fn new(destination: &Path, body: &str) -> Result<Self> {
        ensure_absent(destination)?;
        let parent = files::parent_dir(destination);
        let staging = tempfile::Builder::new()
            .prefix(".outbound-export-")
            .tempdir_in(parent)
            .map_err(|error| failure(parent, error))?;
        let path = staging.path().join(BODY_NAME);
        create_file(&path)?
            .write_all(body.as_bytes())
            .map_err(|error| failure(&path, error))?;
        Ok(Self {
            staging,
            destination: destination.to_path_buf(),
            attachments: Vec::new(),
        })
    }

    /// Copies an attachment and fails when the copied bytes differ from the approved digest.
    pub fn add(&mut self, source: &Path, file: RegularFile, expected: &Sha256Hex) -> Result<()> {
        let name = source
            .file_name()
            .ok_or_else(|| failure(source, "attachment has no file name"))?;
        // One directory per attachment keeps the names that recipients will see.
        let relative = Path::new("attachments")
            .join((self.attachments.len() + 1).to_string())
            .join(name);
        let path = self.staging.path().join(&relative);
        let parent = files::parent_dir(&path);
        fs::create_dir_all(parent).map_err(|error| failure(parent, error))?;
        let mut copy = create_file(&path)?;
        let (_, actual) = file
            .copy_digest(MAX_ATTACHMENT_BYTES, &mut copy)
            .map_err(|error| failure(source, error))?;
        if actual != *expected {
            return Err(failure(
                source,
                format!("attachment changed during export: approved {expected}, copied {actual}"),
            ));
        }
        self.attachments.push(relative);
        Ok(())
    }

    /// Moves the finished export to its destination.
    pub fn publish(self) -> Result<Exported> {
        ensure_absent(&self.destination)?;
        fs::rename(self.staging.path(), &self.destination)
            .map_err(|error| failure(&self.destination, error))?;
        // The staging path no longer exists, so there is nothing left to clean up.
        let _ = self.staging.keep();
        Ok(Exported {
            body_file: self.destination.join(BODY_NAME),
            attachments: self
                .attachments
                .iter()
                .map(|relative| self.destination.join(relative))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_attachment_leaves_nothing_behind() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("doc.pdf");
        fs::write(&source, "replaced").unwrap();
        let destination = directory.path().join("out");
        let mut staged = Staged::new(&destination, "Hello").unwrap();
        let file = RegularFile::open(&source, MAX_ATTACHMENT_BYTES).unwrap();
        let error = staged
            .add(&source, file, &Sha256Hex::of(b"approved"))
            .unwrap_err();
        assert!(error.message().contains("changed during export"));
        drop(staged);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
