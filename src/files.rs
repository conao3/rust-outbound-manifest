use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use sha2::{Digest, Sha256};

pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ATTACHMENT_BYTES: u64 = 1024 * 1024 * 1024;

fn too_large(limit: u64) -> io::Error {
    io::Error::other(format!("file exceeds the {limit}-byte limit"))
}

pub fn read_bounded(reader: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(too_large(limit));
    }
    Ok(bytes)
}

pub fn utf8(bytes: Vec<u8>) -> io::Result<String> {
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub struct RegularFile {
    file: File,
    before: Metadata,
}

impl RegularFile {
    pub fn open(path: &Path, limit: u64) -> io::Result<Self> {
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(io::Error::other(
                "expected a regular file, not a symlink or special file",
            ));
        }
        // Check the opened file as well. In particular, a racing replacement
        // with a FIFO must not block open, and a final symlink must not be followed.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let before = file.metadata()?;
        if !before.is_file() {
            return Err(io::Error::other("expected a regular file"));
        }
        if before.len() > limit {
            return Err(too_large(limit));
        }
        Ok(Self { file, before })
    }

    pub fn identity(&self) -> (u64, u64) {
        (self.before.dev(), self.before.ino())
    }

    fn check_after(&self, bytes: u64) -> io::Result<()> {
        let after = self.file.metadata()?;
        if self.before.len() != bytes
            || after.len() != bytes
            || self.before.mtime() != after.mtime()
            || self.before.mtime_nsec() != after.mtime_nsec()
            || self.before.ctime() != after.ctime()
            || self.before.ctime_nsec() != after.ctime_nsec()
        {
            return Err(io::Error::other("file changed while it was being read"));
        }
        Ok(())
    }

    pub fn digest(mut self, limit: u64) -> io::Result<(u64, String)> {
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut bytes = 0;
        let mut reader = (&mut self.file).take(limit + 1);
        loop {
            let size = match reader.read(&mut buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if size == 0 {
                break;
            }
            bytes += size as u64;
            if bytes > limit {
                return Err(too_large(limit));
            }
            hash.update(&buffer[..size]);
        }
        self.check_after(bytes)?;
        Ok((bytes, hex::encode(hash.finalize())))
    }
}

pub fn read_path(path: &Path) -> io::Result<Vec<u8>> {
    let mut input = RegularFile::open(path, MAX_INPUT_BYTES)?;
    let bytes = read_bounded(&mut input.file, MAX_INPUT_BYTES)?;
    input.check_after(bytes.len() as u64)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reads_allow_the_limit_and_reject_extra_bytes() {
        assert_eq!(read_bounded(b"abc".as_slice(), 3).unwrap(), b"abc");
        assert!(read_bounded(b"abcd".as_slice(), 3)
            .unwrap_err()
            .to_string()
            .contains("3-byte limit"));
    }

    #[test]
    fn digest_rejects_file_growth_after_open() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let reader = RegularFile::open(file.path(), 4).unwrap();
        use std::io::Write;
        file.write_all(b"abc").unwrap();
        assert!(reader
            .digest(4)
            .unwrap_err()
            .to_string()
            .contains("changed while"));
    }
}
