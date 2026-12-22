#[cfg(not(unix))]
compile_error!("outbound-manifest requires a Unix target (Linux or macOS)");

use std::{
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

use sha2::{Digest, Sha256};

pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ATTACHMENT_BYTES: u64 = 1024 * 1024 * 1024;

fn too_large(limit: u64) -> io::Error {
    io::Error::other(format!("file exceeds the {limit}-byte limit"))
}

pub fn read_bounded(mut reader: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    match limit.checked_add(1) {
        Some(cap) => {
            reader.take(cap).read_to_end(&mut bytes)?;
        }
        None => {
            reader.read_to_end(&mut bytes)?;
        }
    }
    if bytes.len() as u64 > limit {
        return Err(too_large(limit));
    }
    Ok(bytes)
}

pub fn utf8(bytes: Vec<u8>) -> io::Result<String> {
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[derive(Clone, Debug)]
pub struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    permissions: Permissions,
}

impl FileStamp {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            len: metadata.len(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
            permissions: metadata.permissions(),
        }
    }

    pub fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    pub fn permissions(&self) -> &Permissions {
        &self.permissions
    }

    pub fn matches_metadata(&self, metadata: &Metadata) -> bool {
        metadata.is_file()
            && self.dev == metadata.dev()
            && self.ino == metadata.ino()
            && self.len == metadata.len()
            && self.mtime == metadata.mtime()
            && self.mtime_nsec == metadata.mtime_nsec()
            && self.ctime == metadata.ctime()
            && self.ctime_nsec == metadata.ctime_nsec()
            && self.permissions == metadata.permissions()
    }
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
        let fd = file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if before.len() > limit {
            return Err(too_large(limit));
        }
        Ok(Self { file, before })
    }

    pub fn identity(&self) -> (u64, u64) {
        (self.before.dev(), self.before.ino())
    }

    pub fn stamp(&self) -> FileStamp {
        FileStamp::from_metadata(&self.before)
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
        let mut bytes: u64 = 0;
        let mut reader = (&mut self.file).take(limit.saturating_add(1));
        loop {
            let size = match reader.read(&mut buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if size == 0 {
                break;
            }
            bytes = bytes
                .checked_add(size as u64)
                .filter(|&total| total <= limit)
                .ok_or_else(|| too_large(limit))?;
            hash.update(&buffer[..size]);
        }
        self.check_after(bytes)?;
        Ok((bytes, hex::encode(hash.finalize())))
    }
}

pub fn read_path_with_meta(path: &Path) -> io::Result<(Vec<u8>, FileStamp)> {
    let mut input = RegularFile::open(path, MAX_INPUT_BYTES)?;
    let bytes = read_bounded(&mut input.file, MAX_INPUT_BYTES)?;
    input.check_after(bytes.len() as u64)?;
    let stamp = input.stamp();
    Ok((bytes, stamp))
}

pub fn read_path(path: &Path) -> io::Result<Vec<u8>> {
    read_path_with_meta(path).map(|(bytes, _)| bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reads_allow_the_limit_and_reject_extra_bytes() {
        assert_eq!(read_bounded(b"abc".as_slice(), 3).unwrap(), b"abc");
        assert_eq!(read_bounded(b"abc".as_slice(), u64::MAX).unwrap(), b"abc");
        assert!(read_bounded(b"abcd".as_slice(), 3)
            .unwrap_err()
            .to_string()
            .contains("3-byte limit"));
    }

    #[test]
    fn regular_file_open_clears_nonblock_and_digest_handles_max_limit() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        file.write_all(b"abc").unwrap();
        let opened = RegularFile::open(file.path(), u64::MAX).unwrap();
        let flags = unsafe { libc::fcntl(opened.file.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        let (bytes, _) = opened.digest(u64::MAX).unwrap();
        assert_eq!(bytes, 3);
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

    #[test]
    fn read_path_detects_oversize_invalid_utf8_and_concurrent_growth() {
        use std::io::Write;
        assert_eq!(
            utf8(vec![0xff, 0xfe]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut file = tempfile::NamedTempFile::new().unwrap();
        let mut opened = RegularFile::open(file.path(), MAX_INPUT_BYTES).unwrap();
        file.write_all(b"mutated").unwrap();
        let bytes = read_bounded(&mut opened.file, MAX_INPUT_BYTES).unwrap();
        assert!(opened
            .check_after(bytes.len() as u64)
            .unwrap_err()
            .to_string()
            .contains("changed while"));

        let oversize = tempfile::NamedTempFile::new().unwrap();
        oversize.as_file().set_len(MAX_INPUT_BYTES + 1).unwrap();
        assert!(read_path(oversize.path())
            .unwrap_err()
            .to_string()
            .contains("16777216-byte limit"));
    }
}
