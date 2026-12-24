#[cfg(not(unix))]
compile_error!("outbound-manifest requires a Unix target (Linux or macOS)");

use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path},
};

use sha2::{Digest, Sha256};

use crate::digest::Sha256Hex;

pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ATTACHMENT_BYTES: u64 = 1024 * 1024 * 1024;

const NOT_REGULAR: &str = "expected a regular file, not a symlink or special file";

pub(crate) fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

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
    pub(crate) fn from_metadata(metadata: &Metadata) -> Self {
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

#[derive(Debug)]
pub struct RegularFile {
    file: File,
    before: Metadata,
}

fn open_at(directory: &File, name: &CString, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: the descriptor and the NUL-terminated name are valid for the whole call.
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a new descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn is_regular_at(directory: &File, name: &CString) -> io::Result<bool> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: every pointer is valid, and `stat` is read only after a successful call.
    let mode = unsafe {
        if libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        stat.assume_init().st_mode
    };
    Ok(mode & libc::S_IFMT == libc::S_IFREG)
}

/// Splits a path into plain names. Returns `None` when it is absolute, contains `..`, or is empty.
fn plain_names(path: &Path) -> Option<Vec<&OsStr>> {
    let names = path
        .components()
        .filter(|component| !matches!(component, Component::CurDir))
        .map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    (!names.is_empty()).then_some(names)
}

impl RegularFile {
    /// Opens a file at or below `base`. Each component is opened relative to the previous one
    /// without following symlinks, so a racing replacement cannot lead outside `base`.
    pub fn open_beneath(base: &Path, path: &Path, limit: u64) -> io::Result<Self> {
        let names = plain_names(path).ok_or_else(|| {
            io::Error::other(
                "path must stay inside the manifest directory; pass --allow-outside-paths to permit it",
            )
        })?;
        let (last, parents) = names.split_last().expect("plain_names is not empty");
        let c_name = |name: &OsStr| CString::new(name.as_bytes()).map_err(io::Error::from);
        let mut directory = File::open(base)?;
        for parent in parents {
            directory = open_at(
                &directory,
                &c_name(parent)?,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
            .map_err(|error| match error.raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => io::Error::other(format!(
                    "path component {} is a symlink or not a directory; pass --allow-outside-paths to follow it",
                    Path::new(parent).display()
                )),
                _ => error,
            })?;
        }
        let last = c_name(last)?;
        if !is_regular_at(&directory, &last)? {
            return Err(io::Error::other(NOT_REGULAR));
        }
        let file = open_at(
            &directory,
            &last,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )?;
        Self::from_open(file, limit)
    }

    pub fn open(path: &Path, limit: u64) -> io::Result<Self> {
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(io::Error::other(NOT_REGULAR));
        }
        // Check the opened file as well. In particular, a racing replacement
        // with a FIFO must not block open, and a final symlink must not be followed.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        Self::from_open(file, limit)
    }

    fn from_open(file: File, limit: u64) -> io::Result<Self> {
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

    pub fn digest(self, limit: u64) -> io::Result<(u64, Sha256Hex)> {
        self.copy_digest(limit, &mut io::sink())
    }

    /// Copies the file to `output` and returns the size and digest of the copied bytes.
    pub fn copy_digest(
        mut self,
        limit: u64,
        output: &mut impl Write,
    ) -> io::Result<(u64, Sha256Hex)> {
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
            output.write_all(&buffer[..size])?;
        }
        self.check_after(bytes)?;
        Ok((bytes, Sha256Hex::finish(hash)))
    }
}

impl RegularFile {
    pub fn read(mut self) -> io::Result<(Vec<u8>, FileStamp)> {
        let bytes = read_bounded(&mut self.file, MAX_INPUT_BYTES)?;
        self.check_after(bytes.len() as u64)?;
        let stamp = self.stamp();
        Ok((bytes, stamp))
    }
}

pub fn read_path_with_meta(path: &Path) -> io::Result<(Vec<u8>, FileStamp)> {
    RegularFile::open(path, MAX_INPUT_BYTES)?.read()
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
    fn open_beneath_stays_inside_the_base_directory() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir_all(root.join("base/sub")).unwrap();
        fs::write(root.join("base/sub/in.txt"), "in").unwrap();
        fs::write(root.join("out.txt"), "out").unwrap();
        symlink("sub", root.join("base/link")).unwrap();
        symlink("sub/in.txt", root.join("base/file-link")).unwrap();
        symlink("base", root.join("base-link")).unwrap();
        let open = |base: &str, path: &str| {
            RegularFile::open_beneath(&root.join(base), Path::new(path), 16)
        };
        // The base itself may be reached through a symlink.
        for base in ["base", "base-link"] {
            let (bytes, _) = open(base, "./sub/in.txt").unwrap().read().unwrap();
            assert_eq!(bytes, b"in");
        }
        let absolute = root.join("out.txt");
        for (path, reason) in [
            ("../out.txt", "must stay inside"),
            ("sub/../../out.txt", "must stay inside"),
            (absolute.to_str().unwrap(), "must stay inside"),
            (".", "must stay inside"),
            ("link/in.txt", "symlink or not a directory"),
            ("sub/in.txt/x", "symlink or not a directory"),
            ("file-link", "not a symlink or special file"),
            ("sub", "expected a regular file"),
            ("missing", "No such file"),
        ] {
            let error = open("base", path).unwrap_err().to_string();
            assert!(error.contains(reason), "{path}: {error}");
        }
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
