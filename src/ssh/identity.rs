use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

use super::SshError;

pub(super) struct AnchoredPath {
    pub(super) base: PathBuf,
    pub(super) relative: PathBuf,
    #[cfg(unix)]
    create_base: bool,
}

impl AnchoredPath {
    pub(super) fn host_key(home: &Path, state_home: Option<&OsStr>) -> Result<Self, SshError> {
        let state = state_home.filter(|value| !value.is_empty());
        if let Some(state) = state {
            let base = PathBuf::from(state);
            crate::identity::validate_path(&base, "XDG_STATE_HOME")
                .map_err(SshError::Environment)?;
            Ok(Self {
                base,
                #[cfg(unix)]
                create_base: true,
                relative: PathBuf::from("sshpod-sshd/ssh_host_ed25519_key"),
            })
        } else {
            Ok(Self {
                base: home.to_path_buf(),
                #[cfg(unix)]
                create_base: false,
                relative: PathBuf::from(".local/state/sshpod-sshd/ssh_host_ed25519_key"),
            })
        }
    }

    pub(super) fn authorized_keys(home: &Path) -> Self {
        Self {
            base: home.to_path_buf(),
            #[cfg(unix)]
            create_base: false,
            relative: PathBuf::from(".ssh/authorized_keys"),
        }
    }

    #[cfg(any(test, unix))]
    pub(super) fn full_path(&self) -> PathBuf {
        self.base.join(&self.relative)
    }
}

#[cfg(unix)]
pub(super) use unix::{load_host_key, load_or_create_host_key, open_regular};

#[cfg(unix)]
mod unix {
    use std::{
        ffi::OsStr,
        fs::File,
        io::{ErrorKind, Read, Write},
        os::fd::OwnedFd,
        path::{Component, Path},
    };

    use rand::{
        RngExt, SeedableRng,
        rngs::{StdRng, SysRng},
    };
    use russh::keys::{Algorithm, PrivateKey, ssh_key::LineEnding};
    use rustix::{
        fs::{self, AtFlags, FileType, Mode, OFlags},
        io::Errno,
        process::geteuid,
    };
    use zeroize::Zeroizing;

    use super::{AnchoredPath, SshError};

    const DIR_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::CLOEXEC)
        .union(OFlags::DIRECTORY);
    const FILE_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::CLOEXEC)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOCTTY);
    const PRIVATE_DIR: Mode = Mode::RUSR.union(Mode::WUSR).union(Mode::XUSR);
    const MAX_HOST_KEY_BYTES: u64 = 16 * 1024;

    pub(in crate::ssh) fn open_regular(target: &AnchoredPath) -> Result<File, SshError> {
        let (directory, name) = open_parent(target, false)?;
        open_regular_at(&directory, name, &target.full_path())
    }

    pub(in crate::ssh) fn load_host_key(target: &AnchoredPath) -> Result<PrivateKey, SshError> {
        decode_host_key(open_regular(target)?, &target.full_path())
    }

    pub(in crate::ssh) fn load_or_create_host_key(
        target: &AnchoredPath,
    ) -> Result<PrivateKey, SshError> {
        let (directory, name) = open_parent(target, true)?;
        let path = target.full_path();
        let file = match open_regular_at(&directory, name, &path) {
            Err(SshError::Access { source, .. }) if source.kind() == ErrorKind::NotFound => {
                publish_host_key(&directory, name, &path)?;
                open_regular_at(&directory, name, &path)?
            }
            result => result?,
        };
        decode_host_key(file, &path)
    }

    fn decode_host_key(file: File, path: &Path) -> Result<PrivateKey, SshError> {
        let mut pem = Zeroizing::new(Vec::new());
        file.take(MAX_HOST_KEY_BYTES + 1)
            .read_to_end(&mut pem)
            .map_err(|error| SshError::access(path, error))?;
        if pem.len() as u64 > MAX_HOST_KEY_BYTES {
            return Err(invalid(path, "host key exceeds 16 KiB"));
        }
        let key = PrivateKey::from_openssh(&*pem).map_err(|source| SshError::HostKey {
            path: path.to_path_buf(),
            source,
        })?;
        if key.algorithm() != Algorithm::Ed25519 || key.is_encrypted() {
            return Err(invalid(path, "expected an unencrypted Ed25519 host key"));
        }
        Ok(key)
    }

    fn publish_host_key(directory: &OwnedFd, name: &OsStr, path: &Path) -> Result<(), SshError> {
        let stat = fs::fstat(directory).map_err(|error| SshError::access(path, error))?;
        if stat.st_uid != geteuid().as_raw()
            || Mode::from_raw_mode(stat.st_mode).intersects(Mode::WGRP | Mode::WOTH)
        {
            return Err(invalid(
                path,
                "host key directory must be writable only by its owner",
            ));
        }
        let mut rng = StdRng::try_from_rng(&mut SysRng)
            .map_err(|error| SshError::Environment(anyhow::anyhow!(error)))?;
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|source| {
            SshError::HostKey {
                path: path.to_path_buf(),
                source,
            }
        })?;
        let pem = key
            .to_openssh(LineEnding::LF)
            .map_err(|source| SshError::HostKey {
                path: path.to_path_buf(),
                source,
            })?;

        let temporary = format!(".hostkey.{:032x}", rng.random::<u128>());
        let mut file = File::from(
            fs::openat(
                directory,
                temporary.as_str(),
                OFlags::WRONLY | OFlags::CLOEXEC | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|error| SshError::access(path, error))?,
        );
        let result = file
            .write_all(pem.as_bytes())
            .and_then(|()| file.sync_all())
            .and_then(|()| {
                match fs::linkat(
                    directory,
                    temporary.as_str(),
                    directory,
                    name,
                    AtFlags::empty(),
                ) {
                    Ok(()) | Err(Errno::EXIST) => Ok(()),
                    Err(error) => Err(error.into()),
                }
            });
        let cleanup = fs::unlinkat(directory, temporary.as_str(), AtFlags::empty());
        result.map_err(|error| SshError::access(path, error))?;
        cleanup.map_err(|error| SshError::access(path, error))?;
        fs::fsync(directory).map_err(|error| SshError::access(path, error))
    }

    fn open_parent(target: &AnchoredPath, create: bool) -> Result<(OwnedFd, &OsStr), SshError> {
        let full = target.full_path();
        let parent = target
            .relative
            .parent()
            .ok_or_else(|| invalid(&full, "missing parent directory"))?;
        let name = target
            .relative
            .file_name()
            .ok_or_else(|| invalid(&full, "missing file name"))?;
        let mut directory = open_base(&target.base, create && target.create_base)?;
        let mut prefix = target.base.clone();
        // Anchor each lookup to its open parent so a rename cannot substitute a symlink.
        for component in parent.components() {
            let Component::Normal(part) = component else {
                return Err(invalid(&full, "unexpected path component"));
            };
            prefix.push(part);
            directory = open_directory_at(&directory, part, &prefix, create)?;
        }
        Ok((directory, name))
    }

    fn open_base(path: &Path, create: bool) -> Result<OwnedFd, SshError> {
        let Some((parent, name)) = path.parent().zip(path.file_name()) else {
            return fs::open(path, DIR_FLAGS, Mode::empty())
                .map_err(|error| SshError::access(path, error));
        };
        // OS-managed ancestors may contain symlinks such as /home -> /var/home.
        let directory = match fs::open(parent, DIR_FLAGS, Mode::empty()) {
            Err(Errno::NOENT) if create => open_base(parent, true)?,
            result => result.map_err(|error| SshError::access(parent, error))?,
        };
        open_directory_at(&directory, name, path, create)
    }

    fn open_directory_at(
        directory: &OwnedFd,
        name: &OsStr,
        path: &Path,
        create: bool,
    ) -> Result<OwnedFd, SshError> {
        let flags = DIR_FLAGS | OFlags::NOFOLLOW;
        let result = open_at(directory, name, flags, path);
        if create
            && matches!(&result, Err(SshError::Access { source, .. })
            if source.kind() == ErrorKind::NotFound)
        {
            match fs::mkdirat(directory, name, PRIVATE_DIR) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(SshError::access(path, error)),
            }
            return open_at(directory, name, flags, path);
        }
        result
    }

    fn open_regular_at(directory: &OwnedFd, name: &OsStr, path: &Path) -> Result<File, SshError> {
        let file = File::from(open_at(directory, name, FILE_FLAGS, path)?);
        let metadata = file
            .metadata()
            .map_err(|error| SshError::access(path, error))?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(invalid(path, "expected a non-empty regular file"));
        }
        Ok(file)
    }

    fn open_at(
        directory: &std::os::fd::OwnedFd,
        name: &std::ffi::OsStr,
        flags: OFlags,
        path: &Path,
    ) -> Result<std::os::fd::OwnedFd, SshError> {
        fs::openat(directory, name, flags, Mode::empty()).map_err(|error| {
            // A no-follow directory open can return ENOTDIR for a symlink on Linux.
            if error == Errno::LOOP
                || (error == Errno::NOTDIR
                    && fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|stat| {
                        FileType::from_raw_mode(stat.st_mode) == FileType::Symlink
                    }))
            {
                return SshError::Symlink(path.to_path_buf());
            }
            SshError::access(path, error)
        })
    }

    fn invalid(path: &Path, reason: &'static str) -> SshError {
        SshError::InvalidFile {
            path: path.to_path_buf(),
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_shared_openssh_state_path() -> Result<(), SshError> {
        assert_eq!(
            AnchoredPath::host_key(Path::new("/home/user"), None)?.full_path(),
            Path::new("/home/user/.local/state/sshpod-sshd/ssh_host_ed25519_key")
        );
        assert_eq!(
            AnchoredPath::host_key(Path::new("/home/user"), Some(OsStr::new("/state dir")))?
                .full_path(),
            Path::new("/state dir/sshpod-sshd/ssh_host_ed25519_key")
        );
        assert!(
            AnchoredPath::host_key(Path::new("/home/user"), Some(OsStr::new("relative"))).is_err()
        );
        Ok(())
    }
}
