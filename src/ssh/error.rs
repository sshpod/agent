use std::{error::Error, fmt};

#[cfg(unix)]
use std::{io, path::PathBuf};

#[derive(Debug)]
pub(crate) enum SshError {
    Environment(anyhow::Error),
    #[cfg(not(unix))]
    UnsupportedPlatform,
    #[cfg(unix)]
    Access {
        path: PathBuf,
        source: io::Error,
    },
    #[cfg(unix)]
    Symlink(PathBuf),
    #[cfg(unix)]
    InvalidFile {
        path: PathBuf,
        reason: &'static str,
    },
    #[cfg(unix)]
    InvalidKey {
        line: usize,
        reason: &'static str,
    },
    #[cfg(unix)]
    HostKey {
        path: PathBuf,
        source: russh::keys::ssh_key::Error,
    },
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Environment(error) => write!(f, "{error}"),
            #[cfg(not(unix))]
            Self::UnsupportedPlatform => f.write_str("SSH stdio requires Unix"),
            #[cfg(unix)]
            Self::Access { path, source } => write!(f, "open or read {}: {source}", path.display()),
            #[cfg(unix)]
            Self::Symlink(path) => write!(f, "refusing SSH identity symlink at {}", path.display()),
            #[cfg(unix)]
            Self::InvalidFile { path, reason } => write!(f, "{}: {reason}", path.display()),
            #[cfg(unix)]
            Self::InvalidKey { line, reason } => write!(f, "authorized_keys line {line}: {reason}"),
            #[cfg(unix)]
            Self::HostKey { path, .. } => write!(
                f,
                "{}: invalid or unsupported OpenSSH host key",
                path.display()
            ),
        }
    }
}

impl Error for SshError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Environment(error) => Some(error.as_ref()),
            #[cfg(unix)]
            Self::Access { source, .. } => Some(source),
            #[cfg(unix)]
            Self::HostKey { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[cfg(unix)]
impl SshError {
    pub(super) fn access(path: &std::path::Path, source: impl Into<io::Error>) -> Self {
        Self::Access {
            path: path.to_path_buf(),
            source: source.into(),
        }
    }
}
