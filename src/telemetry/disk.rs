use std::path::Path;

use serde::Serialize;

use super::TelemetryError;

#[derive(Debug, Serialize)]
pub(crate) struct Capacity {
    pub(crate) total: u64,
    pub(crate) free: u64,
    pub(crate) available: u64,
}

impl Capacity {
    pub(crate) fn percent(&self) -> Option<u64> {
        let used = u128::from(self.total.checked_sub(self.free)?);
        super::percent(used, used + u128::from(self.available))
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Disk {
    pub(crate) bytes: Capacity,
    pub(crate) inodes: Capacity,
}

pub(super) fn collect(workspace: &Path) -> Result<Disk, TelemetryError> {
    #[cfg(unix)]
    {
        let stats = rustix::fs::statvfs(workspace).map_err(|source| TelemetryError::Io {
            operation: "workspace statvfs",
            source: source.into(),
        })?;
        let bytes = |blocks: u64| {
            blocks
                .checked_mul(stats.f_frsize)
                .ok_or(TelemetryError::Malformed("workspace filesystem capacity"))
        };
        Ok(Disk {
            bytes: Capacity {
                total: bytes(stats.f_blocks)?,
                free: bytes(stats.f_bfree)?,
                available: bytes(stats.f_bavail)?,
            },
            inodes: Capacity {
                total: stats.f_files,
                free: stats.f_ffree,
                available: stats.f_favail,
            },
        })
    }
    #[cfg(not(unix))]
    {
        let _ = workspace;
        Err(TelemetryError::Unavailable(
            "filesystem capacity requires Unix",
        ))
    }
}
