#[cfg(unix)]
mod authorized_keys;
mod error;
#[cfg(unix)]
mod forward;
mod identity;
#[cfg(unix)]
mod server;
#[cfg(unix)]
mod session;
#[cfg(unix)]
mod sftp;
pub(crate) mod transport;

use std::env;

pub(crate) use self::error::SshError;
use self::identity::AnchoredPath;

pub(crate) struct SshStdioPlan {
    host_key: AnchoredPath,
    home: std::path::PathBuf,
    authorized_keys: AnchoredPath,
}

impl SshStdioPlan {
    pub(crate) fn from_env() -> Result<Self, SshError> {
        let home = crate::identity::home().map_err(SshError::Environment)?;
        Ok(Self {
            host_key: AnchoredPath::host_key(&home, env::var_os("XDG_STATE_HOME").as_deref())?,
            authorized_keys: AnchoredPath::authorized_keys(&home),
            home,
        })
    }

    pub(crate) fn preflight(&self) -> Result<usize, SshError> {
        #[cfg(unix)]
        {
            identity::load_host_key(&self.host_key)?;
            let keys = authorized_keys::read(&self.authorized_keys)?;
            session::Account::read(self.home.clone()).map_err(SshError::Environment)?;
            Ok(keys.len())
        }
        #[cfg(not(unix))]
        {
            let _ = (&self.host_key, &self.authorized_keys, &self.home);
            Err(SshError::UnsupportedPlatform)
        }
    }
}

#[cfg(all(test, unix))]
#[path = "../../tests/support/mod.rs"]
mod support;

#[cfg(all(test, unix))]
mod tests {
    use std::{ffi::OsStr, fs, os::unix::fs::symlink};

    use super::{SshError, SshStdioPlan, identity::AnchoredPath, support::Sandbox};

    #[test]
    fn allows_os_symlink_above_home_while_refusing_owned_ssh_symlinks() -> anyhow::Result<()> {
        let sandbox = Sandbox::new()?;
        let real_home = sandbox.path().join("var/home/user");
        let linked_parent = sandbox.path().join("home");
        fs::create_dir_all(real_home.join(".local/state/sshpod-sshd"))?;
        fs::create_dir(real_home.join(".ssh"))?;
        fs::write(
            real_home.join(".ssh/authorized_keys"),
            include_str!("../../tests/fixtures/ed25519.pub"),
        )?;
        symlink(sandbox.path().join("var/home"), &linked_parent)?;

        let home_via_symlink = linked_parent.join("user");
        let plan = SshStdioPlan {
            host_key: AnchoredPath::host_key(&home_via_symlink, None)?,
            authorized_keys: AnchoredPath::authorized_keys(&home_via_symlink),
            home: home_via_symlink,
        };
        super::identity::load_or_create_host_key(&plan.host_key)?;
        assert_eq!(plan.preflight()?, 1);
        Ok(())
    }

    #[test]
    fn concurrent_creators_use_the_same_published_key() -> anyhow::Result<()> {
        use std::{os::unix::fs::PermissionsExt, sync::Barrier, thread};

        let sandbox = Sandbox::new()?;
        let state = sandbox.path().join("nested/state");
        let gate = Barrier::new(8);
        thread::scope(|scope| -> anyhow::Result<()> {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let key = AnchoredPath::host_key(sandbox.path(), Some(state.as_os_str()))?;
                        gate.wait();
                        super::identity::load_or_create_host_key(&key)
                    })
                })
                .collect();
            let target = AnchoredPath::host_key(sandbox.path(), Some(state.as_os_str()))?;
            for handle in handles {
                let key = handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("host-key creator panicked"))??;
                assert_eq!(
                    key.public_key(),
                    super::identity::load_host_key(&target)?.public_key()
                );
            }
            assert_eq!(fs::read_dir(state.join("sshpod-sshd"))?.count(), 1);
            assert_eq!(
                fs::metadata(state.join("sshpod-sshd"))?
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            Ok(())
        })
    }

    #[test]
    fn refuses_symlinks_for_both_ssh_files_and_directories() -> anyhow::Result<()> {
        for relative in [
            "state/sshpod-sshd",
            "state/sshpod-sshd/ssh_host_ed25519_key",
            ".ssh",
            ".ssh/authorized_keys",
        ] {
            let sandbox = Sandbox::new()?;
            let root = sandbox.path();
            let state = root.join("state");
            let plan = SshStdioPlan {
                host_key: AnchoredPath::host_key(root, Some(OsStr::new(&state)))?,
                authorized_keys: AnchoredPath::authorized_keys(root),
                home: root.to_path_buf(),
            };
            fs::create_dir_all(state.join("sshpod-sshd"))?;
            fs::create_dir(root.join(".ssh"))?;
            super::identity::load_or_create_host_key(&plan.host_key)?;
            fs::write(
                plan.authorized_keys.full_path(),
                include_str!("../../tests/fixtures/ed25519.pub"),
            )?;

            let link = root.join(relative);
            let moved = root.join("renamed");
            fs::rename(&link, &moved)?;
            symlink(&moved, &link)?;
            assert!(matches!(plan.preflight(), Err(SshError::Symlink(path)) if path == link));
        }
        Ok(())
    }
}
