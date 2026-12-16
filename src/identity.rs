use std::{
    env,
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub(crate) struct Identity {
    sshpod: Option<String>,
    workspace_id: Option<String>,
    workspace_uid: Option<String>,
    remote_containers: Option<String>,
    pub(crate) workspace_folder: PathBuf,
}

impl Identity {
    pub(crate) fn read() -> Result<Self> {
        Self::from_env(|name| env::var_os(name), env::current_dir)
    }

    fn from_env(
        get: impl Fn(&str) -> Option<OsString>,
        current_dir: impl FnOnce() -> std::io::Result<PathBuf>,
    ) -> Result<Self> {
        let workspace_folder = match get("SSHPOD_WORKSPACE_FOLDER") {
            Some(path) => PathBuf::from(path),
            None => current_dir().context("resolve current workspace directory")?,
        };
        validate_path(&workspace_folder, "workspace folder")?;
        ensure!(
            workspace_folder.is_dir(),
            "workspace folder must be an accessible directory"
        );

        Self::with_folder(&get, workspace_folder)
    }

    #[cfg(unix)]
    pub(crate) fn for_ssh(home: &Path) -> Result<Self> {
        let folder = env::var_os("SSHPOD_WORKSPACE_FOLDER")
            .map(PathBuf::from)
            .filter(|path| {
                validate_path(path, "workspace folder").is_ok()
                    && path.is_dir()
                    && rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
            })
            .unwrap_or_else(|| home.to_path_buf());
        Self::with_folder(|name| env::var_os(name), folder)
    }

    #[cfg(unix)]
    pub(crate) fn ssh_tokens(&self) -> [(&'static str, Option<&str>); 4] {
        [
            ("SSHPOD", self.sshpod.as_deref()),
            ("SSHPOD_WORKSPACE_ID", self.workspace_id.as_deref()),
            ("SSHPOD_WORKSPACE_UID", self.workspace_uid.as_deref()),
            ("REMOTE_CONTAINERS", self.remote_containers.as_deref()),
        ]
    }

    fn with_folder(
        get: impl Fn(&str) -> Option<OsString>,
        workspace_folder: PathBuf,
    ) -> Result<Self> {
        Ok(Self {
            sshpod: token(get("SSHPOD"), "SSHPOD")?,
            workspace_id: token(get("SSHPOD_WORKSPACE_ID"), "SSHPOD_WORKSPACE_ID")?,
            workspace_uid: token(get("SSHPOD_WORKSPACE_UID"), "SSHPOD_WORKSPACE_UID")?,
            remote_containers: token(get("REMOTE_CONTAINERS"), "REMOTE_CONTAINERS")?,
            workspace_folder,
        })
    }
}

fn token(value: Option<OsString>, name: &str) -> Result<Option<String>> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let value = value
        .into_string()
        .map_err(|_| anyhow::anyhow!("invalid {name}"))?;
    ensure!(
        value.len() <= 256
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:/@-".contains(&byte)),
        "invalid {name}"
    );
    Ok(Some(value))
}

pub(crate) fn validate_path(path: &Path, name: &str) -> Result<()> {
    ensure!(
        path.is_absolute()
            && path
                .to_str()
                .is_some_and(|value| !value.chars().any(char::is_control))
            && !path.components().any(|part| part == Component::ParentDir),
        "{name} must be an absolute UTF-8 path without parent traversal or control characters"
    );
    Ok(())
}

pub(crate) fn home() -> Result<PathBuf> {
    let path = PathBuf::from(env::var_os("HOME").context("HOME is required")?);
    validate_path(&path, "HOME")?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_identity_without_reading_unrelated_environment() -> Result<()> {
        let identity = Identity::from_env(
            |name| match name {
                "SSHPOD_WORKSPACE_ID" => Some("example-project".into()),
                "REMOTE_CONTAINERS" => Some("true".into()),
                _ => None,
            },
            env::current_dir,
        )?;
        assert_eq!(identity.workspace_id.as_deref(), Some("example-project"));
        assert_eq!(identity.remote_containers.as_deref(), Some("true"));
        assert!(
            Identity::from_env(
                |name| (name == "SSHPOD_WORKSPACE_FOLDER").then(|| "../relative".into()),
                env::current_dir,
            )
            .is_err()
        );
        assert!(token(Some("a\nb".into()), "SSHPOD").is_err());
        Ok(())
    }
}
