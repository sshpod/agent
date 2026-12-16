pub(crate) mod alerts;
pub(crate) mod cli;

pub(crate) const SOURCE: &str = "sshpod:health";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Machine(String);

impl Machine {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        if value.is_empty()
            || value.len() > 128
            || value.trim() != value
            || !value.starts_with(|ch: char| ch.is_ascii_alphanumeric())
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b" ._-".contains(&byte))
        {
            return Err("expected a Herdr machine ID or label using ASCII letters, digits, spaces, dots, underscores, or hyphens".into());
        }
        Ok(Self(value.to_owned()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Workspace(String);

impl Workspace {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        if value.len() > 128
            || !value.starts_with(|ch: char| ch.is_ascii_alphanumeric())
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err("expected a Herdr workspace ID using ASCII letters, digits, dots, underscores, or hyphens".into());
        }
        Ok(Self(value.to_owned()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) machine: Option<Machine>,
    pub(crate) workspace: Option<Workspace>,
}
