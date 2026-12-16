use anyhow::Result;
use sshpod_agent::cli::{
    self,
    actions::{Action, doctor, monitor, ssh_stdio, status},
};

fn main() -> Result<()> {
    match cli::start()? {
        Action::SshStdio { check } => ssh_stdio::execute(check),
        Action::Status { json } => status::execute(json),
        Action::Monitor(options) => monitor::execute(&options),
        Action::Doctor { json } => doctor::execute(json),
    }
}
