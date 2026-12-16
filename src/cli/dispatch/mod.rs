//! Convert parsed arguments to typed actions.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::ArgMatches;

use super::actions::{Action, monitor::Options};
use crate::herdr::{Machine, Target, Workspace, alerts::Thresholds};

pub(super) fn handler(matches: &ArgMatches) -> Result<Action> {
    match matches.subcommand() {
        Some(("ssh-stdio", args)) => Ok(Action::SshStdio {
            check: args.get_flag("check"),
        }),
        Some(("status", args)) => Ok(Action::Status {
            json: args.get_flag("json"),
        }),
        Some(("doctor", args)) => Ok(Action::Doctor {
            json: args.get_flag("json"),
        }),
        Some(("monitor", args)) => monitor(args).map(Action::Monitor),
        _ => bail!("expected a supported sshpod-agent command"),
    }
}

fn monitor(args: &ArgMatches) -> Result<Options> {
    let threshold = |name| {
        args.get_one::<u8>(name)
            .copied()
            .with_context(|| format!("missing {name}"))
    };
    let seconds = args
        .get_one::<u64>("interval")
        .copied()
        .context("missing monitor interval")?;
    Ok(Options {
        once: args.get_flag("once"),
        json: args.get_flag("json"),
        interval: Duration::from_secs(seconds),
        thresholds: Thresholds {
            memory: threshold("memory-threshold")?,
            cpu: threshold("cpu-threshold")?,
            disk: threshold("disk-threshold")?,
            inodes: threshold("inode-threshold")?,
        },
        target: Target {
            machine: args.get_one::<Machine>("herdr-machine").cloned(),
            workspace: args.get_one::<Workspace>("herdr-workspace").cloned(),
        },
    })
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;
    use crate::cli::commands;

    #[test]
    fn parses_and_dispatches_each_action() -> Result<()> {
        for (arguments, expected) in [
            (
                ["sshpod-agent", "status", "--json"],
                Action::Status { json: true },
            ),
            (
                ["sshpod-agent", "doctor", "--json"],
                Action::Doctor { json: true },
            ),
            (
                ["sshpod-agent", "ssh-stdio", "--check"],
                Action::SshStdio { check: true },
            ),
        ] {
            assert_eq!(
                handler(&commands::new().try_get_matches_from(arguments)?)?,
                expected
            );
        }
        let matches = commands::new().try_get_matches_from([
            "sshpod-agent",
            "monitor",
            "--once",
            "--json",
            "--memory-threshold",
            "81",
            "--interval",
            "7",
            "--herdr-machine",
            "Build box",
        ])?;
        assert_eq!(
            handler(&matches)?,
            Action::Monitor(Options {
                once: true,
                json: true,
                interval: Duration::from_secs(7),
                thresholds: Thresholds {
                    memory: 81,
                    cpu: 90,
                    disk: 90,
                    inodes: 90
                },
                target: Target {
                    machine: Some(Machine::parse("Build box").map_err(anyhow::Error::msg)?),
                    workspace: None
                },
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_numeric_and_machine_values() {
        for (flag, value) in [
            ("--interval", "0"),
            ("--interval", "3601"),
            ("--cpu-threshold", "101"),
            ("--disk-threshold", "0"),
            ("--herdr-machine", "host;$HOME"),
            ("--herdr-workspace", "w1:t1"),
        ] {
            let error = commands::new()
                .try_get_matches_from(["sshpod-agent", "monitor", flag, value])
                .err();
            assert_eq!(
                error.map(|error| error.kind()),
                Some(ErrorKind::ValueValidation)
            );
        }
    }
}
