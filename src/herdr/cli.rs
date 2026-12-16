use std::{
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};

use super::{
    Machine, SOURCE, Workspace,
    alerts::{Alert, Pressure},
};

fn command(machine: Option<&Machine>) -> Command {
    let mut command = Command::new("herdr");
    if let Some(machine) = machine {
        command.args(["--machine", &machine.0]);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

pub(crate) fn notification(machine: Option<&Machine>, alerts: &[Alert]) -> Command {
    let mut command = command(machine);
    let body = alerts
        .iter()
        .map(|alert| {
            format!(
                "{} {}% (threshold {}%)",
                alert.metric.label(),
                alert.percent,
                alert.threshold_percent,
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    command.args([
        "notification",
        "show",
        "sshpod workspace pressure",
        "--body",
        &format!("{SOURCE} · {body}"),
        "--sound",
        "none",
    ]);
    command
}

pub(crate) fn metadata(
    machine: Option<&Machine>,
    workspace: &Workspace,
    pressure: &Pressure,
    ttl_ms: u64,
) -> Command {
    let mut command = command(machine);
    command.args([
        "workspace",
        "report-metadata",
        &workspace.0,
        "--source",
        SOURCE,
        "--ttl-ms",
        &ttl_ms.to_string(),
    ]);
    for (metric, value) in pressure.values() {
        let token = format!("sshpod_{}", metric.label());
        if let Some(value) = value {
            command.args(["--token", &format!("{token}={value}%")]);
        } else {
            command.args(["--clear-token", &token]);
        }
    }
    command
}

pub(crate) fn run(mut command: Command) -> Result<()> {
    const TIMEOUT: Duration = Duration::from_secs(10);
    let mut child = command.spawn().context("could not start Herdr CLI")?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                ensure!(status.success(), "Herdr CLI failed with {status}");
                return Ok(());
            }
            Ok(None) if start.elapsed() < TIMEOUT => thread::sleep(Duration::from_millis(25)),
            result => {
                // Always reap the direct subprocess after a wait failure or deadline.
                let kill = child.kill();
                let status = child.wait().context("could not reap Herdr CLI")?;
                result.context("could not wait for Herdr CLI")?;
                if kill.is_err() && status.success() {
                    return Ok(());
                }
                bail!("Herdr CLI exceeded its 10-second deadline ({status})");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::herdr::alerts::Metric;

    #[test]
    fn notification_passes_structured_argv_without_agent_sound() -> Result<()> {
        let machine = Machine::parse("Build machine").map_err(anyhow::Error::msg)?;
        let command = notification(
            Some(&machine),
            &[Alert {
                metric: Metric::Disk,
                percent: 99,
                threshold_percent: 90,
            }],
        );
        assert_eq!(command.get_program(), "herdr");
        assert!(command.get_args().eq([
            "--machine",
            "Build machine",
            "notification",
            "show",
            "sshpod workspace pressure",
            "--body",
            "sshpod:health · disk 99% (threshold 90%)",
            "--sound",
            "none",
        ]));
        for invalid in [
            "",
            "--remote",
            "machine; id",
            "machine\nother",
            " machine",
            "machine\u{200b}",
        ] {
            assert!(Machine::parse(invalid).is_err(), "{invalid:?}");
        }
        Ok(())
    }

    #[test]
    fn metadata_targets_only_named_workspace_and_uses_health_source() -> Result<()> {
        let workspace = Workspace::parse("w1").map_err(anyhow::Error::msg)?;
        let pressure = Pressure {
            memory: Some(42),
            cpu: None,
            disk: Some(17),
            inodes: None,
        };
        let command = metadata(None, &workspace, &pressure, 10_000);
        assert!(command.get_args().eq([
            "workspace",
            "report-metadata",
            "w1",
            "--source",
            "sshpod:health",
            "--ttl-ms",
            "10000",
            "--token",
            "sshpod_memory=42%",
            "--clear-token",
            "sshpod_cpu",
            "--token",
            "sshpod_disk=17%",
            "--clear-token",
            "sshpod_inodes",
        ]));
        assert!(Workspace::parse("--current").is_err());
        Ok(())
    }
}
