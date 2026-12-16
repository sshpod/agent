use std::{
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{process::Child, time::timeout};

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

#[derive(Default)]
pub(crate) struct Runner {
    // Retain the child if the monitor cancels a publish while waiting for it.
    child: Option<Child>,
}

impl Runner {
    pub(crate) async fn run(&mut self, command: Command) -> Result<()> {
        let child = tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()
            .context("could not start Herdr CLI")?;
        let child = self.child.insert(child);
        let result = timeout(Duration::from_secs(10), child.wait()).await;
        let cleanup = if matches!(result, Ok(Ok(_))) {
            Ok(())
        } else {
            // Keep the child available to shutdown if a signal interrupts this wait.
            stop_child(child).await
        };
        self.child = None;
        cleanup?;
        let status = result
            .context("Herdr CLI exceeded its 10-second deadline")?
            .context("could not wait for Herdr CLI")?;
        ensure!(status.success(), "Herdr CLI failed with {status}");
        Ok(())
    }

    pub(crate) async fn stop(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            stop_child(&mut child).await?;
        }
        Ok(())
    }
}

async fn stop_child(child: &mut Child) -> Result<()> {
    let kill = child.start_kill();
    if let Err(error) = child.wait().await {
        kill.context("could not stop Herdr CLI")?;
        return Err(error).context("could not reap Herdr CLI");
    }
    Ok(())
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
