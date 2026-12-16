//! Report workspace, telemetry, SSH, and optional Herdr readiness.

use std::{
    env,
    io::{self, Write},
    path::Path,
};

use anyhow::Result;
use serde::Serialize;

use crate::{
    identity::Identity,
    ssh::SshStdioPlan,
    telemetry::{SCHEMA_VERSION, Snapshot},
};

#[derive(Serialize)]
struct Report {
    schema_version: u8,
    checks: Vec<Check>,
}

#[derive(Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

impl Check {
    fn new(name: &'static str, ok: bool, detail: impl Into<String>) -> Self {
        Self {
            name,
            ok,
            detail: detail.into(),
        }
    }

    fn from_result(name: &'static str, result: Result<impl Into<String>>) -> Self {
        match result {
            Ok(detail) => Self::new(name, true, detail),
            Err(error) => Self::new(name, false, error.to_string()),
        }
    }
}

/// Collect and write environment readiness checks.
///
/// # Errors
/// Returns an error if report output fails.
pub fn execute(json: bool) -> Result<()> {
    let mut checks = Vec::new();
    match Identity::read() {
        Ok(identity) => {
            checks.push(Check::new(
                "workspace",
                true,
                identity.workspace_folder.display().to_string(),
            ));
            let snapshot = Snapshot::collect(&identity);
            let cgroup_issue = snapshot
                .issues
                .iter()
                .find(|issue| issue.metric == "cgroup");
            for (name, available) in [
                ("memory", snapshot.memory.is_some()),
                ("cpu", snapshot.cpu.is_some()),
                ("disk", snapshot.disk.is_some()),
            ] {
                let detail = snapshot
                    .issues
                    .iter()
                    .find(|issue| issue.metric == name)
                    .or(cgroup_issue.filter(|_| name != "disk"))
                    .map_or("available", |issue| issue.message.as_str());
                checks.push(Check::new(name, available, detail));
            }
        }
        Err(error) => {
            checks.push(Check::new("workspace", false, error.to_string()));
            for name in ["memory", "cpu", "disk"] {
                checks.push(Check::new(name, false, "workspace identity is unavailable"));
            }
        }
    }
    let ssh = SshStdioPlan::from_env()
        .and_then(|plan| plan.preflight())
        .map(|keys| format!("{keys} authorized keys and valid host key"))
        .map_err(Into::into);
    checks.push(Check::from_result("ssh_stdio", ssh));
    let herdr = env::var_os("PATH").is_some_and(|path| {
        env::split_paths(&path).any(|directory| executable(&directory.join("herdr")))
    });
    checks.push(Check::new(
        "herdr",
        herdr,
        if herdr {
            "Herdr executable found on PATH"
        } else {
            "optional Herdr executable unavailable on PATH"
        },
    ));

    let report = Report {
        schema_version: SCHEMA_VERSION,
        checks,
    };
    let mut stdout = io::stdout().lock();
    if json {
        return super::write_json(&mut stdout, &report);
    }
    for check in report.checks {
        let state = if check.ok { "ok" } else { "unavailable" };
        writeln!(stdout, "{} [{state}] {}", check.name, check.detail)?;
    }
    stdout.flush()?;
    Ok(())
}

fn executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path.is_file() && rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
    }
    #[cfg(not(unix))]
    path.is_file()
}
