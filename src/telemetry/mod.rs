mod cgroup;
mod disk;
mod error;

use std::{fmt, time::Duration};

use serde::Serialize;

use self::{
    cgroup::{Cpu, Memory},
    disk::Disk,
    error::TelemetryError,
};
use crate::identity::Identity;

pub(crate) const SCHEMA_VERSION: u8 = 1;

#[derive(Debug, Serialize)]
pub(crate) struct Snapshot<'a> {
    schema_version: u8,
    captured_at: String,
    pub(crate) workspace: &'a Identity,
    pub(crate) memory: Option<Memory>,
    pub(crate) cpu: Option<Cpu>,
    pub(crate) disk: Option<Disk>,
    pub(crate) issues: Vec<Issue>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Issue {
    pub(crate) metric: &'static str,
    pub(crate) message: String,
}

impl Snapshot<'_> {
    pub(crate) fn collect(workspace: &Identity) -> Snapshot<'_> {
        let captured_at = jiff::Timestamp::now().to_string();
        let mut issues = Vec::new();
        let (memory, cpu) = match cgroup::directory() {
            Ok(directory) => (
                observe(cgroup::memory(&directory), "memory", &mut issues),
                observe(cgroup::cpu(&directory), "cpu", &mut issues),
            ),
            Err(error) => {
                issues.push(Issue {
                    metric: "cgroup",
                    message: error.to_string(),
                });
                (None, None)
            }
        };
        let disk = observe(
            disk::collect(&workspace.workspace_folder),
            "disk",
            &mut issues,
        );
        Snapshot {
            schema_version: SCHEMA_VERSION,
            captured_at,
            workspace,
            memory,
            cpu,
            disk,
            issues,
        }
    }
}

impl fmt::Display for Snapshot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Workspace {}", self.workspace.workspace_folder.display())?;
        if let Some(memory) = &self.memory {
            let limit = memory
                .max
                .map_or_else(|| "max".into(), |max| max.to_string());
            let usage = memory.working_set().map_or_else(
                || "working set unavailable".into(),
                |bytes| format!("{bytes} bytes working set"),
            );
            writeln!(f, "Memory {usage} / {limit} bytes limit")?;
        }
        if let Some(cpu) = &self.cpu {
            let quota = cpu
                .quota_usec
                .map_or_else(|| "max".into(), |quota| quota.to_string());
            writeln!(
                f,
                "CPU {} µs used, quota {} µs per {} µs",
                cpu.usage, quota, cpu.period_usec
            )?;
        }
        if let Some(disk) = &self.disk {
            writeln!(
                f,
                "Disk {} / {} bytes available",
                disk.bytes.available, disk.bytes.total
            )?;
            writeln!(
                f,
                "Inodes {} / {} available",
                disk.inodes.available, disk.inodes.total
            )?;
        }
        Ok(())
    }
}

fn observe<T>(
    value: Result<T, TelemetryError>,
    metric: &'static str,
    issues: &mut Vec<Issue>,
) -> Option<T> {
    match value {
        Ok(value) => Some(value),
        Err(error) => {
            issues.push(Issue {
                metric,
                message: error.to_string(),
            });
            None
        }
    }
}

pub(crate) fn percent(used: u128, total: u128) -> Option<u64> {
    let ratio = used.checked_mul(100)?.checked_div(total)?;
    Some(u64::try_from(ratio).unwrap_or(u64::MAX))
}

pub(crate) fn cpu_percent(previous: &Cpu, current: &Cpu, elapsed: Duration) -> Option<u64> {
    let quota = current.quota_usec?;
    if previous.quota_usec != Some(quota) || previous.period_usec != current.period_usec {
        return None;
    }
    let usage = u128::from(current.usage.checked_sub(previous.usage)?);
    let capacity = elapsed.as_micros().checked_mul(u128::from(quota))?;
    percent(usage * u128::from(current.period_usec), capacity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_heavy_snapshot_does_not_trigger_a_memory_alert() -> anyhow::Result<()> {
        use crate::herdr::alerts::{Evaluator, Pressure, Thresholds};

        let identity = Identity::read()?;
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cgroup");
        let mut memory = cgroup::memory(&fixture)?;
        memory.max = Some(2 * 1024 * 1024 * 1024);
        let snapshot = Snapshot {
            schema_version: SCHEMA_VERSION,
            captured_at: String::new(),
            workspace: &identity,
            memory: Some(memory),
            cpu: None,
            disk: None,
            issues: Vec::new(),
        };
        let pressure = Pressure::sample(&snapshot, None);
        assert_eq!(pressure.memory, Some(22));
        let thresholds = Thresholds {
            memory: 40,
            cpu: 90,
            disk: 90,
            inodes: 90,
        };
        assert!(
            Evaluator::default()
                .observe(&pressure, &thresholds, true, Duration::ZERO)
                .is_empty()
        );
        let json = serde_json::to_value(&snapshot)?;
        assert_eq!(
            json.pointer("/memory/current_bytes")
                .and_then(serde_json::Value::as_u64),
            Some(1_793_148_846)
        );
        assert_eq!(
            json.pointer("/memory/inactive_file_bytes")
                .and_then(serde_json::Value::as_u64),
            Some(1_299_227_607)
        );
        assert!(snapshot.to_string().contains("493921239 bytes working set"));
        Ok(())
    }

    #[test]
    fn cpu_rate_requires_stable_quota_and_counter() {
        let previous = Cpu {
            usage: 10,
            quota_usec: Some(50_000),
            period_usec: 100_000,
        };
        let current = Cpu {
            usage: 250_010,
            ..previous
        };
        assert_eq!(
            cpu_percent(&previous, &current, Duration::from_secs(1)),
            Some(50)
        );
        assert_eq!(
            cpu_percent(&current, &previous, Duration::from_secs(1)),
            None
        );
        assert_eq!(
            cpu_percent(
                &previous,
                &Cpu {
                    quota_usec: None,
                    ..current
                },
                Duration::from_secs(1)
            ),
            None
        );
    }
}
