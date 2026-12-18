use std::{io::Read, path::PathBuf};

use serde::Serialize;

use super::TelemetryError;

#[derive(Debug, Serialize)]
pub(crate) struct Memory {
    #[serde(rename = "current_bytes")]
    pub(crate) current: u64,
    #[serde(rename = "max_bytes")]
    pub(crate) max: Option<u64>,
    #[serde(rename = "inactive_file_bytes")]
    pub(crate) inactive_file: Option<u64>,
}

impl Memory {
    pub(crate) fn working_set(&self) -> Option<u64> {
        Some(self.current.saturating_sub(self.inactive_file?))
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Cpu {
    #[serde(rename = "usage_usec")]
    pub(crate) usage: u64,
    pub(crate) quota_usec: Option<u64>,
    pub(crate) period_usec: u64,
}

pub(super) fn directory() -> Result<PathBuf, TelemetryError> {
    #[cfg(target_os = "linux")]
    {
        let membership = read(std::path::Path::new("/proc/self"), "cgroup")?;
        let relative = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .ok_or(TelemetryError::Unavailable(
                "cgroup v2 membership unavailable",
            ))?;
        let path = std::path::Path::new(relative);
        crate::identity::validate_path(path, "cgroup path")
            .map_err(|_| TelemetryError::Malformed("cgroup v2 membership"))?;
        Ok(std::path::Path::new("/sys/fs/cgroup").join(
            path.strip_prefix("/")
                .map_err(|_| TelemetryError::Malformed("cgroup v2 membership"))?,
        ))
    }
    #[cfg(not(target_os = "linux"))]
    Err(TelemetryError::Unavailable("cgroup v2 requires Linux"))
}

fn read(directory: &std::path::Path, field: &'static str) -> Result<String, TelemetryError> {
    // The kernel reports a small set of fields. Bound reads in case an
    // unusual mount exposes another kind of file here.
    const LIMIT: u64 = 64 * 1024;
    let mut value = String::new();
    std::fs::File::open(directory.join(field))
        .and_then(|file| file.take(LIMIT + 1).read_to_string(&mut value))
        .map_err(|source| TelemetryError::Io {
            operation: field,
            source,
        })?;
    if value.len() as u64 > LIMIT {
        return Err(TelemetryError::Malformed(field));
    }
    Ok(value)
}

pub(super) fn memory(directory: &std::path::Path) -> Result<Memory, TelemetryError> {
    Ok(Memory {
        current: number(read(directory, "memory.current")?.trim(), "memory.current")?,
        max: limit(read(directory, "memory.max")?.trim(), "memory.max")?,
        // Keep the raw charge and limit when this optional stat is unreadable.
        // Consumers leave working-set pressure unavailable in that case.
        inactive_file: read(directory, "memory.stat")
            .and_then(|stats| stat_value(&stats, "inactive_file", "memory.stat inactive_file"))
            .ok(),
    })
}

pub(super) fn cpu(directory: &std::path::Path) -> Result<Cpu, TelemetryError> {
    let (quota_usec, period_usec) = cpu_max(&read(directory, "cpu.max")?)?;
    Ok(Cpu {
        usage: stat_value(
            &read(directory, "cpu.stat")?,
            "usage_usec",
            "cpu.stat usage_usec",
        )?,
        quota_usec,
        period_usec,
    })
}

fn number(value: &str, field: &'static str) -> Result<u64, TelemetryError> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(TelemetryError::Malformed(field));
    }
    value.parse().map_err(|_| TelemetryError::Malformed(field))
}

fn limit(value: &str, field: &'static str) -> Result<Option<u64>, TelemetryError> {
    match value {
        "max" => Ok(None),
        _ => number(value, field).map(Some),
    }
}

fn cpu_max(value: &str) -> Result<(Option<u64>, u64), TelemetryError> {
    const FIELD: &str = "cpu.max";
    let mut words = value.split_ascii_whitespace();
    let quota = limit(words.next().ok_or(TelemetryError::Malformed(FIELD))?, FIELD)?;
    let period = number(words.next().ok_or(TelemetryError::Malformed(FIELD))?, FIELD)?;
    if period == 0 || quota == Some(0) || words.next().is_some() {
        return Err(TelemetryError::Malformed(FIELD));
    }
    Ok((quota, period))
}

fn stat_value(stats: &str, key: &str, field: &'static str) -> Result<u64, TelemetryError> {
    let mut stat = None;
    for line in stats.lines() {
        let mut words = line.split_ascii_whitespace();
        if words.next() == Some(key) {
            let value = words.next().ok_or(TelemetryError::Malformed(field))?;
            if stat.is_some() || words.next().is_some() {
                return Err(TelemetryError::Malformed(field));
            }
            stat = Some(number(value, field)?);
        }
    }
    stat.ok_or(TelemetryError::Malformed(field))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn reads_cgroup_v2_fixture() -> Result<(), TelemetryError> {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cgroup");
        let memory = memory(&fixture)?;
        let cpu = cpu(&fixture)?;
        assert_eq!(memory.current, 1_793_148_846);
        assert_eq!(memory.inactive_file, Some(1_299_227_607));
        assert_eq!(memory.working_set(), Some(493_921_239));
        assert_eq!(memory.max, None);
        assert_eq!(cpu.usage, 87);
        assert_eq!(cpu.quota_usec, Some(50000));
        assert_eq!(cpu.period_usec, 100_000);
        assert!(matches!(
            super::memory(&fixture.join("missing")),
            Err(TelemetryError::Io { .. })
        ));
        assert!(matches!(
            super::cpu(&fixture.join("malformed")),
            Err(TelemetryError::Malformed("cpu.max"))
        ));
        Ok(())
    }

    #[test]
    fn missing_invalid_and_racing_cache_samples_keep_the_raw_charge() {
        for stat in [
            "",
            "inactive_file -1",
            "inactive_file 1 2",
            "inactive_file 1\ninactive_file 2",
        ] {
            assert!(stat_value(stat, "inactive_file", "memory.stat inactive_file").is_err());
        }
        let mut memory = Memory {
            current: 10,
            max: Some(20),
            inactive_file: None,
        };
        assert_eq!(memory.working_set(), None);
        memory.inactive_file = Some(11);
        assert_eq!(memory.working_set(), Some(0));
    }

    #[test]
    fn rejects_malformed_stats_and_understands_max() -> Result<(), TelemetryError> {
        assert_eq!(cpu_max("max 100000\n")?, (None, 100_000));
        for invalid in ["max", "+5 100000", "0 100", "max 0", "max 50 extra"] {
            assert!(cpu_max(invalid).is_err(), "{invalid}");
        }
        for invalid in [
            "",
            "usage_usec abc",
            "usage_usec 1 2",
            "usage_usec 1\nusage_usec 2",
        ] {
            assert!(
                stat_value(invalid, "usage_usec", "cpu.stat usage_usec").is_err(),
                "{invalid}"
            );
        }
        assert!(number("18446744073709551616", "memory.current").is_err());
        Ok(())
    }
}
