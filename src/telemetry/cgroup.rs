use std::path::PathBuf;

use serde::Serialize;

use super::TelemetryError;

#[derive(Debug, Serialize)]
pub(crate) struct Memory {
    pub(crate) current_bytes: u64,
    pub(crate) max_bytes: Option<u64>,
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
    std::fs::read_to_string(directory.join(field)).map_err(|source| TelemetryError::Io {
        operation: field,
        source,
    })
}

pub(super) fn memory(directory: &std::path::Path) -> Result<Memory, TelemetryError> {
    Ok(Memory {
        current_bytes: number(read(directory, "memory.current")?.trim(), "memory.current")?,
        max_bytes: limit(read(directory, "memory.max")?.trim(), "memory.max")?,
    })
}

pub(super) fn cpu(directory: &std::path::Path) -> Result<Cpu, TelemetryError> {
    let (quota_usec, period_usec) = cpu_max(&read(directory, "cpu.max")?)?;
    Ok(Cpu {
        usage: usage(&read(directory, "cpu.stat")?)?,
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

fn usage(stats: &str) -> Result<u64, TelemetryError> {
    const FIELD: &str = "cpu.stat usage_usec";
    let mut usage = None;
    for line in stats.lines() {
        let mut words = line.split_ascii_whitespace();
        if words.next() == Some("usage_usec") {
            let value = words.next().ok_or(TelemetryError::Malformed(FIELD))?;
            if usage.is_some() || words.next().is_some() {
                return Err(TelemetryError::Malformed(FIELD));
            }
            usage = Some(number(value, FIELD)?);
        }
    }
    usage.ok_or(TelemetryError::Malformed(FIELD))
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
        assert_eq!(memory.current_bytes, 4096);
        assert_eq!(memory.max_bytes, None);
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
            assert!(usage(invalid).is_err(), "{invalid}");
        }
        assert!(number("18446744073709551616", "memory.current").is_err());
        Ok(())
    }
}
