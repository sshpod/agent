//! Sample workspace health and conditionally publish Herdr updates.

use std::{
    io::{self, Write},
    thread,
    time::{Duration, Instant},
};

use anyhow::Result;
use serde::Serialize;

use crate::{
    herdr::{
        SOURCE, Target,
        alerts::{Alert, Evaluator, Pressure, Thresholds},
        cli,
    },
    identity::Identity,
    telemetry::{Snapshot, cpu_percent},
};

/// Parsed configuration for workspace monitoring.
#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub(crate) once: bool,
    pub(crate) json: bool,
    pub(crate) interval: Duration,
    pub(crate) thresholds: Thresholds,
    pub(crate) target: Target,
}

#[derive(Serialize)]
struct Sample<'a, 'b> {
    #[serde(flatten)]
    snapshot: &'a Snapshot<'b>,
    source: &'static str,
    pressure_percent: &'a Pressure,
    alerts: &'a [Alert],
}

/// Collect one sample or monitor continuously with a monotonic sampling clock.
///
/// # Errors
/// Returns an error for invalid workspace identity or failed output.
pub fn execute(options: &Options) -> Result<()> {
    let workspace = Identity::read()?;
    let mut evaluator = Evaluator::default();
    let start = Instant::now();
    let mut previous = None;
    loop {
        let now = Instant::now();
        let snapshot = Snapshot::collect(&workspace);
        let cpu = match (&previous, &snapshot.cpu) {
            (Some((time, last)), Some(current)) => {
                cpu_percent(last, current, now.duration_since(*time))
            }
            _ => None,
        };
        let pressure = Pressure::sample(&snapshot, cpu);
        let alerts = evaluator.observe(
            &pressure,
            &options.thresholds,
            options.once,
            now.duration_since(start),
        );
        present(&snapshot, &pressure, &alerts, options.json)?;
        publish(options, &pressure, &alerts)?;
        if options.once {
            return Ok(());
        }
        previous = snapshot.cpu.map(|cpu| (now, cpu));
        thread::sleep(options.interval.saturating_sub(now.elapsed()));
    }
}

fn present(
    snapshot: &Snapshot<'_>,
    pressure: &Pressure,
    alerts: &[Alert],
    json: bool,
) -> Result<()> {
    let mut stdout = io::stdout().lock();
    if json {
        return super::write_json(
            &mut stdout,
            &Sample {
                snapshot,
                source: SOURCE,
                pressure_percent: pressure,
                alerts,
            },
        );
    }
    write!(stdout, "{snapshot}")?;
    for (metric, value) in pressure.values() {
        if let Some(value) = value {
            writeln!(stdout, "{} pressure {value}%", metric.label())?;
        }
    }
    for alert in alerts {
        writeln!(
            stdout,
            "Pressure alert for {} at {}%",
            alert.metric.label(),
            alert.percent
        )?;
    }
    stdout.flush()?;
    super::report_issues(&snapshot.issues)?;
    Ok(())
}

fn publish(options: &Options, pressure: &Pressure, alerts: &[Alert]) -> io::Result<()> {
    let target = &options.target;
    if let Some(workspace) = &target.workspace {
        let ttl_ms = options.interval.as_secs().saturating_mul(3_000).max(30_000);
        report(cli::run(cli::metadata(
            target.machine.as_ref(),
            workspace,
            pressure,
            ttl_ms,
        )))?;
    }
    if !alerts.is_empty() && (target.machine.is_some() || target.workspace.is_some()) {
        report(cli::run(cli::notification(target.machine.as_ref(), alerts)))?;
    }
    Ok(())
}

fn report(result: Result<()>) -> io::Result<()> {
    if let Err(error) = result {
        writeln!(io::stderr().lock(), "{SOURCE}: {error:#}")?;
    }
    Ok(())
}
