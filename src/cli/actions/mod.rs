//! Run typed operations and present their results.

pub mod doctor;
pub mod monitor;
pub mod ssh_stdio;
pub mod status;

use std::io::{self, Write};

use anyhow::Result;
use serde::Serialize;

/// Operation selected by command-line parsing.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Check or serve the SSH stdio transport.
    SshStdio {
        /// Run preflight checks only.
        check: bool,
    },
    /// Show a single workspace snapshot.
    Status {
        /// Emit the versioned JSON snapshot.
        json: bool,
    },
    /// Observe workspace resources and evaluate alert thresholds.
    Monitor(monitor::Options),
    /// Report environment readiness.
    Doctor {
        /// Emit a versioned JSON report.
        json: bool,
    },
}

fn write_json(output: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *output, value)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

fn report_issues(issues: &[crate::telemetry::Issue]) -> io::Result<()> {
    let mut diagnostics = io::stderr().lock();
    for issue in issues {
        writeln!(diagnostics, "{}: {}", issue.metric, issue.message)?;
    }
    Ok(())
}
