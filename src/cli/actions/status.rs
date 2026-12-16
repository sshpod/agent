//! Output a single workspace snapshot.

use std::io::{self, Write};

use anyhow::Result;

use crate::{identity::Identity, telemetry::Snapshot};

/// Collect and write the current workspace snapshot.
///
/// # Errors
/// Returns an error for invalid workspace identity or failed output.
pub fn execute(json: bool) -> Result<()> {
    let workspace = Identity::read()?;
    let snapshot = Snapshot::collect(&workspace);
    let mut stdout = io::stdout().lock();
    if json {
        return super::write_json(&mut stdout, &snapshot);
    }
    write!(stdout, "{snapshot}")?;
    stdout.flush()?;
    super::report_issues(&snapshot.issues)?;
    Ok(())
}
