//! Check SSH configuration or serve SSH on the standard streams.

use std::io::{self, Write};

use anyhow::Result;

use crate::ssh::{SshStdioPlan, transport};

/// Run stdio SSH preflight or start the embedded server.
///
/// # Errors
/// Returns an error for invalid configuration or when the SSH connection fails.
pub fn execute(check: bool) -> Result<()> {
    let plan = SshStdioPlan::from_env()?;
    if check {
        let keys = plan.preflight()?;
        writeln!(
            io::stderr().lock(),
            "SSH stdio preflight passed ({keys} authorized keys)"
        )?;
        return Ok(());
    }
    transport::serve(plan)?;
    Ok(())
}
