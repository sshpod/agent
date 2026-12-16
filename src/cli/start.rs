use anyhow::Result;

use super::{actions::Action, commands, dispatch};

/// Parse process arguments and select an action.
///
/// Clap handles syntax errors, help, and version output.
///
/// # Errors
/// Returns an error if parsed arguments cannot be dispatched.
pub fn start() -> Result<Action> {
    dispatch::handler(&commands::new().get_matches())
}
