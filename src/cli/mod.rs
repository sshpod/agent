//! Define arguments, dispatch typed actions, and present command results.

pub mod actions;
mod commands;
mod dispatch;
mod start;

pub use self::start::start;
