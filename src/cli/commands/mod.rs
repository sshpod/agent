//! Argument definitions and validation.

mod examples;

use clap::{
    Arg, ArgAction, ColorChoice, Command,
    builder::styling::{AnsiColor, Effects, Styles},
    value_parser,
};

use crate::herdr::{Machine, Workspace};

pub(super) fn new() -> Command {
    let styles = Styles::styled()
        .header(AnsiColor::Yellow.on_default() | Effects::BOLD)
        .usage(AnsiColor::Green.on_default() | Effects::BOLD)
        .literal(AnsiColor::Blue.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Green.on_default());
    Command::new(env!("CARGO_PKG_NAME"))
        .version(env!("CARGO_PKG_VERSION"))
        .long_version(env!("SSHPOD_AGENT_LONG_VERSION"))
        .author(env!("CARGO_PKG_AUTHORS"))
        .about("Observe sshpod workspace health and serve SSH over stdio")
        .color(ColorChoice::Auto)
        .styles(styles)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("ssh-stdio")
                .about("Serve one SSH connection over standard input and output")
                .arg(flag(
                    "check",
                    "Verify SSH identity files without starting a server",
                )),
        )
        .subcommand(
            Command::new("status")
                .about("Show one workspace health snapshot")
                .arg(json()),
        )
        .subcommand(monitor())
        .subcommand(
            Command::new("doctor")
                .about("Check the workspace environment and SSH prerequisites")
                .arg(json()),
        )
        .mut_subcommands(examples::attach)
}

fn flag(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .action(ArgAction::SetTrue)
        .help(help)
}

fn json() -> Arg {
    flag("json", "Emit versioned JSON")
}

fn threshold(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_name("PERCENT")
        .default_value("90")
        .value_parser(value_parser!(u8).range(1..=100))
        .help(help)
}

fn monitor() -> Command {
    Command::new("monitor")
        .about("Sample workspace health and report resource pressure")
        .arg(flag("once", "Sample once and exit"))
        .arg(json().help("Emit one versioned JSON object per sample"))
        .arg(
            Arg::new("interval")
                .long("interval")
                .value_name("SECONDS")
                .default_value("5")
                .value_parser(value_parser!(u64).range(1..=3600))
                .help("Seconds between samples"),
        )
        .arg(threshold(
            "memory-threshold",
            "Alert at this percentage of memory.max",
        ))
        .arg(threshold(
            "cpu-threshold",
            "Alert at this percentage of the cgroup CPU quota",
        ))
        .arg(threshold(
            "disk-threshold",
            "Alert at this percentage of usable workspace disk space",
        ))
        .arg(threshold(
            "inode-threshold",
            "Alert at this percentage of usable workspace inodes",
        ))
        .arg(
            Arg::new("herdr-machine")
                .long("herdr-machine")
                .value_name("ID_OR_LABEL")
                .value_parser(Machine::parse)
                .help("Send pressure notifications to a saved Herdr machine"),
        )
        .arg(
            Arg::new("herdr-workspace")
                .long("herdr-workspace")
                .value_name("ID")
                .value_parser(Workspace::parse)
                .help("Publish health tokens to this Herdr workspace"),
        )
}
