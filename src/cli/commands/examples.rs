use clap::Command;

pub(super) fn attach(command: Command) -> Command {
    let example = match command.get_name() {
        "status" => "sshpod-agent status --json",
        "monitor" => {
            "sshpod-agent monitor --once --json\n  sshpod-agent monitor --interval 10 --memory-threshold 85"
        }
        "doctor" => "sshpod-agent doctor --json",
        "ssh-stdio" => "sshpod-agent ssh-stdio --check",
        _ => return command,
    };
    command.after_long_help(format!("Examples:\n  {example}"))
}
