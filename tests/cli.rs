mod support;

use std::process::{Command, Output};

#[cfg(unix)]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::Stdio,
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use rand::{SeedableRng, rngs::StdRng};
#[cfg(unix)]
use russh::keys::{Algorithm, PrivateKey, ssh_key::LineEnding};
#[cfg(unix)]
use rustix::{
    io::Errno,
    process::{Pid, Signal, kill_process, test_kill_process},
};

#[cfg(unix)]
use anyhow::{Context, bail};
use anyhow::{Result, ensure};
use serde_json::Value;

use self::support::Sandbox;

fn command(sandbox: &Sandbox) -> Command {
    workspace_command(Command::new(env!("CARGO_BIN_EXE_sshpod-agent")), sandbox)
}

fn workspace_command(mut command: Command, sandbox: &Sandbox) -> Command {
    command
        .env_clear()
        .env("HOME", sandbox.path())
        .env("SSHPOD", "true")
        .env("SSHPOD_WORKSPACE_ID", "demo")
        .env("SSHPOD_WORKSPACE_UID", "demo-local")
        .env("REMOTE_CONTAINERS", "true")
        .env("SSHPOD_WORKSPACE_FOLDER", sandbox.path())
        .current_dir(sandbox.path());
    command
}

fn json_output(output: &Output) -> Result<Value> {
    let json = versioned_output(output)?;
    assert_eq!(output.stderr.as_slice(), b"");
    Ok(json)
}

fn versioned_output(output: &Output) -> Result<Value> {
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        json.pointer("/schema_version").and_then(Value::as_u64),
        Some(1)
    );
    Ok(json)
}

#[test]
fn help_presents_all_commands_on_stdout() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let output = command(&sandbox).arg("--help").output()?;
    assert!(output.status.success());
    assert_eq!(output.stderr.as_slice(), b"");
    let help = String::from_utf8(output.stdout)?;
    for name in ["ssh-stdio", "status", "doctor", "monitor"] {
        assert!(help.contains(name));
    }
    Ok(())
}

#[test]
fn short_and_long_version_match_sshpod_format() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let short = command(&sandbox).arg("-V").output()?;
    assert!(short.status.success());
    assert_eq!(short.stderr.as_slice(), b"");
    assert_eq!(
        String::from_utf8(short.stdout)?.trim(),
        format!("sshpod-agent {}", env!("CARGO_PKG_VERSION"))
    );

    let long = command(&sandbox).arg("--version").output()?;
    assert!(long.status.success());
    assert_eq!(long.stderr.as_slice(), b"");
    let text = String::from_utf8(long.stdout)?;
    let trimmed = text.trim();
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    if manifest_dir.join(".git").exists() || manifest_dir.join(".cargo_vcs_info.json").exists() {
        assert!(trimmed.starts_with(&format!("sshpod-agent {} (", env!("CARGO_PKG_VERSION"))));
        assert!(trimmed.ends_with(')'));
    } else {
        assert_eq!(
            trimmed,
            format!("sshpod-agent {}", env!("CARGO_PKG_VERSION"))
        );
    }
    Ok(())
}

#[test]
fn status_returns_a_versioned_workspace_snapshot() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let json = json_output(&command(&sandbox).args(["status", "--json"]).output()?)?;
    assert_eq!(
        json.pointer("/workspace/workspace_id")
            .and_then(Value::as_str),
        Some("demo")
    );
    assert_eq!(
        json.pointer("/workspace/remote_containers")
            .and_then(Value::as_str),
        Some("true")
    );
    assert_eq!(
        json.pointer("/workspace/workspace_folder")
            .and_then(Value::as_str),
        sandbox.path().to_str()
    );
    assert!(
        json.pointer("/captured_at")
            .and_then(Value::as_str)
            .is_some()
    );
    #[cfg(unix)]
    assert!(
        json.pointer("/disk/bytes/total")
            .and_then(Value::as_u64)
            .is_some_and(|bytes| bytes > 0)
    );
    assert!(json.pointer("/issues").is_some_and(Value::is_array));
    Ok(())
}

#[test]
fn doctor_reports_missing_prerequisites_without_contaminating_json() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let json = json_output(&command(&sandbox).args(["doctor", "--json"]).output()?)?;
    let check = |name| {
        json.pointer("/checks")
            .and_then(Value::as_array)
            .and_then(|checks| {
                checks
                    .iter()
                    .find(|check| check.pointer("/name").and_then(Value::as_str) == Some(name))
                    .and_then(|check| check.pointer("/ok"))
                    .and_then(Value::as_bool)
            })
    };
    assert_eq!(check("workspace"), Some(true));
    assert_eq!(check("ssh_stdio"), Some(false));
    assert_eq!(check("herdr"), Some(false));
    assert!(check("memory").is_some());
    assert!(check("cpu").is_some());
    Ok(())
}

#[cfg(unix)]
#[test]
fn ssh_preflight_uses_xdg_state_and_keeps_stdout_clear() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let state = sandbox.path().join("state with spaces");
    fs::create_dir_all(state.join("sshpod-sshd"))?;
    let host_key = state.join("sshpod-sshd/ssh_host_ed25519_key");
    let key = PrivateKey::random(&mut StdRng::seed_from_u64(3), Algorithm::Ed25519)?;
    fs::write(&host_key, key.to_openssh(LineEnding::LF)?.as_bytes())?;
    fs::create_dir(sandbox.path().join(".ssh"))?;
    fs::write(
        sandbox.path().join(".ssh/authorized_keys"),
        include_str!("fixtures/ed25519.pub"),
    )?;

    let output = command(&sandbox)
        .env("XDG_STATE_HOME", &state)
        .args(["ssh-stdio", "--check"])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.as_slice(), b"");
    assert!(String::from_utf8(output.stderr)?.contains("preflight passed"));

    fs::remove_file(&host_key)?;
    let output = command(&sandbox)
        .env("XDG_STATE_HOME", &state)
        .args(["ssh-stdio", "--check"])
        .output()?;
    assert!(!output.status.success());
    assert_eq!(output.stdout.as_slice(), b"");
    assert!(String::from_utf8(output.stderr)?.contains("ssh_host_ed25519_key"));
    assert!(!host_key.exists());

    let output = command(&sandbox)
        .env("XDG_STATE_HOME", "relative")
        .args(["ssh-stdio", "--check"])
        .output()?;
    assert!(!output.status.success());
    assert_eq!(output.stdout.as_slice(), b"");
    assert!(String::from_utf8(output.stderr)?.contains("XDG_STATE_HOME"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn live_ssh_stdio_rejects_missing_authorization_before_writing_protocol_bytes() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let output = command(&sandbox).arg("ssh-stdio").output()?;
    assert!(!output.status.success());
    assert_eq!(output.stdout.as_slice(), b"");
    assert!(String::from_utf8(output.stderr)?.contains(".ssh"));
    Ok(())
}

#[test]
fn monitor_once_returns_one_sample() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let output = command(&sandbox)
        .args(["monitor", "--once", "--json"])
        .output()?;
    let json = json_output(&output)?;
    assert_eq!(
        output.stdout.split_inclusive(|byte| *byte == b'\n').count(),
        1
    );
    assert_eq!(
        json.pointer("/source").and_then(Value::as_str),
        Some("sshpod:health")
    );
    assert!(json.pointer("/alerts").is_some_and(Value::is_array));
    assert!(
        json.pointer("/pressure_percent/cpu")
            .is_some_and(Value::is_null)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn monitor_once_delivers_herdr_updates_and_reports_delivery_failures() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let herdr = sandbox.path().join("herdr");
    let log = sandbox.path().join("herdr.argv");
    // NULs preserve argument boundaries, including the spaces in the notification body.
    fs::write(
        &herdr,
        r#"#!/bin/sh
{
    printf '%s\000' "$@"
    printf '\n'
} >> herdr.argv
exit "$HERDR_TEST_EXIT"
"#,
    )?;
    fs::set_permissions(&herdr, fs::Permissions::from_mode(0o700))?;

    for exit_code in ["0", "1"] {
        fs::write(&log, "")?;
        let output = command(&sandbox)
            .env("PATH", sandbox.path())
            .env("HERDR_TEST_EXIT", exit_code)
            .args([
                "monitor",
                "--once",
                "--disk-threshold",
                "1",
                "--herdr-machine",
                "build",
                "--herdr-workspace",
                "w1",
                "--json",
            ])
            .output()?;
        let sample = versioned_output(&output)?;
        let disk = sample
            .pointer("/pressure_percent/disk")
            .and_then(Value::as_u64)
            .context("missing disk pressure")?;
        let alerts = sample
            .pointer("/alerts")
            .and_then(Value::as_array)
            .context("missing monitor alerts")?;
        assert!(
            alerts.iter().any(|alert| {
                alert.pointer("/metric").and_then(Value::as_str) == Some("disk")
                    && alert.pointer("/percent").and_then(Value::as_u64) == Some(disk)
                    && alert.pointer("/threshold_percent").and_then(Value::as_u64) == Some(1)
            }),
            "missing disk alert in {sample}"
        );

        verify_herdr_calls(&fs::read_to_string(&log)?, disk)?;
        let stderr = String::from_utf8(output.stderr)?;
        if exit_code == "0" {
            assert!(stderr.is_empty(), "{stderr}");
        } else {
            assert_eq!(
                stderr
                    .lines()
                    .filter(|line| line.starts_with("sshpod:health: Herdr CLI failed"))
                    .count(),
                2,
                "{stderr}",
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_herdr_calls(argv: &str, disk: u64) -> Result<()> {
    let calls: Vec<Vec<_>> = argv
        .lines()
        .map(|call| call.split_terminator('\0').collect())
        .collect();
    let [metadata, notification] = calls.as_slice() else {
        bail!("expected two Herdr invocations, got {calls:?}");
    };
    assert!(
        metadata.starts_with(&[
            "--machine",
            "build",
            "workspace",
            "report-metadata",
            "w1",
            "--source",
            "sshpod:health",
        ]),
        "{metadata:?}"
    );
    let token = format!("sshpod_disk={disk}%");
    assert!(
        metadata
            .windows(2)
            .any(|args| args == ["--token", token.as_str()]),
        "{metadata:?}"
    );

    assert!(
        notification.starts_with(&["--machine", "build", "notification", "show"]),
        "{notification:?}"
    );
    assert!(
        notification
            .windows(2)
            .any(|args| args == ["--sound", "none"]),
        "{notification:?}"
    );
    let disk_alert = format!("disk {disk}% (threshold 1%)");
    assert!(
        notification.windows(2).any(|args| {
            matches!(args, ["--body", body]
                if body.starts_with("sshpod:health") && body.contains(&disk_alert))
        }),
        "{notification:?}"
    );
    Ok(())
}

#[cfg(unix)]
fn monitor_stops_on_signal(signal: Signal, with_herdr: bool) -> Result<()> {
    let sandbox = Sandbox::new()?;
    let mut shell = Command::new("/bin/sh");
    // A shell can launch a background job with SIGINT ignored across exec.
    shell.args([
        "-c",
        "trap '' INT; exec \"$@\"",
        "monitor-signal-test",
        env!("CARGO_BIN_EXE_sshpod-agent"),
    ]);
    let mut command = workspace_command(shell, &sandbox);
    let stdout = sandbox.path().join("stdout");
    let stderr = sandbox.path().join("stderr");
    let pid_file = sandbox.path().join("herdr.pid");
    command
        .args(["monitor", "--interval", "30", "--json"])
        .stdout(fs::File::create(&stdout)?)
        .stderr(fs::File::create(&stderr)?);
    if with_herdr {
        let herdr = sandbox.path().join("herdr");
        fs::write(
            &herdr,
            "#!/bin/sh\nprintf '%s\\n' \"$$\" > herdr.pid\nexec /bin/sleep 30\n",
        )?;
        fs::set_permissions(&herdr, fs::Permissions::from_mode(0o700))?;
        command
            .env("PATH", sandbox.path())
            .args(["--herdr-workspace", "demo"]);
    }

    let mut child = command.stdin(Stdio::null()).spawn()?;
    let mut herdr_pid = None;
    let result = (|| {
        let ready_by = Instant::now() + Duration::from_secs(5);
        loop {
            if with_herdr {
                herdr_pid = fs::read_to_string(&pid_file)
                    .ok()
                    .and_then(|value| value.trim().parse().ok())
                    .and_then(Pid::from_raw);
            }
            if (!with_herdr || herdr_pid.is_some()) && fs::read(&stdout)?.ends_with(b"\n") {
                break;
            }
            ensure!(
                Instant::now() < ready_by && child.try_wait()?.is_none(),
                "monitor did not become ready"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        kill_process(Pid::from_child(&child), signal)?;
        let status = loop {
            ensure!(Instant::now() < deadline, "monitor ignored {signal:?}");
            if let Some(status) = child.try_wait()? {
                break status;
            }
            thread::sleep(Duration::from_millis(10));
        };

        let output = Output {
            status,
            stdout: fs::read(&stdout)?,
            stderr: fs::read(&stderr)?,
        };
        json_output(&output)?;
        if let Some(pid) = herdr_pid {
            ensure!(
                test_kill_process(pid) == Err(Errno::SRCH),
                "Herdr subprocess was not killed and reaped"
            );
        }
        Ok(())
    })();
    if result.is_err() {
        if let Some(pid) = herdr_pid {
            let _ = kill_process(pid, Signal::KILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(unix)]
#[test]
fn monitor_shuts_down_on_sigterm() -> Result<()> {
    monitor_stops_on_signal(Signal::TERM, false)?;
    monitor_stops_on_signal(Signal::TERM, true)
}

#[cfg(unix)]
#[test]
fn monitor_shuts_down_on_sigint() -> Result<()> {
    monitor_stops_on_signal(Signal::INT, false)?;
    monitor_stops_on_signal(Signal::INT, true)
}

#[test]
fn invalid_workspace_path_fails_without_partial_json() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let output = command(&sandbox)
        .env("SSHPOD_WORKSPACE_FOLDER", "../outside")
        .args(["status", "--json"])
        .output()?;
    assert!(!output.status.success());
    assert_eq!(output.stdout.as_slice(), b"");
    assert!(String::from_utf8(output.stderr)?.contains("workspace folder"));
    Ok(())
}
