#![cfg(unix)]

mod support;

use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use support::Sandbox;

const DESTINATION: &str = "sshpod-agent-test";
const HOST_KEY: &str = ".local/state/sshpod-sshd/ssh_host_ed25519_key";
const TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    sandbox: Sandbox,
    username: String,
}

impl Fixture {
    fn new() -> Result<Option<Self>> {
        if !available("ssh", "-V")? || !available("ssh-keygen", "-?")? {
            eprintln!("Skipping OpenSSH integration test because ssh or ssh-keygen is unavailable");
            return Ok(None);
        }
        let sandbox = Sandbox::new()?;
        let username = Command::new("id").arg("-un").output()?;
        succeeded(&username)?;
        let username = String::from_utf8(username.stdout)?.trim().to_owned();

        fs::create_dir(sandbox.path().join("workspace"))?;
        fs::create_dir(sandbox.path().join(".ssh"))?;
        for name in ["authorized", "unauthorized"] {
            let output = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f", name])
                .current_dir(sandbox.path())
                .output()?;
            succeeded(&output)?;
        }
        fs::copy(
            sandbox.path().join("authorized.pub"),
            sandbox.path().join(".ssh/authorized_keys"),
        )?;
        Ok(Some(Self { sandbox, username }))
    }

    fn path(&self) -> &Path {
        self.sandbox.path()
    }

    fn agent_env(&self, command: &mut Command) {
        command
            .env("HOME", self.path())
            .env_remove("XDG_STATE_HOME")
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_AGENT_PID")
            .env("SHELL", "/bin/sh")
            .env("SSHPOD", "true")
            .env("SSHPOD_WORKSPACE_ID", "ssh-test")
            .env("SSHPOD_WORKSPACE_UID", "ssh-test-local")
            .env("REMOTE_CONTAINERS", "true")
            .env("SSHPOD_WORKSPACE_FOLDER", self.path().join("workspace"))
            .current_dir(self.path())
            .stdin(Stdio::null());
    }

    fn client(&self, program: &str, identity: &str, strict: bool) -> Command {
        let mut command = Command::new(program);
        self.agent_env(&mut command);
        command.args([
            "-F",
            "/dev/null",
            "-o",
            &format!(
                "ProxyCommand={} ssh-stdio",
                shell_quote(env!("CARGO_BIN_EXE_sshpod-agent"))
            ),
            "-o",
            "UserKnownHostsFile=known_hosts",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            if strict {
                "StrictHostKeyChecking=yes"
            } else {
                "StrictHostKeyChecking=accept-new"
            },
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "ServerAliveInterval=2",
            "-o",
            "ServerAliveCountMax=2",
            "-i",
            identity,
        ]);
        command
    }

    fn ssh(&self, identity: &str, strict: bool, user: &str) -> Command {
        let mut command = self.client("ssh", identity, strict);
        command.args(["-o", "LogLevel=ERROR", "-l", user]);
        command
    }
}

fn available(command: &str, probe: &str) -> io::Result<bool> {
    match Command::new(command).arg(probe).output() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

fn succeeded(output: &Output) -> Result<()> {
    ensure!(
        output.status.success(),
        "client exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn exec_and_persistent_host_key() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let host_key = fixture.path().join(HOST_KEY);
    let output = fixture
        .ssh("authorized", false, &fixture.username)
        .args([DESTINATION, "printf out; printf err >&2; exit 0"])
        .output()?;
    succeeded(&output)?;
    assert_eq!(output.stdout, b"out");
    assert_eq!(output.stderr, b"err");

    let pem = fs::read(&host_key)?;
    assert!(pem.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert_eq!(fs::metadata(&host_key)?.permissions().mode() & 0o777, 0o600);
    let known_hosts = fs::read_to_string(fixture.path().join("known_hosts"))?;
    assert!(known_hosts.contains(" ssh-ed25519 "));

    let output = fixture.ssh("authorized", true, &fixture.username)
        .args(["-o", "SetEnv=LC_TEST=forwarded LD_PRELOAD=ignored SSHPOD_WORKSPACE_ID=override", DESTINATION,
            "printf '%s\n' \"$SSHPOD_WORKSPACE_ID\" \"$SSHPOD_WORKSPACE_FOLDER\" \"$PWD\" \"$LC_TEST\" \"${LD_PRELOAD-unset}\"; exit 7"])
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let workspace = fixture.path().join("workspace");
    assert_eq!(
        output.stdout,
        format!(
            "ssh-test\n{}\n{}\nforwarded\nunset\n",
            workspace.display(),
            workspace.display()
        )
        .as_bytes()
    );
    assert_eq!(fs::read(&host_key)?, pem);
    Ok(())
}

#[test]
fn ssh_connects_without_post_quantum_warning() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    succeeded(
        &fixture
            .client("ssh", "authorized", false)
            .args(["-l", &fixture.username, DESTINATION, "true"])
            .output()?,
    )?;

    let output = fixture
        .client("ssh", "authorized", true)
        .args(["-l", &fixture.username, DESTINATION, "printf connected"])
        .output()?;
    succeeded(&output)?;
    assert_eq!(output.stdout, b"connected");
    ensure!(
        output.stderr.is_empty(),
        "SSH wrote to stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let kex = Command::new("ssh").args(["-Q", "kex"]).output()?;
    succeeded(&kex)?;
    let mlkem = "mlkem768x25519-sha256";
    if String::from_utf8(kex.stdout)?
        .lines()
        .any(|name| name == mlkem)
    {
        let output = fixture
            .client("ssh", "authorized", true)
            .args([
                "-o",
                &format!("KexAlgorithms={mlkem}"),
                "-l",
                &fixture.username,
                DESTINATION,
                "true",
            ])
            .output()?;
        succeeded(&output)?;
        assert_eq!(output.stderr, b"");
    }
    Ok(())
}

#[test]
fn rejects_wrong_user_and_unauthorized_key() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    succeeded(
        &fixture
            .ssh("authorized", false, &fixture.username)
            .args([DESTINATION, "true"])
            .output()?,
    )?;
    let wrong_user = format!("{}-other", fixture.username);
    for (user, identity) in [
        (wrong_user.as_str(), "authorized"),
        (fixture.username.as_str(), "unauthorized"),
    ] {
        let output = fixture
            .ssh(identity, true, user)
            .args([DESTINATION, "printf unexpected"])
            .output()?;
        assert_eq!(output.status.code(), Some(255));
        assert_eq!(output.stdout.as_slice(), b"");
        assert!(String::from_utf8_lossy(&output.stderr).contains("Permission denied (publickey)"));
    }
    Ok(())
}

#[test]
fn closed_stdio_sends_only_the_protocol_banner() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_sshpod-agent"));
    fixture.agent_env(&mut command);
    let output = command.arg("ssh-stdio").output()?;
    succeeded(&output)?;
    assert!(output.stdout.starts_with(b"SSH-2.0-"));
    assert!(output.stdout.ends_with(b"\r\n"));
    assert_eq!(
        output.stdout.split_inclusive(|byte| *byte == b'\n').count(),
        1
    );
    assert_eq!(output.stderr.as_slice(), b"");
    Ok(())
}

#[test]
fn shell_pty_and_stdin_eof() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let mut child = fixture
        .ssh("authorized", false, &fixture.username)
        .args([DESTINATION, "cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let bytes = b"input\0bytes\n";
    child
        .stdin
        .take()
        .context("missing SSH stdin")?
        .write_all(bytes)?;
    let output = child.wait_with_output()?;
    succeeded(&output)?;
    assert_eq!(output.stdout, bytes);

    let output = fixture
        .ssh("authorized", true, &fixture.username)
        .args([
            "-tt",
            DESTINATION,
            "test -t 0 && test -t 1 && printf '%s\\n' \"$TERM\"",
        ])
        .env("TERM", "xterm-256color")
        .output()?;
    succeeded(&output)?;
    assert_eq!(output.stdout, b"xterm-256color\r\n");

    let mut child = fixture
        .ssh("authorized", true, &fixture.username)
        .args(["-T", DESTINATION])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .context("missing SSH stdin")?
        .write_all(b"printf 'login:%s' \"$0\"; exit 4\n")?;
    let output = child.wait_with_output()?;
    assert_eq!(output.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&output.stdout).ends_with("login:-sh"));
    Ok(())
}

#[test]
fn sftp_round_trip() -> Result<()> {
    if !available("sftp", "-?")? {
        return Ok(());
    }
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let sample = b"some\0binary\xffbytes\r\n".repeat(10_000);
    fs::write(fixture.path().join("upload.bin"), &sample)?;
    fs::write(fixture.path().join("batch"), b"mkdir transfers\nput upload.bin transfers/file.bin\nchmod 600 transfers/file.bin\nrename transfers/file.bin transfers/moved.bin\nln -s moved.bin transfers/link.bin\nls transfers\nget transfers/link.bin download.bin\nrm transfers/link.bin\nrm transfers/moved.bin\nrmdir transfers\n")?;
    let output = fixture
        .client("sftp", "authorized", false)
        .args([
            "-b",
            "batch",
            &format!("{}@{DESTINATION}", fixture.username),
        ])
        .output()?;
    succeeded(&output)?;
    assert_eq!(fs::read(fixture.path().join("download.bin"))?, sample);
    assert!(!fixture.path().join("transfers").exists());
    Ok(())
}

#[test]
fn scp_upload_download_and_overwrite() -> Result<()> {
    if !available("scp", "-?")? {
        eprintln!("Skipping scp integration test because scp is unavailable");
        return Ok(());
    }
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let remote = format!("{}@{DESTINATION}:workspace/remote.bin", fixture.username);
    let upload = fixture.path().join("upload.bin");
    let stored = fixture.path().join("workspace/remote.bin");
    let download = fixture.path().join("download.bin");
    let copy = |from: &str, to: &str| -> Result<()> {
        let output = fixture
            .client("scp", "authorized", false)
            .args([from, to])
            .output()?;
        succeeded(&output)
    };

    let bytes = b"some\0binary\xffbytes\r\n".repeat(10_000);
    fs::write(&upload, &bytes)?;
    copy("upload.bin", &remote)?;
    assert_eq!(fs::read(&stored)?, bytes);
    copy(&remote, "download.bin")?;
    assert_eq!(fs::read(&download)?, bytes);

    let replacement = b"shorter\0replacement";
    fs::write(&upload, replacement)?;
    copy("upload.bin", &remote)?;
    assert_eq!(fs::read(&stored)?, replacement);
    Ok(())
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn connect_until(port: u16, child: &mut Child) -> Result<TcpStream> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => return Ok(stream),
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused
                    && Instant::now() < deadline =>
            {
                ensure!(
                    child.try_wait()?.is_none(),
                    "SSH forward exited before accepting connections"
                );
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[test]
fn runs_two_sessions_on_one_connection() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let control = "control.sock";
    let mut master = ChildGuard(
        fixture
            .ssh("authorized", false, &fixture.username)
            .args(["-MN", "-S", control, DESTINATION])
            .spawn()?,
    );
    let deadline = Instant::now() + TIMEOUT;
    while !fixture.path().join(control).exists() {
        ensure!(
            Instant::now() < deadline && master.0.try_wait()?.is_none(),
            "SSH multiplexor did not start"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let mut first = ChildGuard(
        fixture
            .ssh("authorized", true, &fixture.username)
            .args(["-S", control, DESTINATION, "echo ready; cat"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut output = BufReader::new(first.0.stdout.take().context("missing SSH stdout")?);
    let mut ready = String::new();
    output.read_line(&mut ready)?;
    assert_eq!(
        ready,
        "ready
"
    );

    let second = fixture
        .ssh("authorized", true, &fixture.username)
        .args(["-S", control, DESTINATION, "printf second"])
        .output()?;
    succeeded(&second)?;
    assert_eq!(second.stdout, b"second");

    first
        .0
        .stdin
        .take()
        .context("missing SSH stdin")?
        .write_all(b"first")?;
    let mut first_output = Vec::new();
    output.read_to_end(&mut first_output)?;
    assert_eq!(first_output, b"first");
    assert!(first.0.wait()?.success());
    Ok(())
}

#[test]
fn forwards_agent_and_removes_its_socket() -> Result<()> {
    if !available("ssh-agent", "-h")? || !available("ssh-add", "-?")? {
        return Ok(());
    }
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let source_socket = "client-agent.sock";
    let mut agent = ChildGuard(
        Command::new("ssh-agent")
            .args(["-D", "-a", source_socket])
            .current_dir(fixture.path())
            .stdout(Stdio::null())
            .spawn()?,
    );
    let deadline = Instant::now() + TIMEOUT;
    while !fixture.path().join(source_socket).exists() {
        ensure!(
            Instant::now() < deadline && agent.0.try_wait()?.is_none(),
            "SSH agent did not create a socket"
        );
        thread::sleep(Duration::from_millis(20));
    }
    succeeded(
        &Command::new("ssh-add")
            .arg("authorized")
            .env("SSH_AUTH_SOCK", source_socket)
            .current_dir(fixture.path())
            .output()?,
    )?;

    let tmpdir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    let output = fixture
        .ssh("authorized", false, &fixture.username)
        .args([
            "-A",
            DESTINATION,
            "test -S \"$SSH_AUTH_SOCK\" && printf '%s\\n' \"$SSH_AUTH_SOCK\" && ssh-add -l",
        ])
        .env("SSH_AUTH_SOCK", source_socket)
        .env("TMPDIR", &tmpdir)
        .output()?;
    succeeded(&output)?;
    let stdout = String::from_utf8(output.stdout)?;
    let (socket, identity) = stdout.split_once('\n').context("missing agent output")?;
    assert!(identity.contains("(ED25519)"));
    let socket = Path::new(socket);
    assert!(socket.starts_with(tmpdir));
    let directory = socket.parent().context("missing agent socket directory")?;
    let deadline = Instant::now() + TIMEOUT;
    while directory.exists() {
        ensure!(
            Instant::now() < deadline,
            "forwarded agent directory was left behind"
        );
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

#[test]
fn forwards_local_tcp_while_a_session_is_open() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let target = TcpListener::bind(("127.0.0.1", 0))?;
    target.set_nonblocking(true)?;
    let local = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let forward = format!(
        "127.0.0.1:{local}:127.0.0.1:{}",
        target.local_addr()?.port()
    );
    let mut client = ChildGuard(
        fixture
            .ssh("authorized", false, &fixture.username)
            .args([
                "-o",
                "ExitOnForwardFailure=yes",
                "-L",
                &forward,
                DESTINATION,
                "cat",
            ])
            .stdin(Stdio::piped())
            .spawn()?,
    );
    let mut socket = connect_until(local, &mut client.0)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.write_all(b"request")?;
    socket.shutdown(Shutdown::Write)?;

    let deadline = Instant::now() + TIMEOUT;
    let mut server = loop {
        match target.accept() {
            Ok((stream, _)) => break stream,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error.into()),
        }
    };
    server.set_read_timeout(Some(TIMEOUT))?;
    let mut request = Vec::new();
    server.read_to_end(&mut request)?;
    assert_eq!(request, b"request");
    server.write_all(b"response")?;
    server.shutdown(Shutdown::Write)?;
    let mut response = Vec::new();
    socket.read_to_end(&mut response)?;
    assert_eq!(response, b"response");
    drop(client.0.stdin.take());
    assert!(client.0.wait()?.success());
    Ok(())
}
