use std::{
    collections::HashMap,
    env,
    ffi::{OsStr, OsString},
    io,
    os::{
        fd::OwnedFd,
        unix::{ffi::OsStrExt, process::ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Context, Result};
use pty_process::{Pts, Pty, Size};
use russh::{Channel, ChannelReadHalf, server::Msg};
use rustix::{
    fs::{self, Access},
    termios::{self, LocalModes, SpecialCodeIndex, Winsize},
};
use tokio::{
    io::{self as async_io, AsyncWrite, AsyncWriteExt},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command},
    task::JoinHandle,
};

use super::{forward::Agent, sftp};
use crate::identity::{Identity, validate_path};

pub(super) struct Account {
    pub(super) name: String,
    pub(super) home: PathBuf,
    shell: PathBuf,
    identity: Identity,
}

impl Account {
    pub(super) fn read(home: PathBuf) -> Result<Self> {
        let uid = rustix::process::geteuid().as_raw();
        let passwd = std::fs::read_to_string("/etc/passwd").context("read /etc/passwd")?;
        let (name, login_shell) =
            passwd_account(&passwd, uid).context("effective user has no account in /etc/passwd")?;
        let env_shell = env::var_os("SHELL");
        let shell = resolve_shell(env_shell.as_deref(), login_shell, |path| {
            path.is_file() && fs::access(path, Access::EXEC_OK).is_ok()
        });
        let identity = Identity::for_ssh(&home)?;
        Ok(Self {
            name: name.to_owned(),
            home,
            shell,
            identity,
        })
    }

    fn command(&self, exec: Option<&[u8]>, request: &Pending, agent: Option<&Agent>) -> Command {
        let mut command = if let Some(bytes) = exec {
            let mut command = Command::new("/bin/sh");
            command.arg("-c").arg(OsStr::from_bytes(bytes));
            command
        } else {
            let mut command = Command::new(&self.shell);
            let mut login_name = OsString::from("-");
            login_name.push(self.shell.file_name().unwrap_or_else(|| OsStr::new("sh")));
            command.arg0(login_name);
            command
        };
        let folder = &self.identity.workspace_folder;
        command
            .kill_on_drop(true)
            .current_dir(folder)
            .envs(&request.env)
            .env("HOME", &self.home)
            .env("USER", &self.name)
            .env("LOGNAME", &self.name)
            .env("SHELL", &self.shell)
            .env("SSHPOD_WORKSPACE_FOLDER", folder)
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_AGENT_PID");
        for (name, value) in self.identity.ssh_tokens() {
            if let Some(value) = value {
                command.env(name, value);
            } else {
                command.env_remove(name);
            }
        }
        if let Some(terminal) = &request.terminal {
            command.env("TERM", &terminal.term);
        }
        if let Some(agent) = agent {
            command.env("SSH_AUTH_SOCK", agent.socket());
        }
        command
    }
}

fn passwd_account(passwd: &str, uid: u32) -> Option<(&str, &str)> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let entry_uid = fields.nth(1)?.parse::<u32>().ok()?;
        let shell = fields.nth(3)?;
        (entry_uid == uid
            && fields.next().is_none()
            && !name.is_empty()
            && !name.chars().any(char::is_control))
        .then_some((name, shell))
    })
}

fn resolve_shell(
    env_shell: Option<&OsStr>,
    login_shell: &str,
    executable: impl Fn(&Path) -> bool,
) -> PathBuf {
    let valid = |path: &Path| validate_path(path, "SHELL").is_ok() && executable(path);
    env_shell
        .map(Path::new)
        .filter(|path| valid(path))
        .or_else(|| {
            let path = Path::new(login_shell);
            let disabled = matches!(
                path.file_name().and_then(OsStr::to_str),
                Some("nologin" | "false")
            );
            (!disabled && valid(path)).then_some(path)
        })
        .unwrap_or_else(|| Path::new("/bin/sh"))
        .to_owned()
}

pub(super) struct SessionChannel {
    pub(super) pending: Option<Pending>,
    pub(super) agent: Option<Agent>,
    running: Option<Running>,
}

pub(super) struct Pending {
    pub(super) channel: Channel<Msg>,
    pub(super) requests: usize,
    env: HashMap<String, String>,
    terminal: Option<Terminal>,
}

impl Pending {
    pub(super) fn env(&mut self, name: &str, value: &str) -> bool {
        let allowed = matches!(name, "LANG" | "LANGUAGE" | "TERM" | "COLORTERM" | "TZ")
            || name.strip_prefix("LC_").is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
            });
        if !allowed || name.len() > 64 || value.len() > 1024 || value.chars().any(char::is_control)
        {
            return false;
        }
        self.env.insert(name.to_owned(), value.to_owned());
        true
    }

    pub(super) fn terminal(&mut self, term: &str, size: Winsize) -> Result<bool> {
        if self.terminal.is_some()
            || term.is_empty()
            || term.len() > 128
            || !term
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".+_-".contains(&byte))
        {
            return Ok(false);
        }
        let (pty, pts) = pty_process::open()?;
        pty.resize(Size::new_with_pixel(
            size.ws_row,
            size.ws_col,
            size.ws_xpixel,
            size.ws_ypixel,
        ))?;
        self.terminal = Some(Terminal {
            term: term.to_owned(),
            pty,
            pts,
        });
        Ok(true)
    }
}

struct Terminal {
    term: String,
    pty: Pty,
    pts: Pts,
}

struct Running {
    task: JoinHandle<()>,
    resize: Option<OwnedFd>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl SessionChannel {
    pub(super) fn new(channel: Channel<Msg>) -> Self {
        Self {
            pending: Some(Pending {
                channel,
                requests: 0,
                env: HashMap::new(),
                terminal: None,
            }),
            agent: None,
            running: None,
        }
    }

    pub(super) fn start(&mut self, account: &Account, exec: Option<&[u8]>) -> Result<bool> {
        let Some(mut request) = self.pending.take() else {
            return Ok(false);
        };
        let command = account.command(exec, &request, self.agent.as_ref());
        let (child, relay, resize) = ProcessIo::spawn(command, request.terminal.take())?;
        self.running = Some(Running {
            task: tokio::spawn(relay.run(child, request.channel)),
            resize,
        });
        Ok(true)
    }

    pub(super) fn start_sftp(&mut self, account: &Account) -> bool {
        let Some(request) = self.pending.take() else {
            return false;
        };
        self.running = Some(Running {
            task: tokio::spawn(sftp::serve(request.channel, account.home.clone())),
            resize: None,
        });
        true
    }

    pub(super) fn resize(&self, size: Winsize) -> io::Result<()> {
        if let Some(terminal) = self
            .pending
            .as_ref()
            .and_then(|request| request.terminal.as_ref())
        {
            termios::tcsetwinsize(&terminal.pty, size)?;
        }
        if let Some(fd) = self
            .running
            .as_ref()
            .and_then(|running| running.resize.as_ref())
        {
            termios::tcsetwinsize(fd, size)?;
        }
        Ok(())
    }
}

pub(super) fn size(cols: u32, rows: u32, width: u32, height: u32) -> Winsize {
    let dimension = |value| u16::try_from(value).unwrap_or(u16::MAX);
    Winsize {
        ws_row: dimension(rows),
        ws_col: dimension(cols),
        ws_xpixel: dimension(width),
        ws_ypixel: dimension(height),
    }
}

enum ProcessIo {
    Pipes {
        input: ChildStdin,
        output: ChildStdout,
        error: ChildStderr,
    },
    Terminal {
        pty: Pty,
        terminal: OwnedFd,
    },
}

impl ProcessIo {
    fn spawn(
        mut command: Command,
        terminal: Option<Terminal>,
    ) -> Result<(Child, Self, Option<OwnedFd>)> {
        if let Some(Terminal { pty, pts, .. }) = terminal {
            let resize = rustix::io::fcntl_dupfd_cloexec(&pty, 3)?;
            let terminal = rustix::io::fcntl_dupfd_cloexec(&pty, 3)?;
            let child = pty_process::Command::from(command).spawn(pts)?;
            return Ok((child, Self::Terminal { pty, terminal }, Some(resize)));
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let pipes = Self::Pipes {
            input: child.stdin.take().context("missing child stdin")?,
            output: child.stdout.take().context("missing child stdout")?,
            error: child.stderr.take().context("missing child stderr")?,
        };
        Ok((child, pipes, None))
    }

    async fn run(self, mut child: Child, channel: Channel<Msg>) {
        let (mut reader, writer) = channel.split();
        let mut stdout = writer.make_writer();
        let mut stderr = writer.make_writer_ext(Some(1));
        let status = match self {
            Self::Pipes {
                input,
                mut output,
                mut error,
            } => {
                let send_output = async {
                    tokio::try_join!(
                        async_io::copy(&mut output, &mut stdout),
                        async_io::copy(&mut error, &mut stderr)
                    )?;
                    Ok(())
                };
                let finish = async { tokio::try_join!(child.wait(), send_output) };
                tokio::pin!(finish);
                tokio::select! {
                    result = &mut finish => result,
                    () = pipe_input(&mut reader, input) => finish.await,
                }
            }
            Self::Terminal { mut pty, terminal } => {
                let (mut output, input) = pty.split();
                let send_output = async {
                    match async_io::copy(&mut output, &mut stdout).await {
                        Err(error)
                            if error.raw_os_error()
                                == Some(rustix::io::Errno::IO.raw_os_error()) =>
                        {
                            Ok(())
                        }
                        result => result.map(|_| ()),
                    }
                };
                let finish = async { tokio::try_join!(child.wait(), send_output) };
                tokio::pin!(finish);
                tokio::select! {
                    result = &mut finish => result,
                    () = terminal_input(&mut reader, input, &terminal) => finish.await,
                }
            }
        };
        let code = status.map_or(255, |(status, ())| {
            let code = status
                .code()
                .or_else(|| status.signal().map(|signal| 128 + signal));
            code.and_then(|code| u32::try_from(code).ok())
                .unwrap_or(255)
        });
        let _ = writer.exit_status(code).await;
        let _ = writer.eof().await;
        let _ = writer.close().await;
        // The peer may still be sending input before it sees our close.
        while reader.wait().await.is_some() {}
    }
}

async fn pipe_input(reader: &mut ChannelReadHalf, mut input: ChildStdin) {
    let _ = async_io::copy(&mut reader.make_reader(), &mut input).await;
    drop(input);
    while reader.wait().await.is_some() {}
}

async fn terminal_input(
    reader: &mut ChannelReadHalf,
    mut input: impl AsyncWrite + Unpin,
    terminal: &OwnedFd,
) {
    if async_io::copy(&mut reader.make_reader(), &mut input)
        .await
        .is_ok()
        && let Ok(settings) = termios::tcgetattr(terminal)
        && settings.local_modes.contains(LocalModes::ICANON)
    {
        let eof = settings.special_codes[SpecialCodeIndex::VEOF];
        if eof != 0 {
            // Deliver buffered canonical input first, then signal EOF.
            let _ = input.write_all(&[eof, eof]).await;
        }
    }
    while reader.wait().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_parser_selects_a_well_formed_entry_by_uid() {
        let passwd = concat!(
            "wrong-uid:x:999:1000::/home/other:/bin/false\n",
            "no-shell-field:x:1000:1000::/home/bad\n",
            "bad\tname:x:1000:1000::/home/bad:/bin/sh\n",
            "developer:x:1000:1000:Name:/home/developer:/bin/zsh\n",
            "empty-shell:x:1001:1001::/home/developer:\n",
        );
        assert_eq!(
            passwd_account(passwd, 1000),
            Some(("developer", "/bin/zsh"))
        );
        assert_eq!(passwd_account(passwd, 1001), Some(("empty-shell", "")));
        assert_eq!(passwd_account(passwd, 1002), None);
    }

    #[test]
    fn shell_resolution_prefers_a_valid_environment_shell() {
        let executable = |path: &Path| path != Path::new("/bin/nonexecutable");
        assert_eq!(
            resolve_shell(Some(OsStr::new("/bin/bash")), "/bin/zsh", executable),
            Path::new("/bin/bash")
        );
        for shell in [None, Some("relative"), Some("/bin/nonexecutable")] {
            assert_eq!(
                resolve_shell(shell.map(OsStr::new), "/bin/zsh", executable),
                Path::new("/bin/zsh")
            );
        }
    }

    #[test]
    fn shell_resolution_falls_back_when_passwd_shell_is_unusable() {
        for shell in ["", "bin/zsh", "/usr/sbin/nologin", "/bin/false"] {
            assert_eq!(resolve_shell(None, shell, |_| true), Path::new("/bin/sh"));
        }
        assert_eq!(
            resolve_shell(None, "/bin/zsh", |_| false),
            Path::new("/bin/sh")
        );
    }
}
