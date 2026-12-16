use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::Duration,
};

use rand::{TryRng, rngs::SysRng};
use russh::{
    Channel, ChannelOpenFailure,
    server::{ChannelOpenHandle, Handle, Msg},
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpStream, UnixListener},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

pub(super) async fn direct_tcp(
    channel: Channel<Msg>,
    reply: ChannelOpenHandle,
    handle: Handle,
    host: String,
    port: u16,
) {
    let connect = timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    );
    if let Ok(Ok(mut socket)) = connect.await {
        let id = channel.id();
        reply.accept().await;
        let mut stream = channel.into_stream();
        let _ = copy_bidirectional(&mut stream, &mut socket).await;
        let _ = handle.close(id).await;
    } else {
        reply.reject(ChannelOpenFailure::ConnectFailed).await;
    }
}

pub(super) struct Agent {
    directory: PathBuf,
    socket: PathBuf,
    task: Option<JoinHandle<()>>,
}

impl Agent {
    pub(super) fn new(handle: Handle) -> io::Result<Self> {
        let nonce = SysRng.try_next_u64().map_err(io::Error::other)?;
        let directory = std::env::temp_dir().join(format!("sshpod-agent-{nonce:016x}"));
        DirBuilder::new().mode(0o700).create(&directory)?;
        let mut agent = Self {
            socket: directory.join("agent.sock"),
            directory,
            task: None,
        };
        let listener = UnixListener::bind(&agent.socket)?;
        agent.task = Some(tokio::spawn(accept_agent_connections(listener, handle)));
        Ok(agent)
    }

    pub(super) fn socket(&self) -> &Path {
        &self.socket
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
        let _ = fs::remove_file(&self.socket);
        let _ = fs::remove_dir(&self.directory);
    }
}

async fn accept_agent_connections(listener: UnixListener, handle: Handle) {
    const MAX_AGENT_CONNECTIONS: usize = 16;
    let mut relays = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept(), if relays.len() < MAX_AGENT_CONNECTIONS => {
                let Ok((mut socket, _)) = result else { break };
                let handle = handle.clone();
                relays.spawn(async move {
                    if let Ok(channel) = handle.channel_open_agent().await {
                        let id = channel.id();
                        let mut stream = channel.into_stream();
                        let _ = copy_bidirectional(&mut stream, &mut socket).await;
                        let _ = handle.close(id).await;
                    }
                });
            }
            _ = relays.join_next(), if !relays.is_empty() => {}
        }
    }
}
