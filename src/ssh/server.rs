use std::{
    collections::HashMap,
    future::{Future, ready},
    path::PathBuf,
};

use russh::{
    Channel, ChannelId, ChannelOpenFailure, Pty,
    keys::PublicKey,
    server::{Auth, ChannelOpenHandle, Handler, Msg, PublicKeyOffer, Session, VerifiedPublicKey},
};
use tokio::task::JoinHandle;

use super::{
    forward,
    session::{self, Account, SessionChannel},
    sftp,
};

const MAX_CHANNELS: usize = 32;
// Russh queues request copies before invoking handlers. Keep the setup queue
// below its capacity until the process or subsystem starts consuming it.
const MAX_SETUP_REQUESTS: usize = 48;

pub(super) struct Connection {
    keys: Vec<PublicKey>,
    account: Account,
    sessions: HashMap<ChannelId, SessionChannel>,
    forwards: HashMap<ChannelId, JoinHandle<()>>,
}

impl Connection {
    pub(super) fn new(keys: Vec<PublicKey>, home: PathBuf) -> anyhow::Result<Self> {
        Ok(Self {
            keys,
            account: Account::read(home)?,
            sessions: HashMap::new(),
            forwards: HashMap::new(),
        })
    }

    fn authenticate(&self, user: &str, offered: &PublicKey) -> Auth {
        if user == self.account.name
            && self
                .keys
                .iter()
                .any(|key| key.key_data() == offered.key_data())
        {
            Auth::Accept
        } else {
            Auth::reject()
        }
    }

    fn setup_request(&mut self, id: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        if let Some(pending) = self
            .sessions
            .get_mut(&id)
            .and_then(|state| state.pending.as_mut())
        {
            pending.requests += 1;
            if pending.requests >= MAX_SETUP_REQUESTS {
                self.sessions.remove(&id);
                session.close(id)?;
            }
        }
        Ok(())
    }

    fn setup_reply(
        session: &mut Session,
        id: ChannelId,
        accepted: bool,
    ) -> Result<(), russh::Error> {
        if accepted {
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }

    fn start_process(
        &mut self,
        id: ChannelId,
        command: Option<&[u8]>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let Some(state) = self.sessions.get_mut(&id) else {
            return session.channel_failure(id);
        };
        match state.start(&self.account, command) {
            Ok(accepted) => Self::setup_reply(session, id, accepted),
            Err(error) => {
                eprintln!("SSH session could not start: {error}");
                session.channel_failure(id)?;
                session.close(id)
            }
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        for task in self.forwards.values() {
            task.abort();
        }
    }
}

impl Handler for Connection {
    type Error = russh::Error;

    // The default Handler rejects none, password, keyboard-interactive and certificates.
    fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> impl Future<Output = Result<Auth, Self::Error>> + Send {
        ready(Ok(self.authenticate(user, offer.public_key)))
    }

    fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> impl Future<Output = Result<Auth, Self::Error>> + Send {
        ready(Ok(self.authenticate(user, key.public_key)))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.sessions.len() + self.forwards.len() >= MAX_CHANNELS {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
        } else {
            self.sessions
                .insert(channel.id(), SessionChannel::new(channel));
            reply.accept().await;
        }
        Ok(())
    }

    fn channel_close(
        &mut self,
        id: ChannelId,
        _: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.sessions.remove(&id);
        if let Some(task) = self.forwards.remove(&id) {
            task.abort();
        }
        ready(Ok(()))
    }

    fn data(
        &mut self,
        id: ChannelId,
        _: &[u8],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.setup_request(id, session))
    }

    fn extended_data(
        &mut self,
        id: ChannelId,
        _: u32,
        _: &[u8],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.setup_request(id, session))
    }

    fn channel_eof(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.setup_request(id, session))
    }

    fn signal(
        &mut self,
        id: ChannelId,
        _: russh::Sig,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.setup_request(id, session))
    }

    fn x11_request(
        &mut self,
        id: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(
            self.setup_request(id, session)
                .and_then(|()| session.channel_failure(id)),
        )
    }

    fn env_request(
        &mut self,
        id: ChannelId,
        name: &str,
        value: &str,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.setup_request(id, session).and_then(|()| {
            let accepted = self
                .sessions
                .get_mut(&id)
                .and_then(|state| state.pending.as_mut())
                .is_some_and(|pending| pending.env(name, value));
            Self::setup_reply(session, id, accepted)
        }))
    }

    fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        width: u32,
        height: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.setup_request(id, session).and_then(|()| {
            let Some(pending) = self
                .sessions
                .get_mut(&id)
                .and_then(|state| state.pending.as_mut())
            else {
                return session.channel_failure(id);
            };
            let accepted = match pending.terminal(term, session::size(cols, rows, width, height)) {
                Ok(accepted) => accepted,
                Err(error) => {
                    eprintln!("SSH PTY allocation failed: {error}");
                    false
                }
            };
            Self::setup_reply(session, id, accepted)
        }))
    }

    fn window_change_request(
        &mut self,
        id: ChannelId,
        cols: u32,
        rows: u32,
        width: u32,
        height: u32,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.setup_request(id, session).and_then(|()| {
            if let Some(state) = self.sessions.get(&id) {
                state
                    .resize(session::size(cols, rows, width, height))
                    .map_err(russh::Error::from)?;
            }
            Ok(())
        }))
    }

    fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.start_process(id, None, session))
    }

    fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let result = if command.contains(&0) {
            self.setup_request(id, session)
                .and_then(|()| session.channel_failure(id))
        } else {
            self.start_process(id, Some(command), session)
        };
        ready(result)
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.setup_request(id, session)?;
        if name == "sftp"
            && let Some(pending) = self
                .sessions
                .get_mut(&id)
                .and_then(|state| state.pending.take())
        {
            session.channel_success(id)?;
            sftp::serve(pending.channel, session.handle(), self.account.home.clone()).await;
            return Ok(());
        }
        session.channel_failure(id)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.forwards.retain(|_, task| !task.is_finished());
        if self.sessions.len() + self.forwards.len() >= MAX_CHANNELS {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
        } else if let Ok(port) = u16::try_from(port) {
            let id = channel.id();
            let handle = session.handle();
            self.forwards.insert(
                id,
                tokio::spawn(forward::direct_tcp(
                    channel,
                    reply,
                    handle,
                    host.to_owned(),
                    port,
                )),
            );
        } else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
        }
        Ok(())
    }

    fn agent_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        ready(self.setup_request(id, session).map(|()| {
            let Some(state) = self
                .sessions
                .get_mut(&id)
                .filter(|state| state.pending.is_some())
            else {
                return false;
            };
            if state.agent.is_none() {
                match forward::Agent::new(session.handle()) {
                    Ok(agent) => state.agent = Some(agent),
                    Err(error) => eprintln!("SSH agent forwarding setup failed: {error}"),
                }
            }
            state.agent.is_some()
        }))
    }
}
