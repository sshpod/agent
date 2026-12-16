#[cfg(not(unix))]
pub(crate) fn serve(_plan: super::SshStdioPlan) -> anyhow::Result<()> {
    Err(super::SshError::UnsupportedPlatform.into())
}

#[cfg(unix)]
pub(crate) use unix::serve;

#[cfg(unix)]
mod unix {
    use std::{
        io,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
        time::Duration,
    };

    use anyhow::Result;
    use russh::{MethodKind, MethodSet, server};
    use tokio::{
        io::{self as async_io, AsyncRead, AsyncWrite, ReadBuf},
        signal::unix::{SignalKind, signal},
    };

    use super::super::{SshStdioPlan, authorized_keys, identity, server::Connection};

    struct Stdio {
        input: async_io::Stdin,
        output: async_io::Stdout,
    }

    impl AsyncRead for Stdio {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.input).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Stdio {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.output).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.output).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.output).poll_shutdown(cx)
        }
    }

    pub(crate) fn serve(plan: SshStdioPlan) -> Result<()> {
        let handler = Connection::new(authorized_keys::read(&plan.authorized_keys)?, plan.home)?;
        let key = identity::load_or_create_host_key(&plan.host_key)?;
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::PublicKey);
        let config = Arc::new(server::Config {
            methods,
            auth_rejection_time_initial: Some(Duration::ZERO),
            keys: vec![key],
            inactivity_timeout: None,
            keepalive_interval: Some(Duration::from_secs(30)),
            ..server::Config::default()
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(async {
            let stdio = Stdio {
                input: async_io::stdin(),
                output: async_io::stdout(),
            };
            // OpenSSH can terminate a ProxyCommand as soon as it is done.
            // Let runtime shutdown drop channels, subprocesses and agent sockets.
            let mut terminate = signal(SignalKind::terminate())?;
            let mut hangup = signal(SignalKind::hangup())?;
            let mut interrupt = signal(SignalKind::interrupt())?;
            let serve = async { server::run_stream(config, stdio, handler).await?.await };
            tokio::select! {
                result = serve => result,
                _ = terminate.recv() => Ok(()),
                _ = hangup.recv() => Ok(()),
                _ = interrupt.recv() => Ok(()),
            }
        });
        // Tokio's stdin uses a blocking read. A peer can disconnect while leaving
        // the pipe open, so runtime shutdown must not wait for that reader.
        runtime.shutdown_background();
        match result {
            Ok(()) | Err(russh::Error::Disconnect) => Ok(()),
            Err(russh::Error::IO(error)) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}
