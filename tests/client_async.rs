//! # Async client trait
//!
//! Proves the async client trait is usable the way an async consumer
//! actually uses it: one `run` implementation over a runtime transport,
//! then `tokio::spawn` over a command that came from a default body.
//!
//! The spawn is the point. A plain `async fn` in a trait cannot promise
//! its future is `Send`, so this file would stop compiling if the
//! explicit `impl Future<..> + Send` return type or the `Send`
//! supertrait were dropped from `ImapClientAsync`. It is a compile-time
//! regression test for that decision, not a behavioural one.

#![cfg(feature = "std")]

use std::{collections::VecDeque, pin::pin};

use io_free::{
    buffer::ReadBuffer,
    net::{NetClose, NetConnect, NetError, NetOutput, NetTlsUpgrade, NetYield},
    pump::{Pump, PumpState},
};
use io_imap::{
    client::{ImapClientAsync, error::ImapClientError},
    coroutine::{Imap, ImapOutput, ImapYield},
    types::core::Tag,
};
use secrecy::SecretString;

/// Minimal async client over a canned exchange, standing in for the
/// tokio, JNI or proxy transports a real consumer would bring.
struct FakeClientAsync {
    buffer: ReadBuffer,
    /// Replies handed back one per read, `{tag}` substituted with the tag
    /// the client last gave.
    replies: VecDeque<String>,
    tags: usize,
}

impl FakeClientAsync {
    fn new(replies: impl IntoIterator<Item = &'static str>) -> Self {
        Self {
            buffer: ReadBuffer::new(1024, 1024 * 1024),
            replies: replies.into_iter().map(String::from).collect(),
            tags: 0,
        }
    }
}

impl ImapClientAsync for FakeClientAsync {
    /// Clippy suggests collapsing this into `async fn`, which is precisely
    /// the shape the trait exists to avoid: `async fn` cannot state that
    /// its future is Send, so the spawn tests below would stop compiling.
    /// Every implementor writes it out the long way.
    ///
    /// Each read awaits first: a real await point, so the future has to
    /// hold the pump across it, which makes the Send proof non-trivial.
    #[allow(clippy::manual_async_fn)]
    fn run<F, T, E>(
        &mut self,
        coroutine: F,
    ) -> impl Future<Output = Result<T, ImapClientError>> + Send
    where
        F: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: Send,
        ImapClientError: From<E>,
    {
        async move {
            let coroutine = pin!(coroutine);
            let mut pump = Pump::<Imap, F, _>::new(coroutine, &mut self.buffer);

            let output = loop {
                let (request, mut answer) = match pump.resume() {
                    PumpState::Yielded { request, answer } => (request, answer),
                    PumpState::Complete(output) => break output,
                };

                match request {
                    ImapYield::Tag(()) => {
                        self.tags += 1;
                        let tag = Tag::try_from(format!("A{}", self.tags)).unwrap();
                        answer.reply(ImapOutput::Tag(tag));
                    }
                    ImapYield::Net(NetYield::Write(_)) => {
                        answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))))
                    }
                    ImapYield::Net(NetYield::Read((handle, _))) => {
                        tokio::task::yield_now().await;

                        let reply = self.replies.pop_front().unwrap_or_default();
                        let reply = reply.replace("{tag}", &format!("A{}", self.tags));
                        let spare = answer.spare(handle).expect("read buffer full");
                        spare[..reply.len()].copy_from_slice(reply.as_bytes());
                        answer.filled(handle, reply.len());
                    }
                    ImapYield::Net(NetYield::Connect(_)) => {
                        answer.fail::<NetConnect>(NetError::Interrupted)
                    }
                    ImapYield::Net(NetYield::TlsUpgrade(_)) => {
                        answer.fail::<NetTlsUpgrade>(NetError::Interrupted)
                    }
                    ImapYield::Net(NetYield::Close(_)) => {
                        answer.fail::<NetClose>(NetError::Interrupted)
                    }
                }
            };

            Ok(output?)
        }
    }
}

/// `noop` is a default body, and spawning it requires the returned future
/// to be Send.
#[tokio::test]
async fn default_bodies_are_spawnable() {
    let mut client = FakeClientAsync::new(["{tag} OK NOOP completed\r\n"]);

    let handle = tokio::spawn(async move {
        client.noop().await?;
        Ok::<_, ImapClientError>(client)
    });

    handle.await.expect("task joined").expect("NOOP succeeded");
}

#[tokio::test]
async fn default_bodies_return_the_coroutine_output() {
    let mut client =
        FakeClientAsync::new(["* CAPABILITY IMAP4REV1 MOVE\r\n{tag} OK CAPABILITY completed\r\n"]);

    let capability = client.capability().await.expect("CAPABILITY succeeded");

    assert_eq!(capability.len(), 2);
}

/// `login` borrows its credentials, so its future holds borrowed
/// arguments across every await of the exchange: the body most likely to
/// lose the Send bound by accident.
#[tokio::test]
async fn hand_written_bodies_are_spawnable_too() {
    let mut client = FakeClientAsync::new(["{tag} OK LOGIN completed\r\n"]);

    let handle = tokio::spawn(async move {
        let password = SecretString::from("secret");

        client
            .login("alice", &password, Default::default())
            .await
            .map(|capability| capability.len())
    });

    let observed = handle.await.expect("task joined").expect("LOGIN succeeded");

    assert_eq!(observed, 0);
}
