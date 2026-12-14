//! # Commands
//!
//! The futures of the commands of the extension traits, on the scripted
//! asynchronous catalogue.
//!
//! This binary holds the one test still run through a scripted module,
//! left for the owner's ruling on what replaces it (cairn change
//! two-level-tests, question 4).

#![cfg(feature = "client")]

mod scripted;

use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

use io_imap::client::{ImapRunAsync, ImapSession};
use secrecy::SecretString;

use crate::scripted::{HANDLE, futures};

/// Polls `future` until it completes.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// The futures of the commands are `Send`, a command borrowing its
/// arguments across the exchange included, so a task spawns them.
#[test]
fn a_command_future_is_send() {
    fn assert_send<T: Send>(value: T) -> T {
        value
    }

    let mut app = futures::App::new(&());
    let mut session = ImapSession::new(HANDLE);
    app.modules
        .net
        .script([b"* CAPABILITY IMAP4rev1 MOVE\r\nA1 OK done\r\n".as_slice()]);

    let password = SecretString::from("secret");
    let login = app.imap_login(&mut session, "alice", &password, Default::default());
    let capability = block_on(assert_send(login)).unwrap();

    assert_eq!(2, capability.len());
}
