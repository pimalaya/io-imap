#![no_main]

//! Coverage-guided fuzz target for the server session. Whatever a
//! client sends, however it is segmented, the session never panics,
//! ends in a bounded number of resumes, and writes only responses a
//! client decodes.

#[path = "reads.rs"]
mod reads;

use std::pin::pin;

use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_imap::{
    codec::{GreetingCodec, ResponseCodec, decode::Decoder},
    server::*,
    types::{
        core::Text,
        response::{Bye, Capability, Data, Response, Status, StatusBody, StatusKind, Tagged},
    },
};
use io_net::{NetAnswer, NetError, NetRead};
use libfuzzer_sys::fuzz_target;

use crate::reads::Reads;

const IO: Io<ImapServer> = Io::new();

const HANDLE: Handle = Handle(0);

/// The most resumes a target allows before giving up on an input.
const MAX_RESUMES: usize = 100_000;

/// The host's answer to credentials, each refusal in turn.
fn judge(accept: bool, turn: usize) -> ImapServerVerdict {
    let text = Text::unvalidated("refused");

    match turn % 3 {
        _ if accept => ImapServerVerdict::Accept,
        0 => ImapServerVerdict::Reject,
        1 => ImapServerVerdict::No { code: None, text },
        _ => ImapServerVerdict::Bye(Bye { code: None, text }),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((selector, data)) = data.split_first() else {
        return;
    };

    let mut capabilities = vec![Capability::Imap4Rev1, Capability::Idle, Capability::Enable];

    match selector & 0b11 {
        1 => capabilities.push(Capability::LiteralPlus),
        2 => capabilities.push(Capability::LiteralMinus),
        _ => {}
    }

    if selector & 0b100 != 0 {
        capabilities.push(Capability::QResync);
        capabilities.push(Capability::CondStore);
    }

    let opts = ImapServerSessionOptions {
        preauth: selector & 0b1000 != 0,
        starttls: selector & 0b1_0000 != 0,
        login_disabled: selector & 0b10_0000 != 0,
        capabilities,
        max_line_len: 1024,
        max_literal_len: 4096,
        max_command_len: 8192,
        ..Default::default()
    };

    let verdict = selector & 0b100_0000 != 0;
    let interrupts = selector & 0b1000_0000 != 0;
    let mut session = ImapServerSession::new(opts);
    let mut reads = Reads::new(data);
    let mut written = Vec::new();
    let mut closed = false;

    {
        let mut buffer = ReadBuffer::new(2048, 64 * 1024);
        let serve = pin!(session.serve(IO, HANDLE));
        let mut pump = Pump::<ImapServer, _, _>::new(serve, &mut buffer);

        for resumes in 0..MAX_RESUMES {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(result) => {
                    result.expect("a session no host failed ends well");
                    closed = true;
                    break;
                }
            };

            match request {
                ImapServerYield::Write(params) => {
                    assert!(!params.bytes.is_empty());
                    written.extend(params.bytes);
                    answer.reply(ImapServerOutput::Write(Ok(())));
                }
                ImapServerYield::Read(_) if interrupts && resumes % 5 == 0 => {
                    answer.fail::<NetRead>(NetError::Interrupted);
                }
                ImapServerYield::Read(params) => {
                    let bytes = reads.next();
                    let spare = answer.spare(params.handle).expect("read buffer full");
                    spare[..bytes.len()].copy_from_slice(bytes);
                    answer.filled(params.handle, bytes.len());
                }
                ImapServerYield::TlsAccept(_) => {
                    answer.reply(ImapServerOutput::TlsAccept(Ok(())));
                }
                ImapServerYield::Command(_) => {
                    let exists = Response::Data(Data::Exists(1));
                    answer.reply(ImapServerOutput::Command(vec![exists]));
                }
                ImapServerYield::CommandNext(tag) => {
                    let body = StatusBody {
                        kind: if verdict {
                            StatusKind::Ok
                        } else {
                            StatusKind::No
                        },
                        code: None,
                        text: Text::unvalidated("done"),
                    };
                    let tagged = Response::Status(Status::Tagged(Tagged { tag, body }));
                    answer.reply(ImapServerOutput::CommandNext(vec![tagged]));
                }
                ImapServerYield::Login(_) => {
                    answer.reply(ImapServerOutput::Login(judge(verdict, resumes)));
                }
                ImapServerYield::Authenticate(_) => {
                    let verdict = judge(verdict, resumes);
                    answer.reply(ImapServerOutput::Authenticate(verdict));
                }
                ImapServerYield::Idle(()) => {
                    let recent = Response::Data(Data::Recent(1));
                    answer.reply(ImapServerOutput::Idle(vec![recent]));
                }
                ImapServerYield::IdleDone(()) => answer.reply(ImapServerOutput::IdleDone(())),
                ImapServerYield::Push(()) => {
                    let exists = Response::Data(Data::Exists(2));
                    answer.reply(ImapServerOutput::Push(vec![exists]));
                }
            }
        }
    }

    assert!(closed, "session never closed on a finite input");

    let mut buffer = ReadBuffer::new(2048, 64 * 1024);
    let serve = pin!(session.serve(IO, HANDLE));
    let mut pump = Pump::<ImapServer, _, _>::new(serve, &mut buffer);
    assert!(matches!(
        pump.resume(),
        PumpState::Complete(Err(ImapServerError::Closed))
    ));

    let (mut rest, _) = GreetingCodec::new()
        .decode(&written)
        .expect("greeting decodes");

    while !rest.is_empty() {
        let (next, _) = ResponseCodec::new()
            .decode(rest)
            .expect("written response decodes");
        rest = next;
    }
});
