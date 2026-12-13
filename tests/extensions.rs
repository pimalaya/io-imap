//! # IMAP extensions
//!
//! IDLE, ID, UNSELECT, UIDPLUS, ENABLE, SORT, THREAD and MOVE run on
//! scripted hosts. No network connection is made.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod idle {
    use core::{error::Error, future::Future, pin::pin, time::Duration};

    use alloc::{
        format,
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_free::{
        buffer::{HostBuffers, ReadBuffer, ReadBufferFull},
        io::Io,
        pump::{Pump, PumpState},
        vocab,
    };
    use io_imap::{
        client::error::ImapClientError,
        coroutine::IMAP_TAG_LEN,
        rfc2177::idle::*,
        send::{ImapCommandError, ImapCommandFailure, ImapSendError},
        types::{
            core::Tag,
            response::{Data, StatusKind},
        },
        watch::ImapMailboxWatchError,
    };
    use io_net::{NetAnswer, NetError, NetRead, NetReadParams, NetWrite, NetWriteParams};
    use io_random::RandomBytes;
    use io_time::TimeNow;

    use crate::scripted::HANDLE;

    vocab! {
        IdleTest, IdleTestYield, IdleTestOutput {
            Read(NetRead),
            Write(NetWrite),
            Random(RandomBytes),
            Now(TimeNow),
            Emit(ImapIdleEmit),
        }
    }

    const IO: Io<IdleTest> = Io::new();

    /// One request the coroutine must ask, and how the host answers it.
    /// Tags need no step: the host answers them `A1`, `A2` and so on.
    #[derive(Clone, Debug)]
    enum Step<'a> {
        /// The coroutine writes exactly these bytes in one request.
        Write(&'a [u8]),
        /// The coroutine reads; the host hands these bytes, none meaning
        /// EOF.
        Read(&'a [u8]),
        /// The coroutine reads; the host fails the read with this error.
        Fail(NetError),
        /// The coroutine reads the clock; the host answers these seconds.
        Now(u64),
        /// The coroutine hands an event over.
        Emit,
    }

    use Step::*;

    /// What a scripted run gave.
    struct Run<T> {
        output: T,
        events: Vec<ImapIdleEvent>,
        timeouts: Vec<Option<Duration>>,
        unread: Vec<u8>,
    }

    /// Runs `coroutine` against `steps`, then checks every step was asked.
    fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
        let coroutine = pin!(coroutine);
        let mut buffer = ReadBuffer::new(256 * 1024, 64 * 1024 * 1024);
        let mut pump = Pump::<IdleTest, _, _>::new(coroutine, &mut buffer);
        let mut steps = steps.iter();
        let mut tags = 0;
        let mut events = Vec::new();
        let mut timeouts = Vec::new();

        let output = loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded {
                    request: IdleTestYield::Random(len),
                    answer,
                } => {
                    assert_eq!(len, IMAP_TAG_LEN, "IDLE draws tags only");
                    tags += 1u64;
                    let octets = tags.to_be_bytes().to_vec();
                    answer.reply(IdleTestOutput::Random(Ok(octets)));
                    continue;
                }
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match (request, steps.next().cloned()) {
                (IdleTestYield::Write(NetWriteParams { bytes, .. }), Some(Write(expected))) => {
                    assert_eq!(escape(&bytes), escape(expected), "unexpected write");
                    answer.reply(IdleTestOutput::Write(Ok(())));
                }
                (IdleTestYield::Read(NetReadParams { handle, timeout }), Some(Read(bytes))) => {
                    timeouts.push(timeout);
                    let spare = answer.spare(handle).expect("read buffer full");
                    spare[..bytes.len()].copy_from_slice(bytes);
                    answer.filled(handle, bytes.len());
                }
                (IdleTestYield::Read(NetReadParams { timeout, .. }), Some(Fail(err))) => {
                    timeouts.push(timeout);
                    answer.fail::<NetRead>(err);
                }
                (IdleTestYield::Now(()), Some(Now(secs))) => {
                    let now = Duration::from_secs(secs);
                    answer.reply(IdleTestOutput::Now(now));
                }
                (IdleTestYield::Emit(event), Some(Emit)) => {
                    events.push(event);
                    answer.reply(IdleTestOutput::Emit(()));
                }
                (request, step) => panic!("expected {step:?}, got {}", describe(request)),
            }
        };

        drop(pump);

        let left: Vec<_> = steps.collect();
        assert!(left.is_empty(), "steps never asked: {left:?}");

        let unread = buffer.view(HANDLE).data().to_vec();

        Run {
            output,
            events,
            timeouts,
            unread,
        }
    }

    fn describe(request: IdleTestYield) -> String {
        match request {
            IdleTestYield::Read(_) => String::from("Read"),
            IdleTestYield::Write(NetWriteParams { bytes, .. }) => {
                format!("Write({:?})", escape(&bytes))
            }
            IdleTestYield::Random(_) => String::from("Random"),
            IdleTestYield::Now(()) => String::from("Now"),
            IdleTestYield::Emit(event) => format!("Emit({event:?})"),
        }
    }

    fn escape(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn idle() -> impl Future<Output = Result<ImapIdling, ImapIdleError>> {
        imap_idle(IO, HANDLE, ImapIdleOptions::default())
    }

    async fn idle_then_done() -> Result<ImapIdleEvent, ImapIdleError> {
        let idling = idle().await?;
        imap_idle_done(IO, HANDLE, idling).await
    }

    fn exists(event: &ImapIdleEvent) -> Vec<u32> {
        let exists = event.data.iter().filter_map(|data| match data {
            Data::Exists(n) => Some(*n),
            _ => None,
        });

        exists.collect()
    }

    /// The host interrupting the wait returns the IDLE running, and DONE
    /// ends it cleanly.
    #[test]
    fn shutdown_returns_ok() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n"),
        ];
        let run = run(idle_then_done(), &steps);

        assert!(run.output.unwrap().is_empty());
        assert!(run.events.is_empty());
    }

    #[test]
    fn unsolicited_during_read_yields_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* 5 EXISTS\r\n"),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        assert_eq!("A1", run.output.unwrap().tag.as_ref());
        assert_eq!(1, run.events.len());
        assert_eq!(1, run.events[0].data.len());
        assert!(run.events[0].untagged.is_empty());
        assert!(run.events[0].changed());
    }

    /// What rides with the continuation request is handed over without a
    /// read.
    #[test]
    fn unsolicited_piggyback_on_continuation_yields_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n* 10 EXISTS\r\n"),
            Now(0),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        run.output.unwrap();
        assert_eq!(vec![10], exists(&run.events[0]));
    }

    /// The bytes a read brought are handed over before the host interrupts
    /// the next read, and DONE follows.
    #[test]
    fn bytes_read_before_the_interruption_yield_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* 5 EXISTS\r\n"),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n"),
        ];
        let run = run(idle_then_done(), &steps);

        run.output.unwrap();
        assert_eq!(vec![5], exists(&run.events[0]));
    }

    /// A response the interruption split in two reaches the event of DONE
    /// whole.
    #[test]
    fn a_response_split_by_an_interruption_reaches_the_done_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* 5 EXI"),
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"STS\r\nA1 OK IDLE terminated\r\n"),
        ];
        let run = run(idle_then_done(), &steps);

        assert_eq!(vec![5], exists(&run.output.unwrap()));
        assert!(run.events.is_empty());
    }

    #[test]
    fn data_read_before_done_completion_yields_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"* 24 EXISTS\r\nA1 OK IDLE terminated\r\n"),
        ];
        let run = run(idle_then_done(), &steps);

        assert_eq!(vec![24], exists(&run.output.unwrap()));
    }

    /// The deadline passed, the IDLE is refreshed without a read, and what
    /// DONE read is handed over before the next IDLE.
    #[test]
    fn data_read_before_refresh_completion_yields_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(29),
            Write(b"DONE\r\n"),
            Read(b"* 24 EXISTS\r\nA1 OK IDLE terminated\r\n"),
            Emit,
            Write(b"A2 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(29),
            Now(29),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        assert_eq!("A2", run.output.unwrap().tag.as_ref());
        assert_eq!(vec![24], exists(&run.events[0]));
    }

    /// Each read asks the time left before the deadline as its timeout.
    #[test]
    fn a_wait_reads_for_the_time_left() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(100),
            Now(110),
            Read(b"* OK Still here\r\n"),
            Emit,
            Now(125),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        run.output.unwrap();
        assert!(!run.events[0].changed());

        let left = [None, Some(19), Some(4)].map(|left| left.map(Duration::from_secs));
        assert_eq!(left.as_slice(), run.timeouts.as_slice());
    }

    /// A read the host timed out refreshes the IDLE.
    #[test]
    fn a_read_timed_out_by_the_host_refreshes_the_idle() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Fail(NetError::TimedOut),
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n"),
            Write(b"A2 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(29),
            Now(29),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        assert_eq!("A2", run.output.unwrap().tag.as_ref());
        assert!(run.events.is_empty());
    }

    /// An interruption while the DONE of a refresh completes fails the
    /// IDLE, mid-exchange.
    #[test]
    fn an_interruption_during_a_refresh_fails() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(29),
            Write(b"DONE\r\n"),
            Fail(NetError::Interrupted),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        assert!(matches!(
            err,
            ImapIdleError::Command(ImapCommandError {
                command: "IDLE",
                failure: ImapCommandFailure::Send(ImapSendError::Net(NetError::Interrupted))
            })
        ));
    }

    /// A wait with no deadline reads the clock nor times its reads.
    #[test]
    fn a_wait_without_deadline_asks_no_clock() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Read(b"* 1 RECENT\r\n"),
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n"),
        ];
        let wait = async {
            let (idling, _) = imap_idle_start(IO, HANDLE).await?;
            let wake = imap_idle_wait(IO, HANDLE, None).await?;
            imap_idle_done(IO, HANDLE, idling).await?;
            Ok::<_, ImapIdleError>(wake)
        };
        let run = run(wait, &steps);

        let wake = run.output.unwrap();
        assert!(matches!(wake, ImapIdleWake::Event(event) if !event.changed()));
        assert_eq!([None, None, None].as_slice(), run.timeouts.as_slice());
    }

    #[test]
    fn bye_while_idling_returns_bye_error() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* BYE Autologout\r\n"),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        let ImapIdleError::Command(ImapCommandError {
            command: "IDLE",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "Autologout");
    }

    #[test]
    fn eof_while_idling_returns_eof_error() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b""),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        assert!(matches!(err, ImapIdleError::Eof), "got {err:?}");
    }

    #[test]
    fn undecodable_untagged_line_is_skipped() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* FLAGS (OIB-Seen-[Gmail]/All Mail)\r\n* 5 EXISTS\r\n"),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        run.output.unwrap();
        assert_eq!(1, run.events[0].data.len());
        assert_eq!(vec![5], exists(&run.events[0]));
    }

    #[test]
    fn undecodable_line_error_carries_its_first_octets() {
        let mut line = b"A1 ".to_vec();
        line.resize(64 * 1024, b'x');
        line.extend_from_slice(b"\r\n");

        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(&line),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        let ImapIdleError::DecodingFailure(bytes) = err else {
            panic!("expected ImapIdleError::DecodingFailure, got {err:?}");
        };
        assert_eq!(&line[..1024], &**bytes.declassify());
    }

    #[test]
    fn read_completing_no_response_yields_no_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* 5 EXI"),
            Now(0),
            Read(b"STS\r\n"),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        run.output.unwrap();
        assert_eq!(1, run.events.len());
        assert_eq!(vec![5], exists(&run.events[0]));
    }

    #[test]
    fn idle_tagged_bad_returns_bad_error() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"A1 BAD IDLE not supported\r\n"),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        let ImapIdleError::Command(ImapCommandError {
            command: "IDLE",
            failure: ImapCommandFailure::Bad(status),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(status.text, "IDLE not supported");
    }

    #[test]
    fn idle_tagged_ok_returns_unexpected_tagged_error() {
        let steps = [Write(b"A1 IDLE\r\n"), Read(b"A1 OK too soon\r\n")];
        let err = run(idle(), &steps).output.unwrap_err();

        assert!(
            matches!(err, ImapIdleError::UnexpectedTagged),
            "got {err:?}"
        );
    }

    #[test]
    fn done_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"A1 NO IDLE aborted\r\n"),
        ];
        let err = run(idle_then_done(), &steps).output.unwrap_err();

        let ImapIdleError::Command(ImapCommandError {
            command: "IDLE",
            failure: ImapCommandFailure::No(status),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(status.text, "IDLE aborted");
    }

    #[test]
    fn done_answered_by_a_continuation_request_returns_missing_tagged_error() {
        let idling = ImapIdling {
            tag: Tag::try_from("A1").unwrap(),
        };
        let steps = [Write(b"DONE\r\n"), Read(b"+ go on\r\n")];
        let err = run(imap_idle_done(IO, HANDLE, idling), &steps)
            .output
            .unwrap_err();

        assert!(
            matches!(
                err,
                ImapIdleError::Command(ImapCommandError {
                    command: "IDLE",
                    failure: ImapCommandFailure::MissingTagged
                })
            ),
            "got {err:?}"
        );
    }

    /// The script failing an IDLE, the messages of its error, the kind of
    /// its status and whether the connection is lost.
    type Failure<'a> = (Vec<Step<'a>>, &'a [&'a str], Option<StatusKind>, bool);

    /// A failed IDLE names the command and says each level once, on the
    /// IDLE exchange, while idling and on the DONE exchange; the client
    /// reads its status and its lost connection through the watch.
    #[test]
    fn a_failed_idle_names_itself_and_says_each_level_once() {
        const NO: Option<StatusKind> = Some(StatusKind::No);
        const BAD: Option<StatusKind> = Some(StatusKind::Bad);

        let start = |reply| vec![Write(b"A1 IDLE\r\n"), Read(reply)];
        let idling = |woken| {
            vec![
                Write(b"A1 IDLE\r\n"),
                Read(b"+ idling\r\n"),
                Now(0),
                Now(0),
                woken,
            ]
        };
        let done = |reply| {
            let mut steps = idling(Fail(NetError::Interrupted));
            steps.extend([Write(b"DONE\r\n"), Read(reply)]);
            steps
        };
        let full = NetError::BufferFull(ReadBufferFull(8));

        let rows: [Failure<'_>; 13] = [
            (
                start(b"A1 NO [CANNOT] refused\r\n"),
                &["IMAP IDLE failed: NO refused"],
                NO,
                false,
            ),
            (
                start(b"A1 BAD refused\r\n"),
                &["IMAP IDLE failed: BAD refused"],
                BAD,
                false,
            ),
            (
                start(b"* BYE going down\r\n"),
                &["IMAP IDLE failed: BYE going down"],
                None,
                true,
            ),
            (
                start(b""),
                &["IMAP IDLE failed", "Reached unexpected EOF on IMAP stream"],
                None,
                true,
            ),
            (
                start(b"A1 ?\r\n"),
                &["IMAP IDLE failed", "Decode IMAP response error"],
                None,
                false,
            ),
            (
                idling(Read(b"* BYE going down\r\n")),
                &["IMAP IDLE failed: BYE going down"],
                None,
                true,
            ),
            (
                idling(Fail(full)),
                &[
                    "IMAP IDLE failed",
                    "IMAP command failed",
                    "Network read buffer full",
                    "Read buffer full at 8 bytes",
                ],
                None,
                true,
            ),
            (
                done(b"A1 NO [CANNOT] refused\r\n"),
                &["IMAP IDLE failed: NO refused"],
                NO,
                false,
            ),
            (
                done(b"A1 BAD refused\r\n"),
                &["IMAP IDLE failed: BAD refused"],
                BAD,
                false,
            ),
            (
                done(b"* BYE going down\r\n"),
                &["IMAP IDLE failed: BYE going down"],
                None,
                true,
            ),
            (
                done(b"+ go ahead\r\n"),
                &["IMAP IDLE failed: server did not return a tagged response"],
                None,
                false,
            ),
            (
                done(b""),
                &["IMAP IDLE failed", "Reached unexpected EOF on IMAP stream"],
                None,
                true,
            ),
            (
                done(b"A1 ?\r\n"),
                &["IMAP IDLE failed", "Decode IMAP response error"],
                None,
                false,
            ),
        ];

        for (steps, messages, status, lost) in rows {
            let err = run(idle_then_done(), &steps).output.unwrap_err();
            let mut chain: Vec<String> = Vec::new();
            let mut level: Option<&dyn Error> = Some(&err);

            while let Some(err) = level {
                chain.push(err.to_string());
                level = err.source();
            }

            assert_eq!(messages, chain, "{err:?}");

            let err = ImapClientError::MailboxWatch(ImapMailboxWatchError::Idle(err));
            let kind = err.status().map(|status| status.kind);

            assert_eq!(status, kind, "status of {err:?}");
            assert_eq!(lost, err.is_connection_lost(), "lost on {err:?}");
        }
    }

    /// The bytes past the completion of DONE are left for the next
    /// exchange on the stream.
    #[test]
    fn bytes_past_the_done_completion_stay_unread() {
        let idling = ImapIdling {
            tag: Tag::try_from("A1").unwrap(),
        };
        let steps = [
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n* 3 EXISTS\r\n"),
        ];
        let run = run(imap_idle_done(IO, HANDLE, idling), &steps);

        run.output.unwrap();
        assert_eq!(b"* 3 EXISTS\r\n", run.unread.as_slice());
    }
}

mod id {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc2971::id::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn id(steps: &[Step<'_>]) -> Result<ImapServerIdParameters, ImapCommandError> {
        let opts = ImapServerIdOptions::default();
        script(imap_server_id(Io::<Imap>::new(), HANDLE, opts), steps)
    }

    #[test]
    fn nil_success_returns_none() {
        let reply = b"* ID NIL\r\nA1 OK ID completed\r\n";
        let result = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap();

        assert!(result.is_none());
    }

    #[test]
    fn server_parameters_returns_some() {
        let reply = b"* ID (\"name\" \"Dovecot\" \"version\" \"2.3\")\r\nA1 OK ID completed\r\n";
        let result = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap();

        let params = result.expect("server returned parameters");
        assert_eq!(2, params.len());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO ID rejected\r\n";
        let err = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "ID rejected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD ID not supported\r\n";
        let err = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "ID not supported");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE shutting down\r\n";
        let err = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "shutting down");
    }
}

mod unselect {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3691::unselect::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn unselect(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        script(imap_mailbox_unselect(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK UNSELECT completed\r\n";
        unselect(&[Write(b"A1 UNSELECT\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = unselect(&[Write(b"A1 UNSELECT\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD UNSELECT not supported\r\n";
        let err = unselect(&[Write(b"A1 UNSELECT\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "UNSELECT not supported");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = unselect(&[Write(b"A1 UNSELECT\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod appenduid {
    use core::num::NonZeroU32;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc4315::appenduid::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::{core::Literal, extensions::binary::LiteralOrLiteral8},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn append(steps: &[Step<'_>]) -> Result<Option<(NonZeroU32, NonZeroU32)>, ImapCommandError> {
        let mailbox = "INBOX".try_into().expect("valid mailbox");
        let message = LiteralOrLiteral8::Literal(Literal::unvalidated_non_sync(b"x"));
        let opts = ImapAppendUidOptions::default();
        let append = imap_append_uid(Io::<Imap>::new(), HANDLE, mailbox, message, opts);
        script(append, steps)
    }

    fn steps(reply: &[u8]) -> [Step<'_>; 4] {
        [
            Write(b"A1 APPEND INBOX {1+}\r\n"),
            Write(b"x"),
            Write(b"\r\n"),
            Read(reply),
        ]
    }

    #[test]
    fn success_with_appenduid_returns_pair() {
        let reply = b"A1 OK [APPENDUID 1700000000 7] APPEND completed\r\n";
        let pair = append(&steps(reply)).unwrap().expect("APPENDUID returned");

        assert_eq!(1700000000, pair.0.get());
        assert_eq!(7, pair.1.get());
    }

    #[test]
    fn success_without_appenduid_returns_none() {
        let reply = b"A1 OK APPEND completed\r\n";
        assert!(append(&steps(reply)).unwrap().is_none());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox is read-only\r\n";
        let err = append(&steps(reply)).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox is read-only");
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = append(&steps(b"* BYE going down\r\n")).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod expunge_uid {
    use core::num::NonZeroU32;

    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc4315::expunge_uid::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn expunge(steps: &[Step<'_>]) -> Result<Vec<NonZeroU32>, ImapCommandError> {
        let sequence_set = "1:3".try_into().expect("valid sequence set");
        let expunge = imap_message_expunge_uid(Io::<Imap>::new(), HANDLE, sequence_set);
        Ok(script(expunge, steps)?.data)
    }

    #[test]
    fn sends_uid_expunge_and_collects_expunged_seqs() {
        let reply = b"* 3 EXPUNGE\r\n* 3 EXPUNGE\r\nA1 OK UID EXPUNGE completed\r\n";
        let seqs = expunge(&[Write(b"A1 UID EXPUNGE 1:3\r\n"), Read(reply)]).unwrap();

        assert_eq!(2, seqs.len());
        assert_eq!(3, seqs[0].get());
        assert_eq!(3, seqs[1].get());
    }

    #[test]
    fn empty_returns_empty_vec() {
        let reply = b"A1 OK UID EXPUNGE completed\r\n";
        let seqs = expunge(&[Write(b"A1 UID EXPUNGE 1:3\r\n"), Read(reply)]).unwrap();
        assert!(seqs.is_empty());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox is read-only\r\n";
        let err = expunge(&[Write(b"A1 UID EXPUNGE 1:3\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox is read-only");
    }
}

mod enable {
    use alloc::{vec, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc5161::enable::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::{core::Vec1, extensions::enable::CapabilityEnable},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn enable(
        steps: &[Step<'_>],
    ) -> Result<Option<Vec<CapabilityEnable<'static>>>, ImapCommandError> {
        let caps = Vec1::try_from(vec![CapabilityEnable::CondStore]).expect("one cap");
        script(
            imap_extension_enable(Io::<Imap>::new(), HANDLE, caps),
            steps,
        )
    }

    #[test]
    fn success_returns_enabled_list() {
        let reply = b"* ENABLED CONDSTORE\r\nA1 OK ENABLE completed\r\n";
        let enabled = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)])
            .unwrap()
            .expect("server returned ENABLED");

        assert_eq!(1, enabled.len());
    }

    #[test]
    fn success_without_enabled_returns_none() {
        let reply = b"A1 OK ENABLE completed\r\n";
        let enabled = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)]).unwrap();

        assert!(enabled.is_none());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO CONDSTORE not supported\r\n";
        let err = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "CONDSTORE not supported");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod sort {
    use core::{num::NonZeroU32, str};

    use alloc::{
        format,
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::fetch::ImapMessageFetchError,
        rfc5256::sort::*,
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
        types::{
            core::Vec1,
            extensions::sort::{SortCriterion, SortKey},
            search::SearchKey,
        },
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    type SortOutput = ImapCommandOutput<Vec<NonZeroU32>>;

    fn arrival(reverse: bool) -> Vec1<SortCriterion> {
        Vec1::from(SortCriterion {
            reverse,
            key: SortKey::Arrival,
        })
    }

    fn sort(
        sort_criteria: Vec1<SortCriterion>,
        opts: ImapMessageSortOptions,
        steps: &[Step<'_>],
    ) -> Result<SortOutput, ImapMessageSortError> {
        let search_criteria = Vec1::from(SearchKey::All);
        let io = Io::<Imap>::new();
        let sort = imap_message_sort(io, HANDLE, sort_criteria, search_criteria, opts);
        script(sort, steps)
    }

    /// The fallback in UID mode, by arrival.
    fn fallback(reverse: bool, steps: &[Step<'_>]) -> Result<SortOutput, ImapMessageSortError> {
        let opts = ImapMessageSortOptions {
            uid: true,
            fallback: true,
        };
        sort(arrival(reverse), opts, steps)
    }

    #[test]
    fn sort_success_returns_ids() {
        let steps = [
            Write(b"A1 SORT (ARRIVAL) UTF-8 ALL\r\n"),
            Read(b"* SORT 3 1 2\r\nA1 OK SORT completed\r\n"),
        ];
        let ids = sort(arrival(false), Default::default(), &steps)
            .unwrap()
            .data;

        assert_eq!(
            vec![nz(3), nz(1), nz(2)],
            ids,
            "server order preserved verbatim"
        );
    }

    #[test]
    fn sort_uid_variant_sends_uid_sort() {
        let opts = ImapMessageSortOptions {
            uid: true,
            ..Default::default()
        };
        let steps = [
            Write(b"A1 UID SORT (ARRIVAL) UTF-8 ALL\r\n"),
            Read(b"* SORT\r\nA1 OK SORT completed\r\n"),
        ];
        assert!(sort(arrival(false), opts, &steps).unwrap().data.is_empty());
    }

    #[test]
    fn sort_missing_data_returns_missing_data_error() {
        let steps = [
            Write(b"A1 SORT (ARRIVAL) UTF-8 ALL\r\n"),
            Read(b"A1 OK SORT completed\r\n"),
        ];
        let err = sort(arrival(false), Default::default(), &steps).unwrap_err();
        assert!(matches!(err, ImapMessageSortError::MissingData));
    }

    #[test]
    fn sort_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 SORT (ARRIVAL) UTF-8 ALL\r\n"),
            Read(b"A1 NO no mailbox selected\r\n"),
        ];
        let err = sort(arrival(false), Default::default(), &steps).unwrap_err();

        let ImapMessageSortError::Command(ImapCommandError {
            command: "SORT",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    /// UID 1 arrived later than UID 2, so arrival-ascending sorts to
    /// [2, 1].
    #[test]
    fn fallback_searches_then_fetches_then_sorts() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE \"01-Jan-2020 00:00:00 +0000\")\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let ids = fallback(false, &steps).unwrap().data;
        assert_eq!(vec![nz(2), nz(1)], ids);
    }

    /// The SEARCH completion and an untagged response arrive in one read:
    /// the response is left for the FETCH, which reads it as its own.
    #[test]
    fn fallback_leaves_bytes_past_the_search_to_the_fetch() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1\r\nA1 OK SEARCH completed\r\n* OK [ALERT] late\r\n"),
            Write(b"A2 UID FETCH 1 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let out = fallback(false, &steps).unwrap();

        assert_eq!(vec![nz(1)], out.data);
        assert_eq!(["late"], *out.alerts);
    }

    #[test]
    fn fallback_returns_lines_skipped_by_search_and_fetch() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\n* SEARCH x\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE oops)\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let out = fallback(false, &steps).unwrap();

        assert_eq!(vec![nz(1)], out.data);
        assert_eq!(2, out.skipped.len());
    }

    #[test]
    fn fallback_returns_fetch_lines_recovered_in_part() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE \"oops\")\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let out = fallback(false, &steps).unwrap();

        assert_eq!(2, out.data.len());
        assert!(out.skipped.is_empty());
        assert_eq!(1, out.partial.len());
        assert_eq!(Some(nz(2)), out.partial[0].uid);
        assert_eq!("INTERNALDATE", out.partial[0].failed[0].name);
    }

    /// A refused FETCH fails the sort with the FETCH error, its response
    /// code kept.
    #[test]
    fn fallback_refused_fetch_returns_fetch_error() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1 (INTERNALDATE UID)\r\n"),
            Read(b"A2 NO [UNAVAILABLE] try later\r\n"),
        ];
        let err = fallback(false, &steps).unwrap_err();

        let ImapMessageSortError::Fetch(ImapMessageFetchError::Command(ImapCommandError {
            command: "FETCH",
            failure: ImapCommandFailure::No(status),
        })) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(status.code_bytes().as_deref(), Some(&b"UNAVAILABLE"[..]));
    }

    #[test]
    fn fallback_sorts_subjects_by_base_subject_ignoring_case() {
        let ids = sort_fetched(
            SortKey::Subject,
            false,
            &[
                "(NIL \"Bravo two\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"delta four\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"Echo\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"=?UTF-8?B?Q2Fmw6kgZMOpasOgIHZ1?= charlie\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"[list] alpha (fwd)\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"Re: echo thread start\" NIL NIL NIL NIL NIL NIL NIL NIL)",
            ],
        );

        assert_eq!(ids, [5, 1, 4, 2, 3, 6].map(nz));
    }

    /// The third list opens with a group, whose marker carries no host.
    #[test]
    fn fallback_sorts_addresses_by_first_mailbox() {
        let from = |from: &str| format!("(NIL NIL {from} NIL NIL NIL NIL NIL NIL NIL)");
        let ids = sort_fetched(
            SortKey::From,
            false,
            &[
                from("((\"Zed\" NIL \"fx\" \"example.org\"))"),
                from("((\"Ann\" NIL \"Eve\" \"a.example\"))"),
                from("((NIL NIL \"team\" NIL)(NIL NIL \"bob\" \"z.example\")(NIL NIL NIL NIL))"),
                from("((NIL NIL \"alice\" \"z.example\")(NIL NIL \"aaron\" \"example.org\"))"),
                from("NIL"),
            ],
        );

        assert_eq!(ids, [5, 4, 3, 2, 1].map(nz));
    }

    #[test]
    fn fallback_ties_keep_sequence_order_when_reversed() {
        let from = |from: &str| format!("(NIL NIL (({from})) NIL NIL NIL NIL NIL NIL NIL)");
        let ids = sort_fetched(
            SortKey::From,
            true,
            &[
                from("NIL NIL \"alice\" \"example.org\""),
                from("NIL NIL \"bob\" \"example.org\""),
                from("NIL NIL \"ALICE\" \"example.net\""),
                from("NIL NIL \"bob\" \"example.net\""),
            ],
        );

        assert_eq!(ids, [2, 4, 1, 3].map(nz));
    }

    /// The undated 2 and 4 take their internal dates, 2 and 4 Jan.
    #[test]
    fn fallback_date_falls_back_to_the_internal_date() {
        let date = |date: &str| format!("({date} NIL NIL NIL NIL NIL NIL NIL NIL NIL)");
        let ids = sort_fetched(
            SortKey::Date,
            false,
            &[
                date("\"Sun, 04 Jan 2026 00:00:00 +0000\""),
                date("NIL"),
                date("\"Thu, 01 Jan 2026 00:00:00 +0000\""),
                date("\"not a date\""),
            ],
        );

        assert_eq!(ids, [3, 2, 1, 4].map(nz));
    }

    /// 3 sorts by its date, not by its internal date, 3 Jan.
    #[test]
    fn fallback_date_ignores_a_wrong_weekday() {
        let date = |date: &str| format!("(\"{date}\" NIL NIL NIL NIL NIL NIL NIL NIL NIL)");
        let ids = sort_fetched(
            SortKey::Date,
            false,
            &[
                date("Thu, 01 Jan 2026 08:00:00 +0000"),
                date("Thu, 01 Jan 2026 12:00:00 +0000"),
                date("Mon, 01 Jan 2026 06:00:00 +0000"),
            ],
        );

        assert_eq!(ids, [3, 1, 2].map(nz));
    }

    /// Runs the UID fallback over messages whose envelopes are given in
    /// sequence order, UID `n` and internal date `n` Jan 2026 for the
    /// `n`th one.
    fn sort_fetched(key: SortKey, reverse: bool, envelopes: &[impl AsRef<str>]) -> Vec<NonZeroU32> {
        let ids: Vec<String> = (1..=envelopes.len()).map(|n| n.to_string()).collect();
        let search_reply = format!("* SEARCH {}\r\nA1 OK SEARCH completed\r\n", ids.join(" "));

        let items = match key {
            SortKey::Date => "ENVELOPE INTERNALDATE UID",
            _ => "ENVELOPE UID",
        };
        let fetch = format!("A2 UID FETCH 1:{} ({items})\r\n", envelopes.len());

        let mut fetch_reply = String::new();
        for (i, envelope) in envelopes.iter().enumerate() {
            let n = i + 1;
            fetch_reply.push_str(&format!(
                "* {n} FETCH (UID {n} INTERNALDATE \"{n:02}-Jan-2026 00:00:00 +0000\" \
                 ENVELOPE {})\r\n",
                envelope.as_ref()
            ));
        }
        fetch_reply.push_str("A2 OK FETCH completed\r\n");

        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(search_reply.as_bytes()),
            Write(fetch.as_bytes()),
            Read(fetch_reply.as_bytes()),
        ];
        let opts = ImapMessageSortOptions {
            uid: true,
            fallback: true,
        };
        let criteria = Vec1::from(SortCriterion { reverse, key });
        sort(criteria, opts, &steps).unwrap().data
    }

    #[test]
    fn fallback_reverse_flips_order() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE \"01-Jan-2020 00:00:00 +0000\")\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let ids = fallback(true, &steps).unwrap().data;
        assert_eq!(vec![nz(1), nz(2)], ids);
    }

    #[test]
    fn fallback_leaves_out_messages_the_search_did_not_match() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE \"01-Jan-2020 00:00:00 +0000\")\r\n\
                * 3 FETCH (UID 3 FLAGS (\\Seen))\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let ids = fallback(false, &steps).unwrap().data;
        assert_eq!(vec![nz(2), nz(1)], ids);
    }

    #[test]
    fn fallback_empty_search_returns_empty_without_fetch() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH\r\nA1 OK SEARCH completed\r\n"),
        ];
        assert!(fallback(false, &steps).unwrap().data.is_empty());
    }

    fn nz(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).expect("non-zero")
    }
}

mod thread {
    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc5256::thread::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::{
            core::Vec1,
            extensions::thread::{Thread, ThreadingAlgorithm},
            search::SearchKey,
        },
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn thread(steps: &[Step<'_>]) -> Result<Vec<Thread>, ImapMessageThreadError> {
        let algorithm = ThreadingAlgorithm::OrderedSubject;
        let criteria = Vec1::from(SearchKey::All);
        let opts = ImapMessageThreadOptions::default();
        let thread = imap_message_thread(Io::<Imap>::new(), HANDLE, algorithm, criteria, opts);
        Ok(script(thread, steps)?.data)
    }

    const COMMAND: &[u8] = b"A1 THREAD ORDEREDSUBJECT UTF-8 ALL\r\n";

    #[test]
    fn success_returns_threads() {
        let reply = b"* THREAD (1)(2 3)\r\nA1 OK THREAD completed\r\n";
        let threads = thread(&[Write(COMMAND), Read(reply)]).unwrap();
        assert_eq!(2, threads.len());
    }

    #[test]
    fn missing_data_returns_missing_data_error() {
        let reply = b"A1 OK THREAD completed\r\n";
        let err = thread(&[Write(COMMAND), Read(reply)]).unwrap_err();
        assert!(matches!(err, ImapMessageThreadError::MissingData));
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = thread(&[Write(COMMAND), Read(reply)]).unwrap_err();

        let ImapMessageThreadError::Command(ImapCommandError {
            command: "THREAD",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = thread(&[Write(COMMAND), Read(reply)]).unwrap_err();

        let ImapMessageThreadError::Command(ImapCommandError {
            command: "THREAD",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod r#move {
    use alloc::{vec, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::copy::ImapCopyUid,
        rfc6851::r#move::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn mov(
        sequence_set: &str,
        uid: bool,
        steps: &[Step<'_>],
    ) -> Result<Option<ImapCopyUid>, ImapCommandError> {
        let sequence_set = sequence_set.try_into().expect("valid sequence set");
        let mailbox = "Archive".try_into().expect("valid mailbox");
        let opts = ImapMessageMoveOptions { uid };
        let mov = imap_message_move(Io::<Imap>::new(), HANDLE, sequence_set, mailbox, opts);
        script(mov, steps)
    }

    #[test]
    fn success_with_copyuid_returns_uids() {
        let steps = [
            Write(b"A1 MOVE 1:3 Archive\r\n"),
            Read(b"A1 OK [COPYUID 1700 1:3 10:12] MOVE completed\r\n"),
        ];
        let copyuid = mov("1:3", false, &steps)
            .unwrap()
            .expect("server returned COPYUID");

        assert_eq!(1700, copyuid.uid_validity);
        assert_eq!(vec![(1, 10), (2, 11), (3, 12)], pairs(&copyuid));
    }

    /// RFC 6851 §4.4 (and Fastmail in practice): MOVE carries COPYUID in
    /// an untagged OK before the EXPUNGE, not the tagged reply.
    #[test]
    fn success_with_untagged_copyuid_returns_uids() {
        let reply = b"* OK [COPYUID 1700 1:3 10:12] Completed\r\n\
            * 1 EXPUNGE\r\n\
            A1 OK MOVE completed\r\n";
        let steps = [Write(b"A1 MOVE 1:3 Archive\r\n"), Read(reply)];
        let copyuid = mov("1:3", false, &steps)
            .unwrap()
            .expect("server returned untagged COPYUID");

        assert_eq!(1700, copyuid.uid_validity);
        assert_eq!(vec![(1, 10), (2, 11), (3, 12)], pairs(&copyuid));
    }

    /// Mailo-style UIDVALIDITY 0 (pimalaya/himalaya#781), which the
    /// strict grammar rejects, in either placement.
    #[test]
    fn success_with_uidvalidity_zero_returns_uids() {
        for (reply, copyuid) in [
            (
                b"* OK [COPYUID 0 1582 22704] Completed\r\n\
                  * 1 EXPUNGE\r\n\
                  A1 OK UID MOVE done\r\n"
                    .as_slice(),
                Some((0, vec![(1582, 22704)])),
            ),
            (
                b"* 1 EXPUNGE\r\n\
                  A1 OK [COPYUID 0 1582 22704] UID MOVE done\r\n",
                Some((0, vec![(1582, 22704)])),
            ),
            (
                b"* OK [COPYUID 0 1582 *] Completed\r\n\
                  * 1 EXPUNGE\r\n\
                  A1 OK UID MOVE done\r\n",
                None,
            ),
        ] {
            let steps = [Write(b"A1 UID MOVE 1582 Archive\r\n"), Read(reply)];
            let got = mov("1582", true, &steps).unwrap();
            let got = got.map(|got| (got.uid_validity, pairs(&got)));
            assert_eq!(copyuid, got, "{reply:?}");
        }
    }

    #[test]
    fn uid_variant_sends_uid_move() {
        let steps = [
            Write(b"A1 UID MOVE 42 Archive\r\n"),
            Read(b"A1 OK MOVE completed\r\n"),
        ];
        assert!(mov("42", true, &steps).unwrap().is_none());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 MOVE 1 Archive\r\n"),
            Read(b"A1 NO destination mailbox does not exist\r\n"),
        ];
        let err = mov("1", false, &steps).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "destination mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [
            Write(b"A1 MOVE 1 Archive\r\n"),
            Read(b"* BYE going down\r\n"),
        ];
        let err = mov("1", false, &steps).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn pairs(copyuid: &ImapCopyUid) -> Vec<(u32, u32)> {
        let pairs = copyuid.pairs();
        pairs.map(|(src, dst)| (src.get(), dst.get())).collect()
    }
}
