//! # APPEND peak heap
//!
//! Peak heap of a buffered APPEND, counted by the allocator.
//!
//! Alone in its test binary: the counting allocator is global, and a
//! second test running beside this one would be counted with it.

#![cfg(feature = "client")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::VecDeque,
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering},
};

use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_imap::{
    coroutine::{IMAP_TAG_LEN, Imap, ImapOutput, ImapYield},
    rfc3501::append::{ImapMessageAppendOptions, imap_message_append},
};
use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Counts the live and peak heap bytes of the process.
///
/// A reallocation is counted as a move, both blocks alive at once, which
/// is the worst a reallocation costs.
struct Counting;

impl Counting {
    fn grow(size: usize) {
        let current = CURRENT.fetch_add(size, Ordering::SeqCst) + size;
        PEAK.fetch_max(current, Ordering::SeqCst);
    }
}

// SAFETY: every call is forwarded to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, forwarded as is.
        let ptr = unsafe { System.alloc(layout) };

        if !ptr.is_null() {
            Self::grow(layout.size());
        }

        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's block and layout, forwarded as is.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's block, layout and size, forwarded as is.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };

        if !new_ptr.is_null() {
            Self::grow(new_size);
            CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
        }

        new_ptr
    }
}

/// A buffered APPEND of 8 MiB peaks under 12 MiB while its caller keeps
/// the message: allocated before the count starts and lent, it is copied
/// once, by the encoder, and the host counts the bytes it is given then
/// drops them.
#[test]
fn buffered_append_adds_one_copy_of_the_message() {
    const LEN: usize = 8 * 1024 * 1024;

    let message = vec![b'x'; LEN];
    let mailbox = "INBOX".try_into().expect("valid mailbox");
    let mut buffer = ReadBuffer::new(1024, 1024);
    let mut replies: VecDeque<&[u8]> = VecDeque::from([b"+ go\r\n".as_slice(), b"A1 OK done\r\n"]);

    let before = CURRENT.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);

    let io = Io::<Imap>::new();
    let opts = ImapMessageAppendOptions::default();
    let append = pin!(imap_message_append(io, Handle(0), mailbox, &message, opts));
    let mut pump = Pump::<Imap, _, _>::new(append, &mut buffer);
    let mut tags = 0;
    let mut written = 0;

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request,
                mut answer,
            } => match request {
                ImapYield::Random(len) => {
                    assert_eq!(len, IMAP_TAG_LEN, "APPEND draws one tag only");
                    assert_eq!(tags, 0, "one command, one tag");
                    tags += 1u64;
                    let octets = tags.to_be_bytes().to_vec();
                    answer.reply(ImapOutput::Random(Ok(octets)));
                }
                ImapYield::Net(NetYield::Write(NetWriteParams { bytes, .. })) => {
                    written += bytes.len();
                    drop(bytes);
                    answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                }
                ImapYield::Net(NetYield::Read(NetReadParams { handle, .. })) => {
                    let reply = replies.pop_front().unwrap_or_default();
                    let spare = answer.spare(handle).expect("read buffer full");
                    spare[..reply.len()].copy_from_slice(reply);
                    answer.filled(handle, reply.len());
                }
                _ => unreachable!("APPEND only draws tags, reads and writes"),
            },
            PumpState::Complete(Ok(_)) => break,
            PumpState::Complete(Err(err)) => panic!("{err}"),
        }
    }

    let peak = PEAK.load(Ordering::SeqCst) - before;

    assert!(written > message.len(), "wrote {written} octets");
    assert!(
        peak < LEN + LEN / 2,
        "a message of {LEN} octets added a peak of {peak} octets"
    );
}
