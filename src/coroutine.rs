//! # IMAP coroutines
//!
//! The vocabulary the IMAP coroutines run over, the capabilities they ask
//! of any other, and the tag each command is drawn.
//!
//! The core itself (vocabularies, driver, pump, buffers, layers) lives in
//! [io-free](io_free), the requests in [io-net](io_net),
//! [io-random](io_random) and [io-time](io_time). Every client coroutine
//! of this crate is an `async fn` bounded by [`ImapIo`] or
//! [`ImapSessionIo`], so it runs over any vocabulary holding the requests
//! it asks: [`Imap`] for a host speaking IMAP only, or an application's
//! own vocabulary declared by its `app!` catalogue, with a net and a
//! random module. [`Imap`] embeds io-net's whole network group beside
//! io-random's [`RandomBytes`], which draws the tag of each command and a
//! SCRAM client nonce left empty.
//!
//! Each vocabulary they run over compiles a copy of them, in the crate
//! picking it: a binary driving IMAP over [`Imap`] and over a vocabulary
//! of its own keeps the session on [`Imap`], inside a layer forwarding
//! every request into its own vocabulary, for a fraction of that cost.
//! Such a layer forwards the network group with its sum's `forward`
//! method, and [`RandomBytes`] as it is, with its `Forward::forward`.
//!
//! The server session (the `server` module) keeps a hand-written state
//! machine of its own.

use alloc::format;

use imap_codec::imap_types::core::Tag;
use io_free::{io::Io, vocab, vocab::Yields};
use io_net::{NetRead, NetWrite, connect::NetConnect, tls::NetTlsUpgrade};
use io_random::{RandomAsk, RandomBytes, RandomError, RandomIo};

/// The random octets a tag is drawn from.
pub const IMAP_TAG_LEN: usize = 8;

/// What every IMAP command asks: bytes, and random octets for its tag.
pub trait ImapIo: Yields<NetRead> + Yields<NetWrite> + RandomIo {}

impl<V: Yields<NetRead> + Yields<NetWrite> + RandomIo> ImapIo for V {}

/// What opening an IMAP session asks: a command's, plus the connection
/// and its TLS upgrade.
pub trait ImapSessionIo: ImapIo + Yields<NetConnect> + Yields<NetTlsUpgrade> {}

impl<V: ImapIo + Yields<NetConnect> + Yields<NetTlsUpgrade>> ImapSessionIo for V {}

vocab! {
    Imap, ImapYield, ImapOutput {
        Net(group io_net::net_group),
        Random(RandomBytes),
    }
}

/// Draws the tag of the next command: `A` followed by the decimal of
/// [`IMAP_TAG_LEN`] random octets read as a big-endian integer.
///
/// RFC 3501 §2.2.1 asks a different tag for each command of a
/// connection: two commands drawing the same 64 bits never happens in
/// practice, and no state is kept between commands.
pub(crate) async fn imap_tag_next<V: RandomIo>(io: Io<V>) -> Result<Tag<'static>, RandomError> {
    let bytes = io.random_bytes(IMAP_TAG_LEN).await?;
    let mut octets = [0; IMAP_TAG_LEN];
    octets.copy_from_slice(&bytes);
    let n = u64::from_be_bytes(octets);
    Ok(Tag::unvalidated(format!("A{n}")))
}

#[cfg(test)]
mod tests {
    use core::pin::pin;

    use alloc::vec;

    use io_free::{
        buffer::ReadBuffer,
        io::Io,
        pump::{Pump, PumpState},
    };

    use crate::coroutine::*;

    /// Draws one tag, the random module answering `octets`.
    fn tag(octets: [u8; IMAP_TAG_LEN]) -> Tag<'static> {
        let draw = pin!(imap_tag_next(Io::<Imap>::new()));
        let mut pump = Pump::<Imap, _, _>::new(draw, ReadBuffer::new(8, 8));

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ImapYield::Random(len),
                    answer,
                } => {
                    assert_eq!(IMAP_TAG_LEN, len);
                    answer.reply(ImapOutput::Random(Ok(octets.to_vec())));
                }
                PumpState::Yielded { .. } => panic!("a tag asks random octets only"),
                PumpState::Complete(tag) => break tag.unwrap(),
            }
        }
    }

    /// The octets read as a big-endian integer, every bit counted.
    #[test]
    fn a_tag_is_a_followed_by_its_octets_in_decimal() {
        assert_eq!("A0", tag([0; 8]).as_ref());
        assert_eq!("A258", tag([0, 0, 0, 0, 0, 0, 1, 2]).as_ref());
        assert_eq!("A18446744073709551615", tag([0xff; 8]).as_ref());
    }

    /// A host giving fewer octets than asked fails the draw.
    #[test]
    fn a_short_draw_fails() {
        let draw = pin!(imap_tag_next(Io::<Imap>::new()));
        let mut pump = Pump::<Imap, _, _>::new(draw, ReadBuffer::new(8, 8));

        let PumpState::Yielded { answer, .. } = pump.resume() else {
            panic!("a tag asks random octets");
        };
        answer.reply(ImapOutput::Random(Ok(vec![0; 4])));

        let PumpState::Complete(drawn) = pump.resume() else {
            panic!("a tag asks random octets once");
        };
        assert!(
            matches!(drawn, Err(RandomError::Length { asked: 8, given: 4 })),
            "{drawn:?}"
        );
    }
}
