//! # Scripted body module
//!
//! [`Bodies`], the sink of the test catalogues' body module: it keeps the
//! bodies it got, by UID when one was started, and reads the message to
//! append from its source.

use std::collections::VecDeque;

use io_free::net::NetError;
use io_imap::body::{ImapMessageBodies, ImapMessageBody, ImapMessageBodySink};

/// What the sink got, and what it gives.
#[derive(Debug, Default)]
pub struct Bodies {
    /// The bodies, by UID when one was started.
    pub bodies: Vec<(Option<u32>, Vec<u8>)>,
    /// How many bodies ended.
    pub ended: usize,
    /// The octets of the message to append.
    pub source: VecDeque<u8>,
    /// Fails the next request.
    pub fail: Option<NetError>,
}

impl ImapMessageBodySink for Bodies {
    fn start(&mut self, uid: u32) -> Result<(), NetError> {
        self.fail.take().map_or(Ok(()), Err)?;
        self.bodies.push((Some(uid), Vec::new()));
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), NetError> {
        self.fail.take().map_or(Ok(()), Err)?;

        match self.bodies.last_mut() {
            Some((_, body)) => body.extend_from_slice(bytes),
            None => self.bodies.push((None, bytes.to_vec())),
        }

        Ok(())
    }

    fn end(&mut self) -> Result<(), NetError> {
        self.fail.take().map_or(Ok(()), Err)?;
        self.ended += 1;
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, NetError> {
        self.fail.take().map_or(Ok(()), Err)?;
        let n = buf.len().min(self.source.len());

        for (byte, octet) in buf.iter_mut().zip(self.source.drain(..n)) {
            *byte = octet;
        }

        Ok(n)
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = ImapMessageBodies<Bodies>;

/// Its slot.
pub type Slot = ImapMessageBody;
