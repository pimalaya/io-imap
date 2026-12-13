//! # Scripted time module
//!
//! [`Clock`], the time module of the test catalogues: its clock stays at
//! zero, and it interrupts every sleep, which ends a polling watch.

use core::time::Duration;

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    pump::Answer,
    vocab::Yields,
};
use io_time::{Time, TimeInterrupted, TimeIo, TimeNow, TimeSleep, TimeSlot, TimeYield};

/// The sleeps asked.
#[derive(Debug, Default)]
pub struct Clock {
    /// Each sleep asked, in order.
    pub slept: Vec<Duration>,
}

impl app::Module<'_> for Clock {
    type Vocab = Time;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: TimeIo> Serve<Time, V> for Clock {
    fn serve<B: HostBuffers>(&mut self, ask: TimeYield, answer: Answer<'_, V, B>) {
        match ask {
            TimeYield::Now(()) => answer.reply(<V as Yields<TimeNow>>::reply(Duration::ZERO)),
            TimeYield::Sleep(duration) => {
                self.slept.push(duration);
                answer.reply(<V as Yields<TimeSleep>>::reply(Err(TimeInterrupted)));
            }
        }
    }
}

impl<V: TimeIo> ServeAsync<Time, V> for Clock {
    async fn serve<B: HostBuffers>(&mut self, ask: TimeYield, answer: Answer<'_, V, B>) {
        Serve::serve(self, ask, answer)
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = Clock;

/// Its slot.
pub type Slot = TimeSlot;
