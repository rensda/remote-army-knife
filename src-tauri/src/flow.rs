//! What the core handed to the UI and the UI has not acknowledged yet, counted in bytes and
//! in messages. Tauri queues every channel message for the main thread without a limit, so a
//! server that sends many tiny messages would stay below any byte limit and still freeze the
//! window: both counts have to be bounded.

use std::collections::VecDeque;

/// Unacknowledged messages at which the core stops sending.
pub const MAX_MESSAGES: usize = 4096;

#[derive(Default)]
pub struct Unacked {
    /// Size of each message, oldest first. The UI acknowledges bytes, not messages.
    sizes: VecDeque<usize>,
    bytes: usize,
}

impl Unacked {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn sent(&mut self, bytes: usize) {
        self.sizes.push_back(bytes);
        self.bytes += bytes;
    }

    pub fn ack(&mut self, mut bytes: usize) {
        while let Some(first) = self.sizes.front_mut() {
            if *first > bytes {
                *first -= bytes;
                self.bytes -= bytes;
                return;
            }
            bytes -= *first;
            self.bytes -= *first;
            self.sizes.pop_front();
        }
    }

    /// Stop sending: `high_water` bytes or [`MAX_MESSAGES`] are on the way.
    pub fn full(&self, high_water: usize) -> bool {
        self.bytes >= high_water || self.sizes.len() >= MAX_MESSAGES
    }

    /// The UI has caught up to `low_water` bytes and half the messages.
    pub fn drained(&self, low_water: usize) -> bool {
        self.bytes <= low_water && self.sizes.len() <= MAX_MESSAGES / 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_messages_fill_it_before_the_bytes_do() {
        let mut u = Unacked::default();
        for _ in 0..MAX_MESSAGES {
            assert!(!u.full(1 << 20));
            u.sent(1);
        }
        assert!(u.full(1 << 20));
        assert!(!u.drained(1 << 18));
        u.ack(MAX_MESSAGES / 2);
        assert!(u.drained(1 << 18));
    }

    #[test]
    fn acks_may_split_and_exceed_messages() {
        let mut u = Unacked::default();
        u.sent(10);
        u.sent(10);
        u.ack(15);
        assert_eq!((u.bytes(), u.sizes.len()), (5, 1));
        u.ack(usize::MAX);
        assert_eq!((u.bytes(), u.sizes.len()), (0, 0));
    }
}
