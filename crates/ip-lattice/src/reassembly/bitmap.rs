use super::{FragmentRange, InsertError};

/// Fixed-size bitmap assembly for non-jumbo IP datagrams.
/// Uses one bit per eight payload bytes and caller-owned storage.
pub struct BitmapAssembly<'a> {
    buffer: &'a mut [u8],
    occupied: [u64; 128],
    final_len: Option<usize>,
    max_end: usize,
    received: usize,
    discarded: bool,
}

impl<'a> BitmapAssembly<'a> {
    /// Creates an empty assembly.
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            occupied: [0; 128],
            final_len: None,
            max_end: 0,
            received: 0,
            discarded: false,
        }
    }

    /// Inserts a fragment, rejecting conflicts before modifying payload storage.
    pub fn insert(
        &mut self,
        fragment: FragmentRange,
        payload: &[u8],
    ) -> Result<(), InsertError> {
        if self.discarded {
            return Err(InsertError::Discarded);
        }
        let range = fragment.bytes();
        if range.end > self.buffer.len().min(65536) || range.len() != payload.len() {
            return Err(InsertError::Buffer);
        }
        if self.final_len.is_some_and(|end| {
            range.end > end
                || (fragment.more_fragments() && range.end >= end)
                || (!fragment.more_fragments() && range.end != end)
        }) {
            self.discarded = true;
            return Err(InsertError::FinalLength);
        }
        let start = range.start / 8;
        let end = range.end.div_ceil(8);
        let words = start / 64..=(end - 1) / 64;
        for word in words.clone() {
            if self.occupied[word] & bitmap_word_mask(start, end, word) != 0 {
                self.discarded = true;
                return Err(InsertError::Overlap);
            }
        }
        if !fragment.more_fragments() && self.max_end >= range.end && self.received != 0 {
            self.discarded = true;
            return Err(InsertError::FinalLength);
        }
        for word in words {
            self.occupied[word] |= bitmap_word_mask(start, end, word);
        }
        if !fragment.more_fragments() {
            self.final_len = Some(range.end);
        }
        self.max_end = self.max_end.max(range.end);
        self.received += range.len();
        self.buffer[range].copy_from_slice(payload);
        Ok(())
    }

    /// Returns the payload only after complete coverage.
    pub fn complete(&self) -> Option<&[u8]> {
        let end = self.final_len?;
        (!self.discarded && self.received == end).then(|| &self.buffer[..end])
    }
    /// Whether a conflict invalidated the datagram.
    pub fn is_discarded(&self) -> bool {
        self.discarded
    }

    /// Returns the original storage.
    pub fn into_buffer(self) -> &'a mut [u8] {
        self.buffer
    }
}

fn bitmap_word_mask(start: usize, end: usize, word: usize) -> u64 {
    let base = word * 64;
    let low = start.saturating_sub(base);
    let high = (end - base).min(64);
    (u64::MAX << low) & (u64::MAX >> (64 - high))
}

impl<'a> super::PayloadAssembly<'a> for BitmapAssembly<'a> {
    fn insert(&mut self, range: FragmentRange, payload: &[u8]) -> Result<(), InsertError> {
        BitmapAssembly::insert(self, range, payload)
    }

    fn complete(&self) -> Option<&[u8]> {
        BitmapAssembly::complete(self)
    }

    fn is_discarded(&self) -> bool {
        BitmapAssembly::is_discarded(self)
    }

    fn discard(&mut self) {
        self.discarded = true;
    }

    fn into_buffer(self) -> &'a mut [u8] {
        BitmapAssembly::into_buffer(self)
    }
}
