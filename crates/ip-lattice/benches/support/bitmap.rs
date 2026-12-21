pub struct BitmapAssembly<'a> {
    buffer: &'a mut [u8],
    occupied: [u64; 128],
    final_len: Option<usize>,
    max_end: usize,
    received: usize,
    discarded: bool,
}

impl<'a> BitmapAssembly<'a> {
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

    pub fn insert(
        &mut self,
        fragment: ip_lattice::reassembly::FragmentRange,
        payload: &[u8],
    ) -> Result<(), ip_lattice::reassembly::InsertError> {
        use ip_lattice::reassembly::InsertError;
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

    pub fn complete(&self) -> Option<&[u8]> {
        let end = self.final_len?;
        (!self.discarded && self.received == end).then(|| &self.buffer[..end])
    }
}

fn bitmap_word_mask(start: usize, end: usize, word: usize) -> u64 {
    let base = word * 64;
    let low = start.saturating_sub(base);
    let high = (end - base).min(64);
    (u64::MAX << low) & (u64::MAX >> (64 - high))
}
