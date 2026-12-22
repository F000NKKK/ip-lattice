use super::{FragmentRange, InsertError, PayloadAssembly};

/// Bounded, sorted and coalesced coverage of a non-jumbo IP datagram.
/// Capacity counts disjoint runs, not individual fragments.
pub struct CompactAssembly<'a, const N: usize> {
    buffer: &'a mut [u8],
    runs: [(u16, u16); N],
    used: usize,
    final_len: Option<u16>,
    discarded: bool,
}

impl<'a, const N: usize> CompactAssembly<'a, N> {
    /// Creates an empty assembly over caller-owned storage.
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            runs: [(0, 0); N],
            used: 0,
            final_len: None,
            discarded: false,
        }
    }

    /// Inserts a fragment and coalesces adjacent coverage without accepting overlaps.
    pub fn insert(&mut self, fragment: FragmentRange, payload: &[u8]) -> Result<(), InsertError> {
        if self.discarded {
            return Err(InsertError::Discarded);
        }
        let range = fragment.bytes();
        if range.end > self.buffer.len().min(65535) || range.len() != payload.len() {
            return Err(InsertError::Buffer);
        }
        let start = range.start as u16;
        let end = range.end as u16;
        let more = fragment.more_fragments();
        if self.final_len.is_some_and(|last| {
            end > last || (more && end >= last) || (!more && end != last)
        }) {
            self.discarded = true;
            return Err(InsertError::FinalLength);
        }
        let pos = self.runs[..self.used].partition_point(|run| run.0 < start);
        if (pos > 0 && self.runs[pos - 1].1 > start)
            || (pos < self.used && self.runs[pos].0 < end)
        {
            self.discarded = true;
            return Err(InsertError::Overlap);
        }
        if !more && self.used > 0 && self.runs[self.used - 1].1 >= end {
            self.discarded = true;
            return Err(InsertError::FinalLength);
        }
        let left = pos > 0 && self.runs[pos - 1].1 == start;
        let right = pos < self.used && self.runs[pos].0 == end;
        match (left, right) {
            (true, true) => {
                self.runs[pos - 1].1 = self.runs[pos].1;
                self.runs.copy_within(pos + 1..self.used, pos);
                self.used -= 1;
            }
            (true, false) => self.runs[pos - 1].1 = end,
            (false, true) => self.runs[pos].0 = start,
            (false, false) => {
                if self.used == N {
                    return Err(InsertError::Capacity);
                }
                self.runs.copy_within(pos..self.used, pos + 1);
                self.runs[pos] = (start, end);
                self.used += 1;
            }
        }
        if !more {
            self.final_len = Some(end);
        }
        self.buffer[range].copy_from_slice(payload);
        Ok(())
    }

    /// Returns the complete payload, if all bytes are covered.
    pub fn complete(&self) -> Option<&[u8]> {
        let end = self.final_len?;
        if self.discarded || self.used != 1 || self.runs[0] != (0, end) {
            return None;
        }
        Some(&self.buffer[..usize::from(end)])
    }

    /// Reports whether a conflict invalidated the datagram.
    pub fn is_discarded(&self) -> bool {
        self.discarded
    }

    /// Returns the original storage.
    pub fn into_buffer(self) -> &'a mut [u8] {
        self.buffer
    }
}

impl<'a, const N: usize> PayloadAssembly<'a> for CompactAssembly<'a, N> {
    fn insert(&mut self, range: FragmentRange, payload: &[u8]) -> Result<(), InsertError> {
        CompactAssembly::insert(self, range, payload)
    }

    fn complete(&self) -> Option<&[u8]> {
        CompactAssembly::complete(self)
    }

    fn is_discarded(&self) -> bool {
        self.discarded
    }

    fn discard(&mut self) {
        self.discarded = true;
    }

    fn into_buffer(self) -> &'a mut [u8] {
        CompactAssembly::into_buffer(self)
    }
}
