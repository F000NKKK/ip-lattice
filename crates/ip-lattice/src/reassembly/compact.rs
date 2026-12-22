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
        if self
            .final_len
            .is_some_and(|last| end > last || (more && end >= last) || (!more && end != last))
        {
            self.discarded = true;
            return Err(InsertError::FinalLength);
        }
        // Ordered traffic normally extends the last run; reverse traffic
        // normally extends the first. Search only for interior insertions.
        let pos = if self.used == 0 || self.runs[self.used - 1].0 < start {
            self.used
        } else if start <= self.runs[0].0 {
            0
        } else if self.used <= 4 {
            self.runs[..self.used]
                .iter()
                .position(|run| run.0 >= start)
                .unwrap_or(self.used)
        } else {
            self.runs[..self.used].partition_point(|run| run.0 < start)
        };
        if (pos > 0 && self.runs[pos - 1].1 > start) || (pos < self.used && self.runs[pos].0 < end)
        {
            self.discarded = true;
            return Err(InsertError::Overlap);
        }
        if !more && self.used > 0 && self.runs[self.used - 1].1 >= end {
            self.discarded = true;
            return Err(InsertError::FinalLength);
        }
        // A single contiguous run is the common ordered receive case.
        // Extend it directly after the same conflict checks as the general path.
        if self.used == 1 {
            let run = &mut self.runs[0];
            if run.1 == start || run.0 == end {
                if run.1 == start {
                    run.1 = end;
                } else {
                    run.0 = start;
                }
                if !more {
                    self.final_len = Some(end);
                }
                self.buffer[range].copy_from_slice(payload);
                return Ok(());
            }
        }
        let left = pos > 0 && self.runs[pos - 1].1 == start;
        let right = pos < self.used && self.runs[pos].0 == end;
        match (left, right) {
            (true, true) => {
                self.runs[pos - 1].1 = self.runs[pos].1;
                if pos + 1 < self.used {
                    if pos + 1 < self.used {
                    self.runs.copy_within(pos + 1..self.used, pos);
                }
                }
                self.used -= 1;
            }
            (true, false) => self.runs[pos - 1].1 = end,
            (false, true) => self.runs[pos].0 = start,
            (false, false) => {
                if self.used == N {
                    return Err(InsertError::Capacity);
                }
                if pos < self.used {
                    if pos < self.used {
                    self.runs.copy_within(pos..self.used, pos + 1);
                }
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_fragments_reuse_one_slot() {
        let mut buffer = [0; 65535];
        let mut assembly = CompactAssembly::<1>::new(&mut buffer);
        for offset in 0..8192u16 {
            let more = offset != 8191;
            let len = if more { 8 } else { 7 };
            let range = FragmentRange::new(offset, len, more, 65535).unwrap();
            assembly.insert(range, &[42; 8][..len]).unwrap();
        }
        assert_eq!(assembly.complete().unwrap(), &[42; 65535]);
    }

    #[test]
    fn bridge_releases_slot_and_capacity_failure_preserves_storage() {
        let mut buffer = [99; 48];
        let mut assembly = CompactAssembly::<2>::new(&mut buffer);
        for offset in [0, 2] {
            let range = FragmentRange::new(offset, 8, true, 48).unwrap();
            assembly.insert(range, &[1; 8]).unwrap();
        }
        let last = FragmentRange::new(5, 8, false, 48).unwrap();
        assert_eq!(assembly.insert(last, &[3; 8]), Err(InsertError::Capacity));
        let bridge = FragmentRange::new(1, 8, true, 48).unwrap();
        assembly.insert(bridge, &[2; 8]).unwrap();
        assembly.insert(last, &[3; 8]).unwrap();
        assert!(assembly.complete().is_none());
        let gap = FragmentRange::new(3, 16, true, 48).unwrap();
        assembly.insert(gap, &[4; 16]).unwrap();
        assert_eq!(assembly.complete().unwrap().len(), 48);
    }

    #[test]
    fn overlap_inside_coalesced_run_discards_without_copy() {
        let mut buffer = [99; 24];
        let mut assembly = CompactAssembly::<1>::new(&mut buffer);
        for offset in [0, 1] {
            let range = FragmentRange::new(offset, 8, true, 24).unwrap();
            assembly.insert(range, &[1; 8]).unwrap();
        }
        let overlap = FragmentRange::new(1, 16, false, 24).unwrap();
        assert_eq!(
            assembly.insert(overlap, &[2; 16]),
            Err(InsertError::Overlap)
        );
        assert!(assembly.is_discarded());
        assert!(assembly.complete().is_none());
        assert_eq!(&assembly.into_buffer()[16..], &[99; 8]);
    }

    #[test]
    fn every_order_of_six_fragments_preserves_coverage() {
        fn visit(order: &mut [u16; 6], depth: usize) {
            if depth == order.len() {
                let mut buffer = [0; 48];
                let mut assembly = CompactAssembly::<3>::new(&mut buffer);
                for (index, &offset) in order.iter().enumerate() {
                    let range = FragmentRange::new(offset, 8, offset != 5, 48).unwrap();
                    assembly.insert(range, &[offset as u8; 8]).unwrap();
                    assert_eq!(assembly.complete().is_some(), index == 5);
                }
                let (chunks, remainder) = assembly.complete().unwrap().as_chunks::<8>();
                assert!(remainder.is_empty());
                assert_eq!(chunks.len(), 6);
                for (offset, chunk) in chunks.iter().enumerate() {
                    assert_eq!(chunk, &[offset as u8; 8]);
                }
                return;
            }
            for index in depth..order.len() {
                order.swap(depth, index);
                visit(order, depth + 1);
                order.swap(depth, index);
            }
        }

        visit(&mut [0, 1, 2, 3, 4, 5], 0);
    }

    #[test]
    fn reverse_fragments_reuse_one_slot() {
        let mut buffer = [0; 65535];
        let mut assembly = CompactAssembly::<1>::new(&mut buffer);
        for offset in (0..8192u16).rev() {
            let more = offset != 8191;
            let len = if more { 8 } else { 7 };
            let range = FragmentRange::new(offset, len, more, 65535).unwrap();
            assembly.insert(range, &[42; 8][..len]).unwrap();
        }
        assert_eq!(assembly.complete().unwrap(), &[42; 65535]);
    }

    #[test]
    fn interior_bridge_preserves_later_runs() {
        let mut buffer = [0; 56];
        let mut assembly = CompactAssembly::<4>::new(&mut buffer);
        for offset in [0, 2, 4, 6, 3, 1, 5] {
            let range = FragmentRange::new(offset, 8, offset != 6, 56).unwrap();
            assembly.insert(range, &[offset as u8; 8]).unwrap();
        }
        let payload = assembly.complete().unwrap();
        for (index, chunk) in payload.chunks_exact(8).enumerate() {
            assert_eq!(chunk, &[index as u8; 8]);
        }
    }

    #[test]
    fn zero_capacity_never_writes() {
        let mut buffer = [99; 8];
        let mut assembly = CompactAssembly::<0>::new(&mut buffer);
        let range = FragmentRange::new(0, 8, false, 8).unwrap();
        assert_eq!(assembly.insert(range, &[1; 8]), Err(InsertError::Capacity));
        assert_eq!(assembly.into_buffer(), &[99; 8]);
    }
}
