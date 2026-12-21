#[path = "../benches/support/bitmap.rs"]
mod bitmap;

use bitmap::BitmapAssembly;
use ip_lattice::reassembly::{Assembly, FragmentRange};

#[test]
fn valid_fragments_match_range_list_in_every_order() {
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let ranges = [
        FragmentRange::new(0, 512, true, 1027).unwrap(),
        FragmentRange::new(64, 512, true, 1027).unwrap(),
        FragmentRange::new(128, 3, false, 1027).unwrap(),
    ];
    let payloads: [&[u8]; 3] = [&[1; 512], &[2; 512], &[3; 3]];
    for order in orders {
        let mut left = [0; 1027];
        let mut right = [0; 1027];
        let mut list = Assembly::<3>::new(&mut left);
        let mut bitmap = BitmapAssembly::new(&mut right);
        for index in order {
            list.insert(ranges[index], payloads[index]).unwrap();
            bitmap.insert(ranges[index], payloads[index]).unwrap();
            assert_eq!(list.complete(), bitmap.complete());
        }
        let packet = bitmap.complete().unwrap();
        assert_eq!(&packet[..512], payloads[0]);
        assert_eq!(&packet[512..1024], payloads[1]);
        assert_eq!(&packet[1024..], payloads[2]);
    }
}

#[test]
fn fragment_crossing_bitmap_word_boundary_matches_range_list() {
    let mut left = [0; 521];
    let mut right = [0; 521];
    let mut list = Assembly::<2>::new(&mut left);
    let mut bitmap = BitmapAssembly::new(&mut right);
    let tail = FragmentRange::new(63, 17, false, 521).unwrap();
    let head = FragmentRange::new(0, 504, true, 521).unwrap();
    for (range, payload) in [(tail, &[7; 17][..]), (head, &[4; 504][..])] {
        list.insert(range, payload).unwrap();
        bitmap.insert(range, payload).unwrap();
        assert_eq!(list.complete(), bitmap.complete());
    }
    assert_eq!(bitmap.complete().unwrap().len(), 521);
}

#[test]
fn conflicting_fragments_poison_both_assemblies_without_writing() {
    use ip_lattice::reassembly::InsertError;

    let first = FragmentRange::new(0, 16, true, 64).unwrap();
    let valid_tail = FragmentRange::new(2, 8, false, 64).unwrap();
    for conflict in [
        first,
        FragmentRange::new(1, 16, true, 64).unwrap(),
        FragmentRange::new(1, 3, false, 64).unwrap(),
    ] {
        let mut left = [0; 64];
        let mut right = [0; 64];
        {
            let mut list = Assembly::<4>::new(&mut left);
            let mut bitmap = BitmapAssembly::new(&mut right);
            list.insert(first, &[1; 16]).unwrap();
            bitmap.insert(first, &[1; 16]).unwrap();
            let payload = &[9; 16][..conflict.bytes().len()];
            assert!(list.insert(conflict, payload).is_err());
            assert!(bitmap.insert(conflict, payload).is_err());
            assert!(matches!(
                list.insert(valid_tail, &[2; 8]),
                Err(InsertError::Discarded)
            ));
            assert!(matches!(
                bitmap.insert(valid_tail, &[2; 8]),
                Err(InsertError::Discarded)
            ));
            assert!(list.complete().is_none());
            assert!(bitmap.complete().is_none());
        }
        assert_eq!(left, right);
        assert_eq!(&right[..16], &[1; 16]);
        assert_eq!(&right[16..], &[0; 48]);
    }
}

#[test]
fn conflicting_final_lengths_are_rejected_before_copying() {
    use ip_lattice::reassembly::InsertError;

    let mut left = [0; 64];
    let mut right = [0; 64];
    {
        let mut list = Assembly::<4>::new(&mut left);
        let mut bitmap = BitmapAssembly::new(&mut right);
        let tail = FragmentRange::new(4, 3, false, 64).unwrap();
        let conflict = FragmentRange::new(2, 3, false, 64).unwrap();
        list.insert(tail, &[1; 3]).unwrap();
        bitmap.insert(tail, &[1; 3]).unwrap();
        assert!(matches!(
            list.insert(conflict, &[9; 3]),
            Err(InsertError::FinalLength)
        ));
        assert!(matches!(
            bitmap.insert(conflict, &[9; 3]),
            Err(InsertError::FinalLength)
        ));
        assert!(list.complete().is_none());
        assert!(bitmap.complete().is_none());
    }
    assert_eq!(left, right);
    assert_eq!(&right[16..19], &[0; 3]);
    assert_eq!(&right[32..35], &[1; 3]);
}

#[test]
fn maximum_datagram_with_minimum_fragments_matches_range_list() {
    const SIZE: usize = 65535;
    let mut left = vec![0; SIZE];
    let mut right = vec![0; SIZE];
    let mut list = Assembly::<8192>::new(&mut left);
    let mut bitmap = BitmapAssembly::new(&mut right);
    for index in (0..8192usize).rev() {
        let last = index == 8191;
        let len = if last { 7 } else { 8 };
        let range = FragmentRange::new(index as u16, len, !last, SIZE).unwrap();
        let payload = [index as u8; 8];
        list.insert(range, &payload[..len]).unwrap();
        bitmap.insert(range, &payload[..len]).unwrap();
        assert_eq!(list.complete().is_some(), index == 0);
        assert_eq!(bitmap.complete().is_some(), index == 0);
    }
    assert_eq!(list.complete(), bitmap.complete());
    assert_eq!(bitmap.complete().unwrap().len(), SIZE);
}

#[test]
fn range_capacity_exhaustion_does_not_limit_bitmap_coverage() {
    use ip_lattice::reassembly::InsertError;

    let mut left = [0; 24];
    let mut right = [0; 24];
    let mut list = Assembly::<1>::new(&mut left);
    let mut bitmap = BitmapAssembly::new(&mut right);
    let first = FragmentRange::new(0, 8, true, 24).unwrap();
    let tail = FragmentRange::new(1, 8, false, 24).unwrap();
    list.insert(first, &[1; 8]).unwrap();
    bitmap.insert(first, &[1; 8]).unwrap();
    assert!(matches!(
        list.insert(tail, &[2; 8]),
        Err(InsertError::Capacity)
    ));
    bitmap.insert(tail, &[2; 8]).unwrap();
    assert!(list.complete().is_none());
    assert_eq!(
        bitmap.complete().unwrap(),
        &[1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2]
    );
}

#[test]
fn randomized_partitions_and_arrival_orders_match() {
    fn next(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 32) as usize
    }

    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..256 {
        let count = 2 + next(&mut state) % 63;
        let mut lengths = [0usize; 64];
        for len in &mut lengths[..count - 1] {
            *len = 8 * (1 + next(&mut state) % 128);
        }
        lengths[count - 1] = 1 + next(&mut state) % 1024;
        let size: usize = lengths[..count].iter().sum();
        let mut offset = 0;
        let ranges: Vec<_> = lengths[..count]
            .iter()
            .enumerate()
            .map(|(index, &len)| {
                let range =
                    FragmentRange::new((offset / 8) as u16, len, index + 1 < count, size).unwrap();
                offset += len;
                range
            })
            .collect();
        let mut order: Vec<_> = (0..count).collect();
        for index in (1..count).rev() {
            order.swap(index, next(&mut state) % (index + 1));
        }
        let source: Vec<u8> = (0..size).map(|_| next(&mut state) as u8).collect();
        let mut left = vec![0; size];
        let mut right = vec![0; size];
        let mut list = Assembly::<64>::new(&mut left);
        let mut bitmap = BitmapAssembly::new(&mut right);
        for (step, index) in order.into_iter().enumerate() {
            let range = ranges[index];
            let payload = &source[range.bytes()];
            list.insert(range, payload).unwrap();
            bitmap.insert(range, payload).unwrap();
            assert_eq!(list.complete(), bitmap.complete());
            assert_eq!(bitmap.complete().is_some(), step + 1 == count);
        }
        assert_eq!(bitmap.complete(), Some(source.as_slice()));
    }
}

#[test]
fn randomized_overlaps_are_transactionally_rejected() {
    use ip_lattice::reassembly::InsertError;

    let mut state = 0x9e37_79b9u32;
    for _ in 0..256 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let start = (state % 64) as u16;
        let first = FragmentRange::new(start, 32, true, 1024).unwrap();
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let conflict = FragmentRange::new(start + (state % 4) as u16, 16, true, 1024).unwrap();
        let mut left = [0; 1024];
        let mut right = [0; 1024];
        {
            let mut list = Assembly::<4>::new(&mut left);
            let mut bitmap = BitmapAssembly::new(&mut right);
            list.insert(first, &[1; 32]).unwrap();
            bitmap.insert(first, &[1; 32]).unwrap();
            assert!(matches!(
                list.insert(conflict, &[2; 16]),
                Err(InsertError::Overlap)
            ));
            assert!(matches!(
                bitmap.insert(conflict, &[2; 16]),
                Err(InsertError::Overlap)
            ));
            assert!(matches!(
                list.insert(first, &[3; 32]),
                Err(InsertError::Discarded)
            ));
            assert!(matches!(
                bitmap.insert(first, &[3; 32]),
                Err(InsertError::Discarded)
            ));
            assert!(list.complete().is_none());
            assert!(bitmap.complete().is_none());
        }
        let mut expected = [0; 1024];
        expected[first.bytes()].fill(1);
        assert_eq!(left, expected);
        assert_eq!(right, expected);
    }
}

#[test]
fn duplicate_final_fragment_reports_overlap() {
    use ip_lattice::reassembly::InsertError;

    let mut left = [0; 16];
    let mut right = [0; 16];
    let mut list = Assembly::<2>::new(&mut left);
    let mut bitmap = BitmapAssembly::new(&mut right);
    let tail = FragmentRange::new(1, 3, false, 16).unwrap();
    list.insert(tail, b"end").unwrap();
    bitmap.insert(tail, b"end").unwrap();
    assert!(matches!(
        list.insert(tail, b"bad"),
        Err(InsertError::Overlap)
    ));
    assert!(matches!(
        bitmap.insert(tail, b"bad"),
        Err(InsertError::Overlap)
    ));
    assert!(list.complete().is_none());
    assert!(bitmap.complete().is_none());
    assert_eq!(left, right);
    assert_eq!(&left[8..11], b"end");
}
