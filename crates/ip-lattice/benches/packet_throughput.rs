use ip_lattice::{ipv4, ipv6, model};
use std::hint::black_box;
use std::time::Instant;

fn measure(label: &str, size: usize, mut operation: impl FnMut()) {
    const ITERATIONS: u32 = 200_000;
    for _ in 0..10_000 {
        operation();
    }
    let mut samples = [0.0_f64; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            operation();
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / f64::from(ITERATIONS);
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{label:24} {size:5} bytes median {:10.2} ns/op min {:10.2} max {:10.2}",
        samples[3], samples[0], samples[6]
    );
}

fn reference_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u64;
    for word in bytes.chunks(2) {
        sum += u64::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv6_upper_layer_throughput() {
    for (count, next_header) in [17, 0, 43].into_iter().enumerate() {
        let mut bytes = [0; 96];
        bytes[0] = 0x60;
        bytes[5] = 56;
        bytes[6] = next_header;
        bytes[40] = if count == 2 { 60 } else { 17 };
        bytes[48] = 17;
        let ip = ipv6::Ipv6PacketRef::parse(&bytes).unwrap();
        let upper = ip.upper_layer().unwrap();
        assert_eq!(upper.protocol(), 17);
        assert_eq!(upper.payload().as_ptr(), bytes[40 + 8 * count..].as_ptr());
        measure(&format!("ipv6 upper layer +{count}"), bytes.len(), || {
            let ip = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
            let upper = ip.upper_layer().unwrap();
            black_box((upper.protocol(), upper.payload()));
        });
    }
}

fn ndp_scan_comparison(bytes: &[u8]) {
    use ipv6::icmp::ndp::{OptionError, Options};

    fn iterator_scan(bytes: &[u8]) -> Result<bool, OptionError> {
        Options::new(bytes).try_fold(false, |found, option| {
            option.map(|option| found | (option.option_type() == 1))
        })
    }

    fn direct_scan(mut bytes: &[u8]) -> Result<bool, OptionError> {
        let mut found = false;
        while !bytes.is_empty() {
            let units = *bytes.get(1).ok_or(OptionError::Truncated)?;
            if units == 0 {
                return Err(OptionError::ZeroLength);
            }
            let (option, tail) = bytes
                .split_at_checked(usize::from(units) * 8)
                .ok_or(OptionError::Truncated)?;
            found |= option[0] == 1;
            bytes = tail;
        }
        Ok(found)
    }

    fn sample(mut operation: impl FnMut()) -> f64 {
        let start = Instant::now();
        for _ in 0..200_000 {
            operation();
        }
        start.elapsed().as_secs_f64() * 1e9 / 200_000.0
    }

    let expected = iterator_scan(bytes);
    assert_eq!(expected, direct_scan(bytes));
    println!(
        "ndp scan A/B source link-layer present: {}",
        expected.unwrap()
    );
    let iterator = || {
        black_box(iterator_scan(black_box(bytes))).unwrap();
    };
    let direct = || {
        black_box(direct_scan(black_box(bytes))).unwrap();
    };
    for _ in 0..10_000 {
        iterator();
        direct();
    }
    let mut a = [0.0; 8];
    let mut b = [0.0; 8];
    for index in 0..8 {
        if index % 2 == 0 {
            a[index] = sample(iterator);
            b[index] = sample(direct);
        } else {
            b[index] = sample(direct);
            a[index] = sample(iterator);
        }
    }
    for (label, mut samples) in [("iterator", a), ("direct", b)] {
        samples.sort_by(f64::total_cmp);
        println!(
            "ndp scan A/B {label:8} {:5} option bytes median {:10.2} ns/op min {:10.2} max {:10.2}",
            bytes.len(),
            (samples[3] + samples[4]) / 2.0,
            samples[0],
            samples[7]
        );
    }
}

fn ndp_throughput() {
    use ipv6::icmp::ndp::{self, MessageFields, MessageRef};

    let source = model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
    let destination = model::Ipv6Address::new([0xff02, 0, 0, 0, 0, 0, 0, 2]);
    for options in [0, 1, 8, 64] {
        let size = 48 + options * 8;
        let mut bytes = vec![0; size];
        let mut packet =
            ipv6::Ipv6PacketMut::encode(&mut bytes, size - 40, source, destination, 58, 255)
                .unwrap();
        let (options, remainder) = packet.payload_mut()[8..].as_chunks_mut::<8>();
        assert!(remainder.is_empty());
        for option in options {
            // Unknown options are ignored by receivers but still traversed.
            option[0] = 250;
            option[1] = 1;
        }
        assert!(ndp::encode_message(
            packet.payload_mut(),
            MessageFields::RouterSolicitation,
            source,
            destination,
        ));
        let packet = ipv6::Ipv6PacketRef::parse(&bytes).unwrap();
        assert!(
            ndp::validate_packet(&packet, source, destination)
                .unwrap()
                .is_some()
        );
        ndp_scan_comparison(&bytes[48..]);
        if size > 48 {
            // Exercise a positive match followed by the remaining options.
            bytes[48] = 1;
            ndp_scan_comparison(&bytes[48..]);
            bytes[48] = 250;
        }
        measure("ndp encode", size, || {
            assert!(ndp::encode_message(
                black_box(&mut bytes[40..]),
                MessageFields::RouterSolicitation,
                source,
                destination,
            ));
            black_box(&bytes);
        });
        measure("ndp structural parse", size, || {
            black_box(MessageRef::parse(black_box(&bytes[40..])).unwrap());
        });
        measure("ndp option traversal", size, || {
            let message = MessageRef::parse(black_box(&bytes[40..])).unwrap();
            for option in message.options() {
                black_box(option.unwrap());
            }
        });
        measure("ipv6 ndp validate", size, || {
            let packet = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
            black_box(
                ndp::validate_packet(&packet, source, destination)
                    .unwrap()
                    .unwrap(),
            );
        });
    }
}

fn icmp_structure_comparison(bytes: &[u8]) {
    fn slice_scan(mut tail: &[u8]) -> Option<()> {
        while !tail.is_empty() {
            let header = tail.first_chunk::<4>()?;
            let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
            if len < 4 || !len.is_multiple_of(4) {
                return None;
            }
            tail = tail.get(len..)?;
        }
        Some(())
    }

    fn offset_scan(bytes: &[u8]) -> Option<()> {
        let mut offset = 0;
        while offset < bytes.len() {
            let header = bytes.get(offset..)?.first_chunk::<4>()?;
            let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
            if len < 4 || !len.is_multiple_of(4) || len > bytes.len() - offset {
                return None;
            }
            offset += len;
        }
        Some(())
    }

    for end in 0..=bytes.len() {
        assert_eq!(slice_scan(&bytes[..end]), offset_scan(&bytes[..end]));
    }
    let mut slice_samples = [0.0; 8];
    let mut offset_samples = [0.0; 8];
    fn sample(mut operation: impl FnMut()) -> f64 {
        let start = Instant::now();
        for _ in 0..200_000 {
            operation();
        }
        start.elapsed().as_secs_f64() * 1e9 / 200_000.0
    }
    let slice = || black_box(slice_scan(black_box(bytes))).unwrap();
    let offset = || black_box(offset_scan(black_box(bytes))).unwrap();
    for _ in 0..10_000 {
        slice();
        offset();
    }
    for index in 0..8 {
        if index % 2 == 0 {
            slice_samples[index] = sample(slice);
            offset_samples[index] = sample(offset);
        } else {
            offset_samples[index] = sample(offset);
            slice_samples[index] = sample(slice);
        }
    }
    for (label, mut samples) in [("slice", slice_samples), ("offset", offset_samples)] {
        samples.sort_by(f64::total_cmp);
        println!(
            "icmp structure A/B {label:6} {:5} bytes median {:10.2} ns/op min {:10.2} max {:10.2}",
            bytes.len(),
            (samples[3] + samples[4]) / 2.0,
            samples[0],
            samples[7]
        );
    }
}

fn icmp_extension_throughput() {
    use model::icmp_extension::{ExtensionRef, encode_extension, encode_object};

    let address = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    for count in [1, 8, 64, 256] {
        let size = 140 + count * 8;
        let mut bytes = vec![0x5a; size];
        let (objects, remainder) = bytes[140..].as_chunks_mut::<8>();
        assert!(remainder.is_empty());
        for object in objects {
            assert!(encode_object(object, 1, 1));
        }
        assert!(encode_extension(&mut bytes[136..]));
        icmp_structure_comparison(&bytes[140..]);
        assert_eq!(
            ExtensionRef::parse(&bytes[136..])
                .unwrap()
                .object_views()
                .count(),
            count
        );
        measure("icmp ext encode", size - 136, || {
            assert!(encode_extension(black_box(&mut bytes[136..])));
            black_box(&bytes);
        });
        measure("icmp ext parse", size - 136, || {
            black_box(ExtensionRef::parse(black_box(&bytes[136..])).unwrap());
        });
        let extension = ExtensionRef::parse(&bytes[136..]).unwrap();
        measure("icmp ext objects only", size - 136, || {
            for object in black_box(extension).object_views() {
                black_box((object.class_num(), object.c_type(), object.payload()));
            }
        });
        measure("icmp ext checksum only", size - 136, || {
            black_box(model::checksum::checksum(black_box(&bytes[136..]), 0));
        });
        let mut omitted = bytes[136..].to_vec();
        omitted[2..4].fill(0);
        measure("icmp ext structure only", size - 136, || {
            black_box(ExtensionRef::parse(black_box(&omitted)).unwrap());
        });
        measure("icmp ext parse+objects", size - 136, || {
            let extension = ExtensionRef::parse(black_box(&bytes[136..])).unwrap();
            for object in extension.object_views() {
                black_box((object.class_num(), object.c_type(), object.payload()));
            }
        });
        assert!(ipv4::icmp::encode_time_exceeded(&mut bytes, 0));
        measure("icmpv4 ext finalize", size, || {
            assert!(ipv4::icmp::encode_extended_quote(
                black_box(&mut bytes),
                128
            ));
            black_box(&bytes);
        });
        measure("icmpv4 ext verify+parse", size, || {
            let message = ipv4::icmp::MessageRef::parse(black_box(&bytes)).unwrap();
            assert!(message.verify_checksum());
            black_box(message.extended_quote().unwrap());
        });
        assert!(ipv6::icmp::encode_time_exceeded(
            &mut bytes, 0, address, address
        ));
        measure("icmpv6 ext finalize", size, || {
            assert!(ipv6::icmp::encode_extended_quote(
                black_box(&mut bytes),
                128,
                address,
                address
            ));
            black_box(&bytes);
        });
        measure("icmpv6 ext verify+parse", size, || {
            let message = ipv6::icmp::MessageRef::parse(black_box(&bytes)).unwrap();
            assert!(message.verify_checksum(address, address));
            black_box(message.extended_quote().unwrap());
        });
    }
}

fn icmpv6_pseudo_header_comparison() {
    use model::checksum::checksum;

    let source = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    let destination = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    let combined = |bytes: &[u8], source: model::Ipv6Address, destination: model::Ipv6Address| {
        let mut header = [0; 40];
        header[..16].copy_from_slice(&std::net::Ipv6Addr::from(source).octets());
        header[16..32].copy_from_slice(&std::net::Ipv6Addr::from(destination).octets());
        header[32..36].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        header[39] = 58;
        checksum(bytes, model::checksum::sum_words(&header, 0))
    };
    let legacy = |bytes: &[u8], source: model::Ipv6Address, destination: model::Ipv6Address| {
        let length = bytes.len() as u32;
        let sum = model::checksum::sum_words(&std::net::Ipv6Addr::from(source).octets(), 0);
        let sum = model::checksum::sum_words(&std::net::Ipv6Addr::from(destination).octets(), sum);
        let sum = model::checksum::sum_words(&length.to_be_bytes(), sum);
        let sum = model::checksum::sum_words(&[0, 0, 0, 58], sum);
        checksum(bytes, sum)
    };
    let direct = |bytes: &[u8], source: model::Ipv6Address, destination: model::Ipv6Address| {
        let length = bytes.len() as u32;
        let sum = source
            .segments()
            .into_iter()
            .chain(destination.segments())
            .map(u64::from)
            .sum::<u64>()
            + u64::from(length >> 16)
            + u64::from(length & 0xffff)
            + 58;
        checksum(bytes, sum)
    };
    // Exercise carry propagation and both words of the 32-bit length.
    let addresses = [
        model::Ipv6Address::new([0; 8]),
        model::Ipv6Address::new([u16::MAX; 8]),
        source,
        destination,
    ];
    let data: Vec<u8> = (0..65537).map(|i| (i * 37 + 11) as u8).collect();
    for size in [0, 1, 7, 8, 9, 127, 128, 129, 65535, 65536, 65537] {
        let bytes = &data[..size];
        for source in addresses {
            for destination in addresses {
                let expected = ipv6::icmp::message_checksum(bytes, source, destination);
                assert_eq!(expected, Some(combined(bytes, source, destination)));
                assert_eq!(expected, Some(direct(bytes, source, destination)));
                assert_eq!(expected, Some(legacy(bytes, source, destination)));
            }
        }
    }
    for size in [8, 9, 24, 64, 1514, 9014] {
        let bytes: Vec<u8> = (0..size).map(|i| (i * 37 + 11) as u8).collect();
        assert_eq!(
            ipv6::icmp::message_checksum(&bytes, source, destination),
            Some(combined(&bytes, source, destination))
        );
        assert_eq!(
            ipv6::icmp::message_checksum(&bytes, source, destination),
            Some(direct(&bytes, source, destination))
        );
        measure("icmpv6 pseudo direct", size, || {
            black_box(direct(
                black_box(&bytes),
                black_box(source),
                black_box(destination),
            ));
        });
        measure("icmpv6 pseudo legacy", size, || {
            black_box(legacy(
                black_box(&bytes),
                black_box(source),
                black_box(destination),
            ));
        });
        measure("icmpv6 pseudo current", size, || {
            black_box(ipv6::icmp::message_checksum(
                black_box(&bytes),
                black_box(source),
                black_box(destination),
            ));
        });
        measure("icmpv6 pseudo combined", size, || {
            black_box(combined(
                black_box(&bytes),
                black_box(source),
                black_box(destination),
            ));
        });
    }
}

fn reassembly_throughput() {
    use ip_lattice::reassembly::{Assembly, FragmentRange};

    let source = [42u8; 1024];
    let mut buffer = [0u8; 32768];
    for count in [2usize, 4, 8, 16, 32] {
        let size = count * source.len();
        for order in ["forward", "reverse", "interleaved"] {
            measure(&format!("reassembly {count} {order}"), size, || {
                let mut assembly = Assembly::<32>::new(black_box(&mut buffer));
                for index in 0..count {
                    let index = match order {
                        "reverse" => count - 1 - index,
                        "interleaved" => (index % 2) * (count / 2) + index / 2,
                        _ => index,
                    };
                    let range =
                        FragmentRange::new((index * 128) as u16, 1024, index + 1 < count, size)
                            .unwrap();
                    assembly.insert(range, black_box(&source)).unwrap();
                }
                black_box(assembly.complete().unwrap());
            });
        }
    }
}

fn decoded_reassembly_throughput() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{DatagramFragment, TimedAssembly};

    let mut frames = [[0u8; 1072]; 32];
    for count in [2usize, 4, 8, 16, 32] {
        for (index, frame) in frames[..count].iter_mut().enumerate() {
            frame[0] = 0x60;
            frame[4..6].copy_from_slice(&1032u16.to_be_bytes());
            frame[6] = 44;
            frame[40] = 17;
            let flags = ((index as u16) * 1024) | u16::from(index + 1 < count);
            frame[42..44].copy_from_slice(&flags.to_be_bytes());
            frame[48..].fill(index as u8);
        }
        let mut buffer = [0u8; 32768];
        let mut header = [0u8; 40];
        let first = IpPacketRef::parse(&frames[0]).unwrap();
        let key = DatagramFragment::from_packet(&first, buffer.len())
            .unwrap()
            .unwrap()
            .key();
        measure(&format!("ipv6 reassembly {count}"), count * 1024, || {
            let mut assembly = TimedAssembly::<32>::new(key, 100, black_box(&mut buffer));
            for frame in frames[..count].iter().rev() {
                let packet = IpPacketRef::parse(black_box(frame)).unwrap();
                let fragment = DatagramFragment::from_packet(&packet, 32768)
                    .unwrap()
                    .unwrap();
                assembly.insert_fragment(1, fragment).unwrap();
            }
            let packet = assembly.finalize(2, &first, &mut header).unwrap();
            black_box((packet.header, packet.payload));
        });
    }
}

fn decoded_ipv4_reassembly_throughput() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{DatagramFragment, TimedAssembly};

    let mut frames = [[0u8; 1044]; 32];
    for count in [2usize, 4, 8, 16, 32] {
        for (index, frame) in frames[..count].iter_mut().enumerate() {
            frame[0] = 0x45;
            frame[2..4].copy_from_slice(&1044u16.to_be_bytes());
            let flags = (index as u16 * 128) | if index + 1 < count { 0x2000 } else { 0 };
            frame[6..8].copy_from_slice(&flags.to_be_bytes());
            frame[8] = 64;
            frame[9] = 17;
            frame[10..12].fill(0);
            let checksum = reference_checksum(&frame[..20]);
            frame[10..12].copy_from_slice(&checksum.to_be_bytes());
            frame[20..].fill(index as u8);
        }
        let mut buffer = [0u8; 32768];
        let mut header = [0u8; 20];
        let first = IpPacketRef::parse(&frames[0]).unwrap();
        let key = DatagramFragment::from_packet(&first, buffer.len())
            .unwrap()
            .unwrap()
            .key();
        measure(&format!("ipv4 reassembly {count}"), count * 1024, || {
            let mut assembly = TimedAssembly::<32>::new(key, 100, black_box(&mut buffer));
            for frame in frames[..count].iter().rev() {
                let packet = IpPacketRef::parse(black_box(frame)).unwrap();
                let fragment = DatagramFragment::from_packet(&packet, 32768)
                    .unwrap()
                    .unwrap();
                assembly.insert_fragment(1, fragment).unwrap();
            }
            let packet = assembly.finalize(2, &first, &mut header).unwrap();
            black_box((packet.header, packet.payload));
        });
    }
}

struct BitmapAssembly<'a> {
    buffer: &'a mut [u8],
    occupied: [u64; 128],
    final_len: Option<usize>,
    max_end: usize,
    received: usize,
    discarded: bool,
}

impl<'a> BitmapAssembly<'a> {
    fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            occupied: [0; 128],
            final_len: None,
            max_end: 0,
            received: 0,
            discarded: false,
        }
    }

    fn insert(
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
            range.end > end || (fragment.more_fragments() && range.end >= end)
                || (!fragment.more_fragments() && range.end != end)
        }) || (!fragment.more_fragments() && self.max_end >= range.end && self.received != 0)
        {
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

    fn complete(&self) -> Option<&[u8]> {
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

fn bitmap_reassembly_comparison() {
    use ip_lattice::reassembly::{Assembly, FragmentRange};

    let source = [42u8; 1024];
    let mut buffer = [0u8; 32768];
    for count in [2usize, 4, 8, 16, 32] {
        let size = count * source.len();
        let ranges: [FragmentRange; 32] = core::array::from_fn(|index| {
            let index = index % count;
            FragmentRange::new((index * 128) as u16, 1024, index + 1 < count, size).unwrap()
        });
        measure(&format!("range list {count}"), size, || {
            let mut assembly = Assembly::<32>::new(black_box(&mut buffer));
            for index in (0..count).rev() {
                assembly.insert(black_box(ranges[index]), black_box(&source)).unwrap();
            }
            black_box(assembly.complete().unwrap());
        });
        measure(&format!("bitmap prototype {count}"), size, || {
            let mut assembly = BitmapAssembly::new(black_box(&mut buffer));
            for index in (0..count).rev() {
                assembly.insert(black_box(ranges[index]), black_box(&source)).unwrap();
            }
            black_box(assembly.complete().unwrap());
        });
    }
}

fn main() {
    bitmap_reassembly_comparison();
    decoded_ipv4_reassembly_throughput();
    decoded_reassembly_throughput();
    reassembly_throughput();
    icmpv6_pseudo_header_comparison();
    icmp_extension_throughput();
    ndp_throughput();
    ipv6_upper_layer_throughput();
    for size in [20, 40, 64, 1514, 9014] {
        let bytes: Vec<u8> = (0..size).map(|i| (i * 37 + 11) as u8).collect();
        assert_eq!(
            reference_checksum(&bytes),
            model::checksum::checksum(&bytes, 0)
        );
        measure("checksum reference", size, || {
            black_box(reference_checksum(black_box(&bytes)));
        });
        measure("checksum batched", size, || {
            black_box(model::checksum::checksum(black_box(&bytes), 0));
        });
    }
    // Compare streaming and contiguous checksums over identical bytes.
    // Allocate input once, outside the measured operation.
    for size in [1514, 9014] {
        let bytes: Vec<u8> = (0..size).map(|i| (i * 37 + 11) as u8).collect();
        let expected = reference_checksum(&bytes);
        for segment in [63, 64, 127, 128, 129, 130, 255, 256, 511, 512, 1023, 1024] {
            let run = |bytes: &[u8]| {
                let mut stream = model::checksum::Checksum::new(0);
                for chunk in bytes.chunks(segment) {
                    stream.update(chunk);
                }
                stream.finish()
            };
            assert_eq!(run(&bytes), expected);
            measure(&format!("checksum stream {segment}"), size, || {
                black_box(run(black_box(&bytes)));
            });
        }
    }
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let alternate = model::Ipv4Address::new(192, 0, 2, 2);
    let v6 = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    for size in [64, 1514, 9014] {
        let mut bytes = vec![0; size];
        let payload = size - 20;
        ipv4::Ipv4PacketMut::encode(&mut bytes, payload, v4, v4, 1, 64).unwrap();
        measure("ipv4 decode", size, || {
            black_box(ipv4::Ipv4PacketRef::parse(black_box(&bytes)).unwrap());
        });
        measure("ipv4 encode", size, || {
            black_box(
                ipv4::Ipv4PacketMut::encode(black_box(&mut bytes), payload, v4, v4, 1, 64).unwrap(),
            );
        });
        measure("ipv4 + icmp encode", size, || {
            let mut packet =
                ipv4::Ipv4PacketMut::encode(black_box(&mut bytes), payload, v4, v4, 1, 64).unwrap();
            black_box(ipv4::icmp::encode_echo(packet.payload_mut(), false, 1, 2));
        });
        measure("ipv4 + icmp decode", size, || {
            let packet = ipv4::Ipv4PacketRef::parse(black_box(&bytes)).unwrap();
            let message = packet.icmp().unwrap();
            black_box(message.echo().unwrap());
        });
        measure("icmpv4 verify", size, || {
            let packet = ipv4::Ipv4PacketRef::parse(black_box(&bytes)).unwrap();
            black_box(packet.icmp().unwrap().verify_checksum());
        });
        assert!(
            ipv4::Ipv4PacketRef::parse(&bytes)
                .unwrap()
                .icmp_verified()
                .is_some()
        );
        measure("ipv4 icmp manual verified", size, || {
            let packet = ipv4::Ipv4PacketRef::parse(black_box(&bytes)).unwrap();
            let message = packet.icmp().unwrap();
            assert!(packet.verify_header_checksum() && message.verify_checksum());
            black_box(message.echo().unwrap());
        });
        measure("ipv4 icmp verified", size, || {
            let packet = ipv4::Ipv4PacketRef::parse(black_box(&bytes)).unwrap();
            black_box(packet.icmp_verified().unwrap().echo().unwrap());
        });
        measure("ipv4 mutable ttl", size, || {
            let mut packet = ipv4::Ipv4PacketMut::parse(black_box(&mut bytes)).unwrap();
            packet.set_ttl(black_box(packet.view().ttl() ^ 1));
            black_box(packet.view());
        });
        measure("ipv4 incremental ttl", size, || {
            let mut packet = ipv4::Ipv4PacketMut::parse(black_box(&mut bytes)).unwrap();
            packet.set_ttl_incremental(black_box(packet.view().ttl() ^ 1));
            black_box(packet.view());
        });
        measure("ipv4 mutable source", size, || {
            let mut packet = ipv4::Ipv4PacketMut::parse(black_box(&mut bytes)).unwrap();
            let next = if packet.view().source() == v4 {
                alternate
            } else {
                v4
            };
            packet.set_source(black_box(next));
            black_box(packet.view());
        });
        measure("ipv4 incremental source", size, || {
            let mut packet = ipv4::Ipv4PacketMut::parse(black_box(&mut bytes)).unwrap();
            let next = if packet.view().source() == v4 {
                alternate
            } else {
                v4
            };
            packet.set_source_incremental(black_box(next));
            black_box(packet.view());
        });
        measure("checksum", size, || {
            black_box(model::checksum::checksum(black_box(&bytes), 0));
        });
        let payload = size - 40;
        ipv6::Ipv6PacketMut::encode(&mut bytes, payload, v6, v6, 58, 64).unwrap();
        measure("ipv6 decode", size, || {
            black_box(ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap());
        });
        measure("ipv6 encode", size, || {
            black_box(
                ipv6::Ipv6PacketMut::encode(black_box(&mut bytes), payload, v6, v6, 58, 64)
                    .unwrap(),
            );
        });
        measure("ipv6 + icmp encode", size, || {
            let mut packet =
                ipv6::Ipv6PacketMut::encode(black_box(&mut bytes), payload, v6, v6, 58, 64)
                    .unwrap();
            black_box(ipv6::icmp::encode_echo(
                packet.payload_mut(),
                false,
                1,
                2,
                v6,
                v6,
            ));
        });
        measure("ipv6 + icmp decode", size, || {
            let packet = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
            black_box(packet.icmp().unwrap().unwrap().echo().unwrap());
        });
        measure("icmpv6 verify", size, || {
            let packet = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
            black_box(packet.icmp().unwrap().unwrap().verify_checksum(v6, v6));
        });
        assert!(
            ipv6::Ipv6PacketRef::parse(&bytes)
                .unwrap()
                .icmp_verified(v6, v6)
                .unwrap()
                .is_some()
        );
        measure("ipv6 icmp manual verified", size, || {
            let packet = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
            let message = packet.icmp().unwrap().unwrap();
            assert!(message.verify_checksum(v6, v6));
            black_box(message.echo().unwrap());
        });
        measure("ipv6 icmp verified", size, || {
            let packet = ipv6::Ipv6PacketRef::parse(black_box(&bytes)).unwrap();
            black_box(
                packet
                    .icmp_verified(v6, v6)
                    .unwrap()
                    .unwrap()
                    .echo()
                    .unwrap(),
            );
        });
        measure("ipv6 mutable hop limit", size, || {
            let mut packet = ipv6::Ipv6PacketMut::parse(black_box(&mut bytes)).unwrap();
            packet.set_hop_limit(black_box(packet.view().hop_limit() ^ 1));
            black_box(packet.view());
        });
    }
}
