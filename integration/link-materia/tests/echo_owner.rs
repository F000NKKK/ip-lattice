//! External consumer of published Link and Materia releases.
use ip_lattice::{IpPacket, IpPacketMut, ipv4, ipv6, model};
use link_lattice::ethernet::{EtherType, EthernetFrame};
use mem_materia::native::SlabPool;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

struct CountingAllocator;

fn record() {
    let _ = COUNT.try_with(|count| {
        if let Some(value) = count.get() {
            count.set(Some(value + 1));
        }
    });
}

// SAFETY: all allocation operations forward the original arguments to System.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record();
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn echo_round_trip_through_link_and_ip_returns_the_original_pool_slot() {
    let v4_source = model::Ipv4Address::new(192, 0, 2, 1);
    let v4_destination = model::Ipv4Address::new(192, 0, 2, 2);
    let v6_source = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    let v6_destination = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    let mac_source = link_lattice::model::MacAddress::new([2, 0, 0, 0, 0, 1]);
    let mac_destination = link_lattice::model::MacAddress::new([2, 0, 0, 0, 0, 2]);
    let pool = SlabPool::new(Layout::from_size_align(128, 64).unwrap(), 1).unwrap();
    for (version, offset, header, ether_type) in
        [(4, 14, 20, EtherType::IPV4), (6, 22, 40, EtherType::IPV6)]
    {
        let wire_end = offset + header + 11;
        let mut lease = pool.try_acquire().unwrap();
        let base = lease.as_ref().as_ptr();
        let bytes = lease.as_mut();
        bytes.fill(0xa5);
        let link: &[u8] = if version == 4 {
            &[0x08, 0x00]
        } else {
            &[0x88, 0xa8, 0, 17, 0x81, 0, 0, 42, 0x86, 0xdd]
        };
        bytes[..6].copy_from_slice(&mac_destination.octets());
        bytes[6..12].copy_from_slice(&mac_source.octets());
        bytes[12..offset].copy_from_slice(link);
        bytes[wire_end - 3..wire_end].copy_from_slice(&[7, 8, 9]);
        if version == 4 {
            let mut ip = ipv4::Ipv4PacketMut::encode(
                &mut bytes[offset..],
                11,
                v4_source,
                v4_destination,
                1,
                64,
            )
            .unwrap();
            assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
        } else {
            let mut ip = ipv6::Ipv6PacketMut::encode(
                &mut bytes[offset..],
                11,
                v6_source,
                v6_destination,
                58,
                64,
            )
            .unwrap();
            assert!(ipv6::icmp::encode_echo(
                ip.payload_mut(),
                false,
                1,
                2,
                v6_source,
                v6_destination
            ));
        }

        COUNT.with(|count| count.set(Some(0)));
        let Ok(mut frame) = EthernetFrame::from_owner(lease) else {
            panic!("valid Ethernet frame")
        };
        {
            let mut view = frame.view_mut().unwrap();
            let inner = view.encapsulated_mut_bounded(2).unwrap();
            assert_eq!(inner.ether_type(), ether_type);
            let payload = inner.into_payload();
            assert_eq!(payload.as_ptr(), base.wrapping_add(offset));
            let mut packet = IpPacket::from_owner(payload).unwrap();
            {
                let mut view = packet.view_mut().unwrap();
                assert_eq!(
                    view.payload_mut().as_ptr(),
                    base.wrapping_add(offset + header)
                );
                match view {
                    IpPacketMut::V4(mut ip) => {
                        let mut msg = ipv4::icmp::MessageMut::parse(ip.payload_mut()).unwrap();
                        assert!(msg.reply_to_echo());
                        ip.set_source_incremental(v4_destination);
                        ip.set_destination_incremental(v4_source);
                        let reply = ip.view();
                        assert_eq!(
                            (reply.source(), reply.destination()),
                            (v4_destination, v4_source)
                        );
                        assert!(reply.verify_header_checksum());
                        let message = reply.icmp().unwrap();
                        assert_eq!(message.message_type(), 0);
                        assert_eq!(message.echo(), Some((1, 2, &[7, 8, 9][..])));
                        assert!(message.verify_checksum());
                    }
                    IpPacketMut::V6(mut ip) => {
                        let mut msg = ipv6::icmp::MessageMut::parse(ip.payload_mut()).unwrap();
                        assert!(msg.reply_to_echo(v6_source, v6_destination));
                        ip.set_source(v6_destination);
                        ip.set_destination(v6_source);
                        let reply = ip.view();
                        assert_eq!(
                            (reply.source(), reply.destination()),
                            (v6_destination, v6_source)
                        );
                        let message = reply.icmp().unwrap().unwrap();
                        assert_eq!(message.message_type(), 129);
                        assert_eq!(message.echo(), Some((1, 2, &[7, 8, 9][..])));
                        assert!(message.verify_checksum(v6_destination, v6_source));
                    }
                }
            }
            assert_eq!(packet.into_owner().as_ptr(), base.wrapping_add(offset));
            view.set_destination(mac_source);
            view.set_source(mac_destination);
        }
        let lease = frame.into_owner();
        let allocations = COUNT.with(|count| count.replace(None).unwrap());
        assert_eq!(allocations, 0);
        assert_eq!(lease.as_ref().as_ptr(), base);
        assert_eq!(&lease.as_ref()[..6], &mac_source.octets());
        assert_eq!(&lease.as_ref()[6..12], &mac_destination.octets());
        assert_eq!(&lease.as_ref()[12..offset], link);
        assert_eq!(&lease.as_ref()[wire_end..], &[0xa5; 128][wire_end..]);
        assert!(pool.try_acquire().is_err());
        drop(lease);
        assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
    }
}

#[test]
fn rejected_frames_and_packets_keep_their_pool_slots() {
    // An undersized frame is returned by the owning constructor.
    let pool = SlabPool::new(Layout::from_size_align(13, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    lease.as_mut().fill(0xa5);
    let base = lease.as_ref().as_ptr();
    COUNT.with(|count| count.set(Some(0)));
    let Err((_, lease)) = EthernetFrame::from_owner(lease) else {
        panic!("undersized Ethernet frame must be rejected");
    };
    assert_eq!(lease.as_ref().as_ptr(), base);
    assert_eq!(lease.as_ref(), &[0xa5; 13]);
    assert!(pool.try_acquire().is_err());
    drop(lease);
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);

    // Link accepts this Ethernet envelope, but the explicit IPv4 parser
    // must reject its IPv6 payload without changing the enclosing frame.
    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let original = {
        let bytes = lease.as_mut();
        bytes.fill(0xa5);
        bytes[12..14].copy_from_slice(&[0x08, 0x00]);
        let addr = model::Ipv6Address::new([0; 8]);
        ipv6::Ipv6PacketMut::encode(&mut bytes[14..], 0, addr, addr, 59, 64).unwrap();
        <[u8; 64]>::try_from(&bytes[..]).unwrap()
    };
    let base = lease.as_ref().as_ptr();
    COUNT.with(|count| count.set(Some(0)));
    let Ok(mut frame) = EthernetFrame::from_owner(lease) else {
        panic!("valid Ethernet envelope");
    };
    {
        let mut frame_view = frame.view_mut().unwrap();
        let inner = frame_view.encapsulated_mut_bounded(0).unwrap();
        assert_eq!(inner.ether_type(), EtherType::IPV4);
        let payload = inner.into_payload();
        assert!(ip_lattice::IpPacketMut::parse_v4(&mut *payload).is_err());
        assert_eq!(payload.as_ptr(), base.wrapping_add(14));
    }
    let lease = frame.into_owner();
    assert_eq!(lease.as_ref().as_ptr(), base);
    assert_eq!(lease.as_ref(), &original);
    assert!(pool.try_acquire().is_err());
    drop(lease);
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}

#[test]
fn reassembly_uses_original_materia_slot_without_allocations() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{DatagramFragment, TimedAssembly};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 56];
    first[0] = 0x60;
    first[5] = 16;
    first[6] = 44;
    first[40] = 17;
    first[43] = 1;
    first[48..].fill(42);
    let mut last = first;
    last[43] = 8;
    last[48..].fill(77);
    let first = IpPacketRef::parse(&first).unwrap();
    let last = IpPacketRef::parse(&last).unwrap();
    let mut header = [0; 40];

    COUNT.with(|count| count.set(Some(0)));
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = TimedAssembly::<2>::new(a.key(), 100, lease.as_mut());
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header[6], 17);
    }
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    assert!(pool.try_acquire().is_err());
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}

#[test]
fn ethernet_ipv4_fragments_reassemble_in_materia_slot() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{DatagramFragment, TimedAssembly};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 42];
    first[12..14].copy_from_slice(&[8, 0]);
    first[14] = 0x45;
    first[17] = 28;
    first[20] = 0x20;
    first[22] = 64;
    first[23] = 17;
    first[34..].fill(42);
    let mut last = first;
    last[20] = 0;
    last[21] = 1;
    last[34..].fill(77);
    let mut header = [0; 36];

    COUNT.with(|count| count.set(Some(0)));
    let mut first = EthernetFrame::from_owner(first).ok().unwrap();
    let mut last = EthernetFrame::from_owner(last).ok().unwrap();
    let mut first_view = first.view_mut().unwrap();
    let mut last_view = last.view_mut().unwrap();
    let first_inner = first_view.encapsulated_mut_bounded(0).unwrap();
    let last_inner = last_view.encapsulated_mut_bounded(0).unwrap();
    assert_eq!(first_inner.ether_type(), EtherType::IPV4);
    assert_eq!(last_inner.ether_type(), EtherType::IPV4);
    let first_bytes = first_inner.into_payload();
    let last_bytes = last_inner.into_payload();
    let first = IpPacketRef::parse(&first_bytes).unwrap();
    let last = IpPacketRef::parse(&last_bytes).unwrap();
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = TimedAssembly::<2>::new(a.key(), 100, lease.as_mut());
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 20);
        assert_eq!(packet.header[2..4], [0, 36]);
    }
    header[20..36].copy_from_slice(&lease.as_ref()[..16]);
    assert!(
        ipv4::Ipv4PacketRef::parse(&header)
            .unwrap()
            .verify_header_checksum()
    );
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}

#[test]
fn qinq_ipv6_fragments_reassemble_in_materia_slot() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{DatagramFragment, TimedAssembly};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 78];
    first[12..22].copy_from_slice(&[0x88, 0xa8, 0, 17, 0x81, 0, 0, 42, 0x86, 0xdd]);
    first[22] = 0x60;
    first[27] = 16;
    first[28] = 44;
    first[62] = 17;
    first[65] = 1;
    first[70..].fill(42);
    let mut last = first;
    last[65] = 8;
    last[70..].fill(77);
    let mut header = [0; 40];

    COUNT.with(|count| count.set(Some(0)));
    let mut first = EthernetFrame::from_owner(first).ok().unwrap();
    let mut last = EthernetFrame::from_owner(last).ok().unwrap();
    let mut first_view = first.view_mut().unwrap();
    let mut last_view = last.view_mut().unwrap();
    let first_inner = first_view.encapsulated_mut_bounded(2).unwrap();
    let last_inner = last_view.encapsulated_mut_bounded(2).unwrap();
    assert_eq!(first_inner.ether_type(), EtherType::IPV6);
    assert_eq!(last_inner.ether_type(), EtherType::IPV6);
    let first_bytes = first_inner.into_payload();
    let last_bytes = last_inner.into_payload();
    let first = IpPacketRef::parse(&first_bytes).unwrap();
    let last = IpPacketRef::parse(&last_bytes).unwrap();
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = TimedAssembly::<2>::new(a.key(), 100, lease.as_mut());
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 40);
        assert_eq!(packet.header[4..6], [0, 16]);
        assert_eq!(packet.header[6], 17);
    }
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}

#[test]
fn discarded_reassembly_releases_materia_slot_without_allocations() {
    use ip_lattice::reassembly::{DatagramKey, FragmentRange, ReassemblyTable, TimedAssembly};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let key = DatagramKey::V4 {
        source: model::Ipv4Address::new(192, 0, 2, 1),
        destination: model::Ipv4Address::new(192, 0, 2, 2),
        protocol: 17,
        identification: 1,
    };
    let range = FragmentRange::new(0, 8, true, 64).unwrap();
    COUNT.with(|count| count.set(Some(0)));
    {
        let mut table = ReassemblyTable::<1, 2>::new();
        assert!(
            table
                .register(TimedAssembly::new(key, 100, lease.as_mut()))
                .is_ok()
        );
        let entry = table.get_mut(key).unwrap();
        entry.insert(key, 1, range, &[42; 8]).unwrap();
        assert!(entry.insert(key, 2, range, &[77; 8]).is_err());
        assert!(table.remove(key).is_none());
        let buffer = table.take_discarded().unwrap().into_buffer();
        assert_eq!(buffer.as_ptr(), base);
        assert_eq!(&buffer[..8], &[42; 8]);
        assert!(
            table
                .register(TimedAssembly::new(key, 200, buffer))
                .is_err()
        );
    }
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
}

#[test]
fn bitmap_reassembly_uses_original_materia_slot_without_allocations() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{BitmapAssembly, BitmapTimedAssembly, DatagramFragment};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 56];
    first[0] = 0x60;
    first[5] = 16;
    first[6] = 44;
    first[40] = 17;
    first[43] = 1;
    first[48..].fill(42);
    let mut last = first;
    last[43] = 8;
    last[48..].fill(77);
    let first = IpPacketRef::parse(&first).unwrap();
    let last = IpPacketRef::parse(&last).unwrap();
    let mut header = [0; 40];

    COUNT.with(|count| count.set(Some(0)));
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = BitmapTimedAssembly::with_assembly(a.key(), 100, BitmapAssembly::new(lease.as_mut()));
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header[6], 17);
    }
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    assert!(pool.try_acquire().is_err());
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}


#[test]
fn bitmap_ethernet_ipv4_fragments_reassemble_in_materia_slot() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{BitmapAssembly, BitmapTimedAssembly, DatagramFragment};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 42];
    first[12..14].copy_from_slice(&[8, 0]);
    first[14] = 0x45;
    first[17] = 28;
    first[20] = 0x20;
    first[22] = 64;
    first[23] = 17;
    first[34..].fill(42);
    let mut last = first;
    last[20] = 0;
    last[21] = 1;
    last[34..].fill(77);
    let mut header = [0; 36];

    COUNT.with(|count| count.set(Some(0)));
    let mut first = EthernetFrame::from_owner(first).ok().unwrap();
    let mut last = EthernetFrame::from_owner(last).ok().unwrap();
    let mut first_view = first.view_mut().unwrap();
    let mut last_view = last.view_mut().unwrap();
    let first_inner = first_view.encapsulated_mut_bounded(0).unwrap();
    let last_inner = last_view.encapsulated_mut_bounded(0).unwrap();
    assert_eq!(first_inner.ether_type(), EtherType::IPV4);
    assert_eq!(last_inner.ether_type(), EtherType::IPV4);
    let first_bytes = first_inner.into_payload();
    let last_bytes = last_inner.into_payload();
    let first = IpPacketRef::parse(&first_bytes).unwrap();
    let last = IpPacketRef::parse(&last_bytes).unwrap();
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = BitmapTimedAssembly::with_assembly(a.key(), 100, BitmapAssembly::new(lease.as_mut()));
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 20);
        assert_eq!(packet.header[2..4], [0, 36]);
    }
    header[20..36].copy_from_slice(&lease.as_ref()[..16]);
    assert!(
        ipv4::Ipv4PacketRef::parse(&header)
            .unwrap()
            .verify_header_checksum()
    );
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}


#[test]
fn bitmap_qinq_ipv6_fragments_reassemble_in_materia_slot() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{BitmapAssembly, BitmapTimedAssembly, DatagramFragment};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 78];
    first[12..22].copy_from_slice(&[0x88, 0xa8, 0, 17, 0x81, 0, 0, 42, 0x86, 0xdd]);
    first[22] = 0x60;
    first[27] = 16;
    first[28] = 44;
    first[62] = 17;
    first[65] = 1;
    first[70..].fill(42);
    let mut last = first;
    last[65] = 8;
    last[70..].fill(77);
    let mut header = [0; 40];

    COUNT.with(|count| count.set(Some(0)));
    let mut first = EthernetFrame::from_owner(first).ok().unwrap();
    let mut last = EthernetFrame::from_owner(last).ok().unwrap();
    let mut first_view = first.view_mut().unwrap();
    let mut last_view = last.view_mut().unwrap();
    let first_inner = first_view.encapsulated_mut_bounded(2).unwrap();
    let last_inner = last_view.encapsulated_mut_bounded(2).unwrap();
    assert_eq!(first_inner.ether_type(), EtherType::IPV6);
    assert_eq!(last_inner.ether_type(), EtherType::IPV6);
    let first_bytes = first_inner.into_payload();
    let last_bytes = last_inner.into_payload();
    let first = IpPacketRef::parse(&first_bytes).unwrap();
    let last = IpPacketRef::parse(&last_bytes).unwrap();
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = BitmapTimedAssembly::with_assembly(a.key(), 100, BitmapAssembly::new(lease.as_mut()));
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 40);
        assert_eq!(packet.header[4..6], [0, 16]);
        assert_eq!(packet.header[6], 17);
    }
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}

#[test]
fn compact_reassembly_uses_original_materia_slot_without_allocations() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{CompactAssembly, CompactTimedAssembly, DatagramFragment};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 56];
    first[0] = 0x60;
    first[5] = 16;
    first[6] = 44;
    first[40] = 17;
    first[43] = 1;
    first[48..].fill(42);
    let mut last = first;
    last[43] = 8;
    last[48..].fill(77);
    let first = IpPacketRef::parse(&first).unwrap();
    let last = IpPacketRef::parse(&last).unwrap();
    let mut header = [0; 40];

    COUNT.with(|count| count.set(Some(0)));
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = CompactTimedAssembly::<2>::with_assembly(a.key(), 100, CompactAssembly::new(lease.as_mut()));
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header[6], 17);
    }
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    assert!(pool.try_acquire().is_err());
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}

#[test]
fn compact_ethernet_ipv4_fragments_reassemble_in_materia_slot() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{CompactAssembly, CompactTimedAssembly, DatagramFragment};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 42];
    first[12..14].copy_from_slice(&[8, 0]);
    first[14] = 0x45;
    first[17] = 28;
    first[20] = 0x20;
    first[22] = 64;
    first[23] = 17;
    first[34..].fill(42);
    let mut last = first;
    last[20] = 0;
    last[21] = 1;
    last[34..].fill(77);
    let mut header = [0; 36];

    COUNT.with(|count| count.set(Some(0)));
    let mut first = EthernetFrame::from_owner(first).ok().unwrap();
    let mut last = EthernetFrame::from_owner(last).ok().unwrap();
    let mut first_view = first.view_mut().unwrap();
    let mut last_view = last.view_mut().unwrap();
    let first_inner = first_view.encapsulated_mut_bounded(0).unwrap();
    let last_inner = last_view.encapsulated_mut_bounded(0).unwrap();
    assert_eq!(first_inner.ether_type(), EtherType::IPV4);
    assert_eq!(last_inner.ether_type(), EtherType::IPV4);
    let first_bytes = first_inner.into_payload();
    let last_bytes = last_inner.into_payload();
    let first = IpPacketRef::parse(&first_bytes).unwrap();
    let last = IpPacketRef::parse(&last_bytes).unwrap();
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = CompactTimedAssembly::<2>::with_assembly(a.key(), 100, CompactAssembly::new(lease.as_mut()));
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 20);
        assert_eq!(packet.header[2..4], [0, 36]);
    }
    header[20..36].copy_from_slice(&lease.as_ref()[..16]);
    assert!(
        ipv4::Ipv4PacketRef::parse(&header)
            .unwrap()
            .verify_header_checksum()
    );
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}

#[test]
fn compact_qinq_ipv6_fragments_reassemble_in_materia_slot() {
    use ip_lattice::IpPacketRef;
    use ip_lattice::reassembly::{CompactAssembly, CompactTimedAssembly, DatagramFragment};

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let mut first = [0u8; 78];
    first[12..22].copy_from_slice(&[0x88, 0xa8, 0, 17, 0x81, 0, 0, 42, 0x86, 0xdd]);
    first[22] = 0x60;
    first[27] = 16;
    first[28] = 44;
    first[62] = 17;
    first[65] = 1;
    first[70..].fill(42);
    let mut last = first;
    last[65] = 8;
    last[70..].fill(77);
    let mut header = [0; 40];

    COUNT.with(|count| count.set(Some(0)));
    let mut first = EthernetFrame::from_owner(first).ok().unwrap();
    let mut last = EthernetFrame::from_owner(last).ok().unwrap();
    let mut first_view = first.view_mut().unwrap();
    let mut last_view = last.view_mut().unwrap();
    let first_inner = first_view.encapsulated_mut_bounded(2).unwrap();
    let last_inner = last_view.encapsulated_mut_bounded(2).unwrap();
    assert_eq!(first_inner.ether_type(), EtherType::IPV6);
    assert_eq!(last_inner.ether_type(), EtherType::IPV6);
    let first_bytes = first_inner.into_payload();
    let last_bytes = last_inner.into_payload();
    let first = IpPacketRef::parse(&first_bytes).unwrap();
    let last = IpPacketRef::parse(&last_bytes).unwrap();
    let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
    let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
    {
        let mut assembly = CompactTimedAssembly::<2>::with_assembly(a.key(), 100, CompactAssembly::new(lease.as_mut()));
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), base);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 40);
        assert_eq!(packet.header[4..6], [0, 16]);
        assert_eq!(packet.header[6], 17);
    }
    assert_eq!(COUNT.with(|count| count.replace(None)), Some(0));
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}
