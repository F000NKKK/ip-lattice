use ip_lattice::{ipv4, ipv6, model};
use link_lattice::{ethernet, model::MacAddress};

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
fn frame_roundtrip() {
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0; 8]);
    let tags = [
        ethernet::VlanTag::new(ethernet::EtherType::SERVICE_VLAN, 100).unwrap(),
        ethernet::VlanTag::new(ethernet::EtherType::VLAN, 200).unwrap(),
    ];
    for depth in 0..=2 {
        for version in [4, 6] {
            let start = 14 + depth * 4;
            let mut bytes = vec![0x5a; start + 128 + 16];
            let base = bytes.as_ptr();
            COUNT.with(|count| count.set(Some(0)));
            let kind = if version == 4 {
                ethernet::EtherType::IPV4
            } else {
                ethernet::EtherType::IPV6
            };
            let payload = ethernet::encode_header(
                &mut bytes,
                MacAddress::new([2; 6]),
                MacAddress::new([4; 6]),
                &tags[..depth],
                kind,
            )
            .unwrap();
            if version == 4 {
                let mut ip = ipv4::Ipv4PacketMut::encode(payload, 108, v4, v4, 1, 64).unwrap();
                assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
            } else {
                let mut ip = ipv6::Ipv6PacketMut::encode(payload, 88, v6, v6, 58, 64).unwrap();
                assert!(ipv6::icmp::encode_echo(
                    ip.payload_mut(),
                    false,
                    1,
                    2,
                    v6,
                    v6
                ));
            }
            let owner = mem_materia::Buffer::new(bytes);
            let mut frame = ethernet::EthernetFrame::from_owner(owner).unwrap();
            {
                let mut view = frame.view_mut().unwrap();
                let inner = view.encapsulated_mut().unwrap();
                assert_eq!(inner.ether_type(), kind);
                let payload = inner.into_payload();
                assert_eq!(payload.as_ptr(), base.wrapping_add(start));
                if version == 4 {
                    let mut ip = ipv4::Ipv4PacketMut::parse(payload).unwrap();
                    ip.set_ttl_incremental(63);
                    assert!(ip.view().verify_header_checksum());
                    let message = ip.view().icmp().unwrap();
                    assert!(message.verify_checksum());
                    assert_eq!(message.echo().unwrap().2, &[0x5a; 100]);
                } else {
                    let mut ip = ipv6::Ipv6PacketMut::parse(payload).unwrap();
                    ip.set_hop_limit(63);
                    let message = ip.view().icmp().unwrap().unwrap();
                    assert!(message.verify_checksum(v6, v6));
                    assert_eq!(message.echo().unwrap().2, &[0x5a; 80]);
                }
            }
            let (bytes, range) = frame.into_owner().into_parts();
            assert_eq!(range, 0..start + 128 + 16);
            let allocations = COUNT.with(|count| count.replace(None).unwrap());
            assert_eq!(allocations, 0);
            assert_eq!(bytes.as_ptr(), base);
            assert_eq!(&bytes[start + 128..], &[0x5a; 16]);
        }
    }
}

#[test]
fn pooled_frame_returns_original_slot_without_allocating() {
    use mem_materia::native::SlabPool;

    let pool = SlabPool::new(Layout::from_size_align(192, 64).unwrap(), 1).unwrap();
    pooled_frame_roundtrip(&pool, |pool| pool.try_acquire().unwrap());
    pooled_frame_roundtrip(&pool, |pool| pool.try_borrow().unwrap());
}

fn pooled_frame_roundtrip<'a, B: AsRef<[u8]> + AsMut<[u8]>>(
    pool: &'a mem_materia::native::SlabPool,
    acquire: impl Fn(&'a mem_materia::native::SlabPool) -> B,
) {
    use mem_materia::Buffer;

    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0; 8]);
    let tags = [
        ethernet::VlanTag::new(ethernet::EtherType::SERVICE_VLAN, 100).unwrap(),
        ethernet::VlanTag::new(ethernet::EtherType::VLAN, 200).unwrap(),
    ];
    let mut lease = acquire(pool);
    let base = lease.as_ref().as_ptr();
    COUNT.with(|count| count.set(Some(0)));
    for _ in 0..64 {
        for depth in 0..=2 {
            for version in [4, 6] {
                assert!(pool.try_acquire().is_err());
                lease.as_mut().fill(0x5a);
                let start = 14 + depth * 4;
                let end = start + 128 + 16;
                let mut owner = Buffer::new(lease);
                owner.retain(0..end).unwrap();
                let kind = if version == 4 {
                    ethernet::EtherType::IPV4
                } else {
                    ethernet::EtherType::IPV6
                };
                let payload = ethernet::encode_header(
                    owner.as_mut(),
                    MacAddress::new([2; 6]),
                    MacAddress::new([4; 6]),
                    &tags[..depth],
                    kind,
                )
                .unwrap();
                if version == 4 {
                    let mut ip = ipv4::Ipv4PacketMut::encode(payload, 108, v4, v4, 1, 64).unwrap();
                    assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
                } else {
                    let mut ip = ipv6::Ipv6PacketMut::encode(payload, 88, v6, v6, 58, 64).unwrap();
                    assert!(ipv6::icmp::encode_echo(
                        ip.payload_mut(),
                        false,
                        1,
                        2,
                        v6,
                        v6
                    ));
                }
                let frame = match ethernet::EthernetFrame::from_owner(owner) {
                    Ok(frame) => frame,
                    Err(_) => panic!("encoded frame must be valid"),
                };
                let view = frame.view().unwrap();
                let inner = view.encapsulated().unwrap();
                assert_eq!(inner.ether_type(), kind);
                assert_eq!(inner.tags().len(), depth);
                assert_eq!(inner.payload().as_ptr(), base.wrapping_add(start));
                if version == 4 {
                    let ip = ipv4::Ipv4PacketRef::parse(inner.payload()).unwrap();
                    assert!(ip.verify_header_checksum());
                    assert!(ip.icmp().unwrap().verify_checksum());
                } else {
                    let ip = ipv6::Ipv6PacketRef::parse(inner.payload()).unwrap();
                    assert!(ip.icmp().unwrap().unwrap().verify_checksum(v6, v6));
                }
                let (returned, range) = frame.into_owner().into_parts();
                assert_eq!(range, 0..end);
                assert_eq!(returned.as_ref().as_ptr(), base);
                assert!(returned.as_ref()[start + 128..].iter().all(|&b| b == 0x5a));
                drop(returned);
                lease = acquire(pool);
                assert_eq!(lease.as_ref().as_ptr(), base);
            }
        }
    }
    drop(lease);
    let allocations = COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(allocations, 0);
}

#[test]
fn checksum_borrows_materia_chain_without_allocations() {
    use ip_lattice::model::checksum::{Checksum, checksum};
    use mem_materia::{BufferChain, Segment};

    let mut chain = BufferChain::new(9, 3);
    let first = vec![1, 2, 3];
    let second = vec![4, 5];
    let third = vec![6, 7, 8, 9];
    let pointers = [first.as_ptr(), second.as_ptr(), third.as_ptr()];
    for owner in [first, second, third] {
        assert!(chain.push(Segment::new(owner)).is_ok());
    }
    let expected = checksum(&[1, 2, 3, 4, 5, 6, 7, 8, 9], u64::MAX);
    COUNT.with(|count| count.set(Some(0)));
    let mut stream = Checksum::new(u64::MAX);
    stream.update_segments(chain.chunks());
    assert_eq!(stream.finish(), expected);
    assert_eq!(chain.len(), 9);
    assert_eq!(chain.segment_count(), 3);
    for (chunk, pointer) in chain.chunks().zip(pointers) {
        assert_eq!(chunk.as_ptr(), pointer);
    }
    let allocations = COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(allocations, 0);
}

#[test]
fn ndp_pooled_roundtrip() {
    use ipv6::icmp::ndp::{self, MessageFields, MessageKind};
    use mem_materia::{Buffer, native::SlabPool};

    let pool = SlabPool::new(Layout::from_size_align(128, 64).unwrap(), 1).unwrap();
    let source = model::Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
    let destination = model::Ipv6Address::new([0xff02, 0, 0, 0, 0, 0, 0, 2]);
    let tags = [
        ethernet::VlanTag::new(ethernet::EtherType::SERVICE_VLAN, 100).unwrap(),
        ethernet::VlanTag::new(ethernet::EtherType::VLAN, 200).unwrap(),
    ];
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    COUNT.with(|count| count.set(Some(0)));
    for _ in 0..64 {
        for depth in 0..=2 {
            let start = 14 + depth * 4;
            let end = start + 56 + 16;
            lease.as_mut().fill(0x5a);
            let mut owner = Buffer::new(lease);
            owner.retain(0..end).unwrap();
            let payload = ethernet::encode_header(
                owner.as_mut(),
                MacAddress::new([0x33, 0x33, 0, 0, 0, 2]),
                MacAddress::new([2; 6]),
                &tags[..depth],
                ethernet::EtherType::IPV6,
            )
            .unwrap();
            let mut ip = ipv6::Ipv6PacketMut::encode(payload, 16, source, destination, 58, 255)
                .unwrap();
            let message = ip.payload_mut();
            message[10..16].fill(2);
            assert!(ndp::encode_link_layer_address(&mut message[8..], false));
            assert!(ndp::encode_message(
                message,
                MessageFields::RouterSolicitation,
                source,
                destination,
            ));
            let frame = match ethernet::EthernetFrame::from_owner(owner) {
                Ok(frame) => frame,
                Err(_) => panic!("encoded frame must be valid"),
            };
            let view = frame.view().unwrap();
            let inner = view.encapsulated().unwrap();
            assert_eq!(inner.payload().as_ptr(), base.wrapping_add(start));
            let ip = ipv6::Ipv6PacketRef::parse(inner.payload()).unwrap();
            let message = ndp::validate_packet(&ip, source, destination).unwrap().unwrap();
            assert_eq!(message.kind(), MessageKind::RouterSolicitation);
            assert_eq!(message.bytes().as_ptr(), base.wrapping_add(start + 40));
            let option = message.options().next().unwrap().unwrap();
            assert_eq!(option.link_layer_address(), Some(&[2; 6][..]));
            assert_eq!(option.bytes().as_ptr(), base.wrapping_add(start + 48));
            let (returned, range) = frame.into_owner().into_parts();
            assert_eq!(range, 0..end);
            assert_eq!(returned.as_ref().as_ptr(), base);
            assert_eq!(&returned.as_ref()[start + 56..end], &[0x5a; 16]);
            drop(returned);
            lease = pool.try_acquire().unwrap();
            assert_eq!(lease.as_ref().as_ptr(), base);
        }
    }
    drop(lease);
    assert_eq!(COUNT.with(|count| count.replace(None).unwrap()), 0);
}

#[test]
fn extended_icmp_pooled_roundtrip() {
    use mem_materia::{Buffer, native::SlabPool};
    use model::icmp_extension::encode_object;

    let pool = SlabPool::new(Layout::from_size_align(256, 64).unwrap(), 1).unwrap();
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    let tags = [
        ethernet::VlanTag::new(ethernet::EtherType::SERVICE_VLAN, 100).unwrap(),
        ethernet::VlanTag::new(ethernet::EtherType::VLAN, 200).unwrap(),
    ];
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    COUNT.with(|count| count.set(Some(0)));
    for _ in 0..64 {
        for depth in 0..=2 {
            for version in [4, 6] {
                let start = 14 + depth * 4;
                let header_len = if version == 4 { 20 } else { 40 };
                let end = start + header_len + 144 + 16;
                lease.as_mut().fill(0x5a);
                let mut owner = Buffer::new(lease);
                owner.retain(0..end).unwrap();
                let kind = if version == 4 {
                    ethernet::EtherType::IPV4
                } else {
                    ethernet::EtherType::IPV6
                };
                let payload = ethernet::encode_header(
                    owner.as_mut(),
                    MacAddress::new([2; 6]),
                    MacAddress::new([4; 6]),
                    &tags[..depth],
                    kind,
                )
                .unwrap();
                if version == 4 {
                    let mut ip = ipv4::Ipv4PacketMut::encode(payload, 144, v4, v4, 1, 64).unwrap();
                    let message = ip.payload_mut();
                    assert!(ipv4::icmp::encode_time_exceeded(message, 0));
                    assert!(encode_object(&mut message[136..], 1, 1));
                    assert!(ipv4::icmp::encode_extended_quote(message, 128));
                } else {
                    let mut ip = ipv6::Ipv6PacketMut::encode(payload, 144, v6, v6, 58, 64).unwrap();
                    let message = ip.payload_mut();
                    assert!(ipv6::icmp::encode_time_exceeded(message, 0, v6, v6));
                    assert!(encode_object(&mut message[136..], 1, 1));
                    assert!(ipv6::icmp::encode_extended_quote(message, 128, v6, v6));
                }
                let frame = match ethernet::EthernetFrame::from_owner(owner) {
                    Ok(frame) => frame,
                    Err(_) => panic!("encoded frame must be valid"),
                };
                let view = frame.view().unwrap();
                let inner = view.encapsulated().unwrap();
                assert_eq!(inner.payload().as_ptr(), base.wrapping_add(start));
                let (quote, extension) = if version == 4 {
                    let ip = ipv4::Ipv4PacketRef::parse(inner.payload()).unwrap();
                    assert!(ip.verify_header_checksum());
                    let message = ip.icmp().unwrap();
                    assert!(message.verify_checksum());
                    message.extended_quote().unwrap()
                } else {
                    let ip = ipv6::Ipv6PacketRef::parse(inner.payload()).unwrap();
                    let message = ip.icmp().unwrap().unwrap();
                    assert!(message.verify_checksum(v6, v6));
                    message.extended_quote().unwrap()
                };
                assert_eq!(quote, &[0x5a; 128]);
                assert_eq!(quote.as_ptr(), base.wrapping_add(start + header_len + 8));
                let object = extension.object_views().next().unwrap();
                assert_eq!(
                    object.bytes().as_ptr(),
                    base.wrapping_add(start + header_len + 140)
                );
                assert_eq!(object.payload(), &[0x5a; 4]);
                let (returned, range) = frame.into_owner().into_parts();
                assert_eq!(range, 0..end);
                assert_eq!(returned.as_ref().as_ptr(), base);
                assert_eq!(&returned.as_ref()[end - 16..end], &[0x5a; 16]);
                drop(returned);
                lease = pool.try_acquire().unwrap();
                assert_eq!(lease.as_ref().as_ptr(), base);
            }
        }
    }
    drop(lease);
    assert_eq!(COUNT.with(|count| count.replace(None).unwrap()), 0);
}
