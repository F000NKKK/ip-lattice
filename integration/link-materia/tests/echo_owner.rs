//! External consumer of published Link and Materia releases.
use ip_lattice::{IpPacket, ipv4, ipv6, model};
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
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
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
        bytes[12..offset].copy_from_slice(link);
        bytes[wire_end - 3..wire_end].copy_from_slice(&[7, 8, 9]);
        if version == 4 {
            let mut ip =
                ipv4::Ipv4PacketMut::encode(&mut bytes[offset..], 11, v4, v4, 1, 64).unwrap();
            assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
        } else {
            let mut ip =
                ipv6::Ipv6PacketMut::encode(&mut bytes[offset..], 11, v6, v6, 58, 64).unwrap();
            assert!(ipv6::icmp::encode_echo(
                ip.payload_mut(),
                false,
                1,
                2,
                v6,
                v6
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
                if version == 4 {
                    let mut msg = ipv4::icmp::MessageMut::parse(view.payload_mut()).unwrap();
                    msg.echo_data_mut().unwrap()[0] = 42;
                    msg.update_checksum();
                    assert!(msg.view().verify_checksum());
                    assert_eq!(msg.view().echo().unwrap().2, &[42, 8, 9]);
                } else {
                    let mut msg = ipv6::icmp::MessageMut::parse(view.payload_mut()).unwrap();
                    msg.echo_data_mut().unwrap()[0] = 42;
                    msg.update_checksum(v6, v6);
                    assert!(msg.view().verify_checksum(v6, v6));
                    assert_eq!(msg.view().echo().unwrap().2, &[42, 8, 9]);
                }
            }
            assert_eq!(packet.into_owner().as_ptr(), base.wrapping_add(offset));
        }
        let lease = frame.into_owner();
        let allocations = COUNT.with(|count| count.replace(None).unwrap());
        assert_eq!(allocations, 0);
        assert_eq!(lease.as_ref().as_ptr(), base);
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
