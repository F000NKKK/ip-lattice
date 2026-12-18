//! Isolated allocation regression test for the IP and ICMP hot path.
use ip_lattice::{IpPacket, ipv4, ipv6, model};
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
fn ip_icmp_owner_round_trip_has_no_heap_allocations() {
    let v4 = model::Ipv4Address::new(192, 0, 2, 1);
    let v6 = model::Ipv6Address::new([0; 8]);
    for version in [4, 6] {
        let mut bytes = vec![42; 128];
        let ptr = bytes.as_ptr();
        COUNT.with(|count| count.set(Some(0)));
        if version == 4 {
            let mut ip = ipv4::Ipv4PacketMut::encode(&mut bytes, 108, v4, v4, 1, 64).unwrap();
            assert!(ipv4::icmp::encode_echo(ip.payload_mut(), false, 1, 2));
            assert!(ip.view().icmp().unwrap().verify_checksum());
        } else {
            let mut ip = ipv6::Ipv6PacketMut::encode(&mut bytes, 88, v6, v6, 58, 64).unwrap();
            assert!(ipv6::icmp::encode_echo(
                ip.payload_mut(),
                false,
                1,
                2,
                v6,
                v6
            ));
            assert!(ip.view().icmp().unwrap().unwrap().verify_checksum(v6, v6));
        }
        let mut owner = IpPacket::from_owner(bytes).unwrap();
        assert_eq!(owner.view_mut().unwrap().view().bytes().as_ptr(), ptr);
        let bytes = owner.into_owner();
        let allocations = COUNT.with(|count| count.replace(None).unwrap());
        assert_eq!(bytes.as_ptr(), ptr);
        assert_eq!(allocations, 0);
    }
}
