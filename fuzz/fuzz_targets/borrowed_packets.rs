#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/ip-lattice/tests/support/packet_contract.rs"]
mod packet_contract;

fuzz_target!(|input: &[u8]| {
    packet_contract::check_packets(input);

    // Keep length fields valid in additional runs so mutations explore
    // both protocol families and the IPv6 extension walker.
    if input.len() >= 20 {
        let mut v4 = input[..input.len().min(usize::from(u16::MAX))].to_vec();
        let length = v4.len() as u16;
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&length.to_be_bytes());
        packet_contract::check_packets(&v4);
    }
    if input.len() >= 40 {
        let mut v6 = input[..input.len().min(40 + usize::from(u16::MAX))].to_vec();
        let length = (v6.len() - 40) as u16;
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&length.to_be_bytes());
        packet_contract::check_packets(&v6);
    }
});
