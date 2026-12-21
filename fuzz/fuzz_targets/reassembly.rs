#![no_main]

#[path = "../../crates/ip-lattice/benches/support/bitmap.rs"]
mod bitmap;

use bitmap::BitmapAssembly;
use ip_lattice::reassembly::{Assembly, FragmentRange};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut left = [0u8; 512];
    let mut right = [0u8; 512];
    {
        let mut list = Assembly::<64>::new(&mut left);
        let mut bitmap = BitmapAssembly::new(&mut right);
        for chunk in data.chunks_exact(4).take(64) {
            let offset = u16::from(chunk[0] % 64);
            let more = chunk[1] & 1 != 0;
            let len = if more {
                8 * (1 + usize::from(chunk[2] % 8))
            } else {
                1 + usize::from(chunk[2] % 64)
            };
            let Ok(range) = FragmentRange::new(offset, len, more, 512) else {
                continue;
            };
            let payload = [chunk[3]; 64];
            let a = list.insert(range, &payload[..len]);
            let b = bitmap.insert(range, &payload[..len]);
            assert_eq!(a.is_ok(), b.is_ok());
            assert_eq!(list.complete(), bitmap.complete());
        }
    }
    assert_eq!(left, right);
});
