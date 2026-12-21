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
