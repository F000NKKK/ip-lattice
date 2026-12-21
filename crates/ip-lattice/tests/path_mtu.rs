use ip_lattice::{
    IpPacketRef, ipv4, ipv6,
    model::{Ipv4Address, Ipv6Address},
    path_mtu::{FeedbackError, PathError, PathMtu, Update},
};

const V4_LOCAL: Ipv4Address = Ipv4Address::new(192, 0, 2, 1);
const V4_REMOTE: Ipv4Address = Ipv4Address::new(198, 51, 100, 2);
const V4_ROUTER: Ipv4Address = Ipv4Address::new(192, 0, 2, 254);
const V6_LOCAL: Ipv6Address = Ipv6Address::new([0x2001, 0xdb8, 1, 0, 0, 0, 0, 1]);
const V6_REMOTE: Ipv6Address = Ipv6Address::new([0x2001, 0xdb8, 2, 0, 0, 0, 0, 2]);
const V6_ROUTER: Ipv6Address = Ipv6Address::new([0x2001, 0xdb8, 1, 0, 0, 0, 0, 254]);

fn outgoing_v4() -> [u8; 1500] {
    let mut buffer = [0; 1500];
    let mut view =
        ipv4::Ipv4PacketMut::encode(&mut buffer, 1480, V4_LOCAL, V4_REMOTE, 17, 64).unwrap();
    // Source port, destination port, UDP length and omitted IPv4 checksum.
    view.payload_mut()[..8].copy_from_slice(&[0x91, 0x20, 1, 0xbb, 5, 0xc8, 0, 0]);
    buffer[6] = 0x40; // DF
    ipv4::Ipv4PacketMut::parse(&mut buffer)
        .unwrap()
        .update_header_checksum();
    buffer
}

fn outgoing_v6() -> [u8; 1500] {
    let mut buffer = [0; 1500];
    let mut view =
        ipv6::Ipv6PacketMut::encode(&mut buffer, 1460, V6_LOCAL, V6_REMOTE, 17, 64).unwrap();
    view.payload_mut()[..8].copy_from_slice(&[0x91, 0x20, 1, 0xbb, 5, 0xb4, 0xac, 0x72]);
    buffer
}

fn feedback_v4(sent: &[u8], mtu: u16) -> [u8; 64] {
    let mut buffer = [0; 64];
    let mut view =
        ipv4::Ipv4PacketMut::encode(&mut buffer, 36, V4_ROUTER, V4_LOCAL, 1, 64).unwrap();
    let payload = view.payload_mut();
    payload[8..].copy_from_slice(&sent[..28]);
    // The forwarding hop can alter TTL, header checksum and traffic class.
    payload[9] = 2;
    payload[16] = 63;
    payload[18] ^= 1;
    assert!(ipv4::icmp::encode_packet_too_big(payload, mtu));
    buffer
}

fn feedback_v6(sent: &[u8], mtu: u32) -> [u8; 96] {
    let mut buffer = [0; 96];
    let mut view =
        ipv6::Ipv6PacketMut::encode(&mut buffer, 56, V6_ROUTER, V6_LOCAL, 58, 64).unwrap();
    let payload = view.payload_mut();
    payload[8..].copy_from_slice(&sent[..48]);
    payload[9] |= 0x20; // Traffic Class, not Flow Label.
    payload[15] = 63; // Hop Limit.
    assert!(ipv6::icmp::encode_packet_too_big(
        payload, mtu, V6_ROUTER, V6_LOCAL
    ));
    buffer
}

#[test]
fn matching_feedback_reduces_the_estimate_and_repeated_reports_cannot_raise_it() {
    let frame = outgoing_v4();
    let sent = IpPacketRef::parse(&frame).unwrap();
    let mut path = PathMtu::new(V4_LOCAL.into(), V4_REMOTE.into(), 1500).unwrap();

    let report = feedback_v4(&frame, 1400);
    let incoming = IpPacketRef::parse(&report).unwrap();
    assert_eq!(
        path.observe(&incoming, &sent),
        Ok(Some(Update {
            previous: 1500,
            current: 1400,
        }))
    );
    assert_eq!(path.observe(&incoming, &sent), Ok(None));
    let report = feedback_v4(&frame, 1492);
    assert_eq!(
        path.observe(&IpPacketRef::parse(&report).unwrap(), &sent),
        Ok(None)
    );
    assert_eq!(path.current(), 1400);
    assert_eq!(sent.bytes().as_ptr(), frame.as_ptr());

    let frame = outgoing_v6();
    let sent = IpPacketRef::parse(&frame).unwrap();
    let mut path = PathMtu::new(V6_LOCAL.into(), V6_REMOTE.into(), 1500).unwrap();
    let report = feedback_v6(&frame, 1280);
    let incoming = IpPacketRef::parse(&report).unwrap();
    assert_eq!(
        path.observe(&incoming, &sent),
        Ok(Some(Update {
            previous: 1500,
            current: 1280,
        }))
    );
    assert_eq!(path.observe(&incoming, &sent), Ok(None));
    assert_eq!(incoming.bytes().as_ptr(), report.as_ptr());
}

#[test]
fn ipv4_legacy_zero_mtu_is_idempotent_for_the_same_quoted_transmission() {
    let frame = outgoing_v4();
    let sent = IpPacketRef::parse(&frame).unwrap();
    let report = feedback_v4(&frame, 0);
    let incoming = IpPacketRef::parse(&report).unwrap();
    let mut path = PathMtu::new(V4_LOCAL.into(), V4_REMOTE.into(), 1500).unwrap();

    assert_eq!(
        path.observe(&incoming, &sent),
        Ok(Some(Update {
            previous: 1500,
            current: 1492,
        }))
    );
    assert_eq!(path.observe(&incoming, &sent), Ok(None));
    assert_eq!(path.current(), 1492);
}

#[test]
fn invalid_v6_mtu_checksum_and_quote_leave_the_state_unmodified() {
    let frame = outgoing_v6();
    let sent = IpPacketRef::parse(&frame).unwrap();
    let mut path = PathMtu::new(V6_LOCAL.into(), V6_REMOTE.into(), 1500).unwrap();

    for mtu in [0, 1279, 1500, 1600] {
        let report = feedback_v6(&frame, mtu);
        assert_eq!(
            path.observe(&IpPacketRef::parse(&report).unwrap(), &sent),
            Err(FeedbackError::InvalidMtu)
        );
    }

    let report = feedback_v6(&frame, 1280);
    let mut mismatched = frame;
    mismatched[40] ^= 1;
    assert_eq!(
        path.observe(
            &IpPacketRef::parse(&report).unwrap(),
            &IpPacketRef::parse(&mismatched).unwrap()
        ),
        Err(FeedbackError::UnmatchedQuote)
    );
    let mut corrupt = report;
    corrupt[42] ^= 1;
    assert_eq!(
        path.observe(&IpPacketRef::parse(&corrupt).unwrap(), &sent),
        Err(FeedbackError::InvalidChecksum)
    );
    assert_eq!(path.current(), 1500);
}

#[test]
fn mtu_feedback_cannot_cross_the_path_or_use_link_padding_or_an_untracked_header() {
    let frame = outgoing_v4();
    let transmitted = IpPacketRef::parse(&frame).unwrap();
    let mut path = PathMtu::new(V4_LOCAL.into(), V4_REMOTE.into(), 1500).unwrap();

    let mut report = feedback_v4(&frame, 1400);
    // Keep the entire buffer, but declare one byte of the quote as link padding.
    let mut shorter =
        ipv4::Ipv4PacketMut::encode(&mut report, 35, V4_ROUTER, V4_LOCAL, 1, 64).unwrap();
    assert!(ipv4::icmp::encode_packet_too_big(
        shorter.payload_mut(),
        1400
    ));
    assert_eq!(
        path.observe(&IpPacketRef::parse(&report).unwrap(), &transmitted),
        Err(FeedbackError::UnmatchedQuote)
    );

    let mut report = feedback_v4(&frame, 1400);
    report[10] ^= 1;
    assert_eq!(
        path.observe(&IpPacketRef::parse(&report).unwrap(), &transmitted),
        Err(FeedbackError::InvalidChecksum)
    );

    let report = feedback_v4(&frame, 1400);
    let incoming = IpPacketRef::parse(&report).unwrap();
    let mut not_df = frame;
    not_df[6] = 0;
    assert_eq!(
        path.observe(&incoming, &IpPacketRef::parse(&not_df).unwrap()),
        Err(FeedbackError::UnsupportedTransmission)
    );
    let mut different_path = PathMtu::new(V4_LOCAL.into(), V4_ROUTER.into(), 1500).unwrap();
    assert_eq!(
        different_path.observe(&incoming, &transmitted),
        Err(FeedbackError::WrongPath)
    );
    assert_eq!(path.current(), 1500);
    assert_eq!(different_path.current(), 1500);
    assert!(matches!(
        PathMtu::new(V4_LOCAL.into(), V6_REMOTE.into(), 1500),
        Err(PathError::MixedFamilies)
    ));
    assert!(matches!(
        PathMtu::new(V6_LOCAL.into(), V6_REMOTE.into(), 1279),
        Err(PathError::InvalidFirstHopMtu)
    ));
}

#[test]
fn tracked_path_rejects_missing_future_and_expired_transmissions() {
    use ip_lattice::path_mtu::TrackedPathMtu;
    use std::time::{Duration, Instant};

    let frame = outgoing_v6();
    let report = feedback_v6(&frame, 1280);
    let incoming = IpPacketRef::parse(&report).unwrap();
    let now = Instant::now();
    let age = Duration::from_secs(5);
    let mut path = TrackedPathMtu::<2>::new(
        PathMtu::new(V6_LOCAL.into(), V6_REMOTE.into(), 1500).unwrap(),
        age,
    );
    assert_eq!(
        path.observe(&incoming, now),
        Err(FeedbackError::NoRecentTransmission)
    );

    let mut other = frame;
    other[40] ^= 1;
    path.record_sent(&IpPacketRef::parse(&other).unwrap(), now)
        .unwrap();
    let sent_at = now + Duration::from_secs(1);
    path.record_sent(&IpPacketRef::parse(&frame).unwrap(), sent_at)
        .unwrap();
    assert_eq!(
        path.observe(&incoming, now),
        Err(FeedbackError::NoRecentTransmission)
    );
    assert_eq!(
        path.observe(&incoming, sent_at + age),
        Err(FeedbackError::NoRecentTransmission)
    );
    assert_eq!(path.current(), 1500);

    let mut corrupted = report;
    corrupted[42] ^= 1;
    assert_eq!(
        path.observe(&IpPacketRef::parse(&corrupted).unwrap(), sent_at),
        Err(FeedbackError::InvalidChecksum)
    );
    assert_eq!(
        path.observe(&incoming, sent_at).unwrap().unwrap().current,
        1280
    );
    assert_eq!(path.observe(&incoming, sent_at), Ok(None));
}

#[test]
fn tracked_path_evicts_old_slots_and_reset_drops_the_old_route_history() {
    use ip_lattice::path_mtu::TrackedPathMtu;
    use std::time::{Duration, Instant};

    let old = outgoing_v4();
    let mut new = old;
    new[20] ^= 1;
    let now = Instant::now();
    let age = Duration::from_secs(5);
    let make_path = || PathMtu::new(V4_LOCAL.into(), V4_REMOTE.into(), 1500).unwrap();
    let mut path = TrackedPathMtu::<1>::new(make_path(), age);
    path.record_sent(&IpPacketRef::parse(&old).unwrap(), now)
        .unwrap();
    path.record_sent(&IpPacketRef::parse(&new).unwrap(), now)
        .unwrap();
    let old_report = feedback_v4(&old, 1300);
    let new_report = feedback_v4(&new, 0);
    assert_eq!(
        path.observe(&IpPacketRef::parse(&old_report).unwrap(), now),
        Err(FeedbackError::NoRecentTransmission)
    );
    let incoming = IpPacketRef::parse(&new_report).unwrap();
    assert_eq!(path.observe(&incoming, now).unwrap().unwrap().current, 1492);

    let mut replacement = TrackedPathMtu::<1>::new(make_path(), age);
    assert_eq!(
        replacement.observe(&incoming, now),
        Err(FeedbackError::NoRecentTransmission)
    );
    assert_eq!(replacement.current(), 1500);
    let mut disabled = TrackedPathMtu::<0>::new(make_path(), age);
    disabled
        .record_sent(&IpPacketRef::parse(&new).unwrap(), now)
        .unwrap();
    assert_eq!(
        disabled.observe(&incoming, now),
        Err(FeedbackError::NoRecentTransmission)
    );
}
