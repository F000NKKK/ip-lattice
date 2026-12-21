use core::num::NonZeroU16;
use ip_lattice::{
    ipv6::{
        Ipv6PacketMut, Ipv6PacketRef, NdpError,
        icmp::ndp::{
            self, DefaultRouter, MessageFields, RouteInformation, RoutePreference,
            RouterAdvertisement,
        },
    },
    model::{Ipv6Address, Ipv6Network, Ipv6PrefixLength},
    neighbor_discovery::{Neighbor, NeighborLease, ReceiveError, RouteLease},
};
use std::time::{Duration, Instant};

const LOCAL: Ipv6Address = Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 2]);
const ROUTER: Ipv6Address = Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
const OTHER: Ipv6Address = Ipv6Address::new([0xfe80, 0, 0, 0, 0, 0, 0, 3]);
const ALL_NODES: Ipv6Address = Ipv6Address::new([0xff02, 0, 0, 0, 0, 0, 0, 1]);

fn network(address: Ipv6Address, bits: u8) -> Ipv6Network {
    Ipv6Network::new(address, Ipv6PrefixLength::new(bits).unwrap())
}

fn ra(source: Ipv6Address, lifetime: u16, route: Option<RouteInformation>, hop: u8) -> [u8; 80] {
    let mut buffer = [0; 80];
    let option_len = route.map_or(0, |route| {
        ndp::encode_route_information(&mut buffer[56..], route).unwrap()
    });
    let mut packet =
        Ipv6PacketMut::encode(&mut buffer, 16 + option_len, source, ALL_NODES, 58, hop).unwrap();
    let fields = MessageFields::RouterAdvertisement(RouterAdvertisement {
        current_hop_limit: 64,
        managed: false,
        other: false,
        default_router: NonZeroU16::new(lifetime).map(|lifetime| DefaultRouter {
            lifetime,
            preference: RoutePreference::Medium,
        }),
        reachable_time: 0,
        retrans_timer: 0,
    });
    assert!(ndp::encode_message(
        packet.payload_mut(),
        fields,
        source,
        ALL_NODES
    ));
    buffer
}

fn na(target: Ipv6Address, mac: [u8; 6], solicited: bool, override_flag: bool) -> [u8; 72] {
    let mut buffer = [0; 72];
    let mut packet = Ipv6PacketMut::encode(&mut buffer, 32, target, LOCAL, 58, 255).unwrap();
    let payload = packet.payload_mut();
    payload[26..32].copy_from_slice(&mac);
    assert!(ndp::encode_link_layer_address(&mut payload[24..], true));
    assert!(ndp::encode_message(
        payload,
        MessageFields::NeighborAdvertisement {
            target,
            router: true,
            solicited,
            override_flag,
        },
        target,
        LOCAL,
    ));
    buffer
}

#[test]
fn default_route_follows_rio_override_withdrawal_and_deadline() {
    let start = Instant::now();
    let prefix = network(Ipv6Address::new([0; 8]), 0);
    let mut state = RouteLease::new(ROUTER, prefix).unwrap();
    let header = ra(ROUTER, 20, None, 255);
    let header = Ipv6PacketRef::parse(&header).unwrap();
    assert!(!state.observe(&header, start, false).unwrap());
    assert!(state.current(start).is_none());
    assert!(state.observe(&header, start, true).unwrap());
    assert_eq!(
        state.current(start).unwrap().preference,
        RoutePreference::Medium
    );

    let entry = RouteInformation {
        network: prefix,
        preference: RoutePreference::High,
        lifetime: 30,
    };
    let announced = ra(ROUTER, 20, Some(entry), 255);
    let advertised = Ipv6PacketRef::parse(&announced).unwrap();
    assert!(state.observe(&advertised, start, true).unwrap());
    assert_eq!(
        state.current(start).unwrap().preference,
        RoutePreference::High
    );
    let at = |secs| start + Duration::from_secs(secs);
    assert!(state.current(at(29)).is_some());
    assert!(state.current(at(30)).is_none());

    let refresh = at(12);
    assert!(state.observe(&advertised, refresh, true).unwrap());
    assert_eq!(state.current(refresh).unwrap().expires_at, Some(at(42)));
    let withdrawn = ra(
        ROUTER,
        60,
        Some(RouteInformation {
            lifetime: 0,
            ..entry
        }),
        255,
    );
    assert!(
        state
            .observe(&Ipv6PacketRef::parse(&withdrawn).unwrap(), at(13), true)
            .unwrap()
    );
    assert!(state.current(at(13)).is_none());
}

#[test]
fn a_specific_route_matches_canonical_prefix_and_ignores_other_gateways() {
    let start = Instant::now();
    let prefix = network(Ipv6Address::new([0x2001, 0xdb8, 1, 0, 0, 0, 0, 9]), 64);
    let mut state = RouteLease::new(ROUTER, prefix).unwrap();
    let entry = RouteInformation {
        network: prefix,
        preference: RoutePreference::Low,
        lifetime: u32::MAX,
    };
    let other = ra(OTHER, 60, Some(entry), 255);
    assert!(
        !state
            .observe(&Ipv6PacketRef::parse(&other).unwrap(), start, true)
            .unwrap()
    );
    let bad_hop = ra(ROUTER, 60, Some(entry), 64);
    assert_eq!(
        state.observe(&Ipv6PacketRef::parse(&bad_hop).unwrap(), start, true),
        Err(ReceiveError::InvalidMessage(NdpError::HopLimit))
    );
    let announced = ra(ROUTER, 0, Some(entry), 255);
    assert!(
        state
            .observe(&Ipv6PacketRef::parse(&announced).unwrap(), start, true)
            .unwrap()
    );
    assert_eq!(
        state.current(start).unwrap().preference,
        RoutePreference::Low
    );
    assert_eq!(state.current(start).unwrap().expires_at, None);
    let missing = ra(ROUTER, 100, None, 255);
    assert!(
        !state
            .observe(&Ipv6PacketRef::parse(&missing).unwrap(), start, true)
            .unwrap()
    );
    assert!(state.current(start).is_some());
}

#[test]
fn neighbor_refresh_requires_a_pending_authorized_solicitation_and_ages() {
    let now = Instant::now();
    let reachable = Duration::from_secs(30);
    let mut state = NeighborLease::new(LOCAL, ROUTER, reachable).unwrap();
    let old = [2, 0, 0, 0, 0, 1];
    let new = [2, 0, 0, 0, 0, 2];
    let announced = na(ROUTER, old, true, true);
    let good = Ipv6PacketRef::parse(&announced).unwrap();
    assert!(!state.observe(&good, now, true).unwrap());
    let cutoff = now + Duration::from_secs(2);
    state.expect_advertisement(cutoff);
    assert!(!state.observe(&good, cutoff, true).unwrap());
    state.expect_advertisement(cutoff);
    assert!(!state.observe(&good, now, false).unwrap());
    let unrelated = na(OTHER, old, true, true);
    assert!(
        !state
            .observe(&Ipv6PacketRef::parse(&unrelated).unwrap(), now, true)
            .unwrap()
    );
    let unsolicited = na(ROUTER, old, false, true);
    assert!(
        !state
            .observe(&Ipv6PacketRef::parse(&unsolicited).unwrap(), now, true)
            .unwrap()
    );
    assert!(state.observe(&good, now, true).unwrap());
    assert_eq!(
        state.current(now),
        Some(Neighbor {
            ethernet_address: old,
            router: true,
            reachable: true
        })
    );
    assert!(!state.current(now + reachable).unwrap().reachable);

    let refresh_at = now + Duration::from_secs(1);
    state.expect_advertisement(cutoff);
    let without_override = na(ROUTER, new, true, false);
    assert!(
        state
            .observe(
                &Ipv6PacketRef::parse(&without_override).unwrap(),
                refresh_at,
                true
            )
            .unwrap()
    );
    let stale = state.current(refresh_at).unwrap();
    assert_eq!(stale.ethernet_address, old);
    assert!(!stale.reachable);
    let with_override = na(ROUTER, new, true, true);
    state.expect_advertisement(cutoff);
    assert!(
        state
            .observe(
                &Ipv6PacketRef::parse(&with_override).unwrap(),
                refresh_at,
                true
            )
            .unwrap()
    );
    assert_eq!(state.current(refresh_at).unwrap().ethernet_address, new);
    assert!(state.current(refresh_at).unwrap().reachable);
}

#[test]
fn demoted_router_withdraws_only_its_own_interface_routes() {
    use ip_lattice::neighbor_discovery::{InterfaceUpdates, observe_interface};

    let now = Instant::now();
    let default = network(Ipv6Address::new([0; 8]), 0);
    let mut routes = [
        RouteLease::new(ROUTER, default).unwrap(),
        RouteLease::new(OTHER, default).unwrap(),
    ];
    let mut neighbors = [NeighborLease::new(LOCAL, ROUTER, Duration::from_secs(30)).unwrap()];
    for target in [ROUTER, OTHER] {
        let advertisement = ra(target, 20, None, 255);
        let packet = Ipv6PacketRef::parse(&advertisement).unwrap();
        assert_eq!(
            observe_interface(&packet, now, true, &mut routes, &mut neighbors),
            Ok(InterfaceUpdates {
                routes_changed: 1,
                neighbor_changed: false,
            })
        );
    }

    let mac = [2, 0, 0, 0, 0, 1];
    let answers_until = now + Duration::from_secs(1);
    neighbors[0].expect_advertisement(answers_until);
    let answer = na(ROUTER, mac, true, true);
    assert_eq!(
        observe_interface(
            &Ipv6PacketRef::parse(&answer).unwrap(),
            now,
            true,
            &mut routes,
            &mut neighbors,
        )
        .unwrap(),
        InterfaceUpdates {
            routes_changed: 0,
            neighbor_changed: true,
        }
    );

    let mut demoted = answer;
    let mut ip = Ipv6PacketMut::parse(&mut demoted).unwrap();
    assert!(ndp::encode_message(
        ip.payload_mut(),
        MessageFields::NeighborAdvertisement {
            target: ROUTER,
            router: false,
            solicited: true,
            override_flag: true,
        },
        ROUTER,
        LOCAL,
    ));
    let packet = Ipv6PacketRef::parse(&demoted).unwrap();
    assert_eq!(
        observe_interface(&packet, now, true, &mut routes, &mut neighbors).unwrap(),
        InterfaceUpdates::default()
    );
    neighbors[0].expect_advertisement(answers_until);
    assert_eq!(
        observe_interface(&packet, now, false, &mut routes, &mut neighbors).unwrap(),
        InterfaceUpdates::default()
    );
    assert!(routes[0].current(now).is_some());
    assert!(routes[1].current(now).is_some());

    assert_eq!(
        observe_interface(&packet, now, true, &mut routes, &mut neighbors).unwrap(),
        InterfaceUpdates {
            routes_changed: 1,
            neighbor_changed: true,
        }
    );
    assert!(routes[0].current(now).is_none());
    assert!(routes[1].current(now).is_some());
    let neighbor = neighbors[0].current(now).unwrap();
    assert_eq!(neighbor.ethernet_address, mac);
    assert!(!neighbor.router);
}

#[test]
fn route_selection_tracks_prefix_preference_reachability_and_expiry() {
    use ip_lattice::neighbor_discovery::{observe_interface, select_route};

    let start = Instant::now();
    let destination = Ipv6Address::new([0x2001, 0xdb8, 1, 0, 0, 0, 0, 2]);
    let default = network(Ipv6Address::new([0; 8]), 0);
    let prefix = network(destination, 64);
    let mut routes = [
        RouteLease::new(ROUTER, prefix).unwrap(),
        RouteLease::new(OTHER, prefix).unwrap(),
        RouteLease::new(OTHER, default).unwrap(),
    ];
    for (router, preference, lifetime) in [
        (ROUTER, RoutePreference::Low, 20),
        (OTHER, RoutePreference::High, 10),
    ] {
        let announcement = ra(
            router,
            30,
            Some(RouteInformation {
                network: prefix,
                preference,
                lifetime,
            }),
            255,
        );
        let packet = Ipv6PacketRef::parse(&announcement).unwrap();
        observe_interface(&packet, start, true, &mut routes, &mut []).unwrap();
    }
    let chosen = select_route(&routes, destination, start, |_| true).unwrap();
    assert_eq!(chosen.router, OTHER);
    assert_eq!(chosen.prefix.prefix().value(), 64);
    assert_eq!(
        select_route(&routes, destination, start, |router| router != OTHER)
            .unwrap()
            .router,
        ROUTER
    );

    let now = start + Duration::from_secs(10);
    assert_eq!(
        select_route(&routes, destination, now, |_| true)
            .unwrap()
            .router,
        ROUTER
    );
    let reachable_default =
        select_route(&routes, destination, now, |router| router != ROUTER).unwrap();
    assert_eq!(reachable_default.router, OTHER);
    assert_eq!(reachable_default.prefix.prefix().value(), 0);

    let now = start + Duration::from_secs(30);
    assert!(select_route(&routes, destination, now, |_| true).is_none());
}
