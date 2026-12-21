//! Caller-owned IPv6 Neighbor Discovery state for a userspace link.
//!
//! Use one set of entries per ingress interface. The ingress authorization is
//! a caller policy decision, not a result of a checksum or hop-limit check.
//! These entries never change operating-system routes or neighbor tables.

use crate::{
    ipv6::{
        Ipv6PacketRef, NdpError,
        icmp::ndp::{self, RoutePreference},
    },
    model::{Ipv6Address, Ipv6Network},
};
use std::time::{Duration, Instant};

/// A receive update could not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiveError {
    /// The packet failed NDP receive validation.
    InvalidMessage(NdpError),
    /// The advertised lifetime cannot be represented by the supplied clock.
    ClockRange,
}

fn validated<'a>(packet: &Ipv6PacketRef<'a>) -> Result<Option<ndp::MessageRef<'a>>, ReceiveError> {
    packet.validated_ndp().map_err(ReceiveError::InvalidMessage)
}

/// The current value of a learned route through a configured router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LearnedRoute {
    /// Advertised preference among routes of the same prefix length.
    pub preference: RoutePreference,
    /// Expiration, or absent for an explicitly infinite RIO lifetime.
    pub expires_at: Option<Instant>,
}

/// Receives advertisements for one authorized ingress, router and prefix.
///
/// A caller owns the ingress instance and chooses which prefixes are allowed.
/// For the default prefix, an explicit Route Information option overrides
/// the header default-router fields. Other prefixes only use their exact
/// Route Information option. This does not process on-link Prefix Information.
#[derive(Debug)]
pub struct RouteLease {
    router: Ipv6Address,
    prefix: Ipv6Network,
    learned: Option<LearnedRoute>,
}

impl RouteLease {
    /// Creates an empty lease; Router Advertisements require a link-local router.
    pub fn new(router: Ipv6Address, prefix: Ipv6Network) -> Option<Self> {
        std::net::Ipv6Addr::from(router)
            .is_unicast_link_local()
            .then_some(Self {
                router,
                prefix: Ipv6Network::new(prefix.network_address(), prefix.prefix()),
                learned: None,
            })
    }

    /// Reads the current route, treating an exact lifetime boundary as expired.
    pub fn current(&self, now: Instant) -> Option<LearnedRoute> {
        self.learned
            .filter(|value| value.expires_at.is_none_or(|end| now < end))
    }

    /// Updates or withdraws this route after a validated, authorized advertisement.
    ///
    /// The caller sets authorized_ingress only after verifying the ingress
    /// link and applicable router trust policy. Returns whether the slot was
    /// changed; an option for a different prefix does not modify the slot.
    pub fn observe(
        &mut self,
        packet: &Ipv6PacketRef<'_>,
        now: Instant,
        authorized_ingress: bool,
    ) -> Result<bool, ReceiveError> {
        if !authorized_ingress || packet.source() != self.router {
            return Ok(false);
        }
        let Some(message) = validated(packet)? else {
            return Ok(false);
        };
        self.observe_validated(message, now)
    }

    fn observe_validated(
        &mut self,
        message: ndp::MessageRef<'_>,
        now: Instant,
    ) -> Result<bool, ReceiveError> {
        let Some(header) = message.router_advertisement() else {
            return Ok(false);
        };

        // RFC 4191 processes the header before the optional route information.
        // Read all options before applying the single resulting decision.
        let mut announcement = if self.prefix.prefix().value() == 0 {
            Some(
                header
                    .default_router
                    .map(|router| (router.preference, u32::from(router.lifetime.get())))
                    .unwrap_or((RoutePreference::Medium, 0)),
            )
        } else {
            None
        };
        for option in message.options().flatten() {
            if let Some(route) = option.route_information()
                && route.network == self.prefix
            {
                announcement = Some((route.preference, route.lifetime));
            }
        }
        let Some((preference, lifetime)) = announcement else {
            return Ok(false);
        };
        let next = match lifetime {
            0 => None,
            u32::MAX => Some(LearnedRoute {
                preference,
                expires_at: None,
            }),
            seconds => Some(LearnedRoute {
                preference,
                expires_at: Some(add_time(now, Duration::from_secs(u64::from(seconds)))?),
            }),
        };
        let changed = self.learned != next;
        self.learned = next;
        Ok(changed)
    }
}

/// A usable next hop from the caller's authorized userspace route entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedRoute {
    /// Canonical prefix that matched the destination.
    pub prefix: Ipv6Network,
    /// Router address on this ingress interface.
    pub router: Ipv6Address,
    /// Preference for this learned route.
    pub preference: RoutePreference,
}

/// Chooses a current next hop without allocating or consulting an OS route table.
///
/// Reachable routers win over unreachable routers. Among each group, the
/// longest matching prefix wins; ties use RFC 4191 route preference and then
/// input order. The caller should report unknown reachability as true, and
/// pass false only for a router known unreachable, not merely stale.
pub fn select_route(
    routes: &[RouteLease],
    destination: Ipv6Address,
    now: Instant,
    mut reachable: impl FnMut(Ipv6Address) -> bool,
) -> Option<SelectedRoute> {
    let mut best = None;
    for route in routes {
        let Some(learned) = route.current(now) else {
            continue;
        };
        if !route.prefix.contains(destination) {
            continue;
        }
        let preference_rank = match learned.preference {
            RoutePreference::High => 2,
            RoutePreference::Medium => 1,
            RoutePreference::Low => 0,
        };
        let rank = (
            reachable(route.router),
            route.prefix.prefix().value(),
            preference_rank,
        );
        if best.as_ref().is_none_or(|(previous, _)| rank > *previous) {
            best = Some((
                rank,
                SelectedRoute {
                    prefix: route.prefix,
                    router: route.router,
                    preference: learned.preference,
                },
            ));
        }
    }
    best.map(|(_, route)| route)
}

/// A learned Ethernet address and reachability for one neighbor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbor {
    /// Link-layer address.
    pub ethernet_address: [u8; 6],
    /// The neighbor advertises itself as a router.
    pub router: bool,
    /// True only while a solicited advertisement is within its reachability timer.
    pub reachable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    ethernet_address: [u8; 6],
    router: bool,
    reachable_until: Option<Instant>,
}

/// A single dynamic Ethernet neighbor slot for a userspace IPv6 interface.
///
/// Only solicited advertisements for a pending probe may update the slot.
/// This does not send probes or implement the full NUD timer state machine.
#[derive(Debug)]
pub struct NeighborLease {
    local: Ipv6Address,
    target: Ipv6Address,
    reachable_for: Duration,
    pending_until: Option<Instant>,
    entry: Option<Entry>,
}

impl NeighborLease {
    /// Creates an empty entry for the chosen local and neighbor addresses.
    pub fn new(local: Ipv6Address, target: Ipv6Address, reachable_for: Duration) -> Option<Self> {
        let local_ip = std::net::Ipv6Addr::from(local);
        let target_ip = std::net::Ipv6Addr::from(target);
        (!local_ip.is_unspecified()
            && !local_ip.is_multicast()
            && !target_ip.is_unspecified()
            && !target_ip.is_multicast()
            && local != target
            && !reachable_for.is_zero())
        .then_some(Self {
            local,
            target,
            reachable_for,
            pending_until: None,
            entry: None,
        })
    }

    /// Arms a reply window after the caller actually sends a solicitation.
    pub fn expect_advertisement(&mut self, expires_at: Instant) {
        self.pending_until = Some(expires_at);
    }

    /// Views the learned address, with reachability aging at the exact deadline.
    pub fn current(&self, now: Instant) -> Option<Neighbor> {
        self.entry.map(|entry| Neighbor {
            ethernet_address: entry.ethernet_address,
            router: entry.router,
            reachable: entry.reachable_until.is_some_and(|end| now < end),
        })
    }

    /// Applies a validated solicited advertisement for the pending target.
    ///
    /// Unsolicited, unrelated, late or unauthorized advertisements do not
    /// overwrite this entry. On a changed link address without Override,
    /// retain the old mapping and mark it stale, per RFC 4861.
    pub fn observe(
        &mut self,
        packet: &Ipv6PacketRef<'_>,
        now: Instant,
        authorized_ingress: bool,
    ) -> Result<bool, ReceiveError> {
        if !authorized_ingress || !self.is_waiting(packet.destination(), now) {
            return Ok(false);
        }
        let Some(message) = validated(packet)? else {
            return Ok(false);
        };
        self.observe_validated(message, now)
    }

    fn is_waiting(&self, destination: Ipv6Address, now: Instant) -> bool {
        destination == self.local && self.pending_until.is_some_and(|until| now < until)
    }

    fn observe_validated(
        &mut self,
        message: ndp::MessageRef<'_>,
        now: Instant,
    ) -> Result<bool, ReceiveError> {
        let Some((router, true, override_flag)) = message.neighbor_flags() else {
            return Ok(false);
        };
        if message.target() != Some(self.target) {
            return Ok(false);
        }
        let mut addresses = message
            .options()
            .flatten()
            .filter(|option| option.option_type() == 2);
        let address: Option<[u8; 6]> = if let Some(option) = addresses.next() {
            let Some(bytes) = option
                .link_layer_address()
                .and_then(|bytes| bytes.try_into().ok())
            else {
                return Ok(false);
            };
            if addresses.next().is_some() || !is_unicast_ethernet(bytes) {
                return Ok(false);
            }
            Some(bytes)
        } else {
            None
        };

        let previous = self.entry;
        if let Some(entry) = &mut self.entry
            && address.is_some_and(|addr| addr != entry.ethernet_address)
            && !override_flag
        {
            entry.reachable_until = None;
        } else {
            let Some(address) = address.or(previous.map(|entry| entry.ethernet_address)) else {
                return Ok(false);
            };
            self.entry = Some(Entry {
                ethernet_address: address,
                router,
                reachable_until: Some(add_time(now, self.reachable_for)?),
            });
        }
        self.pending_until = None;
        Ok(previous != self.entry)
    }
}

/// Updates applied to the caller's state after processing one incoming packet.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceUpdates {
    /// Number of configured route entries refreshed or withdrawn.
    pub routes_changed: usize,
    /// Whether a pending neighbor entry changed.
    pub neighbor_changed: bool,
}

/// Processes an authorized Router or Neighbor Advertisement for one userspace ingress.
///
/// The caller owns the bounded slices for this interface, with at most one
/// neighbor slot per target/local pair. The packet is validated once before
/// applying updates. For a directly matched router that ceases to be a
/// router, its learned routes on this interface are withdrawn. The caller
/// still owns ingress policy, solicitations, transmit I/O and route selection.
/// This function never mutates operating-system state. If the caller's clock
/// cannot represent a route lifetime, that entry is unchanged and the error
/// is returned; earlier entries from the same advertisement may have updated.
pub fn observe_interface(
    packet: &Ipv6PacketRef<'_>,
    now: Instant,
    authorized_ingress: bool,
    routes: &mut [RouteLease],
    neighbors: &mut [NeighborLease],
) -> Result<InterfaceUpdates, ReceiveError> {
    let mut updates = InterfaceUpdates::default();
    if !authorized_ingress {
        return Ok(updates);
    }
    let Some(message) = validated(packet)? else {
        return Ok(updates);
    };
    match message.kind() {
        ndp::MessageKind::RouterAdvertisement => {
            for route in routes
                .iter_mut()
                .filter(|route| route.router == packet.source())
            {
                updates.routes_changed += usize::from(route.observe_validated(message, now)?);
            }
        }
        ndp::MessageKind::NeighborAdvertisement => {
            let Some(target) = message.target() else {
                return Ok(updates);
            };
            let Some(neighbor) = neighbors.iter_mut().find(|neighbor| {
                neighbor.target == target && neighbor.is_waiting(packet.destination(), now)
            }) else {
                return Ok(updates);
            };
            let was_router = neighbor.entry.is_some_and(|entry| entry.router);
            updates.neighbor_changed = neighbor.observe_validated(message, now)?;
            if was_router
                && neighbor.entry.is_some_and(|entry| !entry.router)
                && packet.source() == target
            {
                for route in routes.iter_mut().filter(|route| route.router == target) {
                    updates.routes_changed += usize::from(route.learned.take().is_some());
                }
            }
        }
        _ => {}
    }
    Ok(updates)
}

fn add_time(now: Instant, duration: Duration) -> Result<Instant, ReceiveError> {
    now.checked_add(duration).ok_or(ReceiveError::ClockRange)
}

fn is_unicast_ethernet(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}
