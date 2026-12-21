//! Caller-owned Path MTU state for one userspace path, without sockets or a global cache.
//!
//! The caller supplies the packet from its recent transmission records, not a
//! packet reconstructed from ICMP. Keep a separate state per resolved path and
//! replace it when that path changes. The observer never modifies the kernel.

use crate::{IpPacketRef, ipv6, model::IpAddress};
use std::time::{Duration, Instant};

const MIN_V4: u32 = 68;
const MIN_V6: u32 = 1280;
const V4_HEADER: usize = 20;
const V6_HEADER: usize = 40;
const TRANSPORT_PREFIX: usize = 8;
const V4_PREFIX: usize = V4_HEADER + TRANSPORT_PREFIX;
const V6_PREFIX: usize = V6_HEADER + TRANSPORT_PREFIX;
// RFC 1191 section 7 suggested fallback plateaus, in descending order.
const IPV4_PLATEAUS: [u32; 11] = [
    65_535, 32_000, 17_914, 8166, 4352, 2002, 1492, 1006, 508, 296, MIN_V4,
];

/// Invalid or unsupported Path MTU feedback. It did not change the estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeedbackError {
    /// The report or the recorded transmission is for a different path.
    WrongPath,
    /// The report is not an unfragmented, supported ICMP MTU error.
    NotMtuError,
    /// The enclosing IPv4 header or ICMP checksum is invalid.
    InvalidChecksum,
    /// The recorded packet is outside the currently supported correlation profile.
    UnsupportedTransmission,
    /// The quote lacks the matching original IP header and transport prefix.
    UnmatchedQuote,
    /// No matching transmission remains within the history window.
    NoRecentTransmission,
    /// The advertised MTU is below the protocol floor or not smaller than the sent packet.
    InvalidMtu,
}

/// Not a usable starting estimate for the specified source and destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// Source and destination use different IP versions.
    MixedFamilies,
    /// The first-hop MTU is outside the range supported by the packet codec.
    InvalidFirstHopMtu,
}

/// A change that the caller can use to reduce subsequent packet sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Update {
    /// The previous estimate, in bytes.
    pub previous: u32,
    /// The new estimate, in bytes.
    pub current: u32,
}

/// Current MTU estimate for one outbound userspace path.
#[derive(Debug)]
pub struct PathMtu {
    source: IpAddress,
    destination: IpAddress,
    current: u32,
}

impl PathMtu {
    /// Initializes a path using the first-hop MTU.
    ///
    /// An instance belongs to one route/interface. If routing changes, replace
    /// that instance instead of applying feedback from the previous route.
    pub fn new(
        source: IpAddress,
        destination: IpAddress,
        first_hop_mtu: u32,
    ) -> Result<Self, PathError> {
        let valid = match (source, destination) {
            (IpAddress::V4(_), IpAddress::V4(_)) => (MIN_V4..=65_535).contains(&first_hop_mtu),
            (IpAddress::V6(_), IpAddress::V6(_)) => (MIN_V6..=65_575).contains(&first_hop_mtu),
            _ => return Err(PathError::MixedFamilies),
        };
        if !valid {
            return Err(PathError::InvalidFirstHopMtu);
        }
        Ok(Self {
            source,
            destination,
            current: first_hop_mtu,
        })
    }

    /// The currently usable maximum IP packet size, in bytes.
    pub fn current(&self) -> u32 {
        self.current
    }

    /// Applies a checksum-verified MTU error correlated to a recent sent packet.
    ///
    /// Pass the exact packet as emitted on this path from a caller-owned
    /// transmission record. Both packets are borrowed. An IPv4 transmission
    /// must set DF. Correlation currently supports unfragmented TCP/UDP with
    /// a base header and eight quoted transport bytes. Mutable traffic class,
    /// hop count and IPv4 header checksum are excluded from quote comparison.
    /// No feedback raises the estimate; path changes and upward probes are
    /// the caller's responsibility.
    pub fn observe(
        &mut self,
        incoming: &IpPacketRef<'_>,
        transmitted: &IpPacketRef<'_>,
    ) -> Result<Option<Update>, FeedbackError> {
        if transmitted.source() != self.source
            || transmitted.destination() != self.destination
            || incoming.destination() != self.source
        {
            return Err(FeedbackError::WrongPath);
        }
        let (sent, prefix) = SentPacket::from_packet(transmitted)?;
        let report = Report::parse(incoming)?;
        if !matches_quote(sent.v4, prefix, report.quote) {
            return Err(FeedbackError::UnmatchedQuote);
        }
        self.apply(&report, sent)
    }

    fn apply(
        &mut self,
        report: &Report<'_>,
        sent: SentPacket,
    ) -> Result<Option<Update>, FeedbackError> {
        let candidate = report.candidate(sent)?;
        if candidate >= self.current {
            return Ok(None);
        }
        let previous = core::mem::replace(&mut self.current, candidate);
        Ok(Some(Update {
            previous,
            current: candidate,
        }))
    }
}

/// A Path MTU estimate and bounded transmission history for one resolved path.
///
/// Record a packet only after it has actually been sent; receive feedback on
/// the same path. Replace this state when the chosen route or interface changes.
/// The inline history stores at most 48 header bytes per packet, never the
/// payload, its owner, or a reference to the send buffer.
#[derive(Debug)]
pub struct TrackedPathMtu<const N: usize> {
    path: PathMtu,
    max_age: Duration,
    next: usize,
    recent: [Option<(Instant, Transmission)>; N],
}

impl<const N: usize> TrackedPathMtu<N> {
    /// Wraps a path estimate. A zero capacity or maximum age disables matching.
    pub fn new(path: PathMtu, max_age: Duration) -> Self {
        Self {
            path,
            max_age,
            next: 0,
            recent: [None; N],
        }
    }

    /// The currently usable maximum IP packet size, in bytes.
    pub fn current(&self) -> u32 {
        self.path.current()
    }

    /// Whether this packet has the endpoints of the selected outbound path.
    /// The caller still binds the tracker to the resolved route and interface.
    pub fn is_outbound(&self, packet: &IpPacketRef<'_>) -> bool {
        packet.source() == self.path.source && packet.destination() == self.path.destination
    }

    /// Records a successful transmission and allows immediate reuse of its buffer.
    /// Use the same monotonic clock as for incoming feedback.
    ///
    /// An IPv4 transmission must set DF. Like [`PathMtu::observe`], this accepts
    /// only unfragmented TCP/UDP with base headers and a full transport prefix.
    pub fn record_sent(
        &mut self,
        packet: &IpPacketRef<'_>,
        sent_at: Instant,
    ) -> Result<(), FeedbackError> {
        if !self.is_outbound(packet) {
            return Err(FeedbackError::WrongPath);
        }
        let (sent, prefix) = SentPacket::from_packet(packet)?;
        if let Some(slot) = self.recent.get_mut(self.next) {
            let mut storage = [0; V6_PREFIX];
            storage[..prefix.len()].copy_from_slice(prefix);
            *slot = Some((sent_at, Transmission { sent, storage }));
            self.next = if self.next + 1 == N { 0 } else { self.next + 1 };
        }
        Ok(())
    }

    /// Validates ICMP feedback once and applies it only if the quote matches
    /// a non-expired transmission. A report that predates transmission, or
    /// arrives exactly at the expiry deadline, cannot change the estimate.
    pub fn observe(
        &mut self,
        incoming: &IpPacketRef<'_>,
        now: Instant,
    ) -> Result<Option<Update>, FeedbackError> {
        if incoming.destination() != self.path.source {
            return Err(FeedbackError::WrongPath);
        }
        let report = Report::parse(incoming)?;
        let (_, sent) = self
            .recent
            .iter()
            .flatten()
            .find(|(sent_at, sent)| {
                now.checked_duration_since(*sent_at)
                    .is_some_and(|age| age < self.max_age)
                    && sent.matches(report.quote)
            })
            .copied()
            .ok_or(FeedbackError::NoRecentTransmission)?;
        self.path.apply(&report, sent.sent)
    }
}

#[derive(Debug, Clone, Copy)]
struct Transmission {
    sent: SentPacket,
    storage: [u8; V6_PREFIX],
}

impl Transmission {
    fn matches(&self, quote: &[u8]) -> bool {
        matches_quote(
            self.sent.v4,
            &self.storage[..self.sent.prefix_size()],
            quote,
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct SentPacket {
    v4: bool,
    len: u32,
}

impl SentPacket {
    fn prefix_size(self) -> usize {
        if self.v4 { V4_PREFIX } else { V6_PREFIX }
    }

    fn from_packet<'a>(packet: &IpPacketRef<'a>) -> Result<(Self, &'a [u8]), FeedbackError> {
        let v4 = match packet {
            IpPacketRef::V4(packet)
                if !packet.is_fragmented()
                    && packet.dont_fragment()
                    && packet.header().len() == V4_HEADER
                    && matches!(packet.protocol(), 6 | 17) =>
            {
                true
            }
            IpPacketRef::V6(packet) if matches!(packet.next_header(), 6 | 17) => false,
            _ => return Err(FeedbackError::UnsupportedTransmission),
        };
        let bytes = packet.bytes();
        let sent = Self {
            v4,
            len: bytes.len() as u32,
        };
        let prefix = bytes
            .get(..sent.prefix_size())
            .ok_or(FeedbackError::UnmatchedQuote)?;
        Ok((sent, prefix))
    }
}

fn matches_quote(v4: bool, prefix: &[u8], quote: &[u8]) -> bool {
    quote.get(..prefix.len()).is_some_and(|quote| {
        prefix
            .iter()
            .zip(quote)
            .enumerate()
            .all(|(index, (&sent, &byte))| {
                stable_byte(v4, index, sent) == stable_byte(v4, index, byte)
            })
    })
}

struct Report<'a> {
    quote: &'a [u8],
    mtu: u32,
}

impl<'a> Report<'a> {
    fn parse(incoming: &IpPacketRef<'a>) -> Result<Self, FeedbackError> {
        let (quote, mtu) = match incoming {
            IpPacketRef::V4(incoming) => {
                let message = incoming.icmp().ok_or(FeedbackError::NotMtuError)?;
                let mtu = message.next_hop_mtu().ok_or(FeedbackError::NotMtuError)?;
                if !incoming.verify_header_checksum() || !message.verify_checksum() {
                    return Err(FeedbackError::InvalidChecksum);
                }
                (message.quoted_packet(), mtu)
            }
            // Base header only: extensions can change which addresses
            // contribute to the ICMPv6 checksum.
            IpPacketRef::V6(incoming) if incoming.next_header() == 58 => {
                let message = ipv6::icmp::MessageRef::parse(incoming.payload())
                    .ok_or(FeedbackError::NotMtuError)?;
                let mtu = message.next_hop_mtu().ok_or(FeedbackError::NotMtuError)?;
                if !message.verify_checksum(incoming.source(), incoming.destination()) {
                    return Err(FeedbackError::InvalidChecksum);
                }
                (message.quoted_packet(), mtu)
            }
            _ => return Err(FeedbackError::NotMtuError),
        };
        Ok(Self {
            quote: quote.ok_or(FeedbackError::UnmatchedQuote)?,
            mtu,
        })
    }

    fn candidate(&self, sent: SentPacket) -> Result<u32, FeedbackError> {
        let minimum = if sent.v4 { MIN_V4 } else { MIN_V6 };
        let mtu = if sent.v4 && self.mtu == 0 {
            IPV4_PLATEAUS
                .into_iter()
                .find(|&plateau| plateau < sent.len)
                .ok_or(FeedbackError::InvalidMtu)?
        } else {
            self.mtu
        };
        if mtu < minimum || mtu >= sent.len {
            return Err(FeedbackError::InvalidMtu);
        }
        Ok(mtu)
    }
}

fn stable_byte(v4: bool, index: usize, byte: u8) -> u8 {
    match (v4, index) {
        (true, 1 | 8 | 10 | 11) | (false, 7) => 0,
        (false, 0) => byte & 0xf0,
        (false, 1) => byte & 0x0f,
        _ => byte,
    }
}
