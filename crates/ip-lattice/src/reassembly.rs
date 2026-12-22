/// ECN codepoints observed across fragments, represented as a four-bit set.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EcnSet(u8);

impl EcnSet {
    /// Records the low two bits of an IP traffic class or DS field.
    pub fn observe(&mut self, traffic_class: u8) {
        self.0 |= 1 << (traffic_class & 3);
    }

    /// Resolves the reassembled ECN codepoint.
    ///
    /// Returns None for an empty set or a mixture of Not-ECT and ECT/CE.
    /// CE dominates; a mixture of ECT(0) and ECT(1) resolves to ECT(0).
    pub fn resolve(self) -> Option<u8> {
        match self.0 {
            1 => Some(0),
            2 => Some(1),
            4 | 6 => Some(2),
            8 | 10 | 12 | 14 => Some(3),
            _ => None,
        }
    }
}

/// Invalid fragment range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeError {
    /// A fragment contains no bytes.
    Empty,
    /// A non-final fragment is not aligned to eight bytes.
    Misaligned,
    /// The fragment exceeds the caller's datagram limit.
    TooLarge,
}

impl core::fmt::Display for RangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Empty => "A fragment contains no bytes",
            Self::Misaligned => "A non-final fragment is not aligned to eight bytes",
            Self::TooLarge => "The fragment exceeds the caller's datagram limit",
        })
    }
}

impl core::error::Error for RangeError {}

/// Validated byte range of a fragment within a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentRange {
    start: usize,
    end: usize,
    more: bool,
}

impl FragmentRange {
    /// Validates wire offset, payload length and caller-defined size limit.
    pub fn new(offset: u16, len: usize, more: bool, limit: usize) -> Result<Self, RangeError> {
        if len == 0 {
            return Err(RangeError::Empty);
        }
        if more && !len.is_multiple_of(8) {
            return Err(RangeError::Misaligned);
        }
        if offset > 8191 {
            return Err(RangeError::TooLarge);
        }
        let start = usize::from(offset) * 8;
        let end = start.checked_add(len).ok_or(RangeError::TooLarge)?;
        if end > limit {
            return Err(RangeError::TooLarge);
        }
        Ok(Self { start, end, more })
    }

    /// Byte range in the reassembled payload.
    pub fn bytes(self) -> core::ops::Range<usize> {
        self.start..self.end
    }

    /// Whether another fragment follows.
    pub fn more_fragments(self) -> bool {
        self.more
    }

    /// Whether two ranges overlap, including exact duplicates.
    pub fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// Failure to insert a fragment into a bounded datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertError {
    /// Fragment overlaps previously accepted bytes.
    Overlap,
    /// The datagram was invalidated by an earlier conflict.
    Discarded,
    /// Fragment conflicts with the known final length.
    FinalLength,
    /// No free range slots remain.
    Capacity,
    /// Payload length or destination buffer does not match the range.
    Buffer,
}

impl core::fmt::Display for InsertError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Overlap => "Fragment overlaps previously accepted bytes",
            Self::Discarded => "The datagram was invalidated by an earlier conflict",
            Self::FinalLength => "Fragment conflicts with the known final length",
            Self::Capacity => "No free range slots remain",
            Self::Buffer => "Payload length or destination buffer does not match the range",
        })
    }
}

impl core::error::Error for InsertError {}

/// Caller-owned payload assembly with fixed-capacity range tracking.
///
/// The caller must associate fragments with one datagram and manage expiry.
/// Overlap or inconsistent final length permanently invalidates the assembly.
pub struct Assembly<'a, const N: usize> {
    buffer: &'a mut [u8],
    ranges: [Option<FragmentRange>; N],
    final_len: Option<usize>,
    received: usize,
    discarded: bool,
}

impl<'a, const N: usize> Assembly<'a, N> {
    /// Starts an empty assembly without clearing or allocating storage.
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            ranges: [None; N],
            final_len: None,
            received: 0,
            discarded: false,
        }
    }

    /// Copies one fragment into its final position after validating all bounds.
    /// Errors leave destination bytes unchanged. Conflicts invalidate the assembly.
    pub fn insert(&mut self, range: FragmentRange, payload: &[u8]) -> Result<(), InsertError> {
        if self.discarded {
            return Err(InsertError::Discarded);
        }
        if range.end > self.buffer.len() || payload.len() != range.end - range.start {
            return Err(InsertError::Buffer);
        }
        if self.final_len.is_some_and(|end| {
            range.end > end || (!range.more && range.end != end) || (range.more && range.end >= end)
        }) {
            self.discarded = true;
            return Err(InsertError::FinalLength);
        }
        for existing in self.ranges.iter().flatten() {
            if existing.overlaps(range) {
                self.discarded = true;
                return Err(InsertError::Overlap);
            }
            if !range.more
                && (existing.end > range.end || (existing.more && existing.end >= range.end))
            {
                self.discarded = true;
                return Err(InsertError::FinalLength);
            }
        }
        let slot = self
            .ranges
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(InsertError::Capacity)?;
        self.buffer[range.bytes()].copy_from_slice(payload);
        *slot = Some(range);
        self.received += payload.len();
        if !range.more {
            self.final_len = Some(range.end);
        }
        Ok(())
    }

    /// Returns the complete payload only when every byte has arrived.
    pub fn complete(&self) -> Option<&[u8]> {
        if self.discarded {
            return None;
        }
        let end = self.final_len?;
        (self.received == end).then(|| &self.buffer[..end])
    }

    /// Whether a conflicting fragment permanently invalidated this datagram.
    pub fn is_discarded(&self) -> bool {
        self.discarded
    }

    /// Releases the original caller-owned buffer.
    pub fn into_buffer(self) -> &'a mut [u8] {
        self.buffer
    }
}

/// Wire identity of a fragmented datagram within one routing context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramKey {
    /// IPv4 reassembly identity.
    V4 {
        /// Source address.
        source: super::model::Ipv4Address,
        /// Destination address.
        destination: super::model::Ipv4Address,
        /// IP protocol number.
        protocol: u8,
        /// IPv4 identification.
        identification: u16,
    },
    /// IPv6 reassembly identity.
    V6 {
        /// Source address.
        source: super::model::Ipv6Address,
        /// Destination address.
        destination: super::model::Ipv6Address,
        /// IPv6 fragment identification.
        identification: u32,
    },
}

/// A fragment decoded directly from a validated IP packet.
#[derive(Debug, Clone, Copy)]
pub struct DatagramFragment<'a> {
    /// Wire identity of the datagram.
    key: DatagramKey,
    /// Validated fragment range.
    range: FragmentRange,
    /// Protocol following the fragment header.
    next_header: u8,
    ecn: u8,
    /// Original fragment payload.
    payload: &'a [u8],
}

/// Failure to decode fragment metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentError {
    /// IPv6 extension traversal failed.
    Extension(super::ipv6::ExtensionError),
    /// Fragment range is invalid.
    Range(RangeError),
}

impl core::fmt::Display for FragmentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Extension(_) => "IPv6 extension traversal failed",
            Self::Range(_) => "Fragment range is invalid",
        })
    }
}

impl core::error::Error for FragmentError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Extension(error) => Some(error),
            Self::Range(error) => Some(error),
        }
    }
}

impl<'a> DatagramFragment<'a> {
    /// Wire identity of the decoded fragment.
    pub fn key(&self) -> DatagramKey {
        self.key
    }

    /// Validated fragment range.
    pub fn range(&self) -> FragmentRange {
        self.range
    }

    /// Protocol number carried by the IPv4 or IPv6 Fragment header.
    pub fn next_header(&self) -> u8 {
        self.next_header
    }

    /// Borrowed fragment bytes.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Extracts fragment identity and bytes without copying.
    ///
    /// Unfragmented packets and IPv6 atomic fragments return None.
    /// Atomic fragments must be normalized separately, without reassembly.
    /// Header checksums and routing
    /// context must be validated separately by the caller.
    pub fn from_packet(
        packet: &super::IpPacketRef<'a>,
        limit: usize,
    ) -> Result<Option<Self>, FragmentError> {
        let (key, offset, more, next_header, ecn, payload) = match packet {
            super::IpPacketRef::V4(packet) => {
                if !packet.is_fragmented() {
                    return Ok(None);
                }
                (
                    DatagramKey::V4 {
                        source: packet.source(),
                        destination: packet.destination(),
                        protocol: packet.protocol(),
                        identification: packet.identification(),
                    },
                    packet.fragment_offset(),
                    packet.more_fragments(),
                    packet.protocol(),
                    packet.bytes()[1] & 3,
                    packet.payload(),
                )
            }
            super::IpPacketRef::V6(packet) => {
                let Some(fragment) = packet.fragment().map_err(FragmentError::Extension)? else {
                    return Ok(None);
                };
                if fragment.offset() == 0 && !fragment.more_fragments() {
                    return Ok(None);
                }
                (
                    DatagramKey::V6 {
                        source: packet.source(),
                        destination: packet.destination(),
                        identification: fragment.identification(),
                    },
                    fragment.offset(),
                    fragment.more_fragments(),
                    fragment.next_header(),
                    packet.traffic_class() & 3,
                    fragment.payload(),
                )
            }
        };
        let range = FragmentRange::new(offset, payload.len(), more, limit.min(65535))
            .map_err(FragmentError::Range)?;
        Ok(Some(Self {
            key,
            range,
            next_header,
            ecn,
            payload,
        }))
    }
}

/// A single bounded assembly with an immutable identity and deadline.
///
/// Times are caller-supplied monotonic ticks in the same units.
/// The caller must isolate routing contexts and enforce a global quota.
pub struct TimedAssembly<'a, const N: usize, A = Assembly<'a, N>> {
    key: DatagramKey,
    deadline: u64,
    first_next_header: Option<u8>,
    ecn: EcnSet,
    raw_metadata_missing: bool,
    assembly: A,
    lifetime: core::marker::PhantomData<&'a mut [u8]>,
}

/// Failure to accept a fragment into a timed assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimedError {
    /// Fragment belongs to another datagram.
    Identity,
    /// The fixed deadline has elapsed.
    Expired,
    /// Payload assembly rejected the fragment.
    Insert(InsertError),
    /// Not-ECT and ECN-capable fragments cannot share a datagram.
    EcnConflict,
}

impl core::fmt::Display for TimedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Identity => "Fragment belongs to another datagram",
            Self::Expired => "The fixed deadline has elapsed",
            Self::Insert(_) => "Payload assembly rejected the fragment",
            Self::EcnConflict => "Not-ECT and ECN-capable fragments cannot share a datagram",
        })
    }
}

impl core::error::Error for TimedError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Insert(error) => Some(error),
            _ => None,
        }
    }
}

impl<'a, const N: usize> TimedAssembly<'a, N> {
    /// Creates an assembly with an absolute, non-refreshing deadline.
    pub fn new(key: DatagramKey, deadline: u64, buffer: &'a mut [u8]) -> Self {
        Self::with_assembly(key, deadline, Assembly::new(buffer))
    }
}

impl<'a, const N: usize, A: PayloadAssembly<'a>> TimedAssembly<'a, N, A> {
    /// Creates a timed datagram using caller-selected payload storage.
    pub fn with_assembly(key: DatagramKey, deadline: u64, assembly: A) -> Self {
        Self {
            key,
            deadline,
            first_next_header: None,
            ecn: EcnSet::default(),
            raw_metadata_missing: false,
            assembly,
            lifetime: core::marker::PhantomData,
        }
    }

    /// Whether the deadline has elapsed.
    pub fn expired(&self, now: u64) -> bool {
        now >= self.deadline
    }

    /// Inserts a fragment only into its matching, live datagram.
    pub fn insert(
        &mut self,
        key: DatagramKey,
        now: u64,
        range: FragmentRange,
        payload: &[u8],
    ) -> Result<(), TimedError> {
        if self.expired(now) {
            return Err(TimedError::Expired);
        }
        if key != self.key {
            return Err(TimedError::Identity);
        }
        PayloadAssembly::insert(&mut self.assembly, range, payload).map_err(TimedError::Insert)?;
        self.raw_metadata_missing = true;
        Ok(())
    }

    /// Inserts a decoded fragment without manually pairing metadata and bytes.
    pub fn insert_fragment(
        &mut self,
        now: u64,
        fragment: DatagramFragment<'_>,
    ) -> Result<(), TimedError> {
        if self.expired(now) {
            return Err(TimedError::Expired);
        }
        if fragment.key != self.key {
            return Err(TimedError::Identity);
        }
        if self.is_discarded() {
            return Err(TimedError::Insert(InsertError::Discarded));
        }
        let mut ecn = self.ecn;
        ecn.observe(fragment.ecn);
        if ecn.resolve().is_none() {
            PayloadAssembly::discard(&mut self.assembly);
            return Err(TimedError::EcnConflict);
        }
        PayloadAssembly::insert(&mut self.assembly, fragment.range, fragment.payload)
            .map_err(TimedError::Insert)?;
        self.ecn = ecn;
        if fragment.range.start == 0 {
            self.first_next_header = Some(fragment.next_header);
        }
        Ok(())
    }

    /// Aggregated ECN from accepted decoded fragments, if consistent.
    /// Returns no ECN if any accepted fragment lacked decoded metadata.
    pub fn resolved_ecn(&self) -> Option<u8> {
        if self.is_discarded() || self.raw_metadata_missing {
            return None;
        }
        self.ecn.resolve()
    }

    /// Protocol from the accepted offset-zero decoded fragment.
    /// Raw range insertion does not supply this metadata.
    pub fn first_next_header(&self) -> Option<u8> {
        if self.is_discarded() {
            return None;
        }
        self.first_next_header
    }

    /// Returns a complete payload only before expiry.
    pub fn complete(&self, now: u64) -> Option<&[u8]> {
        if self.expired(now) {
            return None;
        }
        PayloadAssembly::complete(&self.assembly)
    }

    /// Whether a conflict permanently invalidated the datagram.
    pub fn is_discarded(&self) -> bool {
        PayloadAssembly::is_discarded(&self.assembly)
    }

    /// Returns the original buffer regardless of assembly state.
    pub fn into_buffer(self) -> &'a mut [u8] {
        PayloadAssembly::into_buffer(self.assembly)
    }
}

/// Fixed-capacity table of caller-buffer datagram assemblies.
///
/// Each table belongs to one routing context. No buffers are allocated
/// internally; removal returns the original assembly to the caller.
pub struct ReassemblyTable<'a, const S: usize, const N: usize, A = Assembly<'a, N>> {
    slots: [Option<TimedAssembly<'a, N, A>>; S],
    discarded: [Option<(DatagramKey, u64)>; S],
}

impl<'a, const S: usize, const N: usize, A: PayloadAssembly<'a>> Default
    for ReassemblyTable<'a, S, N, A>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, const S: usize, const N: usize, A: PayloadAssembly<'a>> ReassemblyTable<'a, S, N, A> {
    /// Creates an empty table.
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| None),
            discarded: [None; S],
        }
    }

    /// Registers a datagram, returning it unchanged on duplicate or capacity failure.
    pub fn register(
        &mut self,
        assembly: TimedAssembly<'a, N, A>,
    ) -> Result<(), TimedAssembly<'a, N, A>> {
        if self
            .discarded
            .iter()
            .flatten()
            .any(|(key, _)| *key == assembly.key)
            || self
                .slots
                .iter()
                .flatten()
                .any(|entry| entry.key == assembly.key)
        {
            return Err(assembly);
        }
        let Some(slot) = self.slots.iter_mut().find(|slot| slot.is_none()) else {
            return Err(assembly);
        };
        *slot = Some(assembly);
        Ok(())
    }

    /// Finds an assembly by its wire identity.
    pub fn get_mut(&mut self, key: DatagramKey) -> Option<&mut TimedAssembly<'a, N, A>> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|entry| entry.key == key)
    }

    /// Removes a matching live assembly, returning ownership to the caller.
    /// Discarded entries must be reclaimed through take_discarded or take_expired.
    pub fn remove(&mut self, key: DatagramKey) -> Option<TimedAssembly<'a, N, A>> {
        self.slots
            .iter_mut()
            .find(|slot| {
                slot.as_ref()
                    .is_some_and(|entry| entry.key == key && !entry.is_discarded())
            })?
            .take()
    }

    /// Reclaims a discarded buffer while retaining its identity until expiry.
    /// If all tombstone slots are occupied, the assembly remains registered.
    pub fn take_discarded(&mut self) -> Option<TimedAssembly<'a, N, A>> {
        let tombstone = self.discarded.iter_mut().find(|slot| slot.is_none())?;
        let entry = self
            .slots
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|entry| entry.is_discarded()))?
            .take()?;
        *tombstone = Some((entry.key, entry.deadline));
        Some(entry)
    }

    /// Releases expired discarded identities using the caller's monotonic clock.
    pub fn purge_discarded(&mut self, now: u64) {
        for slot in &mut self.discarded {
            if slot.is_some_and(|(_, deadline)| now >= deadline) {
                *slot = None;
            }
        }
    }

    /// Removes one expired assembly for caller-managed buffer reclamation.
    pub fn take_expired(&mut self, now: u64) -> Option<TimedAssembly<'a, N, A>> {
        self.slots
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|entry| entry.expired(now)))?
            .take()
    }
}

/// Borrowed reconstructed datagram in two disjoint storage segments.
pub struct ReassembledPacket<'a> {
    /// Reconstructed IP header or IPv6 prefix.
    pub header: &'a [u8],
    /// Complete fragmentable payload.
    pub payload: &'a [u8],
}

/// Failure to finalize a decoded datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizeError {
    /// Assembly is incomplete, expired or discarded.
    Incomplete,
    /// First fragment identity or protocol does not match.
    Identity,
    /// Decoded ECN metadata is unavailable.
    Ecn,
    /// Header reconstruction failed.
    Header(HeaderError),
}

impl core::fmt::Display for FinalizeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Incomplete => "Assembly is incomplete, expired or discarded",
            Self::Identity => "First fragment identity or protocol does not match",
            Self::Ecn => "Decoded ECN metadata is unavailable",
            Self::Header(_) => "Header reconstruction failed",
        })
    }
}

impl core::error::Error for FinalizeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Header(error) => Some(error),
            _ => None,
        }
    }
}

impl<'a, const N: usize, A: PayloadAssembly<'a>> TimedAssembly<'a, N, A> {
    /// Reconstructs a header alongside the existing assembled payload.
    ///
    /// The caller must retain the original accepted offset-zero fragment.
    pub fn finalize<'b>(
        &'b self,
        now: u64,
        first: &super::IpPacketRef<'_>,
        output: &'b mut [u8],
    ) -> Result<ReassembledPacket<'b>, FinalizeError> {
        let payload = self.complete(now).ok_or(FinalizeError::Incomplete)?;
        let fragment = DatagramFragment::from_packet(first, 65535)
            .map_err(|_| FinalizeError::Identity)?
            .ok_or(FinalizeError::Identity)?;
        if fragment.key != self.key
            || fragment.range.start != 0
            || self.first_next_header() != Some(fragment.next_header)
            || !payload.starts_with(fragment.payload)
        {
            return Err(FinalizeError::Identity);
        }
        let ecn = self.resolved_ecn().ok_or(FinalizeError::Ecn)?;
        let len = match first {
            super::IpPacketRef::V4(packet) => {
                restore_ipv4_header_with_ecn(packet, payload.len(), ecn, output)
            }
            super::IpPacketRef::V6(packet) => {
                restore_ipv6_header_with_ecn(packet, payload.len(), ecn, output)
            }
        }
        .map_err(FinalizeError::Header)?;
        Ok(ReassembledPacket {
            header: &output[..len],
            payload,
        })
    }
}

/// Failure to reconstruct an IP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// IPv6 extension traversal failed.
    Extension(super::ipv6::ExtensionError),
    /// The supplied packet is not the first fragment.
    NotFirst,
    /// The reconstructed packet exceeds the IP length limit.
    TooLarge,
    /// Destination header storage is insufficient.
    Buffer,
    /// The assembled payload length contradicts the first fragment.
    PayloadLength,
    /// ECN codepoint exceeds two bits.
    Ecn,
}

impl core::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Extension(_) => "IPv6 extension traversal failed",
            Self::NotFirst => "The supplied packet is not the first fragment",
            Self::TooLarge => "The reconstructed packet exceeds the IP length limit",
            Self::Buffer => "Destination header storage is insufficient",
            Self::PayloadLength => "The assembled payload length contradicts the first fragment",
            Self::Ecn => "ECN codepoint exceeds two bits",
        })
    }
}

impl core::error::Error for HeaderError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Extension(error) => Some(error),
            _ => None,
        }
    }
}

/// Reconstructs the IPv4 header separately from the assembled payload.
///
/// The caller must supply the first fragment of the completed datagram.
/// Keeping header and payload separate avoids another payload copy.
pub fn restore_ipv4_header(
    first: &super::ipv4::Ipv4PacketRef<'_>,
    payload_len: usize,
    output: &mut [u8],
) -> Result<usize, HeaderError> {
    restore_ipv4_header_with_ecn(first, payload_len, first.bytes()[1] & 3, output)
}

/// Reconstructs an IPv4 header with the resolved datagram ECN codepoint.
pub fn restore_ipv4_header_with_ecn(
    first: &super::ipv4::Ipv4PacketRef<'_>,
    payload_len: usize,
    ecn: u8,
    output: &mut [u8],
) -> Result<usize, HeaderError> {
    if ecn > 3 {
        return Err(HeaderError::Ecn);
    }
    if first.fragment_offset() != 0 || !first.more_fragments() {
        return Err(HeaderError::NotFirst);
    }
    if payload_len < first.payload().len() {
        return Err(HeaderError::PayloadLength);
    }
    let header = first.header();
    let total = header
        .len()
        .checked_add(payload_len)
        .and_then(|len| u16::try_from(len).ok())
        .ok_or(HeaderError::TooLarge)?;
    let output = output.get_mut(..header.len()).ok_or(HeaderError::Buffer)?;
    output.copy_from_slice(header);
    output[1] = (output[1] & !3) | ecn;
    output[2..4].copy_from_slice(&total.to_be_bytes());
    output[6] &= 0x40;
    output[7] = 0;
    output[10..12].fill(0);
    let mut sum = 0u32;
    for &word in output.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(word));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    output[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    Ok(output.len())
}

/// Reconstructs the IPv6 unfragmentable prefix without copying payload.
///
/// The caller supplies the first fragment of the completed datagram.
/// The returned prefix excludes the Fragment header and points directly
/// to the first header in the assembled fragmentable payload.
pub fn restore_ipv6_header(
    first: &super::ipv6::Ipv6PacketRef<'_>,
    payload_len: usize,
    output: &mut [u8],
) -> Result<usize, HeaderError> {
    restore_ipv6_header_with_ecn(first, payload_len, first.traffic_class() & 3, output)
}

/// Reconstructs an IPv6 prefix with the resolved datagram ECN codepoint.
pub fn restore_ipv6_header_with_ecn(
    first: &super::ipv6::Ipv6PacketRef<'_>,
    payload_len: usize,
    ecn: u8,
    output: &mut [u8],
) -> Result<usize, HeaderError> {
    if ecn > 3 {
        return Err(HeaderError::Ecn);
    }
    let fragment = first
        .fragment()
        .map_err(HeaderError::Extension)?
        .ok_or(HeaderError::NotFirst)?;
    if fragment.offset() != 0 {
        return Err(HeaderError::NotFirst);
    }
    if payload_len < fragment.payload().len()
        || (!fragment.more_fragments() && payload_len != fragment.payload().len())
    {
        return Err(HeaderError::PayloadLength);
    }
    let bytes = first.bytes();
    let prefix_len = bytes.len() - fragment.payload().len() - 8;
    let total_payload = (prefix_len - 40)
        .checked_add(payload_len)
        .and_then(|len| u16::try_from(len).ok())
        .ok_or(HeaderError::TooLarge)?;
    let mut previous = 6;
    let mut cursor = 40;
    while cursor < prefix_len {
        previous = cursor;
        cursor += (usize::from(bytes[cursor + 1]) + 1) * 8;
    }
    let output = output.get_mut(..prefix_len).ok_or(HeaderError::Buffer)?;
    output.copy_from_slice(&bytes[..prefix_len]);
    output[1] = (output[1] & !0x30) | (ecn << 4);
    output[4..6].copy_from_slice(&total_payload.to_be_bytes());
    output[previous] = fragment.next_header();
    Ok(prefix_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecn_resolution_covers_all_codepoint_sets() {
        let expected = [
            None,
            Some(0),
            Some(1),
            None,
            Some(2),
            None,
            Some(2),
            None,
            Some(3),
            None,
            Some(3),
            None,
            Some(3),
            None,
            Some(3),
            None,
        ];
        for (mask, expected) in expected.into_iter().enumerate() {
            let mut set = EcnSet::default();
            for codepoint in 0..4 {
                if mask & (1 << codepoint) != 0 {
                    set.observe(codepoint as u8 | 0xfc);
                }
            }
            assert_eq!(set.resolve(), expected);
        }
    }

    #[test]
    fn assembles_out_of_order_without_exposing_gaps() {
        let mut buffer = [99; 24];
        let mut assembly = Assembly::<2>::new(&mut buffer);
        let last = FragmentRange::new(1, 3, false, 24).unwrap();
        assembly.insert(last, &[2; 3]).unwrap();
        assert!(assembly.complete().is_none());
        let first = FragmentRange::new(0, 8, true, 24).unwrap();
        assembly.insert(first, &[1; 8]).unwrap();
        assert_eq!(
            assembly.complete().unwrap(),
            &[1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2]
        );
        assert_eq!(assembly.into_buffer()[11..], [99; 13]);
    }

    #[test]
    fn full_tombstone_table_retains_discarded_assembly() {
        let key = |identification| DatagramKey::V4 {
            source: super::super::model::Ipv4Address::new(192, 0, 2, 1),
            destination: super::super::model::Ipv4Address::new(192, 0, 2, 2),
            protocol: 17,
            identification,
        };
        let mut first = [0; 16];
        let mut second = [0; 16];
        let mut table = ReassemblyTable::<1, 2>::new();
        let range = FragmentRange::new(0, 8, true, 16).unwrap();
        assert!(
            table
                .register(TimedAssembly::new(key(1), 100, &mut first))
                .is_ok()
        );
        let entry = table.get_mut(key(1)).unwrap();
        entry.insert(key(1), 1, range, &[1; 8]).unwrap();
        assert!(entry.insert(key(1), 2, range, &[2; 8]).is_err());
        assert!(table.take_discarded().is_some());
        assert!(
            table
                .register(TimedAssembly::new(key(2), 200, &mut second))
                .is_ok()
        );
        let entry = table.get_mut(key(2)).unwrap();
        entry.insert(key(2), 3, range, &[3; 8]).unwrap();
        assert!(entry.insert(key(2), 4, range, &[4; 8]).is_err());
        assert!(table.take_discarded().is_none());
        assert!(table.get_mut(key(2)).unwrap().is_discarded());
        table.purge_discarded(100);
        assert!(table.take_discarded().is_some());
        assert!(table.get_mut(key(2)).is_none());
    }

    #[test]
    fn discarded_table_entry_can_be_reclaimed() {
        let key = DatagramKey::V4 {
            source: super::super::model::Ipv4Address::new(192, 0, 2, 1),
            destination: super::super::model::Ipv4Address::new(192, 0, 2, 2),
            protocol: 17,
            identification: 1,
        };
        let mut buffer = [0; 16];
        let mut table = ReassemblyTable::<1, 2>::new();
        assert!(
            table
                .register(TimedAssembly::new(key, 100, &mut buffer))
                .is_ok()
        );
        assert!(table.take_discarded().is_none());
        let range = FragmentRange::new(0, 8, true, 16).unwrap();
        let entry = table.get_mut(key).unwrap();
        entry.insert(key, 1, range, &[1; 8]).unwrap();
        assert_eq!(
            entry.insert(key, 2, range, &[2; 8]),
            Err(TimedError::Insert(InsertError::Overlap))
        );
        assert!(entry.is_discarded());
        assert!(table.remove(key).is_none());
        let reclaimed = table.take_discarded().unwrap();
        let buffer = reclaimed.into_buffer();
        assert_eq!(buffer[..8], [1; 8]);
        assert!(table.get_mut(key).is_none());
        let retry = TimedAssembly::new(key, 200, buffer);
        let retry = table.register(retry).err().unwrap();
        table.purge_discarded(99);
        let retry = table.register(retry).err().unwrap();
        table.purge_discarded(100);
        assert!(table.register(retry).is_ok());
    }

    #[test]
    fn overlap_permanently_discards_datagram() {
        let mut buffer = [99; 24];
        let mut assembly = Assembly::<2>::new(&mut buffer);
        let first = FragmentRange::new(0, 8, true, 24).unwrap();
        let last = FragmentRange::new(1, 3, false, 24).unwrap();
        assembly.insert(first, &[1; 8]).unwrap();
        assert_eq!(assembly.insert(first, &[2; 8]), Err(InsertError::Overlap));
        assert_eq!(assembly.insert(last, &[3; 3]), Err(InsertError::Discarded));
        assert!(assembly.complete().is_none());
        assert_eq!(assembly.into_buffer()[..8], [1; 8]);
    }

    #[test]
    fn restores_ipv6_prefix_with_extension() {
        let mut first = [0u8; 64];
        first[0] = 0x60;
        first[5] = 24;
        first[6] = 60;
        first[40] = 44;
        first[48] = 17;
        first[51] = 1;
        first[55] = 7;
        let packet = super::super::ipv6::Ipv6PacketRef::parse(&first).unwrap();
        let mut output = [99u8; 64];
        assert_eq!(restore_ipv6_header(&packet, 16, &mut output), Ok(48));
        assert_eq!(output[6], 60);
        assert_eq!(output[40], 17);
        assert_eq!(&output[48..], &[99; 16]);
        let restored = super::super::ipv6::Ipv6PacketRef::parse(&output).unwrap();
        assert!(restored.fragment().unwrap().is_none());
        let upper = restored.upper_layer().unwrap();
        assert_eq!(upper.protocol(), 17);
        assert_eq!(upper.payload().len(), 16);
        let before = output;
        assert_eq!(
            restore_ipv6_header(&packet, 65535, &mut output),
            Err(HeaderError::TooLarge)
        );
        assert_eq!(
            restore_ipv6_header(&packet, 16, &mut output[..47]),
            Err(HeaderError::Buffer)
        );
        assert_eq!(output, before);
        first[51] = 0;
        let packet = super::super::ipv6::Ipv6PacketRef::parse(&first).unwrap();
        assert_eq!(
            restore_ipv6_header(&packet, 16, &mut output),
            Err(HeaderError::PayloadLength)
        );
        assert_eq!(output, before);
        assert_eq!(restore_ipv6_header(&packet, 8, &mut output), Ok(48));
        let before = output;
        first[51] = 8;
        let packet = super::super::ipv6::Ipv6PacketRef::parse(&first).unwrap();
        assert_eq!(
            restore_ipv6_header(&packet, 16, &mut output),
            Err(HeaderError::NotFirst)
        );
        assert_eq!(output, before);
    }

    #[test]
    fn restores_ipv4_header_with_options_and_checksum() {
        let mut first = [0u8; 32];
        first[0] = 0x46;
        first[3] = 32;
        first[5] = 7;
        first[6] = 0x20;
        first[8] = 64;
        first[9] = 17;
        first[20..24].copy_from_slice(&[1, 1, 0, 0]);
        let packet = super::super::ipv4::Ipv4PacketRef::parse(&first).unwrap();
        let mut output = [99u8; 40];
        assert_eq!(restore_ipv4_header(&packet, 16, &mut output), Ok(24));
        assert_eq!(&output[24..], &[99; 16]);
        assert_eq!(&output[20..24], &first[20..24]);
        let restored = super::super::ipv4::Ipv4PacketRef::parse(&output).unwrap();
        assert!(restored.verify_header_checksum());
        assert!(!restored.is_fragmented());
        assert_eq!(restored.identification(), 7);
        assert_eq!(restored.payload().len(), 16);
        let before = output;
        assert_eq!(
            restore_ipv4_header(&packet, 65535, &mut output),
            Err(HeaderError::TooLarge)
        );
        assert_eq!(output, before);
        assert_eq!(
            restore_ipv4_header(&packet, 16, &mut output[..23]),
            Err(HeaderError::Buffer)
        );
        assert_eq!(output, before);
    }

    #[test]
    fn mixed_raw_and_decoded_fragments_cannot_finalize() {
        let mut first = [0u8; 56];
        first[0] = 0x60;
        first[1] = 0x20;
        first[5] = 16;
        first[6] = 44;
        first[40] = 17;
        first[43] = 1;
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let fragment = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let mut buffer = [0; 16];
        let mut header = [99; 48];
        let mut assembly = TimedAssembly::<2>::new(fragment.key(), 100, &mut buffer);
        assembly.insert_fragment(1, fragment).unwrap();
        assert_eq!(assembly.resolved_ecn(), Some(2));
        let last = FragmentRange::new(1, 8, false, 16).unwrap();
        assembly.insert(fragment.key(), 2, last, &[7; 8]).unwrap();
        assert!(assembly.complete(2).is_some());
        assert_eq!(assembly.resolved_ecn(), None);
        assert!(matches!(
            assembly.finalize(2, &first, &mut header),
            Err(FinalizeError::Ecn)
        ));
        assert_eq!(header, [99; 48]);
    }

    #[test]
    fn ipv4_finalization_preserves_storage_and_checksum() {
        let mut first = [0u8; 28];
        first[0] = 0x45;
        first[1] = 2;
        first[3] = 28;
        first[5] = 7;
        first[6] = 0x20;
        first[8] = 64;
        first[9] = 17;
        first[20..].fill(42);
        let mut last = first;
        last[1] = 3;
        last[6] = 0;
        last[7] = 1;
        last[20..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [0; 16];
        let ptr = buffer.as_ptr();
        let mut output = [99; 36];
        let mut assembly = TimedAssembly::<2>::new(a.key(), 100, &mut buffer);
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut output).unwrap();
        assert_eq!(packet.payload.as_ptr(), ptr);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 20);
        assert_eq!(packet.header[1] & 3, 3);
        assert_eq!(&packet.header[6..8], &[0, 0]);
        let restored = super::super::ipv4::Ipv4PacketRef::parse(&output).unwrap();
        assert!(restored.verify_header_checksum());
        assert_eq!(&output[20..], &[99; 16]);
    }

    #[test]
    fn finalization_borrows_assembled_payload_and_restores_ecn() {
        let mut first = [0u8; 56];
        first[0] = 0x60;
        first[1] = 0x20;
        first[5] = 16;
        first[6] = 44;
        first[40] = 17;
        first[43] = 1;
        first[48..].fill(42);
        let mut last = first;
        last[1] = 0x30;
        last[43] = 8;
        last[48..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [0; 16];
        let ptr = buffer.as_ptr();
        let mut header = [99; 48];
        let mut assembly = TimedAssembly::<2>::new(a.key(), 100, &mut buffer);
        assembly.insert_fragment(1, b).unwrap();
        assert!(matches!(
            assembly.finalize(1, &first, &mut header),
            Err(FinalizeError::Incomplete)
        ));
        assert_eq!(header, [99; 48]);
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), ptr);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 40);
        assert_eq!(packet.header[1] & 0x30, 0x30);
        assert_eq!(packet.header[6], 17);
    }

    #[test]
    fn restored_headers_preserve_non_ecn_bits() {
        let mut v4 = [0u8; 28];
        v4[0] = 0x45;
        v4[1] = 0xaa;
        v4[3] = 28;
        v4[6] = 0x20;
        let v4 = super::super::ipv4::Ipv4PacketRef::parse(&v4).unwrap();
        let mut output = [99; 48];
        assert_eq!(restore_ipv4_header_with_ecn(&v4, 8, 3, &mut output), Ok(20));
        assert_eq!(output[1], 0xab);
        let restored = super::super::ipv4::Ipv4PacketRef::parse(&output).unwrap();
        assert!(restored.verify_header_checksum());
        let before = output;
        assert_eq!(
            restore_ipv4_header_with_ecn(&v4, 8, 4, &mut output),
            Err(HeaderError::Ecn)
        );
        assert_eq!(output, before);

        let mut v6 = [0u8; 56];
        v6[0] = 0x6a;
        v6[1] = 0xab;
        v6[2] = 0xcd;
        v6[3] = 0xef;
        v6[5] = 16;
        v6[6] = 44;
        v6[40] = 17;
        let v6 = super::super::ipv6::Ipv6PacketRef::parse(&v6).unwrap();
        assert_eq!(restore_ipv6_header_with_ecn(&v6, 8, 3, &mut output), Ok(40));
        assert_eq!(&output[..4], &[0x6a, 0xbb, 0xcd, 0xef]);
        let before = output;
        assert_eq!(
            restore_ipv6_header_with_ecn(&v6, 8, 4, &mut output),
            Err(HeaderError::Ecn)
        );
        assert_eq!(output, before);
    }

    #[test]
    fn conflicting_ecn_discards_without_copying() {
        let mut first = [0u8; 56];
        first[0] = 0x60;
        first[5] = 16;
        first[6] = 44;
        first[40] = 17;
        first[43] = 1;
        first[48..].fill(42);
        let mut last = first;
        last[1] = 0x20;
        last[43] = 8;
        last[48..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let first = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let last = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [99; 16];
        let mut assembly = TimedAssembly::<2>::new(first.key(), 100, &mut buffer);
        assembly.insert_fragment(1, first).unwrap();
        assert_eq!(
            assembly.insert_fragment(2, last),
            Err(TimedError::EcnConflict)
        );
        assert!(assembly.is_discarded());
        assert!(assembly.complete(2).is_none());
        assert_eq!(assembly.resolved_ecn(), None);
        let buffer = assembly.into_buffer();
        assert_eq!(&buffer[..8], &[42; 8]);
        assert_eq!(&buffer[8..], &[99; 8]);
    }

    #[test]
    fn offset_zero_fragment_supplies_authoritative_protocol() {
        let mut last = [0u8; 56];
        last[0] = 0x60;
        last[5] = 16;
        last[6] = 44;
        last[40] = 6;
        last[43] = 8;
        last[47] = 7;
        let mut first = last;
        first[40] = 17;
        first[43] = 1;
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let first = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let mut buffer = [0; 16];
        let mut assembly = TimedAssembly::<2>::new(first.key(), 100, &mut buffer);
        assembly.insert_fragment(1, last).unwrap();
        assert_eq!(assembly.first_next_header(), None);
        assembly.insert_fragment(2, first).unwrap();
        assert_eq!(assembly.first_next_header(), Some(17));
        assert_eq!(assembly.resolved_ecn(), Some(0));
        assert_eq!(assembly.complete(2).unwrap().len(), 16);
        assert_eq!(
            assembly.insert_fragment(3, first),
            Err(TimedError::Insert(InsertError::Overlap))
        );
        assert_eq!(assembly.first_next_header(), None);
    }

    #[test]
    fn atomic_ipv6_fragment_bypasses_reassembly() {
        let mut bytes = [0u8; 56];
        bytes[0] = 0x60;
        bytes[5] = 16;
        bytes[6] = 44;
        bytes[40] = 17;
        bytes[47] = 7;
        let packet = super::super::IpPacketRef::parse(&bytes).unwrap();
        assert!(
            DatagramFragment::from_packet(&packet, 64)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn decodes_fragment_ranges_without_link_padding() {
        let mut v4 = [0u8; 32];
        v4[0] = 0x45;
        v4[3] = 28;
        v4[5] = 7;
        v4[6] = 0x20;
        v4[9] = 17;
        let packet = super::super::IpPacketRef::parse(&v4).unwrap();
        let fragment = DatagramFragment::from_packet(&packet, 64).unwrap().unwrap();
        assert_eq!(fragment.next_header(), 17);
        assert_eq!(fragment.range().bytes(), 0..8);
        assert!(fragment.range().more_fragments());
        assert_eq!(fragment.payload().as_ptr(), v4[20..].as_ptr());
        assert!(matches!(
            fragment.key(),
            DatagramKey::V4 {
                protocol: 17,
                identification: 7,
                ..
            }
        ));

        let mut v6 = [0u8; 60];
        v6[0] = 0x60;
        v6[5] = 16;
        v6[6] = 44;
        v6[40] = 17;
        v6[43] = 8;
        v6[47] = 7;
        let packet = super::super::IpPacketRef::parse(&v6).unwrap();
        let fragment = DatagramFragment::from_packet(&packet, 64).unwrap().unwrap();
        assert_eq!(fragment.next_header(), 17);
        assert_eq!(fragment.range().bytes(), 8..16);
        assert!(!fragment.range().more_fragments());
        assert_eq!(fragment.payload().as_ptr(), v6[48..].as_ptr());
        assert!(matches!(
            fragment.key(),
            DatagramKey::V6 {
                identification: 7,
                ..
            }
        ));
        assert!(matches!(
            DatagramFragment::from_packet(&packet, 15),
            Err(FragmentError::Range(RangeError::TooLarge))
        ));
    }

    #[test]
    fn table_preserves_buffers_on_rejection_and_expiry() {
        let source = super::super::model::Ipv4Address::new(192, 0, 2, 1);
        let destination = super::super::model::Ipv4Address::new(192, 0, 2, 2);
        let key = |identification| DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification,
        };
        let mut first = [0; 16];
        let mut second = [0; 16];
        let first_ptr = first.as_ptr();
        let second_ptr = second.as_ptr();
        let mut table = ReassemblyTable::<1, 2>::new();
        assert!(
            table
                .register(TimedAssembly::new(key(1), 10, &mut first))
                .is_ok()
        );
        let rejected = table
            .register(TimedAssembly::new(key(1), 20, &mut second))
            .err()
            .unwrap();
        let rejected = table.register(rejected).err().unwrap();
        let second = rejected.into_buffer();
        assert_eq!(second.as_ptr(), second_ptr);
        let rejected = table
            .register(TimedAssembly::new(key(2), 20, second))
            .err()
            .unwrap();
        assert!(table.get_mut(key(2)).is_none());
        assert!(table.take_expired(9).is_none());
        let expired = table.take_expired(10).unwrap();
        assert_eq!(expired.into_buffer().as_ptr(), first_ptr);
        assert!(table.register(rejected).is_ok());
        assert!(table.remove(key(1)).is_none());
        assert_eq!(
            table.remove(key(2)).unwrap().into_buffer().as_ptr(),
            second_ptr
        );
    }

    #[test]
    fn timed_assembly_rejects_foreign_and_expired_fragments() {
        let source = super::super::model::Ipv4Address::new(192, 0, 2, 1);
        let destination = super::super::model::Ipv4Address::new(192, 0, 2, 2);
        let key = DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification: 1,
        };
        let foreign = DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification: 2,
        };
        let mut buffer = [99; 16];
        let mut assembly = TimedAssembly::<2>::new(key, 10, &mut buffer);
        let first = FragmentRange::new(0, 8, true, 16).unwrap();
        let last = FragmentRange::new(1, 3, false, 16).unwrap();
        assert_eq!(
            assembly.insert(foreign, 1, first, &[3; 8]),
            Err(TimedError::Identity)
        );
        assembly.insert(key, 2, first, &[1; 8]).unwrap();
        assembly.insert(key, 9, last, &[2; 3]).unwrap();
        assert_eq!(assembly.complete(9).unwrap().len(), 11);
        assert!(assembly.complete(10).is_none());
        assert_eq!(
            assembly.insert(key, 10, last, &[3; 3]),
            Err(TimedError::Expired)
        );
        assert_eq!(assembly.into_buffer()[11..], [99; 5]);
    }

    #[test]
    fn compact_full_tombstone_table_retains_discarded_assembly() {
        let key = |identification| DatagramKey::V4 {
            source: super::super::model::Ipv4Address::new(192, 0, 2, 1),
            destination: super::super::model::Ipv4Address::new(192, 0, 2, 2),
            protocol: 17,
            identification,
        };
        let mut first = [0; 16];
        let mut second = [0; 16];
        let mut table = CompactReassemblyTable::<1, 32>::new();
        let range = FragmentRange::new(0, 8, true, 16).unwrap();
        assert!(
            table
                .register(CompactTimedAssembly::<32>::with_assembly(
                    key(1),
                    100,
                    CompactAssembly::new(&mut first)
                ))
                .is_ok()
        );
        let entry = table.get_mut(key(1)).unwrap();
        entry.insert(key(1), 1, range, &[1; 8]).unwrap();
        assert!(entry.insert(key(1), 2, range, &[2; 8]).is_err());
        assert!(table.take_discarded().is_some());
        assert!(
            table
                .register(CompactTimedAssembly::<32>::with_assembly(
                    key(2),
                    200,
                    CompactAssembly::new(&mut second)
                ))
                .is_ok()
        );
        let entry = table.get_mut(key(2)).unwrap();
        entry.insert(key(2), 3, range, &[3; 8]).unwrap();
        assert!(entry.insert(key(2), 4, range, &[4; 8]).is_err());
        assert!(table.take_discarded().is_none());
        assert!(table.get_mut(key(2)).unwrap().is_discarded());
        table.purge_discarded(100);
        assert!(table.take_discarded().is_some());
        assert!(table.get_mut(key(2)).is_none());
    }

    #[test]
    fn compact_discarded_table_entry_can_be_reclaimed() {
        let key = DatagramKey::V4 {
            source: super::super::model::Ipv4Address::new(192, 0, 2, 1),
            destination: super::super::model::Ipv4Address::new(192, 0, 2, 2),
            protocol: 17,
            identification: 1,
        };
        let mut buffer = [0; 16];
        let mut table = CompactReassemblyTable::<1, 32>::new();
        assert!(
            table
                .register(CompactTimedAssembly::<32>::with_assembly(
                    key,
                    100,
                    CompactAssembly::new(&mut buffer)
                ))
                .is_ok()
        );
        assert!(table.take_discarded().is_none());
        let range = FragmentRange::new(0, 8, true, 16).unwrap();
        let entry = table.get_mut(key).unwrap();
        entry.insert(key, 1, range, &[1; 8]).unwrap();
        assert_eq!(
            entry.insert(key, 2, range, &[2; 8]),
            Err(TimedError::Insert(InsertError::Overlap))
        );
        assert!(entry.is_discarded());
        assert!(table.remove(key).is_none());
        let reclaimed = table.take_discarded().unwrap();
        let buffer = reclaimed.into_buffer();
        assert_eq!(buffer[..8], [1; 8]);
        assert!(table.get_mut(key).is_none());
        let retry =
            CompactTimedAssembly::<32>::with_assembly(key, 200, CompactAssembly::new(buffer));
        let retry = table.register(retry).err().unwrap();
        table.purge_discarded(99);
        let retry = table.register(retry).err().unwrap();
        table.purge_discarded(100);
        assert!(table.register(retry).is_ok());
    }

    #[test]
    fn compact_table_preserves_buffers_on_rejection_and_expiry() {
        let source = super::super::model::Ipv4Address::new(192, 0, 2, 1);
        let destination = super::super::model::Ipv4Address::new(192, 0, 2, 2);
        let key = |identification| DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification,
        };
        let mut first = [0; 16];
        let mut second = [0; 16];
        let first_ptr = first.as_ptr();
        let second_ptr = second.as_ptr();
        let mut table = CompactReassemblyTable::<1, 32>::new();
        assert!(
            table
                .register(CompactTimedAssembly::<32>::with_assembly(
                    key(1),
                    10,
                    CompactAssembly::new(&mut first)
                ))
                .is_ok()
        );
        let rejected = table
            .register(CompactTimedAssembly::<32>::with_assembly(
                key(1),
                20,
                CompactAssembly::new(&mut second),
            ))
            .err()
            .unwrap();
        let rejected = table.register(rejected).err().unwrap();
        let second = rejected.into_buffer();
        assert_eq!(second.as_ptr(), second_ptr);
        let rejected = table
            .register(CompactTimedAssembly::<32>::with_assembly(
                key(2),
                20,
                CompactAssembly::new(second),
            ))
            .err()
            .unwrap();
        assert!(table.get_mut(key(2)).is_none());
        assert!(table.take_expired(9).is_none());
        let expired = table.take_expired(10).unwrap();
        assert_eq!(expired.into_buffer().as_ptr(), first_ptr);
        assert!(table.register(rejected).is_ok());
        assert!(table.remove(key(1)).is_none());
        assert_eq!(
            table.remove(key(2)).unwrap().into_buffer().as_ptr(),
            second_ptr
        );
    }

    #[test]
    fn compact_ipv4_finalization_preserves_storage_and_checksum() {
        let mut first = [0u8; 28];
        first[0] = 0x45;
        first[1] = 2;
        first[3] = 28;
        first[5] = 7;
        first[6] = 0x20;
        first[8] = 64;
        first[9] = 17;
        first[20..].fill(42);
        let mut last = first;
        last[1] = 3;
        last[6] = 0;
        last[7] = 1;
        last[20..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [0; 16];
        let ptr = buffer.as_ptr();
        let mut output = [99; 36];
        let mut assembly = CompactTimedAssembly::<32>::with_assembly(
            a.key(),
            100,
            CompactAssembly::new(&mut buffer),
        );
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut output).unwrap();
        assert_eq!(packet.payload.as_ptr(), ptr);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 20);
        assert_eq!(packet.header[1] & 3, 3);
        assert_eq!(&packet.header[6..8], &[0, 0]);
        let restored = super::super::ipv4::Ipv4PacketRef::parse(&output).unwrap();
        assert!(restored.verify_header_checksum());
        assert_eq!(&output[20..], &[99; 16]);
    }

    #[test]
    fn compact_finalization_borrows_assembled_payload_and_restores_ecn() {
        let mut first = [0u8; 56];
        first[0] = 0x60;
        first[1] = 0x20;
        first[5] = 16;
        first[6] = 44;
        first[40] = 17;
        first[43] = 1;
        first[48..].fill(42);
        let mut last = first;
        last[1] = 0x30;
        last[43] = 8;
        last[48..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [0; 16];
        let ptr = buffer.as_ptr();
        let mut header = [99; 48];
        let mut assembly = CompactTimedAssembly::<32>::with_assembly(
            a.key(),
            100,
            CompactAssembly::new(&mut buffer),
        );
        assembly.insert_fragment(1, b).unwrap();
        assert!(matches!(
            assembly.finalize(1, &first, &mut header),
            Err(FinalizeError::Incomplete)
        ));
        assert_eq!(header, [99; 48]);
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), ptr);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 40);
        assert_eq!(packet.header[1] & 0x30, 0x30);
        assert_eq!(packet.header[6], 17);
    }

    #[test]
    fn compact_conflicting_ecn_discards_without_copying() {
        let mut first = [0u8; 56];
        first[0] = 0x60;
        first[5] = 16;
        first[6] = 44;
        first[40] = 17;
        first[43] = 1;
        first[48..].fill(42);
        let mut last = first;
        last[1] = 0x20;
        last[43] = 8;
        last[48..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let first = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let last = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [99; 16];
        let mut assembly = CompactTimedAssembly::<32>::with_assembly(
            first.key(),
            100,
            CompactAssembly::new(&mut buffer),
        );
        assembly.insert_fragment(1, first).unwrap();
        assert_eq!(
            assembly.insert_fragment(2, last),
            Err(TimedError::EcnConflict)
        );
        assert!(assembly.is_discarded());
        assert!(assembly.complete(2).is_none());
        assert_eq!(assembly.resolved_ecn(), None);
        let buffer = assembly.into_buffer();
        assert_eq!(&buffer[..8], &[42; 8]);
        assert_eq!(&buffer[8..], &[99; 8]);
    }

    #[test]
    fn compact_timed_assembly_rejects_foreign_and_expired_fragments() {
        let source = super::super::model::Ipv4Address::new(192, 0, 2, 1);
        let destination = super::super::model::Ipv4Address::new(192, 0, 2, 2);
        let key = DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification: 1,
        };
        let foreign = DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification: 2,
        };
        let mut buffer = [99; 16];
        let mut assembly =
            CompactTimedAssembly::<32>::with_assembly(key, 10, CompactAssembly::new(&mut buffer));
        let first = FragmentRange::new(0, 8, true, 16).unwrap();
        let last = FragmentRange::new(1, 3, false, 16).unwrap();
        assert_eq!(
            assembly.insert(foreign, 1, first, &[3; 8]),
            Err(TimedError::Identity)
        );
        assembly.insert(key, 2, first, &[1; 8]).unwrap();
        assembly.insert(key, 9, last, &[2; 3]).unwrap();
        assert_eq!(assembly.complete(9).unwrap().len(), 11);
        assert!(assembly.complete(10).is_none());
        assert_eq!(
            assembly.insert(key, 10, last, &[3; 3]),
            Err(TimedError::Expired)
        );
        assert_eq!(assembly.into_buffer()[11..], [99; 5]);
    }

    #[test]
    fn bitmap_full_tombstone_table_retains_discarded_assembly() {
        let key = |identification| DatagramKey::V4 {
            source: super::super::model::Ipv4Address::new(192, 0, 2, 1),
            destination: super::super::model::Ipv4Address::new(192, 0, 2, 2),
            protocol: 17,
            identification,
        };
        let mut first = [0; 16];
        let mut second = [0; 16];
        let mut table = BitmapReassemblyTable::<1>::new();
        let range = FragmentRange::new(0, 8, true, 16).unwrap();
        assert!(
            table
                .register(BitmapTimedAssembly::with_assembly(
                    key(1),
                    100,
                    BitmapAssembly::new(&mut first)
                ))
                .is_ok()
        );
        let entry = table.get_mut(key(1)).unwrap();
        entry.insert(key(1), 1, range, &[1; 8]).unwrap();
        assert!(entry.insert(key(1), 2, range, &[2; 8]).is_err());
        assert!(table.take_discarded().is_some());
        assert!(
            table
                .register(BitmapTimedAssembly::with_assembly(
                    key(2),
                    200,
                    BitmapAssembly::new(&mut second)
                ))
                .is_ok()
        );
        let entry = table.get_mut(key(2)).unwrap();
        entry.insert(key(2), 3, range, &[3; 8]).unwrap();
        assert!(entry.insert(key(2), 4, range, &[4; 8]).is_err());
        assert!(table.take_discarded().is_none());
        assert!(table.get_mut(key(2)).unwrap().is_discarded());
        table.purge_discarded(100);
        assert!(table.take_discarded().is_some());
        assert!(table.get_mut(key(2)).is_none());
    }

    #[test]
    fn bitmap_discarded_table_entry_can_be_reclaimed() {
        let key = DatagramKey::V4 {
            source: super::super::model::Ipv4Address::new(192, 0, 2, 1),
            destination: super::super::model::Ipv4Address::new(192, 0, 2, 2),
            protocol: 17,
            identification: 1,
        };
        let mut buffer = [0; 16];
        let mut table = BitmapReassemblyTable::<1>::new();
        assert!(
            table
                .register(BitmapTimedAssembly::with_assembly(
                    key,
                    100,
                    BitmapAssembly::new(&mut buffer)
                ))
                .is_ok()
        );
        assert!(table.take_discarded().is_none());
        let range = FragmentRange::new(0, 8, true, 16).unwrap();
        let entry = table.get_mut(key).unwrap();
        entry.insert(key, 1, range, &[1; 8]).unwrap();
        assert_eq!(
            entry.insert(key, 2, range, &[2; 8]),
            Err(TimedError::Insert(InsertError::Overlap))
        );
        assert!(entry.is_discarded());
        assert!(table.remove(key).is_none());
        let reclaimed = table.take_discarded().unwrap();
        let buffer = reclaimed.into_buffer();
        assert_eq!(buffer[..8], [1; 8]);
        assert!(table.get_mut(key).is_none());
        let retry = BitmapTimedAssembly::with_assembly(key, 200, BitmapAssembly::new(buffer));
        let retry = table.register(retry).err().unwrap();
        table.purge_discarded(99);
        let retry = table.register(retry).err().unwrap();
        table.purge_discarded(100);
        assert!(table.register(retry).is_ok());
    }

    #[test]
    fn bitmap_table_preserves_buffers_on_rejection_and_expiry() {
        let source = super::super::model::Ipv4Address::new(192, 0, 2, 1);
        let destination = super::super::model::Ipv4Address::new(192, 0, 2, 2);
        let key = |identification| DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification,
        };
        let mut first = [0; 16];
        let mut second = [0; 16];
        let first_ptr = first.as_ptr();
        let second_ptr = second.as_ptr();
        let mut table = BitmapReassemblyTable::<1>::new();
        assert!(
            table
                .register(BitmapTimedAssembly::with_assembly(
                    key(1),
                    10,
                    BitmapAssembly::new(&mut first)
                ))
                .is_ok()
        );
        let rejected = table
            .register(BitmapTimedAssembly::with_assembly(
                key(1),
                20,
                BitmapAssembly::new(&mut second),
            ))
            .err()
            .unwrap();
        let rejected = table.register(rejected).err().unwrap();
        let second = rejected.into_buffer();
        assert_eq!(second.as_ptr(), second_ptr);
        let rejected = table
            .register(BitmapTimedAssembly::with_assembly(
                key(2),
                20,
                BitmapAssembly::new(second),
            ))
            .err()
            .unwrap();
        assert!(table.get_mut(key(2)).is_none());
        assert!(table.take_expired(9).is_none());
        let expired = table.take_expired(10).unwrap();
        assert_eq!(expired.into_buffer().as_ptr(), first_ptr);
        assert!(table.register(rejected).is_ok());
        assert!(table.remove(key(1)).is_none());
        assert_eq!(
            table.remove(key(2)).unwrap().into_buffer().as_ptr(),
            second_ptr
        );
    }

    #[test]
    fn bitmap_ipv4_finalization_preserves_storage_and_checksum() {
        let mut first = [0u8; 28];
        first[0] = 0x45;
        first[1] = 2;
        first[3] = 28;
        first[5] = 7;
        first[6] = 0x20;
        first[8] = 64;
        first[9] = 17;
        first[20..].fill(42);
        let mut last = first;
        last[1] = 3;
        last[6] = 0;
        last[7] = 1;
        last[20..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [0; 16];
        let ptr = buffer.as_ptr();
        let mut output = [99; 36];
        let mut assembly =
            BitmapTimedAssembly::with_assembly(a.key(), 100, BitmapAssembly::new(&mut buffer));
        assembly.insert_fragment(1, b).unwrap();
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut output).unwrap();
        assert_eq!(packet.payload.as_ptr(), ptr);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 20);
        assert_eq!(packet.header[1] & 3, 3);
        assert_eq!(&packet.header[6..8], &[0, 0]);
        let restored = super::super::ipv4::Ipv4PacketRef::parse(&output).unwrap();
        assert!(restored.verify_header_checksum());
        assert_eq!(&output[20..], &[99; 16]);
    }

    #[test]
    fn bitmap_finalization_borrows_assembled_payload_and_restores_ecn() {
        let mut first = [0u8; 56];
        first[0] = 0x60;
        first[1] = 0x20;
        first[5] = 16;
        first[6] = 44;
        first[40] = 17;
        first[43] = 1;
        first[48..].fill(42);
        let mut last = first;
        last[1] = 0x30;
        last[43] = 8;
        last[48..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let a = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let b = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [0; 16];
        let ptr = buffer.as_ptr();
        let mut header = [99; 48];
        let mut assembly =
            BitmapTimedAssembly::with_assembly(a.key(), 100, BitmapAssembly::new(&mut buffer));
        assembly.insert_fragment(1, b).unwrap();
        assert!(matches!(
            assembly.finalize(1, &first, &mut header),
            Err(FinalizeError::Incomplete)
        ));
        assert_eq!(header, [99; 48]);
        assembly.insert_fragment(2, a).unwrap();
        let packet = assembly.finalize(2, &first, &mut header).unwrap();
        assert_eq!(packet.payload.as_ptr(), ptr);
        assert_eq!(&packet.payload[..8], &[42; 8]);
        assert_eq!(&packet.payload[8..], &[77; 8]);
        assert_eq!(packet.header.len(), 40);
        assert_eq!(packet.header[1] & 0x30, 0x30);
        assert_eq!(packet.header[6], 17);
    }

    #[test]
    fn bitmap_conflicting_ecn_discards_without_copying() {
        let mut first = [0u8; 56];
        first[0] = 0x60;
        first[5] = 16;
        first[6] = 44;
        first[40] = 17;
        first[43] = 1;
        first[48..].fill(42);
        let mut last = first;
        last[1] = 0x20;
        last[43] = 8;
        last[48..].fill(77);
        let first = super::super::IpPacketRef::parse(&first).unwrap();
        let last = super::super::IpPacketRef::parse(&last).unwrap();
        let first = DatagramFragment::from_packet(&first, 64).unwrap().unwrap();
        let last = DatagramFragment::from_packet(&last, 64).unwrap().unwrap();
        let mut buffer = [99; 16];
        let mut assembly =
            BitmapTimedAssembly::with_assembly(first.key(), 100, BitmapAssembly::new(&mut buffer));
        assembly.insert_fragment(1, first).unwrap();
        assert_eq!(
            assembly.insert_fragment(2, last),
            Err(TimedError::EcnConflict)
        );
        assert!(assembly.is_discarded());
        assert!(assembly.complete(2).is_none());
        assert_eq!(assembly.resolved_ecn(), None);
        let buffer = assembly.into_buffer();
        assert_eq!(&buffer[..8], &[42; 8]);
        assert_eq!(&buffer[8..], &[99; 8]);
    }

    #[test]
    fn bitmap_timed_assembly_rejects_foreign_and_expired_fragments() {
        let source = super::super::model::Ipv4Address::new(192, 0, 2, 1);
        let destination = super::super::model::Ipv4Address::new(192, 0, 2, 2);
        let key = DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification: 1,
        };
        let foreign = DatagramKey::V4 {
            source,
            destination,
            protocol: 17,
            identification: 2,
        };
        let mut buffer = [99; 16];
        let mut assembly =
            BitmapTimedAssembly::with_assembly(key, 10, BitmapAssembly::new(&mut buffer));
        let first = FragmentRange::new(0, 8, true, 16).unwrap();
        let last = FragmentRange::new(1, 3, false, 16).unwrap();
        assert_eq!(
            assembly.insert(foreign, 1, first, &[3; 8]),
            Err(TimedError::Identity)
        );
        assembly.insert(key, 2, first, &[1; 8]).unwrap();
        assembly.insert(key, 9, last, &[2; 3]).unwrap();
        assert_eq!(assembly.complete(9).unwrap().len(), 11);
        assert!(assembly.complete(10).is_none());
        assert_eq!(
            assembly.insert(key, 10, last, &[3; 3]),
            Err(TimedError::Expired)
        );
        assert_eq!(assembly.into_buffer()[11..], [99; 5]);
    }

    #[test]
    fn validates_ranges_and_overlap() {
        let first = FragmentRange::new(0, 16, true, 64).unwrap();
        let last = FragmentRange::new(2, 3, false, 64).unwrap();
        assert_eq!(last.bytes(), 16..19);
        assert!(!first.overlaps(last));
        assert!(first.overlaps(first));
        assert!(first.overlaps(FragmentRange::new(1, 8, true, 64).unwrap()));
        assert_eq!(
            FragmentRange::new(0, 7, true, 64),
            Err(RangeError::Misaligned)
        );
        assert_eq!(FragmentRange::new(0, 0, false, 64), Err(RangeError::Empty));
        assert_eq!(
            FragmentRange::new(8, 1, false, 64),
            Err(RangeError::TooLarge)
        );
        assert_eq!(
            FragmentRange::new(1, usize::MAX, false, usize::MAX),
            Err(RangeError::TooLarge)
        );
    }
}

mod bitmap;
pub use bitmap::BitmapAssembly;

/// Timed assembly using fixed-size bitmap tracking.
pub type BitmapTimedAssembly<'a> = TimedAssembly<'a, 0, BitmapAssembly<'a>>;

/// Fixed-capacity table using bitmap payload tracking.
pub type BitmapReassemblyTable<'a, const S: usize> = ReassemblyTable<'a, S, 0, BitmapAssembly<'a>>;

/// Payload storage contract shared by reassembly algorithms.
pub trait PayloadAssembly<'a> {
    /// Validates and inserts a fragment.
    fn insert(&mut self, range: FragmentRange, payload: &[u8]) -> Result<(), InsertError>;
    /// Returns the complete payload if available.
    fn complete(&self) -> Option<&[u8]>;
    /// Reports permanent invalidation.
    fn is_discarded(&self) -> bool;
    /// Permanently invalidates the datagram.
    fn discard(&mut self);
    /// Returns the original storage.
    fn into_buffer(self) -> &'a mut [u8];
}

impl<'a, const N: usize> PayloadAssembly<'a> for Assembly<'a, N> {
    fn insert(&mut self, range: FragmentRange, payload: &[u8]) -> Result<(), InsertError> {
        Assembly::insert(self, range, payload)
    }

    fn complete(&self) -> Option<&[u8]> {
        Assembly::complete(self)
    }

    fn is_discarded(&self) -> bool {
        Assembly::is_discarded(self)
    }

    fn discard(&mut self) {
        self.discarded = true;
    }

    fn into_buffer(self) -> &'a mut [u8] {
        Assembly::into_buffer(self)
    }
}

mod compact;
pub use compact::CompactAssembly;

/// Timed assembly using coalesced coverage runs.
pub type CompactTimedAssembly<'a, const N: usize> = TimedAssembly<'a, N, CompactAssembly<'a, N>>;

/// Bounded table using coalesced coverage runs.
pub type CompactReassemblyTable<'a, const S: usize, const N: usize> =
    ReassemblyTable<'a, S, N, CompactAssembly<'a, N>>;
