//! Borrowed Neighbor Discovery options (RFC 4861).

/// Structural option errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionError {
    /// An option has no complete header or exceeds the remaining bytes.
    Truncated,
    /// An option declares zero eight-byte units.
    ZeroLength,
}

/// A borrowed NDP option, including its type and length fields.
#[derive(Debug, Clone, Copy)]
pub struct OptionRef<'a> {
    bytes: &'a [u8],
}

impl<'a> OptionRef<'a> {
    /// Option type number.
    pub fn option_type(&self) -> u8 {
        self.bytes[0]
    }

    /// Complete option bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Option data, excluding type and length.
    pub fn data(&self) -> &'a [u8] {
        &self.bytes[2..]
    }
}

/// Iterates over options without allocating or copying.
/// Stops permanently after the first malformed option.
pub struct Options<'a> {
    remaining: &'a [u8],
}

impl<'a> Options<'a> {
    /// Borrows an option region.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = Result<OptionRef<'a>, OptionError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        let bytes = core::mem::take(&mut self.remaining);
        let Some(&units) = bytes.get(1) else {
            return Some(Err(OptionError::Truncated));
        };
        if units == 0 {
            return Some(Err(OptionError::ZeroLength));
        }
        let Some((option, remaining)) = bytes.split_at_checked(usize::from(units) * 8) else {
            return Some(Err(OptionError::Truncated));
        };
        self.remaining = remaining;
        Some(Ok(OptionRef { bytes: option }))
    }
}

impl core::iter::FusedIterator for Options<'_> {}

/// Neighbor Discovery message kinds and fixed header sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    RouterSolicitation,
    RouterAdvertisement,
    NeighborSolicitation,
    NeighborAdvertisement,
    Redirect,
}

/// Borrowed NDP message with a validated fixed header.
/// Checksum, IPv6 hop limit, address rules and option semantics are separate.
#[derive(Debug, Clone, Copy)]
pub struct MessageRef<'a> {
    bytes: &'a [u8],
    kind: MessageKind,
    header_len: usize,
}

impl<'a> MessageRef<'a> {
    /// Validates message type, code and minimum fixed header length.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (kind, header_len) = match *bytes.first()? {
            133 => (MessageKind::RouterSolicitation, 8),
            134 => (MessageKind::RouterAdvertisement, 16),
            135 => (MessageKind::NeighborSolicitation, 24),
            136 => (MessageKind::NeighborAdvertisement, 24),
            137 => (MessageKind::Redirect, 40),
            _ => return None,
        };
        if bytes.len() < header_len || bytes[1] != 0 {
            return None;
        }
        Some(Self { bytes, kind, header_len })
    }

    /// Message kind.
    pub fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Complete original message.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Iterates over the original option region.
    pub fn options(&self) -> Options<'a> {
        Options::new(&self.bytes[self.header_len..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_fixed_headers_and_options() {
        for (ty, len, kind) in [
            (133, 8, MessageKind::RouterSolicitation),
            (134, 16, MessageKind::RouterAdvertisement),
            (135, 24, MessageKind::NeighborSolicitation),
            (136, 24, MessageKind::NeighborAdvertisement),
            (137, 40, MessageKind::Redirect),
        ] {
            let mut bytes = [0; 48];
            bytes[0] = ty;
            bytes[len..len + 2].copy_from_slice(&[99, 1]);
            for short in 0..len {
                assert!(MessageRef::parse(&bytes[..short]).is_none());
            }
            let message = MessageRef::parse(&bytes[..len + 8]).unwrap();
            assert_eq!(message.kind(), kind);
            assert_eq!(message.bytes().as_ptr(), bytes.as_ptr());
            let option = message.options().next().unwrap().unwrap();
            assert_eq!(option.bytes().as_ptr(), bytes[len..].as_ptr());
            bytes[1] = 1;
            assert!(MessageRef::parse(&bytes).is_none());
        }
    }

    #[test]
    fn options_borrow_and_stop_on_error() {
        let bytes = [1, 1, 2, 3, 4, 5, 6, 7, 99, 1, 0, 0, 0, 0, 0, 0, 5, 0];
        let mut options = Options::new(&bytes);
        let first = options.next().unwrap().unwrap();
        assert_eq!(first.option_type(), 1);
        assert_eq!(first.data(), &bytes[2..8]);
        assert_eq!(first.bytes().as_ptr(), bytes.as_ptr());
        let second = options.next().unwrap().unwrap();
        assert_eq!(second.option_type(), 99);
        assert_eq!(second.bytes().as_ptr(), bytes[8..].as_ptr());
        assert_eq!(options.next().unwrap().unwrap_err(), OptionError::ZeroLength);
        assert!(options.next().is_none());
        for input in [&[1][..], &[1, 2, 0, 0][..]] {
            let mut options = Options::new(input);
            assert_eq!(options.next().unwrap().unwrap_err(), OptionError::Truncated);
            assert!(options.next().is_none());
        }
    }
}
