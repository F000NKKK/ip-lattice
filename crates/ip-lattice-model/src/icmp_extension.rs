//! Borrowed ICMP extension structures (RFC 4884).

/// A structurally validated version-two extension structure.
#[derive(Debug, Clone, Copy)]
pub struct ExtensionRef<'a> {
    bytes: &'a [u8],
}

impl<'a> ExtensionRef<'a> {
    /// Validates the extension header and every object boundary.
    /// A zero checksum field denotes an omitted checksum.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 8 || bytes[0] >> 4 != 2 {
            return None;
        }
        if bytes[2..4] != [0, 0] && crate::checksum::checksum(bytes, 0) != 0 {
            return None;
        }
        let mut tail = &bytes[4..];
        while !tail.is_empty() {
            let header = tail.first_chunk::<4>()?;
            let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
            if len < 4 || !len.is_multiple_of(4) {
                return None;
            }
            tail = tail.get(len..)?;
        }
        Some(Self { bytes })
    }

    /// Returns the original extension structure without copying.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Iterates over validated objects, including their four-byte headers.
    pub fn objects(&self) -> impl Iterator<Item = &'a [u8]> {
        let mut tail = &self.bytes[4..];
        core::iter::from_fn(move || {
            let header = tail.first_chunk::<4>()?;
            let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
            let (object, rest) = tail.split_at(len);
            tail = rest;
            Some(object)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_objects_borrow_original_storage() {
        let mut bytes = [0x20, 0, 0, 0, 0, 4, 1, 1, 0, 8, 2, 1, 1, 2, 3, 4];
        let extension = ExtensionRef::parse(&bytes).unwrap();
        let mut objects = extension.objects();
        assert_eq!(objects.next().unwrap().as_ptr(), bytes[4..].as_ptr());
        assert_eq!(objects.next().unwrap(), &bytes[8..]);
        assert!(objects.next().is_none());
        let checksum = crate::checksum::checksum(&bytes, 0);
        bytes[2..4].copy_from_slice(&checksum.to_be_bytes());
        assert!(ExtensionRef::parse(&bytes).is_some());
        bytes[15] ^= 1;
        assert!(ExtensionRef::parse(&bytes).is_none());
        bytes[2..4].fill(0);
        for len in [0, 1, 3, 5, 12, 255] {
            bytes[9] = len;
            assert!(ExtensionRef::parse(&bytes).is_none());
        }
    }
}
