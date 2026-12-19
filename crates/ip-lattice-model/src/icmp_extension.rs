//! Borrowed ICMP extension structures (RFC 4884).

/// A borrowed, structurally validated extension object.
#[derive(Debug, Clone, Copy)]
pub struct ObjectRef<'a> {
    bytes: &'a [u8],
}

impl<'a> ObjectRef<'a> {
    /// Object class number.
    pub fn class_num(&self) -> u8 {
        self.bytes[2]
    }

    /// Class-specific type number.
    pub fn c_type(&self) -> u8 {
        self.bytes[3]
    }

    /// Complete object, including its header.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Class-specific payload, excluding the four-byte header.
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[4..]
    }
}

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
        validate_objects(&bytes[4..])?;
        Some(Self { bytes })
    }

    /// Returns the original extension structure without copying.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Iterates over typed object views without interpreting class-specific data.
    pub fn object_views(&self) -> impl Iterator<Item = ObjectRef<'a>> {
        self.objects().map(|bytes| ObjectRef { bytes })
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

/// Writes an object header in place, preserving its existing payload.
/// Invalid lengths leave the entire object unchanged.
pub fn encode_object(bytes: &mut [u8], class_num: u8, c_type: u8) -> bool {
    let Ok(len) = u16::try_from(bytes.len()) else {
        return false;
    };
    if len < 4 || !len.is_multiple_of(4) {
        return false;
    }
    let [high, low] = len.to_be_bytes();
    bytes[..4].copy_from_slice(&[high, low, class_num, c_type]);
    true
}

/// Finalizes an extension header and checksum over pre-encoded objects.
/// Invalid object boundaries leave the entire buffer unchanged.
pub fn encode_extension(bytes: &mut [u8]) -> bool {
    if bytes.len() < 8 || validate_objects(&bytes[4..]).is_none() {
        return false;
    }
    bytes[..4].copy_from_slice(&[0x20, 0, 0, 0]);
    let checksum = crate::checksum::checksum(bytes, 0);
    let checksum = if checksum == 0 { u16::MAX } else { checksum };
    bytes[2..4].copy_from_slice(&checksum.to_be_bytes());
    true
}

fn validate_objects(mut tail: &[u8]) -> Option<()> {
    while !tail.is_empty() {
        let header = tail.first_chunk::<4>()?;
        let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
        if len < 4 || !len.is_multiple_of(4) {
            return None;
        }
        tail = tail.get(len..)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_object_lengths_and_truncated_boundaries() {
        let mut bytes = [0x5a; 44];
        let lengths = [4, 8, 12, 16];
        let mut offset = 4;
        for (index, len) in lengths.into_iter().enumerate() {
            assert!(encode_object(
                &mut bytes[offset..offset + len],
                index as u8,
                255
            ));
            offset += len;
        }
        assert!(encode_extension(&mut bytes));
        let extension = ExtensionRef::parse(&bytes).unwrap();
        let mut offset = 4;
        for (index, object) in extension.object_views().enumerate() {
            assert_eq!(object.class_num(), index as u8);
            assert_eq!(object.c_type(), 255);
            assert_eq!(object.bytes().len(), lengths[index]);
            assert_eq!(object.bytes().as_ptr(), bytes[offset..].as_ptr());
            assert!(object.payload().iter().all(|&byte| byte == 0x5a));
            offset += lengths[index];
        }
        assert_eq!(offset, bytes.len());

        // Omit the checksum to isolate structural validation.
        bytes[2..4].fill(0);
        for end in 0..=bytes.len() {
            assert_eq!(
                ExtensionRef::parse(&bytes[..end]).is_some(),
                matches!(end, 8 | 16 | 28 | 44)
            );
        }
    }

    #[test]
    fn object_length_boundaries() {
        let mut bytes = vec![0x5a; 65_540];
        let before = bytes.clone();
        assert!(!encode_object(&mut bytes[4..], 1, 1));
        assert_eq!(bytes, before);
        let bytes = &mut bytes[..65_536];
        assert!(encode_object(&mut bytes[4..], 255, 255));
        assert_eq!(&bytes[4..8], &[0xff, 0xfc, 255, 255]);
        assert!(encode_extension(bytes));
        let extension = ExtensionRef::parse(bytes).unwrap();
        let object = extension.object_views().next().unwrap();
        assert_eq!(object.bytes().len(), 65_532);
        assert_eq!(object.payload().len(), 65_528);
        assert_eq!(object.payload().as_ptr(), bytes[8..].as_ptr());
        assert_eq!(extension.object_views().count(), 1);
        assert!(ExtensionRef::parse(&bytes[..65_535]).is_none());
    }

    #[test]
    fn computed_zero_checksum_is_not_encoded_as_omitted() {
        let mut bytes = [0, 0, 0, 0, 0, 8, 1, 1, 0xde, 0xf6, 0, 0];
        assert!(encode_extension(&mut bytes));
        assert_eq!(&bytes[2..4], &[0xff, 0xff]);
        assert_eq!(crate::checksum::checksum(&bytes, 0), 0);
        assert!(ExtensionRef::parse(&bytes).is_some());
    }

    #[test]
    fn encode_preserves_payload_and_rejects_invalid_lengths() {
        let mut bytes = [0x5a; 16];
        assert!(encode_object(&mut bytes[4..8], 1, 2));
        assert!(encode_object(&mut bytes[8..], 3, 4));
        assert!(encode_extension(&mut bytes));
        assert_eq!(crate::checksum::checksum(&bytes, 0), 0);
        let extension = ExtensionRef::parse(&bytes).unwrap();
        assert_eq!(
            extension.object_views().nth(1).unwrap().payload(),
            &[0x5a; 4]
        );
        for len in [0, 1, 3, 5, 7] {
            let mut invalid = [0x5a; 8];
            assert!(!encode_object(&mut invalid[..len], 1, 2));
            assert_eq!(invalid, [0x5a; 8]);
        }
        bytes[9] = 3;
        let before = bytes;
        assert!(!encode_extension(&mut bytes));
        assert_eq!(bytes, before);
    }

    #[test]
    fn extension_objects_borrow_original_storage() {
        let mut bytes = [0x20, 0, 0, 0, 0, 4, 1, 1, 0, 8, 2, 1, 1, 2, 3, 4];
        let extension = ExtensionRef::parse(&bytes).unwrap();
        let mut views = extension.object_views();
        let first = views.next().unwrap();
        assert_eq!((first.class_num(), first.c_type()), (1, 1));
        assert!(first.payload().is_empty());
        let second = views.next().unwrap();
        assert_eq!((second.class_num(), second.c_type()), (2, 1));
        assert_eq!(second.bytes().as_ptr(), bytes[8..].as_ptr());
        assert_eq!(second.payload().as_ptr(), bytes[12..].as_ptr());
        assert_eq!(second.payload(), &[1, 2, 3, 4]);
        assert!(views.next().is_none());
        drop(views);
        let mut objects = extension.objects();
        assert_eq!(objects.next().unwrap().as_ptr(), bytes[4..].as_ptr());
        assert_eq!(objects.next().unwrap(), &bytes[8..]);
        assert!(objects.next().is_none());
        drop(objects);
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
