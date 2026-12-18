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

#[cfg(test)]
mod tests {
    use super::*;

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
