//! Reading and writing fixed-size fields in order. Used for instruction data,
//! actions, and the wallet account.

/// Reads fields from the front of a byte slice, one after another.
/// Every read returns `None` if there are not enough bytes left.
pub(crate) struct ByteReader<'a> {
    remaining: &'a [u8],
}

impl<'a> ByteReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    #[must_use]
    pub(crate) fn read_array<const LEN: usize>(&mut self) -> Option<&'a [u8; LEN]> {
        let (field, rest) = self.remaining.split_first_chunk::<LEN>()?;
        self.remaining = rest;
        Some(field)
    }

    #[must_use]
    pub(crate) fn read_u8(&mut self) -> Option<u8> {
        self.read_array::<1>().map(|[byte]| *byte)
    }

    #[must_use]
    pub(crate) fn read_u32_le(&mut self) -> Option<u32> {
        self.read_array::<4>().copied().map(u32::from_le_bytes)
    }

    #[must_use]
    pub(crate) fn read_u64_le(&mut self) -> Option<u64> {
        self.read_array::<8>().copied().map(u64::from_le_bytes)
    }

    /// Takes every byte that is left.
    #[must_use]
    pub(crate) fn read_rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.remaining)
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

/// Writes fields into the front of a byte slice, one after another.
/// Every write returns `None` if there is not enough room left.
pub(crate) struct ByteWriter<'a> {
    remaining: &'a mut [u8],
}

impl<'a> ByteWriter<'a> {
    pub(crate) fn new(buffer: &'a mut [u8]) -> Self {
        Self { remaining: buffer }
    }

    #[must_use]
    pub(crate) fn write(&mut self, field: &[u8]) -> Option<()> {
        let buffer = core::mem::take(&mut self.remaining);
        let (destination, rest) = buffer.split_at_mut_checked(field.len())?;
        destination.copy_from_slice(field);
        self.remaining = rest;
        Some(())
    }
}
