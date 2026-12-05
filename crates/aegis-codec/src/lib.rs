//! Canonical consensus codec.
//!
//! Unsigned integers are fixed-width little-endian. Byte strings are a `u32`
//! length followed by the bytes. Decoders reject truncation, trailing bytes,
//! and lengths above a caller-supplied cap before they retain the slice.
//! There is no varint and no optional-field defaulting.

#![forbid(unsafe_code)]

use aegis_primitives::domain;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CodecError {
    #[error("truncated input")]
    Truncated,
    #[error("trailing bytes")]
    Trailing,
    #[error("length exceeds the allowed maximum")]
    Limit,
    #[error("noncanonical encoding")]
    Noncanonical,
    #[error("unknown tag")]
    Tag,
    #[error("length does not fit in u32")]
    Overflow,
}

pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn u128(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn bytes(&mut self, data: &[u8]) -> Result<(), CodecError> {
        let len = u32::try_from(data.len()).map_err(|_| CodecError::Overflow)?;
        self.u32(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn finish(self) -> Result<(), CodecError> {
        if self.pos != self.input.len() {
            Err(CodecError::Trailing)
        } else {
            Ok(())
        }
    }

    pub fn u8(&mut self) -> Result<u8, CodecError> {
        let bytes = self.take(1)?;
        Ok(bytes[0])
    }

    pub fn u16(&mut self) -> Result<u16, CodecError> {
        let mut buf = [0u8; 2];
        buf.copy_from_slice(self.take(2)?);
        Ok(u16::from_le_bytes(buf))
    }

    pub fn u32(&mut self) -> Result<u32, CodecError> {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(buf))
    }

    pub fn u64(&mut self) -> Result<u64, CodecError> {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(buf))
    }

    pub fn u128(&mut self) -> Result<u128, CodecError> {
        let mut buf = [0u8; 16];
        buf.copy_from_slice(self.take(16)?);
        Ok(u128::from_le_bytes(buf))
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut buf = [0u8; N];
        buf.copy_from_slice(self.take(N)?);
        Ok(buf)
    }

    /// Read a length-prefixed byte string. `max` is checked before the slice is returned.
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], CodecError> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(CodecError::Limit);
        }
        self.take(len)
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(len).ok_or(CodecError::Overflow)?;
        if end > self.input.len() {
            return Err(CodecError::Truncated);
        }
        let start = self.pos;
        self.pos = end;
        Ok(&self.input[start..end])
    }
}

/// Unambiguous domain separation preimage: `u16 domain || u32 length || payload`.
pub fn domain_frame(domain_tag: u16, payload: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut enc = Encoder::with_capacity(2 + 4 + payload.len());
    enc.u16(domain_tag);
    enc.bytes(payload)?;
    Ok(enc.finish())
}

pub fn merkle_empty_preimage() -> Result<Vec<u8>, CodecError> {
    domain_frame(domain::MERKLE_EMPTY, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_little_endian_and_reject_trailing_and_truncation() {
        let mut enc = Encoder::new();
        enc.u8(0x11);
        enc.u16(0x0201);
        enc.u32(0x0403_0201);
        enc.u64(0x0807_0605_0403_0201);
        enc.u128(0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201);
        enc.bytes(&[0xaa, 0xbb]).unwrap();
        let bytes = enc.finish();
        assert_eq!(&bytes[..1], &[0x11]);
        assert_eq!(&bytes[1..3], &[0x01, 0x02]);
        let mut dec = Decoder::new(&bytes);
        assert_eq!(dec.u8().unwrap(), 0x11);
        assert_eq!(dec.u16().unwrap(), 0x0201);
        assert_eq!(dec.u32().unwrap(), 0x0403_0201);
        assert_eq!(dec.u64().unwrap(), 0x0807_0605_0403_0201);
        assert_eq!(
            dec.u128().unwrap(),
            0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201
        );
        assert_eq!(dec.bytes(2).unwrap(), &[0xaa, 0xbb]);
        dec.finish().unwrap();

        let mut trailing = bytes.clone();
        trailing.push(0);
        let mut dec = Decoder::new(&trailing);
        let _ = dec.u8().unwrap();
        let _ = dec.u16().unwrap();
        let _ = dec.u32().unwrap();
        let _ = dec.u64().unwrap();
        let _ = dec.u128().unwrap();
        let _ = dec.bytes(2).unwrap();
        assert_eq!(dec.finish().unwrap_err(), CodecError::Trailing);
        assert!(Decoder::new(&bytes[..3]).u32().is_err());
    }

    #[test]
    fn length_bomb_is_rejected_without_allocating_the_claimed_size() {
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        bomb.extend_from_slice(&[0u8; 8]);
        let err = Decoder::new(&bomb).bytes(1024).unwrap_err();
        assert_eq!(err, CodecError::Limit);

        let mut short = Vec::new();
        short.extend_from_slice(&1000u32.to_le_bytes());
        short.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            Decoder::new(&short).bytes(2000).unwrap_err(),
            CodecError::Truncated
        );
    }

    #[test]
    fn domain_frames_differ_by_tag() {
        let a = domain_frame(domain::ACCOUNT, b"same").unwrap();
        let b = domain_frame(domain::POLICY, b"same").unwrap();
        assert_ne!(a, b);
        assert_eq!(&a[..2], &domain::ACCOUNT.to_le_bytes());
        assert_eq!(&a[2..6], &4u32.to_le_bytes());
    }

    #[test]
    fn property_byte_strings_roundtrip() {
        let mut rng = 0x1234_5678_9abc_def0u64;
        for n in [0usize, 1, 2, 31, 32, 255, 1024] {
            let mut data = vec![0u8; n];
            for byte in &mut data {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (rng >> 33) as u8;
            }
            let mut enc = Encoder::new();
            enc.bytes(&data).unwrap();
            let mut dec = Decoder::new(enc.as_slice());
            assert_eq!(dec.bytes(2048).unwrap(), data.as_slice());
            dec.finish().unwrap();
        }
    }
}
