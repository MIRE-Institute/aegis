//! 384-bit targets, cumulative work, and aserti3-2d.
//!
//! The cubic coefficients and the shift identity are the integer algorithm
//! from Bitcoin Cash `CalculateASERT`. The hash width is 384 bits because the
//! proof is SHA3-384, not Bitcoin's 256-bit hash. The arithmetic is the same.

use core::cmp::Ordering;

use aegis_codec::domain_frame;
use aegis_primitives::domain;
use sha3::{Digest, Sha3_384};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Target(pub [u8; 48]);

impl Target {
    pub const fn maximum() -> Self {
        Self([0xff; 48])
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_u128(value: u128) -> Self {
        let mut bytes = [0u8; 48];
        bytes[32..].copy_from_slice(&value.to_be_bytes());
        Self(bytes)
    }

    fn wide(self) -> U512 {
        U512::from_be_bytes(&self.0)
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0u8; 48]
    }
}

/// Little-endian 512-bit work. Comparison is numeric.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Work(U512);

impl Work {
    pub const ZERO: Self = Self(U512 { limb: [0; 8] });

    pub fn to_bytes(self) -> [u8; 64] {
        self.0.to_le_bytes()
    }

    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(U512::from_le_bytes(&bytes))
    }

    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }
}

impl PartialOrd for Work {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Work {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp_num(other.0)
    }
}

pub fn proof_hash(header: &[u8]) -> [u8; 48] {
    let frame = domain_frame(domain::POW, header).expect("header length fits in u32");
    let digest = Sha3_384::digest(frame);
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

pub fn meets_target(hash: &[u8; 48], target: &Target) -> bool {
    hash.as_slice() <= target.0.as_slice()
}

/// `floor(2^384 / (target + 1))`. A target of `2^384 - 1` has work 1.
pub fn block_work(target: &Target) -> Option<Work> {
    if target.is_zero() {
        return None;
    }
    if *target == Target::maximum() {
        return Some(Work(U512::from_u64(1)));
    }
    let mut divisor = target.wide();
    divisor = divisor.checked_add(U512::from_u64(1))?;
    Some(Work(divide_pow2_384(divisor)))
}

/// Next block target. `height_diff` is `parent_height - anchor_height` and
/// `time_diff` is `parent_timestamp - anchor_time`. The `+ 1` inside the
/// exponent is part of the published aserti3-2d formula.
pub fn asert_target(
    anchor: &Target,
    ideal_seconds: i64,
    time_diff: i64,
    height_diff: i64,
    pow_limit: &Target,
    half_life: i64,
) -> Option<Target> {
    if anchor.is_zero()
        || pow_limit.is_zero()
        || ideal_seconds <= 0
        || half_life <= 0
        || height_diff < 0
    {
        return None;
    }
    let span = (height_diff as i128).checked_add(1)?;
    let scheduled = (ideal_seconds as i128).checked_mul(span)?;
    let delta = (time_diff as i128).checked_sub(scheduled)?;
    let scaled = delta.checked_mul(65536)?;
    let exponent_128 = scaled / (half_life as i128);
    let exponent = i64::try_from(exponent_128).ok()?;
    let mut shifts = exponent >> 16;
    let frac = exponent as u16;
    if exponent != shifts * 65536 + i64::from(frac) {
        return None;
    }
    let frac_wide = u128::from(frac);
    let polynomial = 195766423245049u128 * frac_wide
        + 971821376u128 * frac_wide * frac_wide
        + 5127u128 * frac_wide * frac_wide * frac_wide
        + (1u128 << 47);
    let factor = 65536u64 + u64::try_from(polynomial >> 48).ok()?;
    let mut next = anchor.wide().mul_u64(factor)?;
    shifts -= 16;
    if shifts <= 0 {
        let amount = u32::try_from(-shifts).ok()?;
        next = next.shr(amount);
    } else {
        let amount = u32::try_from(shifts).ok()?;
        next = match next.shl_checked(amount) {
            Some(shifted) => shifted,
            None => pow_limit.wide(),
        };
    }
    if next.is_zero() {
        next = U512::from_u64(1);
    }
    let limit = pow_limit.wide();
    if next.cmp_num(limit) == Ordering::Greater {
        next = limit;
    }
    Some(Target(next.to_be_bytes_48()?))
}

fn divide_pow2_384(divisor: U512) -> U512 {
    let mut remainder = U512::zero();
    let mut quotient = U512::zero();
    for bit in (0..=384).rev() {
        remainder = remainder
            .shl_checked(1)
            .expect("remainder stays inside 512 bits");
        if bit == 384 {
            remainder.limb[0] |= 1;
        }
        if remainder.cmp_num(divisor) != Ordering::Less {
            remainder = remainder.saturating_sub(divisor);
            if bit < 384 {
                quotient.set_bit(bit);
            }
        }
    }
    quotient
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U512 {
    limb: [u64; 8],
}

impl U512 {
    const fn zero() -> Self {
        Self { limb: [0; 8] }
    }

    fn from_u64(value: u64) -> Self {
        let mut limb = [0; 8];
        limb[0] = value;
        Self { limb }
    }

    fn is_zero(self) -> bool {
        self.limb.iter().all(|limb| *limb == 0)
    }

    fn from_be_bytes(bytes: &[u8; 48]) -> Self {
        let mut limb = [0u64; 8];
        for (i, slot) in limb.iter_mut().enumerate().take(6) {
            let start = 40 - i * 8;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[start..start + 8]);
            *slot = u64::from_be_bytes(buf);
        }
        Self { limb }
    }

    fn from_le_bytes(bytes: &[u8; 64]) -> Self {
        let mut limb = [0u64; 8];
        for i in 0..8 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
            limb[i] = u64::from_le_bytes(buf);
        }
        Self { limb }
    }

    fn to_le_bytes(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        for i in 0..8 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.limb[i].to_le_bytes());
        }
        out
    }

    fn to_be_bytes_48(self) -> Option<[u8; 48]> {
        if self.limb[6] != 0 || self.limb[7] != 0 {
            return None;
        }
        let mut out = [0u8; 48];
        for (i, value) in self.limb.iter().take(6).enumerate() {
            let start = 40 - i * 8;
            out[start..start + 8].copy_from_slice(&value.to_be_bytes());
        }
        Some(out)
    }

    fn cmp_num(self, other: Self) -> Ordering {
        self.limb.iter().rev().cmp(other.limb.iter().rev())
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        let mut limb = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let sum = u128::from(self.limb[i]) + u128::from(other.limb[i]) + carry;
            limb[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry == 0 {
            Some(Self { limb })
        } else {
            None
        }
    }

    fn saturating_sub(self, other: Self) -> Self {
        let mut limb = [0u64; 8];
        let mut borrow = 0i128;
        for i in 0..8 {
            let diff = i128::from(self.limb[i]) - i128::from(other.limb[i]) - borrow;
            if diff < 0 {
                limb[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                limb[i] = diff as u64;
                borrow = 0;
            }
        }
        Self { limb }
    }

    fn mul_u64(self, factor: u64) -> Option<Self> {
        let mut limb = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let product = u128::from(self.limb[i]) * u128::from(factor) + carry;
            limb[i] = product as u64;
            carry = product >> 64;
        }
        if carry == 0 {
            Some(Self { limb })
        } else {
            None
        }
    }

    fn shr(self, bits: u32) -> Self {
        if bits == 0 {
            return self;
        }
        if bits >= 512 {
            return Self::zero();
        }
        let limbs = (bits / 64) as usize;
        let rem = bits % 64;
        let mut limb = [0u64; 8];
        for (i, slot) in limb.iter_mut().enumerate() {
            let source = i + limbs;
            if source < 8 {
                *slot = self.limb[source] >> rem;
                if rem != 0 && source + 1 < 8 {
                    *slot |= self.limb[source + 1] << (64 - rem);
                }
            }
        }
        Self { limb }
    }

    fn shl_checked(self, bits: u32) -> Option<Self> {
        if bits >= 512 {
            return if self.is_zero() { Some(self) } else { None };
        }
        if bits == 0 {
            return Some(self);
        }
        let top = 512 - bits;
        if (top..512).any(|index| self.bit(index)) {
            return None;
        }
        let limbs = (bits / 64) as usize;
        let rem = bits % 64;
        let mut limb = [0u64; 8];
        for i in (0..8).rev() {
            if i >= limbs {
                let source = i - limbs;
                limb[i] = self.limb[source] << rem;
                if rem != 0 && source > 0 {
                    limb[i] |= self.limb[source - 1] >> (64 - rem);
                }
            }
        }
        Some(Self { limb })
    }

    fn bit(self, index: u32) -> bool {
        let limb = (index / 64) as usize;
        if limb >= 8 {
            return false;
        }
        ((self.limb[limb] >> (index % 64)) & 1) == 1
    }

    fn set_bit(&mut self, index: u32) {
        let limb = (index / 64) as usize;
        self.limb[limb] |= 1u64 << (index % 64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_target_is_one_unit_of_work_and_adds() {
        let work = block_work(&Target::maximum()).unwrap();
        assert_eq!(work.to_bytes()[0], 1);
        assert!(work.to_bytes()[1..].iter().all(|byte| *byte == 0));
        let sum = work.checked_add(work).unwrap();
        assert_eq!(sum.to_bytes()[0], 2);
    }

    #[test]
    fn asert_holds_the_anchor_on_schedule_and_doubles_after_one_half_life() {
        let anchor = Target::from_u128(1_000_000);
        let limit = Target::maximum();
        let ideal = 60i64;
        let half = 172_800i64;
        let on_time = asert_target(&anchor, ideal, ideal, 0, &limit, half).unwrap();
        assert_eq!(on_time, anchor);
        let late = asert_target(&anchor, ideal, ideal + half, 0, &limit, half).unwrap();
        assert_eq!(late, Target::from_u128(2_000_000));
        let early = asert_target(&anchor, ideal, ideal - half, 0, &limit, half).unwrap();
        assert_eq!(early, Target::from_u128(500_000));
    }

    #[test]
    fn asert_clamps_to_the_pow_limit() {
        let anchor = Target::from_u128(100);
        let limit = Target::from_u128(150);
        let next = asert_target(&anchor, 60, 60 + 172_800, 0, &limit, 172_800).unwrap();
        assert_eq!(next, limit);
    }

    #[test]
    fn proof_hash_is_sha3_384_not_the_dual_commitment() {
        let hash = proof_hash(b"header");
        assert_eq!(hash.len(), 48);
        assert!(meets_target(&hash, &Target::maximum()));
        assert!(!meets_target(&[0xff; 48], &Target::from_u128(1)));
    }
}
