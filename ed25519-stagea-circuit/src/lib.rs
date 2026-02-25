#![forbid(unsafe_code)]

use curve25519::constants::{ED25519_BASEPOINT_POINT, ED25519_BASEPOINT_TABLE};
use curve25519::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519::scalar::Scalar;
use curve25519::traits::Identity;
use sha2::{Digest, Sha512};

pub const SCALAR_BYTES: usize = 32;
pub const SCALAR_BITS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageAWitness {
    pub seed: [u8; 32],
    pub digest: [u8; 64],
    pub scalar_bytes: [u8; SCALAR_BYTES],
    pub scalar_bits_le: [u8; SCALAR_BITS],
    pub public_key: [u8; 32],
}

impl StageAWitness {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let digest: [u8; 64] = Sha512::digest(seed).into();
        let scalar_bytes = scalar_bytes_from_sha512_digest(&digest);
        let scalar_bits_le = decompose_scalar_bits_le(&scalar_bytes);
        let public_key = public_key_from_scalar_bytes(scalar_bytes);

        Self {
            seed,
            digest,
            scalar_bytes,
            scalar_bits_le,
            public_key,
        }
    }

    pub fn verify_local_constraints(&self) -> bool {
        let expected_digest: [u8; 64] = Sha512::digest(self.seed).into();
        if self.digest != expected_digest {
            return false;
        }
        if !check_clamp_constraints(&self.digest, &self.scalar_bytes, &self.scalar_bits_le) {
            return false;
        }

        self.public_key == public_key_from_scalar_bytes(self.scalar_bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LadderChunkStep {
    pub bit_index: usize,
    pub bit: u8,
    pub acc_before: [u8; 32],
    pub acc_after_double: [u8; 32],
    pub acc_after_add_base: [u8; 32],
    pub acc_after_select: [u8; 32],
}

pub fn scalar_bytes_from_sha512_digest(digest: &[u8; 64]) -> [u8; 32] {
    let mut scalar_bytes = [0_u8; 32];
    scalar_bytes.copy_from_slice(&digest[..32]);
    clamp_scalar_bytes(scalar_bytes)
}

pub fn clamp_scalar_bytes(mut scalar_bytes: [u8; 32]) -> [u8; 32] {
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 127;
    scalar_bytes[31] |= 64;
    scalar_bytes
}

pub fn decompose_scalar_bits_le(scalar_bytes: &[u8; 32]) -> [u8; SCALAR_BITS] {
    let mut out = [0_u8; SCALAR_BITS];
    for (byte_idx, byte) in scalar_bytes.iter().copied().enumerate() {
        for bit in 0..8 {
            out[(byte_idx * 8) + bit] = (byte >> bit) & 1;
        }
    }
    out
}

pub fn recompose_scalar_bytes_from_bits_le(bits_le: &[u8; SCALAR_BITS]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for byte_idx in 0..32 {
        let mut b = 0_u8;
        for bit in 0..8 {
            let value = bits_le[(byte_idx * 8) + bit] & 1;
            b |= value << bit;
        }
        out[byte_idx] = b;
    }
    out
}

pub fn public_key_from_scalar_bytes(scalar_bytes: [u8; 32]) -> [u8; 32] {
    let scalar = Scalar::from_bytes_mod_order(scalar_bytes);
    let point = &scalar * ED25519_BASEPOINT_TABLE;
    point.compress().to_bytes()
}

pub fn check_clamp_constraints(
    digest: &[u8; 64],
    scalar_bytes: &[u8; 32],
    scalar_bits_le: &[u8; SCALAR_BITS],
) -> bool {
    let expected_scalar = scalar_bytes_from_sha512_digest(digest);
    if expected_scalar != *scalar_bytes {
        return false;
    }

    if scalar_bits_le.iter().any(|bit| *bit > 1) {
        return false;
    }

    let recomposed = recompose_scalar_bytes_from_bits_le(scalar_bits_le);
    if recomposed != *scalar_bytes {
        return false;
    }

    // Ed25519 clamp shape checks at bit level.
    scalar_bits_le[0] == 0
        && scalar_bits_le[1] == 0
        && scalar_bits_le[2] == 0
        && scalar_bits_le[254] == 1
        && scalar_bits_le[255] == 0
}

pub fn build_ladder_chunk_trace(
    scalar_bits_le: &[u8; SCALAR_BITS],
    start_bit_msb: usize,
    chunk_len: usize,
) -> Vec<LadderChunkStep> {
    let mut acc = EdwardsPoint::identity();
    let mut out = Vec::with_capacity(chunk_len);

    for offset in 0..chunk_len {
        let bit_index = start_bit_msb.saturating_sub(offset);
        let bit = scalar_bits_le[bit_index];

        let acc_before = acc.compress().to_bytes();
        let doubled = acc + acc;
        let acc_after_double = doubled.compress().to_bytes();

        let added = doubled + ED25519_BASEPOINT_POINT;
        let acc_after_add_base = added.compress().to_bytes();

        acc = if bit == 1 { added } else { doubled };
        let acc_after_select = acc.compress().to_bytes();

        out.push(LadderChunkStep {
            bit_index,
            bit,
            acc_before,
            acc_after_double,
            acc_after_add_base,
            acc_after_select,
        });
    }

    out
}

pub fn verify_ladder_chunk_trace(
    trace: &[LadderChunkStep],
    scalar_bits_le: &[u8; SCALAR_BITS],
) -> bool {
    let mut acc = EdwardsPoint::identity();

    for step in trace {
        if step.bit > 1 {
            return false;
        }
        if scalar_bits_le[step.bit_index] != step.bit {
            return false;
        }

        let before = acc.compress().to_bytes();
        if before != step.acc_before {
            return false;
        }

        let doubled = acc + acc;
        if doubled.compress().to_bytes() != step.acc_after_double {
            return false;
        }

        let added = doubled + ED25519_BASEPOINT_POINT;
        if added.compress().to_bytes() != step.acc_after_add_base {
            return false;
        }

        acc = if step.bit == 1 { added } else { doubled };
        if acc.compress().to_bytes() != step.acc_after_select {
            return false;
        }
    }

    true
}

pub fn decompress_public_key(bytes: [u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(bytes).decompress()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_heea::SigningKey;

    #[test]
    fn clamp_constraints_hold_for_sample_seeds() {
        for seed in [[0_u8; 32], [1_u8; 32], [42_u8; 32], [255_u8; 32]] {
            let witness = StageAWitness::from_seed(seed);
            assert!(witness.verify_local_constraints());
        }
    }

    #[test]
    fn clamp_constraints_reject_tampered_scalar() {
        let mut witness = StageAWitness::from_seed([9_u8; 32]);
        witness.scalar_bytes[0] ^= 0b0000_1000;
        assert!(!witness.verify_local_constraints());
    }

    #[test]
    fn public_key_from_digest_matches_ed25519_heea() {
        for seed in [[0_u8; 32], [3_u8; 32], [77_u8; 32], [200_u8; 32]] {
            let witness = StageAWitness::from_seed(seed);
            let signing = SigningKey::from_bytes(&seed);
            let expected: [u8; 32] = signing.verification_key().into();
            assert_eq!(witness.public_key, expected);
        }
    }

    #[test]
    fn ladder_chunk_trace_roundtrip() {
        let witness = StageAWitness::from_seed([42_u8; 32]);
        let trace = build_ladder_chunk_trace(&witness.scalar_bits_le, 255, 16);
        assert_eq!(trace.len(), 16);
        assert!(verify_ladder_chunk_trace(&trace, &witness.scalar_bits_le));
    }

    #[test]
    fn ladder_chunk_trace_rejects_tamper() {
        let witness = StageAWitness::from_seed([11_u8; 32]);
        let mut trace = build_ladder_chunk_trace(&witness.scalar_bits_le, 255, 16);
        trace[4].acc_after_select[0] ^= 1;
        assert!(!verify_ladder_chunk_trace(&trace, &witness.scalar_bits_le));
    }
}
