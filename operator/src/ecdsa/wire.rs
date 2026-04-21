//! Wire encoding for cait-sith types that cross the gRPC boundary.
//!
//! cait-sith's `TripleShare` doesn't derive Serialize/Deserialize and
//! `TriplePub` only derives Serialize. We can't bincode them directly.
//! Their fields are public though, so we hand-roll a stable encoding.
//!
//! Format choice: little-endian byte arrays for scalars (k256 native),
//! 33-byte SEC1 compressed for points. Participants are 4-byte big-
//! endian (matches cait-sith's `Participant::bytes()`). All length
//! fields u32-LE.

use cait_sith::protocol::Participant;
use cait_sith::triples::{TriplePub, TripleShare};
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint, ProjectivePoint, PublicKey, Scalar, Secp256k1, U256};

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("buffer too short: need {need}, have {have}")]
    Short { need: usize, have: usize },
    #[error("invalid secp256k1 point")]
    InvalidPoint,
    #[error("threshold {0} doesn't fit in u32")]
    ThresholdOverflow(usize),
}

pub fn encode_scalar(s: &Scalar) -> [u8; 32] {
    let bytes: [u8; 32] = s.to_bytes().into();
    bytes
}

pub fn decode_scalar(bytes: &[u8]) -> Result<Scalar, WireError> {
    if bytes.len() != 32 {
        return Err(WireError::Short {
            need: 32,
            have: bytes.len(),
        });
    }
    Ok(Scalar::from_uint_unchecked(U256::from_be_slice(bytes)))
}

pub fn encode_point(p: &AffinePoint) -> [u8; 33] {
    let encoded = p.to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(encoded.as_bytes());
    out
}

pub fn decode_point(bytes: &[u8]) -> Result<AffinePoint, WireError> {
    if bytes.len() != 33 {
        return Err(WireError::Short {
            need: 33,
            have: bytes.len(),
        });
    }
    let encoded = EncodedPoint::from_bytes(bytes).map_err(|_| WireError::InvalidPoint)?;
    let pk: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .ok_or(WireError::InvalidPoint)?;
    Ok(ProjectivePoint::from(pk).to_affine())
}

/// TripleShare wire format:
///   bytes  0..32: a
///   bytes 32..64: b
///   bytes 64..96: c
pub fn encode_triple_share(s: &TripleShare<Secp256k1>) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&encode_scalar(&s.a));
    out.extend_from_slice(&encode_scalar(&s.b));
    out.extend_from_slice(&encode_scalar(&s.c));
    out
}

pub fn decode_triple_share(bytes: &[u8]) -> Result<TripleShare<Secp256k1>, WireError> {
    if bytes.len() != 96 {
        return Err(WireError::Short {
            need: 96,
            have: bytes.len(),
        });
    }
    let a = decode_scalar(&bytes[0..32])?;
    let b = decode_scalar(&bytes[32..64])?;
    let c = decode_scalar(&bytes[64..96])?;
    Ok(TripleShare { a, b, c })
}

/// TriplePub wire format:
///   bytes  0..33: big_a
///   bytes 33..66: big_b
///   bytes 66..99: big_c
///   bytes 99..103: u32-LE participant count
///   bytes 103..103+4N: participant bytes (each 4 bytes BE)
///   final 4 bytes: u32-LE threshold
pub fn encode_triple_pub(t: &TriplePub<Secp256k1>) -> Result<Vec<u8>, WireError> {
    if t.threshold > u32::MAX as usize {
        return Err(WireError::ThresholdOverflow(t.threshold));
    }
    let mut out = Vec::with_capacity(99 + 4 + t.participants.len() * 4 + 4);
    out.extend_from_slice(&encode_point(&t.big_a));
    out.extend_from_slice(&encode_point(&t.big_b));
    out.extend_from_slice(&encode_point(&t.big_c));
    out.extend_from_slice(&(t.participants.len() as u32).to_le_bytes());
    for p in &t.participants {
        out.extend_from_slice(&p.bytes());
    }
    out.extend_from_slice(&(t.threshold as u32).to_le_bytes());
    Ok(out)
}

pub fn decode_triple_pub(bytes: &[u8]) -> Result<TriplePub<Secp256k1>, WireError> {
    if bytes.len() < 99 + 4 + 4 {
        return Err(WireError::Short {
            need: 99 + 4 + 4,
            have: bytes.len(),
        });
    }
    let big_a = decode_point(&bytes[0..33])?;
    let big_b = decode_point(&bytes[33..66])?;
    let big_c = decode_point(&bytes[66..99])?;
    let n = u32::from_le_bytes(bytes[99..103].try_into().unwrap()) as usize;
    let participants_end = 103 + n * 4;
    if bytes.len() < participants_end + 4 {
        return Err(WireError::Short {
            need: participants_end + 4,
            have: bytes.len(),
        });
    }
    let mut participants = Vec::with_capacity(n);
    for i in 0..n {
        let off = 103 + i * 4;
        let mut bs = [0u8; 4];
        bs.copy_from_slice(&bytes[off..off + 4]);
        participants.push(Participant::from(u32::from_be_bytes(bs)));
    }
    let threshold =
        u32::from_le_bytes(bytes[participants_end..participants_end + 4].try_into().unwrap())
            as usize;
    Ok(TriplePub {
        big_a,
        big_b,
        big_c,
        participants,
        threshold,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cait_sith::triples::deal;
    use rand_core::OsRng;

    #[test]
    fn triple_share_round_trip() {
        let participants = [Participant::from(0u32), Participant::from(1u32), Participant::from(2u32)];
        let (_pub, shares) = deal::<Secp256k1>(&mut OsRng, &participants, 2);
        let bytes = encode_triple_share(&shares[0]);
        let decoded = decode_triple_share(&bytes).unwrap();
        assert_eq!(decoded.a, shares[0].a);
        assert_eq!(decoded.b, shares[0].b);
        assert_eq!(decoded.c, shares[0].c);
    }

    #[test]
    fn triple_pub_round_trip() {
        let participants = [Participant::from(0u32), Participant::from(1u32), Participant::from(2u32)];
        let (pub_, _shares) = deal::<Secp256k1>(&mut OsRng, &participants, 2);
        let bytes = encode_triple_pub(&pub_).unwrap();
        let decoded = decode_triple_pub(&bytes).unwrap();
        assert_eq!(decoded.big_a, pub_.big_a);
        assert_eq!(decoded.big_b, pub_.big_b);
        assert_eq!(decoded.big_c, pub_.big_c);
        assert_eq!(decoded.threshold, pub_.threshold);
        assert_eq!(decoded.participants.len(), pub_.participants.len());
    }
}
