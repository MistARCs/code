//! Binary format of a single fragment object as stored on a node (version 3).
//!
//! A fragment is indistinguishable from random data: there is no magic
//! number and the header is encrypted with the header key derived from the
//! master key. With the password alone, every fragment can be identified
//! (file, segment, shard position) by whoever holds the header key, and its
//! file decrypted by whoever holds the content key, even without the local
//! catalog. The header key alone (maintenance) does not reveal contents.
//!
//! ```text
//! | 24 bytes nonce | 132 bytes encrypted header + 16 bytes tag | payload |
//! ```
//!
//! The payload is one Reed-Solomon shard of the *encrypted* segment, so it
//! needs no further encryption.
//!
//! Plain header layout (little endian):
//!
//! | offset | size | field                       |
//! |--------|------|-----------------------------|
//! | 0      | 2    | format version (3)          |
//! | 2      | 2    | flags                       |
//! | 4      | 16   | file id (UUID)              |
//! | 20     | 4    | segment index               |
//! | 24     | 4    | segment count               |
//! | 28     | 2    | shard index                 |
//! | 30     | 2    | k (data shards)             |
//! | 32     | 2    | n (all shards)              |
//! | 34     | 2    | reserved                    |
//! | 36     | 4    | segment length (plaintext)  |
//! | 40     | 4    | shard length                |
//! | 44     | 8    | file size                   |
//! | 52     | 32   | BLAKE3 of payload           |
//! | 84     | 48   | data key, wrapped with the content key |

use anyhow::{Context, Result, ensure};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{KEY_LEN, NONCE_LEN, TAG_LEN, WRAPPED_KEY_LEN, open, random_bytes, seal};

pub const FORMAT_VERSION: u16 = 3;
const PLAIN_LEN: usize = 132;
pub const HEADER_LEN: usize = NONCE_LEN + PLAIN_LEN + TAG_LEN;
const HEADER_AAD: &[u8] = b"MistARCs fragment header v3";

#[derive(Clone, PartialEq, Eq)]
pub struct FragmentHeader {
    pub flags: u16,
    pub file_id: Uuid,
    pub segment_index: u32,
    pub segment_count: u32,
    pub shard_index: u16,
    pub k: u16,
    pub n: u16,
    pub segment_len: u32,
    pub shard_len: u32,
    pub file_size: u64,
    pub payload_hash: [u8; 32],
    /// data key wrapped with the content key
    pub wrapped_dek: [u8; WRAPPED_KEY_LEN],
}

impl std::fmt::Debug for FragmentHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FragmentHeader")
            .field("file_id", &self.file_id)
            .field("segment", &(self.segment_index, self.segment_count))
            .field("shard", &(self.shard_index, self.k, self.n))
            .finish()
    }
}

impl FragmentHeader {
    fn encode_plain(&self) -> Zeroizing<[u8; PLAIN_LEN]> {
        let mut b = Zeroizing::new([0u8; PLAIN_LEN]);
        b[0..2].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        b[2..4].copy_from_slice(&self.flags.to_le_bytes());
        b[4..20].copy_from_slice(self.file_id.as_bytes());
        b[20..24].copy_from_slice(&self.segment_index.to_le_bytes());
        b[24..28].copy_from_slice(&self.segment_count.to_le_bytes());
        b[28..30].copy_from_slice(&self.shard_index.to_le_bytes());
        b[30..32].copy_from_slice(&self.k.to_le_bytes());
        b[32..34].copy_from_slice(&self.n.to_le_bytes());
        b[36..40].copy_from_slice(&self.segment_len.to_le_bytes());
        b[40..44].copy_from_slice(&self.shard_len.to_le_bytes());
        b[44..52].copy_from_slice(&self.file_size.to_le_bytes());
        b[52..84].copy_from_slice(&self.payload_hash);
        b[84..132].copy_from_slice(&self.wrapped_dek);
        b
    }

    fn decode_plain(b: &[u8]) -> Result<Self> {
        ensure!(b.len() == PLAIN_LEN, "invalid header length");
        let version = u16::from_le_bytes([b[0], b[1]]);
        ensure!(version == FORMAT_VERSION, "unsupported fragment format version {version}");
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        Ok(Self {
            flags: u16_at(2),
            file_id: Uuid::from_slice(&b[4..20])?,
            segment_index: u32_at(20),
            segment_count: u32_at(24),
            shard_index: u16_at(28),
            k: u16_at(30),
            n: u16_at(32),
            segment_len: u32_at(36),
            shard_len: u32_at(40),
            file_size: u64::from_le_bytes(b[44..52].try_into().unwrap()),
            payload_hash: b[52..84].try_into().unwrap(),
            wrapped_dek: b[84..132].try_into().unwrap(),
        })
    }
}

/// Builds a complete fragment object (encrypted header + payload).
pub fn build_fragment(header_key: &[u8; KEY_LEN], header: &FragmentHeader, payload: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_bytes::<NONCE_LEN>();
    let sealed = seal(header_key, &nonce, HEADER_AAD, header.encode_plain().as_ref())?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Payload of a fragment without decrypting the header. Integrity must be
/// checked by the caller (catalog hash).
pub fn payload(data: &[u8]) -> Result<&[u8]> {
    ensure!(data.len() >= HEADER_LEN, "fragment too short: {} bytes", data.len());
    Ok(&data[HEADER_LEN..])
}

/// Decrypts the header and verifies the payload checksum.
pub fn parse_fragment<'a>(header_key: &[u8; KEY_LEN], data: &'a [u8]) -> Result<(FragmentHeader, &'a [u8])> {
    ensure!(data.len() >= HEADER_LEN, "fragment too short: {} bytes", data.len());
    let nonce: [u8; NONCE_LEN] = data[..NONCE_LEN].try_into().expect("length checked");
    let plain = Zeroizing::new(
        open(header_key, &nonce, HEADER_AAD, &data[NONCE_LEN..HEADER_LEN]).context("not a fragment of this vault")?,
    );
    let header = FragmentHeader::decode_plain(&plain)?;
    let payload = &data[HEADER_LEN..];
    ensure!(
        payload.len() == header.shard_len as usize,
        "payload length {} does not match header ({})",
        payload.len(),
        header.shard_len
    );
    ensure!(blake3::hash(payload).as_bytes() == &header.payload_hash, "payload checksum mismatch");
    Ok((header, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_key;

    fn header(payload: &[u8]) -> FragmentHeader {
        FragmentHeader {
            flags: 0,
            file_id: Uuid::new_v4(),
            segment_index: 3,
            segment_count: 9,
            shard_index: 2,
            k: 2,
            n: 4,
            segment_len: 1234,
            shard_len: payload.len() as u32,
            file_size: 99999,
            payload_hash: *blake3::hash(payload).as_bytes(),
            wrapped_dek: random_bytes::<WRAPPED_KEY_LEN>(),
        }
    }

    #[test]
    fn roundtrip() {
        let key = random_key();
        let payload = b"hello fragment".to_vec();
        let h = header(&payload);
        let frag = build_fragment(&key, &h, &payload).unwrap();
        let (h2, p2) = parse_fragment(&key, &frag).unwrap();
        assert!(h == h2);
        assert_eq!(p2, &payload[..]);
    }

    #[test]
    fn wrong_key_and_corruption_fail() {
        let key = random_key();
        let payload = vec![7u8; 64];
        let frag = build_fragment(&key, &header(&payload), &payload).unwrap();
        assert!(parse_fragment(&random_key(), &frag).is_err());
        let mut bad = frag.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(parse_fragment(&key, &bad).is_err());
        let mut bad_header = frag;
        bad_header[30] ^= 0x01;
        assert!(parse_fragment(&key, &bad_header).is_err());
    }

    #[test]
    fn header_reveals_nothing_in_plain() {
        let key = random_key();
        let payload = vec![0u8; 32];
        let h = header(&payload);
        let frag = build_fragment(&key, &h, &payload).unwrap();
        let needle = h.file_id.as_bytes();
        assert!(!frag.windows(16).any(|w| w == needle), "file id must not appear in plain text");
    }
}
