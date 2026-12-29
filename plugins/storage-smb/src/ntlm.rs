//! NTLMv2 authentication (MS-NLMP) inside a minimal SPNEGO wrapper (RFC 4178),
//! as SMB2 SESSION_SETUP carries it. Only what a client needs: NEGOTIATE,
//! reading the CHALLENGE, AUTHENTICATE with key exchange. No LM or NTLMv1.

use hmac::{Hmac, Mac};
use md4::{Digest, Md4};
use md5::Md5;
use mistarcs_plugin_sdk::{Error, Result};

type HmacMd5 = Hmac<Md5>;

const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const UNICODE: u32 = 0x0000_0001;
const REQUEST_TARGET: u32 = 0x0000_0004;
const SIGN: u32 = 0x0000_0010;
const NTLM: u32 = 0x0000_0200;
const ALWAYS_SIGN: u32 = 0x0000_8000;
const EXTENDED_SESSION_SECURITY: u32 = 0x0008_0000;
const TARGET_INFO: u32 = 0x0080_0000;
const N128: u32 = 0x2000_0000;
const KEY_EXCH: u32 = 0x4000_0000;
const N56: u32 = 0x8000_0000;
const CLIENT_FLAGS: u32 = UNICODE | REQUEST_TARGET | SIGN | NTLM | ALWAYS_SIGN | EXTENDED_SESSION_SECURITY | N128 | KEY_EXCH | N56;

/// AV pair id of the server's timestamp in the target info.
const MSV_AV_TIMESTAMP: u16 = 7;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut m = HmacMd5::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// NTOWFv2: HMAC-MD5(MD4(password), UPPER(user) + domain), all UTF-16LE.
pub fn ntowf_v2(password: &str, user: &str, domain: &str) -> [u8; 16] {
    let nt_hash: [u8; 16] = Md4::digest(utf16(password)).into();
    hmac_md5(&nt_hash, &[&utf16(&user.to_uppercase()), &utf16(domain)])
}

/// The NTLMv2 response (NTProofStr + blob) and the session base key.
pub fn ntlm_v2_response(key: &[u8; 16], server_challenge: &[u8], client_challenge: &[u8; 8], time: u64, target_info: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let mut blob = vec![1u8, 1, 0, 0, 0, 0, 0, 0];
    blob.extend_from_slice(&time.to_le_bytes());
    blob.extend_from_slice(client_challenge);
    blob.extend_from_slice(&[0; 4]);
    blob.extend_from_slice(target_info);
    blob.extend_from_slice(&[0; 4]);
    let proof = hmac_md5(key, &[server_challenge, &blob]);
    let session_base_key = hmac_md5(key, &[&proof]);
    let mut response = proof.to_vec();
    response.extend_from_slice(&blob);
    (response, session_base_key)
}

/// RC4, only for the key exchange of NTLM (the protocol prescribes it).
pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

/// The NEGOTIATE message.
pub fn negotiate() -> Vec<u8> {
    let mut m = SIGNATURE.to_vec();
    m.extend_from_slice(&1u32.to_le_bytes());
    m.extend_from_slice(&CLIENT_FLAGS.to_le_bytes());
    m.extend_from_slice(&[0; 16]); // no domain, no workstation
    m
}

fn field(msg: &[u8], at: usize) -> Result<&[u8]> {
    let bad = || Error::msg("malformed NTLM challenge");
    let len = u16::from_le_bytes(msg.get(at..at + 2).ok_or_else(bad)?.try_into().map_err(|_| bad())?) as usize;
    let off = u32::from_le_bytes(msg.get(at + 4..at + 8).ok_or_else(bad)?.try_into().map_err(|_| bad())?) as usize;
    if len == 0 {
        return Ok(&[]);
    }
    msg.get(off..off + len).ok_or_else(bad)
}

/// The server's timestamp from the target info, if it sent one.
fn timestamp(target_info: &[u8]) -> Option<u64> {
    let mut p = target_info;
    while p.len() >= 4 {
        let id = u16::from_le_bytes([p[0], p[1]]);
        let len = u16::from_le_bytes([p[2], p[3]]) as usize;
        let value = p.get(4..4 + len)?;
        if id == 0 {
            return None;
        }
        if id == MSV_AV_TIMESTAMP && len == 8 {
            return Some(u64::from_le_bytes(value.try_into().ok()?));
        }
        p = &p[4 + len..];
    }
    None
}

pub struct Credentials<'a> {
    pub user: &'a str,
    pub password: &'a str,
    pub domain: &'a str,
}

/// Builds the AUTHENTICATE message for a CHALLENGE. `now` is a FILETIME,
/// `random` 24 random bytes (client challenge + exported session key).
/// Returns the message and the session key.
pub fn authenticate(challenge: &[u8], c: &Credentials, now: u64, random: &[u8; 24]) -> Result<(Vec<u8>, [u8; 16])> {
    if challenge.len() < 48 || &challenge[..8] != SIGNATURE || challenge[8..12] != 2u32.to_le_bytes() {
        return Err(Error::msg("the server did not send an NTLM challenge"));
    }
    let server_flags = u32::from_le_bytes(challenge[20..24].try_into().expect("checked length"));
    if server_flags & TARGET_INFO == 0 {
        return Err(Error::msg("the server offers no NTLMv2 (no target info)"));
    }
    let flags = (server_flags & CLIENT_FLAGS) | UNICODE | NTLM;
    let server_challenge = &challenge[24..32];
    let target_info = field(challenge, 40)?;
    let time = timestamp(target_info).unwrap_or(now);
    let client_challenge: [u8; 8] = random[..8].try_into().expect("24 bytes");

    let key = ntowf_v2(c.password, c.user, c.domain);
    let (nt_response, session_base_key) = ntlm_v2_response(&key, server_challenge, &client_challenge, time, target_info);
    // NTLMv2: the key exchange key is the session base key
    let (session_key, encrypted_key) = if flags & KEY_EXCH != 0 {
        let exported: [u8; 16] = random[8..].try_into().expect("24 bytes");
        (exported, rc4(&session_base_key, &exported))
    } else {
        (session_base_key, Vec::new())
    };

    let lm = [0u8; 24]; // with a server timestamp the LMv2 response is zeros
    let (domain, user) = (utf16(c.domain), utf16(c.user));
    let payload: [&[u8]; 6] = [&domain, &user, &[], &lm, &nt_response, &encrypted_key];
    // order of the fields in the header: lm, nt, domain, user, workstation, key
    let mut offsets = [0u32; 6];
    let mut off = 64u32;
    for (i, p) in payload.iter().enumerate() {
        offsets[i] = off;
        off += p.len() as u32;
    }
    let mut m = SIGNATURE.to_vec();
    m.extend_from_slice(&3u32.to_le_bytes());
    for i in [3usize, 4, 0, 1, 2, 5] {
        let len = payload[i].len() as u16;
        m.extend_from_slice(&len.to_le_bytes());
        m.extend_from_slice(&len.to_le_bytes());
        m.extend_from_slice(&offsets[i].to_le_bytes());
    }
    m.extend_from_slice(&flags.to_le_bytes());
    for p in payload {
        m.extend_from_slice(p);
    }
    Ok((m, session_key))
}

// ---------------------------------------------------------------------------
// SPNEGO (DER), just enough for NTLMSSP

const OID_SPNEGO: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const OID_NTLMSSP: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let bytes: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        v.push(0x80 | bytes.len() as u8);
        v.extend(bytes);
    }
    v.extend_from_slice(content);
    v
}

fn read_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let first = *buf.get(1)?;
    let (len, head) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let len = buf.get(2..2 + n)?.iter().fold(0usize, |a, b| a << 8 | *b as usize);
        (len, 2 + n)
    };
    let content = buf.get(head..head + len)?;
    Some((tag, content, &buf[head + len..]))
}

/// NegTokenInit offering NTLMSSP, with the first token.
pub fn spnego_init(token: &[u8]) -> Vec<u8> {
    let mech_types = tlv(0xa0, &tlv(0x30, &tlv(0x06, OID_NTLMSSP)));
    let mech_token = tlv(0xa2, &tlv(0x04, token));
    let init = tlv(0xa0, &tlv(0x30, &[mech_types, mech_token].concat()));
    tlv(0x60, &[tlv(0x06, OID_SPNEGO), init].concat())
}

/// NegTokenResp carrying the next token.
pub fn spnego_response(token: &[u8]) -> Vec<u8> {
    tlv(0xa1, &tlv(0x30, &tlv(0xa2, &tlv(0x04, token))))
}

/// The token inside the server's NegTokenResp (or a raw NTLMSSP message).
pub fn spnego_token(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.starts_with(SIGNATURE) {
        return Ok(blob.to_vec());
    }
    let bad = || Error::msg("unexpected security blob from the server");
    let (tag, content, _) = read_tlv(blob).ok_or_else(bad)?;
    if tag != 0xa1 {
        return Err(bad());
    }
    let (_, mut items, _) = read_tlv(content).ok_or_else(bad)?;
    while let Some((tag, value, rest)) = read_tlv(items) {
        match tag {
            // negState: 2 = reject
            0xa0 if read_tlv(value).is_some_and(|(_, v, _)| v == [2]) => return Err(Error::msg("the server rejected the sign-in")),
            0xa2 => return read_tlv(value).map(|(_, t, _)| t.to_vec()).ok_or_else(bad),
            _ => {}
        }
        items = rest;
    }
    Err(bad())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// MS-NLMP 4.2.4 (NTLMv2 authentication) example values.
    #[test]
    fn ms_nlmp_ntlmv2_vectors() {
        let key = ntowf_v2("Password", "User", "Domain");
        assert_eq!(key.to_vec(), hex("0c868a403bfd7a93a3001ef22ef02e3f"));
        let mut target_info = vec![0x02, 0x00, 0x0c, 0x00];
        target_info.extend(utf16("Domain"));
        target_info.extend([0x01, 0x00, 0x0c, 0x00]);
        target_info.extend(utf16("Server"));
        target_info.extend([0; 4]);
        let (resp, base) = ntlm_v2_response(&key, &hex("0123456789abcdef"), &[0xaa; 8], 0, &target_info);
        assert_eq!(resp[..16].to_vec(), hex("68cd0ab851e51c96aabc927bebef6a1c"));
        assert_eq!(base.to_vec(), hex("8de40ccadbc14a82f15cb0ad0de95ca3"));
        assert_eq!(rc4(&base, &[0x55; 16]), hex("c5dad2544fc9799094ce1ce90bc9d03e"));
    }

    #[test]
    fn rc4_known_answer() {
        assert_eq!(rc4(b"Key", b"Plaintext"), hex("bbf316e8d940af0ad3"));
    }

    #[test]
    fn spnego_roundtrip_and_reject() {
        let tok = negotiate();
        let resp = spnego_response(&tok);
        assert_eq!(spnego_token(&resp).unwrap(), tok);
        assert_eq!(spnego_token(&tok).unwrap(), tok);
        // a long token needs the long length form
        let big = vec![7u8; 300];
        assert_eq!(spnego_token(&spnego_response(&big)).unwrap(), big);
        let reject = tlv(0xa1, &tlv(0x30, &tlv(0xa0, &tlv(0x0a, &[2]))));
        assert!(spnego_token(&reject).is_err());
        assert_eq!(spnego_init(&tok)[0], 0x60);
    }

    #[test]
    fn authenticate_layout() {
        let mut chal = SIGNATURE.to_vec();
        chal.extend(2u32.to_le_bytes());
        chal.extend([0u8; 8]); // target name
        chal.extend((CLIENT_FLAGS | TARGET_INFO).to_le_bytes());
        chal.extend(hex("0123456789abcdef"));
        chal.extend([0u8; 8]);
        let ti = [7u8, 0, 8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0];
        chal.extend((ti.len() as u16).to_le_bytes());
        chal.extend((ti.len() as u16).to_le_bytes());
        chal.extend(48u32.to_le_bytes());
        chal.extend(ti);
        let c = Credentials { user: "u", password: "p", domain: "" };
        let (m, key) = authenticate(&chal, &c, 1, &[9; 24]).unwrap();
        assert_eq!(&m[..8], SIGNATURE);
        assert_eq!(key, [9; 16]); // with KEY_EXCH the exported key is the random one
        let nt = field(&m, 20).unwrap();
        // the server's timestamp is used, not the local clock
        assert_eq!(nt[24..32], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(field(&m, 52).unwrap().len(), 16);
    }
}
