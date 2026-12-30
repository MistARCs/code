//! A small SMB 3.1.1 client (MS-SMB2): one connection, one request at a time.
//!
//! Negotiate with pre-authentication integrity (SHA-512), NTLMv2 sign-in,
//! keys derived per SP800-108 from the pre-authentication hash, every request
//! signed (AES-128-CMAC) or, when the server offers a cipher, encrypted
//! (AES-256-GCM or AES-128-GCM). Guest and anonymous sessions are refused:
//! they can be neither signed nor encrypted.

use std::io::{Read, Write};

use aes::Aes128;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use cmac::{Cmac, Mac};
use hmac::Hmac;
use mistarcs_plugin_sdk::{Error, Host, HostStream, Result};
use sha2::{Digest, Sha256, Sha512};

use crate::ntlm;

// commands
const NEGOTIATE: u16 = 0x0000;
const SESSION_SETUP: u16 = 0x0001;
const TREE_CONNECT: u16 = 0x0003;
const CREATE: u16 = 0x0005;
const CLOSE: u16 = 0x0006;
const READ: u16 = 0x0008;
const WRITE: u16 = 0x0009;
const QUERY_DIRECTORY: u16 = 0x000e;
const QUERY_INFO: u16 = 0x0010;

// status codes
pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_DISK_FULL: u32 = 0xc000_007f;
pub const STATUS_QUOTA_EXCEEDED: u32 = 0xc000_0044;
const STATUS_PENDING: u32 = 0x0000_0103;
const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
const STATUS_MORE_PROCESSING_REQUIRED: u32 = 0xc000_0016;
const STATUS_END_OF_FILE: u32 = 0xc000_0011;
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
pub const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xc000_003a;
const STATUS_LOGON_FAILURE: u32 = 0xc000_006d;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const STATUS_BAD_NETWORK_NAME: u32 = 0xc000_00cc;

// header flags
const FLAG_RESPONSE: u32 = 0x1;
const FLAG_ASYNC: u32 = 0x2;
const FLAG_SIGNED: u32 = 0x8;

const DIALECT_311: u16 = 0x0311;
const CAP_LARGE_MTU: u32 = 0x4;
/// formally for SMB 3.0.x only, but Samba sends its cipher choice only to
/// clients that set it (as Windows does)
const CAP_ENCRYPTION: u32 = 0x40;
const SIGNING_ENABLED: u16 = 0x1;
const CIPHER_AES128_GCM: u16 = 0x0002;
const CIPHER_AES256_GCM: u16 = 0x0004;
const SESSION_FLAG_IS_GUEST: u16 = 0x1;
const SESSION_FLAG_IS_NULL: u16 = 0x2;
const SESSION_FLAG_ENCRYPT_DATA: u16 = 0x4;
const SHARE_FLAG_ENCRYPT_DATA: u32 = 0x8000;

// CREATE
pub const FILE_READ_DATA: u32 = 0x1;
pub const FILE_WRITE_DATA: u32 = 0x2;
pub const FILE_READ_ATTRIBUTES: u32 = 0x80;
pub const DELETE: u32 = 0x0001_0000;
pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const SHARE_ALL: u32 = 0x7; // read | write | delete
pub const FILE_OPEN: u32 = 1;
pub const FILE_OPEN_IF: u32 = 3;
pub const FILE_OVERWRITE_IF: u32 = 5;
pub const FILE_DIRECTORY_FILE: u32 = 0x1;
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
pub const FILE_DELETE_ON_CLOSE: u32 = 0x1000;
pub const ATTR_DIRECTORY: u32 = 0x10;
pub const ATTR_NORMAL: u32 = 0x80;

/// Whether to encrypt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Encrypt {
    /// encrypt when the server offers a cipher, else sign
    Auto,
    /// refuse servers without encryption
    Required,
    /// only sign, unless the server demands encryption (the default: the
    /// fragments are encrypted before they get here)
    Off,
}

#[derive(Clone)]
pub struct Params {
    pub host: String,
    pub port: u16,
    pub share: String,
    pub user: String,
    pub password: String,
    pub domain: String,
    pub encrypt: Encrypt,
}

/// An SMB error status (the server answered; the connection is fine).
pub struct Status(pub u32);

enum Aead {
    G128(Box<Aes128Gcm>),
    G256(Box<Aes256Gcm>),
}

impl Aead {
    fn new(cipher: u16, key: &[u8]) -> Result<Self> {
        let bad = |_| Error::msg("invalid cipher key");
        Ok(match cipher {
            CIPHER_AES256_GCM => Self::G256(Box::new(Aes256Gcm::new_from_slice(key).map_err(bad)?)),
            _ => Self::G128(Box::new(Aes128Gcm::new_from_slice(key).map_err(bad)?)),
        })
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> Result<[u8; 16]> {
        let n = Nonce::from_slice(nonce);
        let tag = match self {
            Self::G128(c) => c.encrypt_in_place_detached(n, aad, buf),
            Self::G256(c) => c.encrypt_in_place_detached(n, aad, buf),
        };
        Ok(tag.map_err(|_| Error::msg("encryption failed"))?.into())
    }

    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8]) -> Result<()> {
        let (n, t) = (Nonce::from_slice(nonce), Tag::from_slice(tag));
        let r = match self {
            Self::G128(c) => c.decrypt_in_place_detached(n, aad, buf, t),
            Self::G256(c) => c.decrypt_in_place_detached(n, aad, buf, t),
        };
        r.map_err(|_| Error::msg("SMB: a response failed decryption (tampered or wrong key)"))
    }
}

/// SP800-108 counter mode with HMAC-SHA256, as SMB 3.x derives its keys.
pub fn kdf(key: &[u8], label: &[u8], context: &[u8], bits: u32) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as hmac::Mac>::new_from_slice(key).expect("HMAC takes any key length");
    hmac::Mac::update(&mut m, &1u32.to_be_bytes());
    hmac::Mac::update(&mut m, label);
    hmac::Mac::update(&mut m, &[0]);
    hmac::Mac::update(&mut m, context);
    hmac::Mac::update(&mut m, &bits.to_be_bytes());
    hmac::Mac::finalize(m).into_bytes()[..(bits / 8) as usize].to_vec()
}

fn cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let mut m = <Cmac<Aes128> as Mac>::new_from_slice(key).expect("16-byte key");
    m.update(msg);
    m.finalize().into_bytes().into()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).ok_or_else(|| Error::msg("SMB: response too short"))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at + 4).map(|s| u32::from_le_bytes(s.try_into().expect("4 bytes"))).ok_or_else(|| Error::msg("SMB: response too short"))
}

fn u64_at(b: &[u8], at: usize) -> Result<u64> {
    b.get(at..at + 8).map(|s| u64::from_le_bytes(s.try_into().expect("8 bytes"))).ok_or_else(|| Error::msg("SMB: response too short"))
}

fn slice(b: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    b.get(off..off + len).ok_or_else(|| Error::msg("SMB: response field out of range"))
}

/// Readable text for a status.
pub fn status_text(s: u32) -> String {
    let name = match s {
        STATUS_LOGON_FAILURE => "logon failure (user or password wrong)",
        STATUS_ACCESS_DENIED => "access denied",
        STATUS_BAD_NETWORK_NAME => "share not found",
        STATUS_OBJECT_NAME_NOT_FOUND => "file not found",
        STATUS_OBJECT_PATH_NOT_FOUND => "path not found",
        0xc000_0043 => "sharing violation",
        0xc000_007f => "disk full",
        0xc000_0035 => "file exists",
        0xc000_00bb => "not supported",
        0xc000_0203 => "user session deleted",
        0xc000_035c => "network session expired",
        _ => "",
    };
    if name.is_empty() { format!("status 0x{s:08x}") } else { format!("{name} (0x{s:08x})") }
}

pub struct Response {
    pub status: u32,
    pub msg: Vec<u8>,
}

impl Response {
    fn body(&self, at: usize) -> usize {
        64 + at
    }
}

pub struct Conn {
    stream: HostStream,
    host: Host,
    next_id: u64,
    credits: u32,
    large_mtu: bool,
    session_id: u64,
    tree_id: u32,
    signing_key: Option<[u8; 16]>,
    cipher: u16,
    aead: Option<(Aead, Aead)>, // (encrypt, decrypt)
    encrypting: bool,
    nonce_prefix: [u8; 4],
    nonce_counter: u64,
    pub max_read: u32,
    pub max_write: u32,
    pub max_transact: u32,
    /// set after a transport or protocol error: do not reuse
    pub broken: bool,
    /// the last request as sent (for the pre-authentication hash)
    last_sent: Vec<u8>,
}

impl Conn {
    /// Connects, signs in and connects the share.
    pub fn open(host: Host, p: &Params) -> Result<Self> {
        let stream = host.tcp_connect(&p.host, p.port)?;
        let mut prefix = [0u8; 4];
        host.random(&mut prefix)?;
        let mut c = Self {
            stream,
            host,
            next_id: 0,
            credits: 1,
            large_mtu: false,
            session_id: 0,
            tree_id: 0,
            signing_key: None,
            cipher: 0,
            aead: None,
            encrypting: false,
            nonce_prefix: prefix,
            nonce_counter: 0,
            max_read: 65536,
            max_write: 65536,
            max_transact: 65536,
            broken: false,
            last_sent: Vec::new(),
        };
        let preauth = c.negotiate()?;
        c.session_setup(p, preauth)?;
        c.tree_connect(p)?;
        Ok(c)
    }

    // ---- framing ----

    fn write_frame(&mut self, data: &[u8]) -> Result<()> {
        let len = data.len() as u32;
        if len > 0x00ff_ffff {
            return Err(Error::msg("SMB message too large"));
        }
        let mut frame = Vec::with_capacity(data.len() + 4);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(data);
        self.stream.write_all(&frame).map_err(|e| self.fail(format!("SMB connection: {e}")))
    }

    fn read_frame(&mut self) -> Result<Vec<u8>> {
        let mut head = [0u8; 4];
        self.stream.read_exact(&mut head).map_err(|e| self.fail(format!("SMB connection: {e}")))?;
        let len = u32::from_be_bytes(head) as usize;
        if head[0] != 0 || len < 64 {
            return Err(self.fail("SMB: invalid frame from the server".into()));
        }
        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf).map_err(|e| self.fail(format!("SMB connection: {e}")))?;
        Ok(buf)
    }

    fn fail(&mut self, msg: String) -> Error {
        self.broken = true;
        Error::msg(msg)
    }

    // ---- messages ----

    fn charge(&self, len: usize) -> u16 {
        if self.large_mtu { (len.max(1).div_ceil(65536)) as u16 } else { 1 }
    }

    /// Sends a request and returns its message id.
    fn send(&mut self, cmd: u16, body: &[u8], charge: u16) -> Result<u64> {
        let cost = charge.max(1) as u32;
        if cmd != NEGOTIATE && cost > self.credits {
            return Err(self.fail(format!("SMB: not enough credits ({} of {cost})", self.credits)));
        }
        let mid = self.next_id;
        let mut m = Vec::with_capacity(64 + body.len());
        m.extend_from_slice(b"\xfeSMB");
        m.extend_from_slice(&64u16.to_le_bytes());
        m.extend_from_slice(&charge.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes()); // channel sequence
        m.extend_from_slice(&cmd.to_le_bytes());
        m.extend_from_slice(&256u16.to_le_bytes()); // credits requested
        m.extend_from_slice(&0u32.to_le_bytes()); // flags
        m.extend_from_slice(&0u32.to_le_bytes()); // next command
        m.extend_from_slice(&mid.to_le_bytes());
        m.extend_from_slice(&0xfeffu32.to_le_bytes()); // process id
        m.extend_from_slice(&self.tree_id.to_le_bytes());
        m.extend_from_slice(&self.session_id.to_le_bytes());
        m.extend_from_slice(&[0; 16]);
        m.extend_from_slice(body);
        if matches!(cmd, NEGOTIATE | SESSION_SETUP) {
            self.last_sent = m.clone();
        }
        if self.encrypting {
            let sealed = self.seal(&m)?;
            self.write_frame(&sealed)?;
        } else {
            if let Some(key) = self.signing_key {
                m[16..20].copy_from_slice(&FLAG_SIGNED.to_le_bytes());
                let sig = cmac(&key, &m);
                m[48..64].copy_from_slice(&sig);
            }
            self.write_frame(&m)?;
        }
        self.next_id += cost as u64;
        self.credits -= cost.min(self.credits);
        Ok(mid)
    }

    fn seal(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        let (enc, _) = self.aead.as_ref().ok_or_else(|| Error::msg("SMB: no cipher"))?;
        let mut nonce = [0u8; 16];
        nonce[..4].copy_from_slice(&self.nonce_prefix);
        nonce[4..12].copy_from_slice(&self.nonce_counter.to_le_bytes());
        self.nonce_counter += 1;
        let mut t = Vec::with_capacity(52 + msg.len());
        t.extend_from_slice(b"\xfdSMB");
        t.extend_from_slice(&[0; 16]);
        t.extend_from_slice(&nonce);
        t.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        t.extend_from_slice(&0u16.to_le_bytes());
        t.extend_from_slice(&1u16.to_le_bytes()); // encrypted
        t.extend_from_slice(&self.session_id.to_le_bytes());
        let mut buf = msg.to_vec();
        let tag = enc.seal(&nonce[..12], &t[20..52], &mut buf)?;
        t[4..20].copy_from_slice(&tag);
        t.extend_from_slice(&buf);
        Ok(t)
    }

    fn unseal(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        let (_, dec) = self.aead.as_ref().ok_or_else(|| Error::msg("SMB: encrypted response without a cipher"))?;
        if frame.len() < 52 || u64_at(frame, 44)? != self.session_id {
            return Err(Error::msg("SMB: invalid encrypted response"));
        }
        let size = u32_at(frame, 36)? as usize;
        let mut buf = frame[52..].to_vec();
        dec.open(&frame[20..32], &frame[20..52], &mut buf, &frame[4..20])?;
        if buf.len() != size {
            return Err(Error::msg("SMB: encrypted response has the wrong size"));
        }
        Ok(buf)
    }

    /// Waits for the response to `mid` (skipping interim "pending" answers).
    fn recv(&mut self, mid: u64) -> Result<Response> {
        loop {
            let frame = self.read_frame()?;
            let (msg, sealed) = if frame.starts_with(b"\xfdSMB") {
                match self.unseal(&frame) {
                    Ok(m) => (m, true),
                    Err(e) => return Err(self.fail(e.to_string())),
                }
            } else {
                (frame, false)
            };
            if !msg.starts_with(b"\xfeSMB") || msg.len() < 64 {
                return Err(self.fail("SMB: not an SMB2 response".into()));
            }
            let status = u32_at(&msg, 8)?;
            let flags = u32_at(&msg, 16)?;
            let id = u64_at(&msg, 24)?;
            self.credits += u16_at(&msg, 14)? as u32;
            if flags & FLAG_RESPONSE == 0 {
                return Err(self.fail("SMB: the server sent a request".into()));
            }
            if id == u64::MAX {
                continue; // oplock/lease break notification: we take none
            }
            if id != mid {
                return Err(self.fail(format!("SMB: response to message {id}, expected {mid}")));
            }
            if flags & FLAG_ASYNC != 0 && status == STATUS_PENDING {
                continue;
            }
            if self.encrypting && !sealed {
                return Err(self.fail("SMB: unencrypted response on an encrypted session".into()));
            }
            if !sealed && let Some(key) = self.signing_key {
                if flags & FLAG_SIGNED != 0 {
                    let mut copy = msg.clone();
                    copy[48..64].fill(0);
                    if cmac(&key, &copy) != msg[48..64] {
                        return Err(self.fail("SMB: response signature invalid (tampered?)".into()));
                    }
                } else if status == STATUS_SUCCESS {
                    return Err(self.fail("SMB: unsigned response on a signed session".into()));
                }
            }
            return Ok(Response { status, msg });
        }
    }

    fn call(&mut self, cmd: u16, body: &[u8], charge: u16) -> Result<Response> {
        let mid = self.send(cmd, body, charge)?;
        self.recv(mid)
    }

    // ---- connection setup ----

    fn negotiate(&mut self) -> Result<[u8; 64]> {
        let mut guid = [0u8; 16];
        let mut salt = [0u8; 32];
        self.host.random(&mut guid)?;
        self.host.random(&mut salt)?;
        let mut b = Vec::new();
        b.extend_from_slice(&36u16.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes()); // dialect count
        b.extend_from_slice(&SIGNING_ENABLED.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&(CAP_LARGE_MTU | CAP_ENCRYPTION).to_le_bytes());
        b.extend_from_slice(&guid);
        b.extend_from_slice(&104u32.to_le_bytes()); // negotiate contexts at 64 + 40
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&DIALECT_311.to_le_bytes());
        b.extend_from_slice(&[0; 2]); // align to 8
        // pre-authentication integrity: SHA-512 with a salt
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&38u16.to_le_bytes());
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&32u16.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&salt);
        b.extend_from_slice(&[0; 2]); // align to 8
        // encryption: AES-256-GCM, AES-128-GCM
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&6u16.to_le_bytes());
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&CIPHER_AES256_GCM.to_le_bytes());
        b.extend_from_slice(&CIPHER_AES128_GCM.to_le_bytes());

        let mid = self.send(NEGOTIATE, &b, 0)?;
        let request = std::mem::take(&mut self.last_sent);
        let r = self.recv(mid)?;
        if r.status != STATUS_SUCCESS {
            return Err(self.fail(format!("SMB negotiate failed: {}", status_text(r.status))));
        }
        let m = &r.msg;
        let dialect = u16_at(m, r.body(4))?;
        if dialect != DIALECT_311 {
            return Err(self.fail(format!("the server does not speak SMB 3.1.1 (it chose 0x{dialect:04x})")));
        }
        let caps = u32_at(m, r.body(24))?;
        self.large_mtu = caps & CAP_LARGE_MTU != 0;
        self.max_transact = u32_at(m, r.body(28))?;
        self.max_read = u32_at(m, r.body(32))?;
        self.max_write = u32_at(m, r.body(36))?;
        let count = u16_at(m, r.body(6))? as usize;
        let mut off = u32_at(m, r.body(60))? as usize;
        let mut hash_ok = false;
        for _ in 0..count {
            let kind = u16_at(m, off)?;
            let len = u16_at(m, off + 2)? as usize;
            let data = slice(m, off + 8, len)?;
            match kind {
                1 => hash_ok = u16_at(data, 0)? == 1 && u16_at(data, 4)? == 1,
                2 => self.cipher = if u16_at(data, 0)? == 1 { u16_at(data, 2)? } else { 0 },
                _ => {}
            }
            off = (off + 8 + len).div_ceil(8) * 8;
        }
        if !hash_ok {
            return Err(self.fail("SMB: the server did not agree on SHA-512 pre-authentication integrity".into()));
        }
        if self.cipher != 0 && self.cipher != CIPHER_AES128_GCM && self.cipher != CIPHER_AES256_GCM {
            self.cipher = 0;
        }
        let mut h = Sha512::new();
        h.update([0u8; 64]);
        h.update(&request);
        let first: [u8; 64] = h.finalize().into();
        Ok(chain(&first, &r.msg))
    }

    fn session_setup(&mut self, p: &Params, mut preauth: [u8; 64]) -> Result<()> {
        let setup = |token: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(&25u16.to_le_bytes());
            b.push(0); // flags
            b.push(SIGNING_ENABLED as u8);
            b.extend_from_slice(&0u32.to_le_bytes()); // capabilities
            b.extend_from_slice(&0u32.to_le_bytes()); // channel
            b.extend_from_slice(&88u16.to_le_bytes()); // security buffer at 64 + 24
            b.extend_from_slice(&(token.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes()); // previous session
            b.extend_from_slice(token);
            b
        };
        // 1: NEGOTIATE -> CHALLENGE
        let b = setup(&ntlm::spnego_init(&ntlm::negotiate()));
        let mid = self.send(SESSION_SETUP, &b, 1)?;
        preauth = chain(&preauth, &self.last_sent);
        let r = self.recv(mid)?;
        if r.status != STATUS_MORE_PROCESSING_REQUIRED {
            return Err(self.fail(format!("SMB sign-in failed: {}", status_text(r.status))));
        }
        preauth = chain(&preauth, &r.msg);
        self.session_id = u64_at(&r.msg, 40)?;
        let off = u16_at(&r.msg, r.body(4))? as usize;
        let len = u16_at(&r.msg, r.body(6))? as usize;
        let challenge = ntlm::spnego_token(slice(&r.msg, off, len)?)?;

        // 2: AUTHENTICATE
        let mut random = [0u8; 24];
        self.host.random(&mut random)?;
        let now = self.host.now_ms() * 10_000 + 116_444_736_000_000_000; // FILETIME
        let creds = ntlm::Credentials { user: &p.user, password: &p.password, domain: &p.domain };
        let (auth, session_key) = ntlm::authenticate(&challenge, &creds, now, &random)?;
        let b = setup(&ntlm::spnego_response(&auth));
        let mid = self.send(SESSION_SETUP, &b, 1)?;
        preauth = chain(&preauth, &self.last_sent);
        // keys from the hash over everything up to the last request
        let signing: [u8; 16] = kdf(&session_key, b"SMBSigningKey\0", &preauth, 128).try_into().expect("16 bytes");
        self.signing_key = Some(signing);
        if self.cipher != 0 {
            let bits = if self.cipher == CIPHER_AES256_GCM { 256 } else { 128 };
            let enc = kdf(&session_key, b"SMBC2SCipherKey\0", &preauth, bits);
            let dec = kdf(&session_key, b"SMBS2CCipherKey\0", &preauth, bits);
            self.aead = Some((Aead::new(self.cipher, &enc)?, Aead::new(self.cipher, &dec)?));
        }
        let r = self.recv(mid)?; // the final response must be signed (checked in recv)
        if r.status != STATUS_SUCCESS {
            return Err(self.fail(format!("SMB sign-in failed: {}", status_text(r.status))));
        }
        let flags = u16_at(&r.msg, r.body(2))?;
        if flags & (SESSION_FLAG_IS_GUEST | SESSION_FLAG_IS_NULL) != 0 {
            return Err(self.fail("SMB: the server made this a guest session (wrong user?); refused, guest sessions cannot be signed".into()));
        }
        let server_wants = flags & SESSION_FLAG_ENCRYPT_DATA != 0;
        self.start_encryption(p.encrypt, server_wants)
    }

    fn start_encryption(&mut self, mode: Encrypt, server_wants: bool) -> Result<()> {
        let want = server_wants || matches!(mode, Encrypt::Auto | Encrypt::Required);
        if want && self.aead.is_some() {
            self.encrypting = true;
        } else if server_wants || mode == Encrypt::Required {
            return Err(self.fail("SMB: encryption required, but the server offers no AES-GCM cipher".into()));
        }
        Ok(())
    }

    fn tree_connect(&mut self, p: &Params) -> Result<()> {
        let path = utf16(&format!("\\\\{}\\{}", p.host, p.share));
        let mut b = Vec::new();
        b.extend_from_slice(&9u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&72u16.to_le_bytes()); // path at 64 + 8
        b.extend_from_slice(&(path.len() as u16).to_le_bytes());
        b.extend_from_slice(&path);
        let r = self.call(TREE_CONNECT, &b, 1)?;
        if r.status != STATUS_SUCCESS {
            return Err(self.fail(format!("SMB share '{}': {}", p.share, status_text(r.status))));
        }
        self.tree_id = u32_at(&r.msg, 36)?;
        let share_flags = u32_at(&r.msg, r.body(4))?;
        if share_flags & SHARE_FLAG_ENCRYPT_DATA != 0 && !self.encrypting {
            self.start_encryption(p.encrypt, true)?;
        }
        Ok(())
    }

    /// Whether requests are encrypted (else signed).
    pub fn encrypted(&self) -> bool {
        self.encrypting
    }

    // ---- file operations ----

    /// Opens or creates; returns the file id and the file size.
    pub fn create(&mut self, path: &str, access: u32, attributes: u32, disposition: u32, options: u32) -> std::result::Result<([u8; 16], u64), Status> {
        let name = utf16(path);
        let mut b = Vec::new();
        b.extend_from_slice(&57u16.to_le_bytes());
        b.push(0); // security flags
        b.push(0); // no oplock
        b.extend_from_slice(&2u32.to_le_bytes()); // impersonation
        b.extend_from_slice(&[0; 16]); // create flags, reserved
        b.extend_from_slice(&access.to_le_bytes());
        b.extend_from_slice(&attributes.to_le_bytes());
        b.extend_from_slice(&SHARE_ALL.to_le_bytes());
        b.extend_from_slice(&disposition.to_le_bytes());
        b.extend_from_slice(&options.to_le_bytes());
        b.extend_from_slice(&120u16.to_le_bytes()); // name at 64 + 56
        b.extend_from_slice(&(name.len() as u16).to_le_bytes());
        b.extend_from_slice(&[0; 8]); // no create contexts
        b.extend_from_slice(&name);
        if name.is_empty() {
            b.push(0);
        }
        let r = self.call(CREATE, &b, 1).map_err(|_| Status(u32::MAX))?;
        if r.status != STATUS_SUCCESS {
            return Err(Status(r.status));
        }
        let id: [u8; 16] = slice(&r.msg, r.body(64), 16).map_err(|_| Status(u32::MAX))?.try_into().expect("16 bytes");
        let size = u64_at(&r.msg, r.body(48)).map_err(|_| Status(u32::MAX))?;
        Ok((id, size))
    }

    pub fn close(&mut self, id: &[u8; 16]) -> Result<()> {
        let mut b = Vec::new();
        b.extend_from_slice(&24u16.to_le_bytes());
        b.extend_from_slice(&[0; 6]);
        b.extend_from_slice(id);
        let r = self.call(CLOSE, &b, 1)?;
        if r.status != STATUS_SUCCESS {
            return Err(Error::msg(format!("SMB close: {}", status_text(r.status))));
        }
        Ok(())
    }

    /// Bytes per READ/WRITE: what the server allows and the credits cover.
    fn chunk(&self, max: u32) -> usize {
        let by_credits = if self.large_mtu { self.credits.max(1) as usize * 65536 } else { 65536 };
        (max as usize).min(1 << 20).min(by_credits).max(4096)
    }

    pub fn read_all(&mut self, id: &[u8; 16], size: u64) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(size as usize);
        while (out.len() as u64) < size {
            let want = ((size - out.len() as u64) as usize).min(self.chunk(self.max_read));
            let mut b = Vec::new();
            b.extend_from_slice(&49u16.to_le_bytes());
            b.push(0x50); // padding: data right after the response header
            b.push(0);
            b.extend_from_slice(&(want as u32).to_le_bytes());
            b.extend_from_slice(&(out.len() as u64).to_le_bytes());
            b.extend_from_slice(id);
            b.extend_from_slice(&[0; 16]); // minimum, channel, remaining, channel info
            b.push(0);
            let r = self.call(READ, &b, self.charge(want))?;
            if r.status == STATUS_END_OF_FILE {
                break;
            }
            if r.status != STATUS_SUCCESS {
                return Err(Error::msg(format!("SMB read: {}", status_text(r.status))));
            }
            let off = r.msg.get(r.body(2)).copied().unwrap_or(0) as usize;
            let len = u32_at(&r.msg, r.body(4))? as usize;
            if len == 0 {
                break;
            }
            out.extend_from_slice(slice(&r.msg, off, len)?);
        }
        if (out.len() as u64) != size {
            return Err(Error::msg(format!("SMB read: got {} of {size} bytes", out.len())));
        }
        Ok(out)
    }

    pub fn write_all(&mut self, id: &[u8; 16], data: &[u8]) -> Result<()> {
        let mut done = 0usize;
        while done < data.len() {
            let n = (data.len() - done).min(self.chunk(self.max_write));
            let mut b = Vec::with_capacity(48 + n);
            b.extend_from_slice(&49u16.to_le_bytes());
            b.extend_from_slice(&112u16.to_le_bytes()); // data at 64 + 48
            b.extend_from_slice(&(n as u32).to_le_bytes());
            b.extend_from_slice(&(done as u64).to_le_bytes());
            b.extend_from_slice(id);
            b.extend_from_slice(&[0; 16]); // channel, remaining, channel info, flags
            b.extend_from_slice(&data[done..done + n]);
            let r = self.call(WRITE, &b, self.charge(n))?;
            if matches!(r.status, STATUS_DISK_FULL | STATUS_QUOTA_EXCEEDED) {
                return Err(Error::full(format!("SMB write: {}", status_text(r.status))));
            }
            if r.status != STATUS_SUCCESS {
                return Err(Error::msg(format!("SMB write: {}", status_text(r.status))));
            }
            let count = u32_at(&r.msg, r.body(4))? as usize;
            if count == 0 || count > n {
                return Err(Error::msg("SMB write: the server wrote nothing"));
            }
            done += count;
        }
        Ok(())
    }

    /// Total and free bytes of the volume an open file or directory lies on
    /// (FileFsFullSizeInformation; free = what this user may still use).
    pub fn fs_size(&mut self, id: &[u8; 16]) -> Result<(u64, u64)> {
        let mut b = Vec::new();
        b.extend_from_slice(&41u16.to_le_bytes());
        b.push(0x02); // SMB2_0_INFO_FILESYSTEM
        b.push(0x07); // FileFsFullSizeInformation
        b.extend_from_slice(&64u32.to_le_bytes()); // output buffer length
        b.extend_from_slice(&0u16.to_le_bytes()); // input buffer offset
        b.extend_from_slice(&0u16.to_le_bytes()); // reserved
        b.extend_from_slice(&0u32.to_le_bytes()); // input buffer length
        b.extend_from_slice(&0u32.to_le_bytes()); // additional information
        b.extend_from_slice(&0u32.to_le_bytes()); // flags
        b.extend_from_slice(id);
        b.push(0); // the one-byte buffer of a 41-byte structure
        let r = self.call(QUERY_INFO, &b, 1)?;
        if r.status != STATUS_SUCCESS {
            return Err(Error::msg(format!("SMB volume size: {}", status_text(r.status))));
        }
        let off = u16_at(&r.msg, r.body(2))? as usize;
        let len = u32_at(&r.msg, r.body(4))? as usize;
        parse_fs_full_size(slice(&r.msg, off, len)?)
    }

    /// The names in an open directory.
    pub fn list_dir(&mut self, id: &[u8; 16]) -> Result<Vec<String>> {
        let pattern = utf16("*");
        let out_len = self.max_transact.min(65536);
        let mut names = Vec::new();
        let mut first = true;
        loop {
            let mut b = Vec::new();
            b.extend_from_slice(&33u16.to_le_bytes());
            b.push(0x0c); // FileNamesInformation
            b.push(if first { 0x01 } else { 0 }); // restart scans
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(id);
            b.extend_from_slice(&96u16.to_le_bytes()); // pattern at 64 + 32
            b.extend_from_slice(&(pattern.len() as u16).to_le_bytes());
            b.extend_from_slice(&out_len.to_le_bytes());
            b.extend_from_slice(&pattern);
            first = false;
            let r = self.call(QUERY_DIRECTORY, &b, self.charge(out_len as usize))?;
            if r.status == STATUS_NO_MORE_FILES {
                return Ok(names);
            }
            if r.status != STATUS_SUCCESS {
                return Err(Error::msg(format!("SMB list: {}", status_text(r.status))));
            }
            let off = u16_at(&r.msg, r.body(2))? as usize;
            let len = u32_at(&r.msg, r.body(4))? as usize;
            let buf = slice(&r.msg, off, len)?;
            let mut at = 0usize;
            loop {
                let next = u32_at(buf, at)? as usize;
                let name_len = u32_at(buf, at + 8)? as usize;
                let raw = slice(buf, at + 12, name_len)?;
                let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
                names.push(String::from_utf16_lossy(&units));
                if next == 0 {
                    break;
                }
                at += next;
            }
        }
    }
}

/// FileFsFullSizeInformation: total, caller-available and actually available
/// allocation units, sectors per unit, bytes per sector.
fn parse_fs_full_size(buf: &[u8]) -> Result<(u64, u64)> {
    let u64_at = |at: usize| -> Result<u64> { Ok(u64::from(u32_at(buf, at)?) | (u64::from(u32_at(buf, at + 4)?) << 32)) };
    let unit = u64::from(u32_at(buf, 24)?) * u64::from(u32_at(buf, 28)?);
    Ok((u64_at(0)?.saturating_mul(unit), u64_at(8)?.saturating_mul(unit)))
}

fn chain(prev: &[u8; 64], msg: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(prev);
    h.update(msg);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_size() {
        let mut b = Vec::new();
        for v in [1000u64, 250, 260] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&8u32.to_le_bytes()); // sectors per unit
        b.extend_from_slice(&512u32.to_le_bytes()); // bytes per sector
        assert_eq!(parse_fs_full_size(&b).unwrap(), (1000 * 4096, 250 * 4096));
        assert!(parse_fs_full_size(&b[..20]).is_err());
    }

    #[test]
    fn kdf_shape() {
        let k = kdf(&[1; 16], b"SMBSigningKey\0", &[2; 64], 128);
        assert_eq!(k.len(), 16);
        assert_eq!(kdf(&[1; 16], b"SMBC2SCipherKey\0", &[2; 64], 256).len(), 32);
        assert_ne!(k, kdf(&[1; 16], b"SMBSigningKey\0", &[3; 64], 128));
    }

    #[test]
    fn cmac_rfc4493() {
        // RFC 4493, example 2 (16-byte message)
        let key: [u8; 16] = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
        let msg = [0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a];
        let want = [0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c];
        assert_eq!(cmac(&key, &msg), want);
    }

    #[test]
    fn aead_roundtrip_and_tamper() {
        let a = Aead::new(CIPHER_AES256_GCM, &[7; 32]).unwrap();
        let mut buf = b"hello smb".to_vec();
        let tag = a.seal(&[1; 12], b"aad", &mut buf).unwrap();
        let mut copy = buf.clone();
        a.open(&[1; 12], b"aad", &mut copy, &tag).unwrap();
        assert_eq!(copy, b"hello smb");
        buf[0] ^= 1;
        assert!(a.open(&[1; 12], b"aad", &mut buf, &tag).is_err());
    }
}
