//! Experimental transformer for MistARCs (proof of concept).
//!
//! A transformer sits between the engine and a storage connector: it turns an
//! already encrypted, erasure-coded fragment into an ordinary-looking file and
//! back, bit-exact. It never sees plaintext.
//!
//! [`video`] makes a video with sound (AVI): the frames are colourful noise in
//! which every JPEG coefficient is a byte of data, the sound is modem tones
//! that carry data as well (with decoy samples in between, see [`audio`]).
//!
//! The files are made for storage that keeps them unchanged (cloud drives,
//! messengers as documents, object storage): lossless containers in disguise,
//! not meant to survive re-encoding by media platforms.
//!
//! Pure Rust without I/O, so it also builds as WASM for transformer plugins.

pub mod audio;
pub mod avi;
pub mod jpeg;
pub mod video;

/// A transformer error.
#[derive(Debug)]
pub struct Error(pub String);

impl Error {
    pub fn msg(m: impl Into<String>) -> Self {
        Error(m.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// CRC-32 (IEEE), to check that what comes back is exactly what went in.
pub fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        t
    });
    !data.iter().fold(!0u32, |c, &b| t[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8))
}

/// A small deterministic random generator (xorshift64*) for decoy content and
/// cover images. Not for cryptography: the data itself is already encrypted.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1) ^ 0x9e37_79b9_7f4a_7c15)
    }

    /// Seed from bytes (e.g. a file name).
    pub fn from_bytes(b: &[u8]) -> Self {
        Self::new(u64::from(crc32(b)) << 32 | u64::from(crc32(&[b, b"\x01"].concat())))
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Uniform in [0, 1).
    pub fn f32(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// `f` over the items on all cores (in order); sequential where there are no
/// threads (WASM).
pub(crate) fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(items.len());
        if n > 1 {
            let chunk = items.len().div_ceil(n);
            let f = &f;
            return std::thread::scope(|s| {
                let workers: Vec<_> = items.chunks(chunk).map(|c| s.spawn(move || c.iter().map(f).collect::<Vec<R>>())).collect();
                workers.into_iter().flat_map(|w| w.join().unwrap_or_else(|e| std::panic::resume_unwind(e))).collect()
            });
        }
    }
    items.iter().map(f).collect()
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

#[cfg(test)]
mod tests {
    #[test]
    fn crc32_check_value() {
        assert_eq!(super::crc32(b"123456789"), 0xcbf4_3926);
    }
}
