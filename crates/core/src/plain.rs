//! Work on the plaintext of files: planning an upload (reading and hashing),
//! encrypting and erasure coding a segment, decoding and decrypting one into
//! the output file, hashing a whole file.
//!
//! The engine does this itself unless it is given a [`PlainWork`]: in
//! privacy mode MistARCs hands it to worker processes whose buffer (an
//! "arena") is locked in RAM, so file plaintext never lies in the main
//! process and never reaches swap. The functions in [`work`] do the work on
//! a buffer the caller gives them: a worker passes its arena.

use std::path::{Path, PathBuf};

use anyhow::Result;
use uuid::Uuid;

use crate::crypto::SecretKey;

/// What an upload needs to know of a file before it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub size: u64,
    /// BLAKE3 of the whole file, hex
    pub file_hash: String,
    /// BLAKE3 of every segment
    pub segment_hashes: Vec<[u8; 32]>,
}

/// One segment of a file to encrypt and erasure code.
#[derive(Clone)]
pub struct EncodeJob {
    pub path: PathBuf,
    pub offset: u64,
    pub len: usize,
    /// the segment's hash from the plan: a file that changed is refused
    pub hash: [u8; 32],
    pub dek: SecretKey,
    pub file_id: Uuid,
    pub index: u32,
    pub count: u32,
    pub size: u64,
    pub k: usize,
    pub n: usize,
}

/// One segment to decode, decrypt and write at its place in `out`.
#[derive(Clone)]
pub struct DecodeJob {
    pub out: PathBuf,
    pub offset: u64,
    /// length of the encrypted segment (plaintext + tag)
    pub ct_len: usize,
    pub k: usize,
    pub n: usize,
    pub dek: SecretKey,
    pub file_id: Uuid,
    pub index: u32,
    pub count: u32,
    pub size: u64,
}

/// Somebody who does the plaintext work for the engine (worker processes).
pub trait PlainWork: Send + Sync {
    /// Reads the file once: size, whole-file hash, a hash per segment.
    fn plan(&self, path: &Path, segment_size: usize) -> Result<Plan>;
    /// Reads, checks, encrypts and erasure codes one segment: the fragments.
    fn encode(&self, job: &EncodeJob) -> Result<Vec<Vec<u8>>>;
    /// Decodes and decrypts one segment and writes it at its offset.
    fn decode_to(&self, job: &DecodeJob, slots: Vec<Option<Vec<u8>>>) -> Result<()>;
    /// BLAKE3 of a whole file, hex.
    fn hash_file(&self, path: &Path) -> Result<String>;
    /// The largest segment a job may have (the arena).
    fn max_segment(&self) -> usize;
}

/// The work itself, on a buffer the caller gives (a worker's locked arena).
/// Every function overwrites what it put into the buffer before it returns.
pub mod work {
    use super::*;
    use anyhow::{Context, ensure};

    use crate::codec::{decode_segment, encode_segment};
    use crate::crypto::{decrypt_segment_into, encrypt_segment_in_place};

    fn read_at(file: &std::fs::File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.read_exact_at(buf, offset)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut done = 0;
            while done < buf.len() {
                let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
                if n == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                done += n;
            }
            Ok(())
        }
    }

    fn write_at(file: &std::fs::File, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.write_all_at(buf, offset)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut done = 0;
            while done < buf.len() {
                done += file.seek_write(&buf[done..], offset + done as u64)?;
            }
            Ok(())
        }
    }

    pub fn plan(path: &Path, segment_size: usize, buf: &mut [u8]) -> Result<Plan> {
        ensure!(segment_size > 0 && segment_size <= buf.len(), "segment of {segment_size} bytes does not fit into {} bytes", buf.len());
        let file = std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let size = file.metadata()?.len();
        let count = if size == 0 { 1 } else { size.div_ceil(segment_size as u64) };
        let mut whole = blake3::Hasher::new();
        let mut segment_hashes = Vec::with_capacity(count as usize);
        for index in 0..count {
            let offset = index * segment_size as u64;
            let len = size.saturating_sub(offset).min(segment_size as u64) as usize;
            read_at(&file, offset, &mut buf[..len]).context("read error")?;
            segment_hashes.push(*blake3::hash(&buf[..len]).as_bytes());
            whole.update(&buf[..len]);
            buf[..len].fill(0);
        }
        Ok(Plan { size, file_hash: whole.finalize().to_hex().to_string(), segment_hashes })
    }

    pub fn encode(job: &EncodeJob, buf: &mut [u8]) -> Result<Vec<Vec<u8>>> {
        ensure!(job.len <= buf.len(), "segment of {} bytes does not fit into {} bytes", job.len, buf.len());
        let file = std::fs::File::open(&job.path).with_context(|| format!("cannot open {}", job.path.display()))?;
        let data = &mut buf[..job.len];
        let r = (|| {
            read_at(&file, job.offset, data).context("read error")?;
            ensure!(blake3::hash(data).as_bytes() == &job.hash, "the file changed during the upload (segment {})", job.index);
            // encrypted where it lies, then erasure coded: only ciphertext
            // leaves the buffer
            let ct = encrypt_segment_in_place(&job.dek, job.file_id, job.index, job.count, job.size, data)?;
            encode_segment(&ct, job.k, job.n)
        })();
        data.fill(0);
        r
    }

    pub fn decode_to(job: &DecodeJob, slots: &[Option<Vec<u8>>], buf: &mut [u8]) -> Result<()> {
        let ct = decode_segment(slots, job.k, job.n, job.ct_len)?;
        let file = std::fs::OpenOptions::new().write(true).open(&job.out).with_context(|| format!("cannot open {}", job.out.display()))?;
        let r = (|| {
            let len = decrypt_segment_into(&job.dek, job.file_id, job.index, job.count, job.size, &ct, buf)?;
            write_at(&file, job.offset, &buf[..len]).context("write error")?;
            buf[..len].fill(0);
            Ok(())
        })();
        if r.is_err() {
            buf.fill(0);
        }
        r
    }

    pub fn hash_file(path: &Path, buf: &mut [u8]) -> Result<String> {
        ensure!(!buf.is_empty(), "no buffer");
        let file = std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let size = file.metadata()?.len();
        let mut whole = blake3::Hasher::new();
        let mut offset = 0;
        while offset < size {
            let len = (size - offset).min(buf.len() as u64) as usize;
            read_at(&file, offset, &mut buf[..len]).context("read error")?;
            whole.update(&buf[..len]);
            buf[..len].fill(0);
            offset += len as u64;
        }
        Ok(whole.finalize().to_hex().to_string())
    }
}

/// The plaintext work done right here, on an ordinary buffer: what the engine
/// does without workers, and a stand-in for workers in tests.
pub struct InProcess {
    pub buffer: usize,
}

impl PlainWork for InProcess {
    fn plan(&self, path: &Path, segment_size: usize) -> Result<Plan> {
        work::plan(path, segment_size, &mut vec![0u8; self.buffer])
    }
    fn encode(&self, job: &EncodeJob) -> Result<Vec<Vec<u8>>> {
        work::encode(job, &mut vec![0u8; self.buffer])
    }
    fn decode_to(&self, job: &DecodeJob, slots: Vec<Option<Vec<u8>>>) -> Result<()> {
        work::decode_to(job, &slots, &mut vec![0u8; self.buffer])
    }
    fn hash_file(&self, path: &Path) -> Result<String> {
        work::hash_file(path, &mut vec![0u8; self.buffer])
    }
    fn max_segment(&self) -> usize {
        self.buffer
    }
}
