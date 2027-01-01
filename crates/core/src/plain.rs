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

/// One segment to decode, decrypt and write at its place in `out`, or, with
/// no `out`, to the standard output of whoever does the work (segments come
/// in order then).
#[derive(Clone)]
pub struct DecodeJob {
    pub out: Option<PathBuf>,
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

/// Part of a plan: the file size and, per segment, its hash and its piece of
/// the file hash.
pub type PlanPart = (u64, Vec<([u8; 32], [u8; 32])>);

/// Somebody who does the plaintext work for the engine (worker processes).
pub trait PlainWork: Send + Sync {
    /// Reads the file once: size, whole-file hash, a hash per segment.
    fn plan(&self, path: &Path, segment_size: usize) -> Result<Plan>;
    /// Reads `count` segments from segment `first` on: the file size and, per
    /// segment, its hash and its piece of the file hash. Parts of one file
    /// read side by side make a [`Plan`] with [`plan_from_parts`].
    fn plan_part(&self, path: &Path, segment_size: usize, first: u32, count: u32) -> Result<PlanPart>;
    /// Reads, checks, encrypts and erasure codes one segment: the fragments.
    fn encode(&self, job: &EncodeJob) -> Result<Vec<Vec<u8>>>;
    /// Decodes and decrypts one segment and writes it at its offset; returns
    /// the segment's piece of the whole-file hash ([`segment_piece`]).
    fn decode_to(&self, job: &DecodeJob, slots: Vec<Option<Vec<u8>>>) -> Result<[u8; 32]>;
    /// BLAKE3 of a whole file, hex.
    fn hash_file(&self, path: &Path) -> Result<String>;
    /// The largest segment a job may have (the arena).
    fn max_segment(&self) -> usize;
    /// How many jobs can run side by side (the number of workers).
    fn lanes(&self) -> usize {
        1
    }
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

    pub fn plan_part(path: &Path, segment_size: usize, first: u32, count: u32, buf: &mut [u8]) -> Result<PlanPart> {
        ensure!(segment_size > 0 && segment_size <= buf.len(), "segment of {segment_size} bytes does not fit into {} bytes", buf.len());
        let file = std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let size = file.metadata()?.len();
        let total = if size == 0 { 1 } else { size.div_ceil(segment_size as u64) } as u32;
        let mut out = Vec::with_capacity(count as usize);
        for index in first..first.saturating_add(count).min(total) {
            let offset = u64::from(index) * segment_size as u64;
            let len = size.saturating_sub(offset).min(segment_size as u64) as usize;
            read_at(&file, offset, &mut buf[..len]).context("read error")?;
            out.push((*blake3::hash(&buf[..len]).as_bytes(), segment_piece(&buf[..len], offset, total)));
            buf[..len].fill(0);
        }
        Ok((size, out))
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

    pub fn decode_to(job: &DecodeJob, slots: &[Option<Vec<u8>>], buf: &mut [u8]) -> Result<[u8; 32]> {
        let ct = decode_segment(slots, job.k, job.n, job.ct_len)?;
        let file = match &job.out {
            Some(out) => Some(std::fs::OpenOptions::new().write(true).open(out).with_context(|| format!("cannot open {}", out.display()))?),
            None => None,
        };
        let r = (|| {
            let len = decrypt_segment_into(&job.dek, job.file_id, job.index, job.count, job.size, &ct, buf)?;
            match &file {
                Some(f) => write_at(f, job.offset, &buf[..len]).context("write error")?,
                None => {
                    use std::io::Write;
                    let mut out = std::io::stdout().lock();
                    out.write_all(&buf[..len]).and_then(|_| out.flush()).context("cannot write to standard output")?;
                }
            }
            let piece = segment_piece(&buf[..len], job.offset, job.count);
            buf[..len].fill(0);
            Ok(piece)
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
    fn decode_to(&self, job: &DecodeJob, slots: Vec<Option<Vec<u8>>>) -> Result<[u8; 32]> {
        work::decode_to(job, &slots, &mut vec![0u8; self.buffer])
    }
    fn hash_file(&self, path: &Path) -> Result<String> {
        work::hash_file(path, &mut vec![0u8; self.buffer])
    }
    fn plan_part(&self, path: &Path, segment_size: usize, first: u32, count: u32) -> Result<PlanPart> {
        work::plan_part(path, segment_size, first, count, &mut vec![0u8; self.buffer])
    }
    fn max_segment(&self) -> usize {
        self.buffer
    }
}

// ------------------------------------------------------------ hash pieces
//
// BLAKE3 is a tree hash: the hash of a whole file can be put together from
// the hashes of its parts when every part but the last has the same size, a
// power of two of at least one BLAKE3 chunk (1 KiB), and starts at a multiple
// of it. Segments are such parts, so a worker hashes its segment while it lies
// decrypted in the arena, and nobody has to read the restored file again.

/// Whether segments of this size can be put together into the file hash.
pub fn pieces_fit(segment_size: u64) -> bool {
    segment_size.is_power_of_two() && segment_size >= blake3::CHUNK_LEN as u64
}

/// Whether a file of segments with these lengths (in order) gets its hash
/// from pieces: one segment, or all but the last of one size that fits.
pub fn lengths_fit(lengths: &[u64]) -> bool {
    match lengths {
        [] => false,
        [_] => true,
        [first, rest @ ..] => pieces_fit(*first) && rest[..rest.len() - 1].iter().all(|l| l == first),
    }
}

/// A segment's piece of the whole-file hash: the file hash itself when the
/// file is one segment, otherwise the chaining value of the segment's subtree
/// at `offset` (meaningful only for segments that [`pieces_fit`]).
pub fn segment_piece(data: &[u8], offset: u64, count: u32) -> [u8; 32] {
    use blake3::hazmat::HasherExt;
    if count <= 1 || data.is_empty() || !offset.is_multiple_of(blake3::CHUNK_LEN as u64) {
        return *blake3::hash(data).as_bytes();
    }
    let mut h = blake3::Hasher::new();
    h.set_input_offset(offset);
    h.update(data);
    h.finalize_non_root()
}

/// A plan from parts read side by side ([`PlainWork::plan_part`]), in order.
pub fn plan_from_parts(size: u64, parts: Vec<Vec<([u8; 32], [u8; 32])>>) -> Plan {
    let all: Vec<([u8; 32], [u8; 32])> = parts.into_iter().flatten().collect();
    let pieces: Vec<[u8; 32]> = all.iter().map(|(_, p)| *p).collect();
    Plan { size, file_hash: file_hash_from(&pieces), segment_hashes: all.into_iter().map(|(h, _)| h).collect() }
}

/// The whole-file hash (hex) from the pieces of all segments, in order.
pub fn file_hash_from(pieces: &[[u8; 32]]) -> String {
    use blake3::hazmat::{Mode, merge_subtrees_non_root, merge_subtrees_root};
    // BLAKE3's left subtree is the largest power of two of segments below
    // their number, the right one the rest
    fn split(n: usize) -> usize {
        1 << (usize::BITS - 1 - (n - 1).leading_zeros())
    }
    fn merge(p: &[[u8; 32]]) -> [u8; 32] {
        if p.len() == 1 {
            return p[0];
        }
        let l = split(p.len());
        merge_subtrees_non_root(&merge(&p[..l]), &merge(&p[l..]), Mode::Hash)
    }
    match pieces.len() {
        0 => blake3::hash(b"").to_hex().to_string(),
        1 => blake3::Hash::from(pieces[0]).to_hex().to_string(),
        n => {
            let l = split(n);
            merge_subtrees_root(&merge(&pieces[..l]), &merge(&pieces[l..]), Mode::Hash).to_hex().to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_hash_is_put_together_from_segment_pieces() {
        let data: Vec<u8> = (0..40_000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        for seg in [1024usize, 4096, 8192] {
            assert!(pieces_fit(seg as u64));
            for size in [0, 1, 1023, 1024, 1025, seg - 1, seg, seg + 1, 2 * seg, 3 * seg + 5, 4 * seg, 5 * seg - 1, 9 * seg + 17] {
                let file = &data[..size.min(data.len())];
                let count = if file.is_empty() { 1 } else { file.len().div_ceil(seg) } as u32;
                let pieces: Vec<[u8; 32]> =
                    (0..count as usize).map(|i| segment_piece(&file[i * seg..((i + 1) * seg).min(file.len())], (i * seg) as u64, count)).collect();
                assert_eq!(file_hash_from(&pieces), blake3::hash(file).to_hex().to_string(), "segment {seg}, size {}", file.len());
            }
        }
        assert!(!pieces_fit(3000) && !pieces_fit(512) && !pieces_fit(0));
    }

    #[test]
    fn a_plan_read_in_parts_equals_the_plan_read_at_once() {
        let data: Vec<u8> = (0..70_000u32).map(|i| (i * 13 + i / 7) as u8).collect();
        let path = std::env::temp_dir().join(format!("mistarcs-plan-parts-{}", Uuid::new_v4()));
        std::fs::write(&path, &data).unwrap();
        let w = InProcess { buffer: 8192 };
        let whole = w.plan(&path, 4096).unwrap();
        let count = whole.segment_hashes.len() as u32;
        for per in [1u32, 3, 5, count] {
            let parts: Vec<_> = (0..count).step_by(per as usize).map(|first| w.plan_part(&path, 4096, first, per).unwrap()).collect();
            assert!(parts.iter().all(|(size, _)| *size == data.len() as u64));
            let plan = plan_from_parts(data.len() as u64, parts.into_iter().map(|(_, p)| p).collect());
            assert_eq!(plan, whole, "parts of {per} segments");
        }
        let _ = std::fs::remove_file(&path);
    }
}
