//! Video transformer: the bytes as a video with sound (Motion-JPEG + PCM in AVI).
//!
//! Picture: every DCT coefficient of every 8x8 block of every frame is one
//! byte of data, in the luminance and in both colour planes (YCbCr 4:2:0):
//! 1.5 bytes per pixel, 1.3 MiB per 1280x720 frame. JPEG stores coefficients
//! exactly, so the frames are colourful noise that every player shows and
//! that decodes bit-exact. Sound: modem tones along the whole video
//! (see [`crate::audio`]); the sound is filled to its capacity, the frames
//! carry the rest.
//!
//! Every frame starts with a header (frame number and count, lengths,
//! checksums of the frame and of the whole), so frames can come in any order
//! and duplicates are ignored. Frames are written and read on all cores.
//!
//! The file must come back unchanged: it is made for storage that keeps
//! files as they are (drives, messengers as documents, object storage), not
//! for video platforms that re-encode.

use std::collections::BTreeMap;

use crate::audio::{self, AudioOptions};
use crate::{Error, Result, Rng, crc32, jpeg, par_map};

const MAGIC: &[u8; 4] = b"MVF3";
const HEADER: usize = 40;

/// Encoding options.
#[derive(Clone, Debug)]
pub struct VideoOptions {
    /// frame size, multiples of 16
    pub width: usize,
    pub height: usize,
    pub fps: u32,
    /// the sound
    pub audio: AudioOptions,
}

impl Default for VideoOptions {
    fn default() -> Self {
        Self { width: 1280, height: 720, fps: 25, audio: AudioOptions::default() }
    }
}

impl VideoOptions {
    fn check(&self) -> Result<()> {
        if !self.width.is_multiple_of(16) || !self.height.is_multiple_of(16) || self.width < 64 || self.height < 64 {
            return Err(Error::msg("video: frame size must be multiples of 16, at least 64x64"));
        }
        if !(1..=120).contains(&self.fps) {
            return Err(Error::msg("video: 1..=120 frames per second"));
        }
        Ok(())
    }

    /// Sound samples for `frames` frames.
    fn samples(&self, frames: usize) -> usize {
        frames * self.audio.sample_rate as usize / self.fps as usize
    }
}

/// Data bytes one frame holds.
pub fn frame_capacity(o: &VideoOptions) -> Result<usize> {
    o.check()?;
    Ok(o.width * o.height * 3 / 2 - HEADER)
}

/// How a payload is laid out: frames, bytes in the picture, bytes in the sound.
#[derive(Clone, Debug)]
pub struct Plan {
    pub frames: usize,
    pub video_bytes: usize,
    pub audio_bytes: usize,
    pub audio_samples: usize,
}

/// The shortest video for `len` bytes. The sound is filled first (as far as
/// it holds), the frames carry the rest.
pub fn plan(len: usize, o: &VideoOptions) -> Result<Plan> {
    let cap = frame_capacity(o)?;
    let mut frames = len.div_ceil(cap).max(1);
    // with the sound's help fewer frames may do
    while frames > 1 && (frames - 1) * cap + audio::capacity(&o.audio, o.samples(frames - 1)) >= len {
        frames -= 1;
    }
    let audio_bytes = len.min(audio::capacity(&o.audio, o.samples(frames)));
    Ok(Plan { frames, video_bytes: len - audio_bytes, audio_bytes, audio_samples: o.samples(frames) })
}

/// A dense frame: `bytes` (exactly width * height * 3/2) as JPEG coefficients.
fn frame_jpeg(width: usize, height: usize, bytes: &[u8]) -> Result<Vec<u8>> {
    let (mx, my) = (width / 16, height / 16);
    let mut blocks = bytes.as_chunks::<64>().0.iter().map(|c| {
        let mut zz = [0i32; 64];
        for (z, &b) in c.iter().enumerate() {
            zz[z] = i32::from(b as i8);
        }
        zz
    });
    let mut comp = |id, hv: u8, tq, bw, bh| jpeg::Component {
        id,
        h: hv,
        v: hv,
        tq,
        blocks_w: bw,
        blocks_h: bh,
        blocks: blocks.by_ref().take(bw * bh).collect(),
    };
    let components = vec![comp(1, 2, 0, mx * 2, my * 2), comp(2, 1, 1, mx, my), comp(3, 1, 1, mx, my)];
    jpeg::write(&jpeg::Coefficients { width, height, quant: vec![[1; 64]; 2], components })
}

/// The bytes of a dense frame.
fn frame_bytes(file: &[u8]) -> Result<Vec<u8>> {
    let c = jpeg::read(file)?;
    Ok(c.components.iter().flat_map(|c| c.blocks.iter()).flat_map(|zz| zz.iter().map(|&v| v as i8 as u8)).collect())
}

/// The bytes as an AVI video with sound.
pub fn encode(data: &[u8], o: &VideoOptions) -> Result<Vec<u8>> {
    let p = plan(data.len(), o)?;
    let cap = frame_capacity(o)?;
    let size = o.width * o.height * 3 / 2;
    let crc = crc32(data);
    let (pic, sound) = data.split_at(p.video_bytes);
    let index: Vec<usize> = (0..p.frames).collect();
    let frames: Vec<Vec<u8>> = par_map(&index, |&i| {
        let chunk = &pic[(i * cap).min(pic.len())..((i + 1) * cap).min(pic.len())];
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&[3, 0, 0, 0]);
        bytes.extend_from_slice(&(i as u32).to_le_bytes());
        bytes.extend_from_slice(&(p.frames as u32).to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&(p.video_bytes as u32).to_le_bytes());
        bytes.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&crc32(chunk).to_le_bytes());
        bytes.extend_from_slice(chunk);
        // the rest of the last frame: noise like the rest
        let mut rng = Rng::new(u64::from(crc) ^ i as u64);
        while bytes.len() < size {
            bytes.push(rng.next_u64() as u8);
        }
        frame_jpeg(o.width, o.height, &bytes)
    })
    .into_iter()
    .collect::<Result<_>>()?;
    let samples = audio::track(sound, &o.audio, p.audio_samples)?;
    let a = crate::avi::Audio { sample_rate: o.audio.sample_rate, samples: &samples };
    Ok(crate::avi::write(o.width as u32, o.height as u32, o.fps, &frames, Some(a)))
}

/// What the decoder saw.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub frames: usize,
    pub frames_ok: usize,
    pub frames_unreadable: usize,
    pub duplicates: usize,
    pub video_bytes: usize,
    pub audio_bytes: usize,
}

struct Frame {
    index: u32,
    count: u32,
    total: u64,
    crc: u32,
    video_len: u32,
    chunk: Vec<u8>,
}

fn read_frame(file: &[u8]) -> Option<Frame> {
    let b = frame_bytes(file).ok()?;
    if b.get(..4)? != MAGIC {
        return None;
    }
    let u32_le = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap_or_default());
    let len = u32_le(32) as usize;
    let chunk = b.get(HEADER..HEADER + len)?.to_vec();
    if crc32(&chunk) != u32_le(36) {
        return None;
    }
    Some(Frame {
        index: u32_le(8),
        count: u32_le(12),
        total: u64::from_le_bytes(b[16..24].try_into().unwrap_or_default()),
        crc: u32_le(24),
        video_len: u32_le(28),
        chunk,
    })
}

/// Decodes a video made by [`encode`].
pub fn decode(avi: &[u8]) -> Result<(Vec<u8>, Report)> {
    let content = crate::avi::read(avi)?;
    let read = par_map(&content.frames, |f| read_frame(f));
    let mut report = Report { frames: content.frames.len(), ..Default::default() };
    let mut chunks = BTreeMap::new();
    let mut meta = None;
    for f in read {
        let Some(f) = f else {
            report.frames_unreadable += 1;
            continue;
        };
        report.frames_ok += 1;
        meta.get_or_insert((f.count, f.total, f.crc, f.video_len));
        if chunks.insert(f.index, f.chunk).is_some() {
            report.duplicates += 1;
        }
    }
    let (count, total, crc, video_len) = meta.ok_or_else(|| Error::msg("video: not made by this transformer (no readable frame)"))?;
    let missing = (0..count).filter(|i| !chunks.contains_key(i)).count();
    if missing > 0 {
        return Err(Error::msg(format!("video: {missing} of {count} frames unreadable or missing")));
    }
    let mut data: Vec<u8> = chunks.into_values().flatten().collect();
    report.video_bytes = data.len();
    if data.len() != video_len as usize {
        return Err(Error::msg("video: picture length mismatch"));
    }
    if (total as usize) > data.len() {
        let sound = audio::read_track(&content.audio)?;
        report.audio_bytes = sound.len();
        data.extend_from_slice(&sound);
    }
    if data.len() as u64 != total || crc32(&data) != crc {
        return Err(Error::msg("video: checksum mismatch after decoding"));
    }
    Ok((data, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> VideoOptions {
        VideoOptions { width: 160, height: 96, fps: 10, audio: AudioOptions::default() }
    }

    #[test]
    fn roundtrip_picture_and_sound() {
        let o = small();
        let cap = frame_capacity(&o).unwrap();
        for len in [0usize, 1, cap, cap + 1, cap * 3 + 500, cap * 3 + 9000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 % 256) as u8).collect();
            let p = plan(len, &o).unwrap();
            let avi = encode(&data, &o).unwrap();
            let (back, report) = decode(&avi).unwrap();
            assert_eq!(back, data, "{len}");
            assert_eq!((report.video_bytes, report.audio_bytes), (p.video_bytes, p.audio_bytes), "{len}");
        }
        // some data must end up in the sound
        let p = plan(cap * 3 + 500, &o).unwrap();
        assert!(p.audio_bytes > 0 && p.frames == 3, "{p:?}");
    }

    #[test]
    fn a_changed_frame_or_sound_is_detected() {
        let o = small();
        let cap = frame_capacity(&o).unwrap();
        let data: Vec<u8> = (0..cap * 2 + 300).map(|i| (i % 7) as u8).collect();
        let avi = encode(&data, &o).unwrap();
        let c = crate::avi::read(&avi).unwrap();
        // a frame
        let mut frames: Vec<Vec<u8>> = c.frames.iter().map(|f| f.to_vec()).collect();
        let n = frames[0].len();
        frames[0][n / 2] ^= 0x10;
        let a = crate::avi::Audio { sample_rate: c.sample_rate, samples: &c.audio };
        assert!(decode(&crate::avi::write(160, 96, 10, &frames, Some(a))).is_err());
        // the sound
        let mut s = c.audio.clone();
        for v in &mut s[100..400] {
            *v = v.wrapping_add(4000);
        }
        let frames: Vec<Vec<u8>> = c.frames.iter().map(|f| f.to_vec()).collect();
        let a = crate::avi::Audio { sample_rate: c.sample_rate, samples: &s };
        assert!(decode(&crate::avi::write(160, 96, 10, &frames, Some(a))).is_err());
    }
}
