//! A minimal AVI (RIFF) container: a Motion-JPEG video stream and, optionally,
//! a 16-bit PCM mono audio stream, interleaved frame by frame like a normal
//! video with sound, with an index. Written and read without external tools.

use crate::{Error, Result, u32_at};

fn chunk(out: &mut Vec<u8>, id: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(id);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(0);
    }
}

fn list(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    let mut b = kind.to_vec();
    b.extend_from_slice(body);
    chunk(out, b"LIST", &b);
}

fn le32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn le16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// The sound of a video: 16-bit mono PCM.
pub struct Audio<'a> {
    pub sample_rate: u32,
    pub samples: &'a [i16],
}

/// Writes an AVI with the given JPEG frames and optional sound, which is cut
/// into one chunk per frame.
pub fn write(width: u32, height: u32, fps: u32, frames: &[Vec<u8>], audio: Option<Audio>) -> Vec<u8> {
    let n = frames.len() as u32;
    let fps = fps.max(1);
    let max = frames.iter().map(Vec::len).max().unwrap_or(0) as u32;
    let streams = 1 + u32::from(audio.is_some());
    let mut avih = Vec::new();
    for v in [1_000_000 / fps, max.saturating_mul(fps), 0, 0x110, n, 0, streams, max, width, height, 0, 0, 0, 0] {
        le32(&mut avih, v);
    }
    let mut hdrl = Vec::new();
    chunk(&mut hdrl, b"avih", &avih);

    // video stream header and format
    let mut strh = b"vidsMJPG".to_vec();
    for v in [0, 0, 0, 1, fps, 0, n, max, u32::MAX, 0] {
        le32(&mut strh, v);
    }
    le32(&mut strh, 0);
    le16(&mut strh, width as u16);
    le16(&mut strh, height as u16);
    let mut strf = Vec::new();
    for v in [40, width, height] {
        le32(&mut strf, v);
    }
    le16(&mut strf, 1);
    le16(&mut strf, 24);
    strf.extend_from_slice(b"MJPG");
    for v in [width * height * 3, 0, 0, 0, 0] {
        le32(&mut strf, v);
    }
    let mut strl = Vec::new();
    chunk(&mut strl, b"strh", &strh);
    chunk(&mut strl, b"strf", &strf);
    list(&mut hdrl, b"strl", &strl);

    // audio: one chunk per frame
    let mut audio_chunks: Vec<&[i16]> = Vec::new();
    if let Some(a) = &audio {
        let total = a.samples.len();
        for i in 0..n as usize {
            let (s, e) = (total * i / n as usize, total * (i + 1) / n as usize);
            audio_chunks.push(&a.samples[s..e]);
        }
        let per = (total / n.max(1) as usize) as u32 * 2;
        let mut strh = b"auds\0\0\0\0".to_vec();
        for v in [0, 0, 0, 1, a.sample_rate, 0, total as u32, per, u32::MAX, 2] {
            le32(&mut strh, v);
        }
        le32(&mut strh, 0);
        le32(&mut strh, 0);
        let mut strf = Vec::new();
        le16(&mut strf, 1); // PCM
        le16(&mut strf, 1); // mono
        le32(&mut strf, a.sample_rate);
        le32(&mut strf, a.sample_rate * 2);
        le16(&mut strf, 2);
        le16(&mut strf, 16);
        le16(&mut strf, 0);
        let mut strl = Vec::new();
        chunk(&mut strl, b"strh", &strh);
        chunk(&mut strl, b"strf", &strf);
        list(&mut hdrl, b"strl", &strl);
    }

    let mut movi = Vec::new();
    let mut idx = Vec::new();
    let entry = |movi: &mut Vec<u8>, idx: &mut Vec<u8>, id: &[u8; 4], body: &[u8], flags: u32| {
        // offsets are counted from the 'movi' list type
        let offset = movi.len() as u32 + 4;
        chunk(movi, id, body);
        idx.extend_from_slice(id);
        le32(idx, flags);
        le32(idx, offset);
        le32(idx, body.len() as u32);
    };
    for (i, f) in frames.iter().enumerate() {
        entry(&mut movi, &mut idx, b"00dc", f, 0x10);
        if let Some(s) = audio_chunks.get(i) {
            let bytes: Vec<u8> = s.iter().flat_map(|v| v.to_le_bytes()).collect();
            entry(&mut movi, &mut idx, b"01wb", &bytes, 0);
        }
    }
    let mut body = b"AVI ".to_vec();
    list(&mut body, b"hdrl", &hdrl);
    list(&mut body, b"movi", &movi);
    chunk(&mut body, b"idx1", &idx);
    let mut out = Vec::with_capacity(body.len() + 8);
    chunk(&mut out, b"RIFF", &body);
    out
}

/// What an AVI holds: the JPEG frames of stream 0 in order, and the PCM
/// samples of stream 1 (if any) joined together.
pub struct Content<'a> {
    pub frames: Vec<&'a [u8]>,
    pub audio: Vec<i16>,
    pub sample_rate: u32,
}

/// Reads an AVI written by [`write`].
pub fn read(data: &[u8]) -> Result<Content<'_>> {
    if data.len() < 12 || &data[..4] != b"RIFF" || &data[8..12] != b"AVI " {
        return Err(Error::msg("not an AVI file"));
    }
    let mut c = Content { frames: Vec::new(), audio: Vec::new(), sample_rate: 0 };
    walk(data, 12, data.len(), &mut c, 0)?;
    if c.frames.is_empty() {
        return Err(Error::msg("AVI: no video frames"));
    }
    Ok(c)
}

fn walk<'a>(data: &'a [u8], mut pos: usize, end: usize, c: &mut Content<'a>, mut stream: usize) -> Result<usize> {
    while pos + 8 <= end {
        let id = &data[pos..pos + 4];
        let size = u32_at(data, pos + 4) as usize;
        let body = pos + 8;
        let stop = (body + size).min(end);
        match id {
            b"LIST" if size >= 4 => match &data[body..body + 4] {
                b"movi" | b"rec " | b"hdrl" => stream = walk(data, body + 4, stop, c, stream)?,
                b"strl" => {
                    walk(data, body + 4, stop, c, stream)?;
                    stream += 1;
                }
                _ => {}
            },
            // the audio stream's format: the sample rate
            b"strf" if stream == 1 && stop - body >= 8 => c.sample_rate = u32_at(data, body + 4),
            b"00dc" | b"00db" => c.frames.push(&data[body..stop]),
            b"01wb" => c.audio.extend(data[body..stop].as_chunks::<2>().0.iter().map(|b| i16::from_le_bytes(*b))),
            _ => {}
        }
        pos = body + size + (size & 1);
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_and_without_sound() {
        let frames = vec![vec![1u8, 2, 3], vec![4u8; 10], vec![]];
        let avi = write(64, 32, 25, &frames, None);
        let c = read(&avi).unwrap();
        assert_eq!(c.frames, frames.iter().map(|f| f.as_slice()).collect::<Vec<_>>());
        assert!(c.audio.is_empty());

        let samples: Vec<i16> = (0..2647).map(|i| (i * 37 % 65536 - 32768) as i16).collect();
        let avi = write(64, 32, 25, &frames, Some(Audio { sample_rate: 22050, samples: &samples }));
        let c = read(&avi).unwrap();
        assert_eq!(c.frames.len(), 3);
        assert_eq!(c.audio, samples);
        assert_eq!(c.sample_rate, 22050);
    }
}
