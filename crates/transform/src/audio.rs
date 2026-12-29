//! The sound of the video transformer: data as modem tones (16-bit mono PCM).
//!
//! The data is a sequence of multi-carrier symbols, the way fast modems work
//! (OFDM with QAM): a symbol is `symbol` samples long and carries `carriers`
//! tones at the same time (at k * rate / symbol, k from 2); each tone's sine
//! and cosine amplitude is one of `levels` steps. The tones are orthogonal over
//! a symbol, and the steps are far apart compared to the 16-bit rounding, so
//! unchanged samples decode exactly.
//!
//! Only every `ratio`-th sample carries data (default 2: 22 kHz sound whose
//! data is sampled at 11 kHz); the samples in between, and the rest of the
//! track after the data, carry decoy symbols of the same kind made from random
//! bits. The header uses fixed settings, so the decoder needs no options.

use std::f32::consts::PI;

use crate::{Error, Result, Rng, crc32, par_map};

const MAGIC: &[u8; 4] = b"MAW2";
const HEADER: usize = 18;
/// lowest carrier (skips the DC and the lowest tone)
const FIRST: usize = 2;
/// settings of the header symbols: 64 samples, 28 carriers, 2 levels
const HEAD: Params = Params { symbol: 64, carriers: 28, depth: 1 };
/// symbols per work unit when running on several cores
const BATCH: usize = 2048;

/// Options of the sound.
#[derive(Clone, Debug)]
pub struct AudioOptions {
    /// samples per second
    pub sample_rate: u32,
    /// data on every `ratio`-th sample (1..=4), decoys on the others
    pub ratio: usize,
    /// samples (at the data rate) per symbol: 16, 32, 64 or 128
    pub symbol: usize,
    /// tones per symbol: 1..=symbol/2 - 3
    pub carriers: usize,
    /// amplitude steps per sine and cosine: 2, 4, 8, ... 256
    pub levels: usize,
}

impl Default for AudioOptions {
    fn default() -> Self {
        Self { sample_rate: 22050, ratio: 2, symbol: 64, carriers: 28, levels: 64 }
    }
}

#[derive(Clone, Copy, Debug)]
struct Params {
    symbol: usize,
    carriers: usize,
    /// bits per sine or cosine amplitude
    depth: usize,
}

impl Params {
    fn bits(&self) -> usize {
        self.carriers * 2 * self.depth
    }

    /// largest amplitude of one sine or cosine part: all tones together stay
    /// below full scale
    fn amp(&self) -> f32 {
        0.9 / (self.carriers as f32 * std::f32::consts::SQRT_2)
    }

    fn tables(&self) -> (Vec<f32>, Vec<f32>) {
        let mut sin = Vec::with_capacity(self.carriers * self.symbol);
        let mut cos = Vec::with_capacity(self.carriers * self.symbol);
        for c in 0..self.carriers {
            let k = (FIRST + c) as f32;
            for n in 0..self.symbol {
                let a = 2.0 * PI * k * n as f32 / self.symbol as f32;
                sin.push(a.sin());
                cos.push(a.cos());
            }
        }
        (sin, cos)
    }
}

impl AudioOptions {
    fn params(&self) -> Result<Params> {
        if !(4000..=192_000).contains(&self.sample_rate) || !(1..=4).contains(&self.ratio) {
            return Err(Error::msg("audio: sample rate 4000..=192000, ratio 1..=4"));
        }
        if ![16, 32, 64, 128].contains(&self.symbol) || self.carriers == 0 || self.carriers + FIRST >= self.symbol / 2 - 1 {
            return Err(Error::msg("audio: symbol 16/32/64/128 samples, carriers 1..=symbol/2-3"));
        }
        if !self.levels.is_power_of_two() || !(2..=256).contains(&self.levels) {
            return Err(Error::msg("audio: levels 2, 4, 8, ... 256"));
        }
        Ok(Params { symbol: self.symbol, carriers: self.carriers, depth: self.levels.trailing_zeros() as usize })
    }

    /// Data bits per second of audio.
    pub fn bits_per_second(&self) -> f64 {
        let p = self.params().unwrap_or(HEAD);
        f64::from(self.sample_rate) / self.ratio as f64 / p.symbol as f64 * p.bits() as f64
    }
}

/// Bit `i` of `bytes` (most significant first; 0 past the end).
fn bit(bytes: &[u8], i: usize) -> u32 {
    bytes.get(i / 8).map_or(0, |b| u32::from(b >> (7 - i % 8) & 1))
}

/// Modulates `bytes` into symbols.
fn modulate(bytes: &[u8], p: Params) -> Vec<f32> {
    let symbols = (bytes.len() * 8).div_ceil(p.bits()).max(1);
    let (sin, cos) = p.tables();
    let (amp, steps) = (p.amp(), (1usize << p.depth) - 1);
    let value = |first_bit: usize| -> f32 {
        let v = (0..p.depth).fold(0, |v, j| v << 1 | bit(bytes, first_bit + j));
        amp * (2.0 * v as f32 - steps as f32) / steps.max(1) as f32
    };
    let starts: Vec<usize> = (0..symbols).step_by(BATCH).collect();
    par_map(&starts, |&s0| {
        let mut out = vec![0f32; (BATCH.min(symbols - s0)) * p.symbol];
        for (si, sym) in out.chunks_mut(p.symbol).enumerate() {
            let base = (s0 + si) * p.bits();
            for c in 0..p.carriers {
                let (a, b) = (value(base + c * 2 * p.depth), value(base + (c * 2 + 1) * p.depth));
                let (st, ct) = (&sin[c * p.symbol..(c + 1) * p.symbol], &cos[c * p.symbol..(c + 1) * p.symbol]);
                for n in 0..p.symbol {
                    sym[n] += a * st[n] + b * ct[n];
                }
            }
        }
        out
    })
    .concat()
}

/// Demodulates `nbytes` bytes from the symbols starting at data sample `from`.
fn demodulate(x: &[f32], from: usize, nbytes: usize, p: Params) -> Option<Vec<u8>> {
    let symbols = (nbytes * 8).div_ceil(p.bits());
    if from + symbols * p.symbol > x.len() {
        return None;
    }
    let (sin, cos) = p.tables();
    let (amp, steps) = (p.amp(), (1usize << p.depth) - 1);
    let norm = 2.0 / p.symbol as f32;
    let starts: Vec<usize> = (0..symbols).step_by(BATCH).collect();
    let values: Vec<u32> = par_map(&starts, |&s0| {
        let mut out = Vec::with_capacity(BATCH * p.carriers * 2);
        for s in s0..(s0 + BATCH).min(symbols) {
            let sym = &x[from + s * p.symbol..from + (s + 1) * p.symbol];
            for c in 0..p.carriers {
                let (st, ct) = (&sin[c * p.symbol..(c + 1) * p.symbol], &cos[c * p.symbol..(c + 1) * p.symbol]);
                let (mut a, mut b) = (0f32, 0f32);
                for n in 0..p.symbol {
                    a += sym[n] * st[n];
                    b += sym[n] * ct[n];
                }
                for v in [a * norm, b * norm] {
                    let step = ((v / amp * steps.max(1) as f32 + steps as f32) / 2.0).round();
                    out.push(step.clamp(0.0, steps as f32) as u32);
                }
            }
        }
        out
    })
    .concat();
    let mut bytes = vec![0u8; nbytes];
    for (i, v) in values.iter().enumerate() {
        for j in 0..p.depth {
            let k = i * p.depth + j;
            if k < nbytes * 8 && v >> (p.depth - 1 - j) & 1 == 1 {
                bytes[k / 8] |= 1 << (7 - k % 8);
            }
        }
    }
    Some(bytes)
}

/// Symbols the header takes.
fn head_symbols() -> usize {
    (HEADER * 8).div_ceil(HEAD.bits())
}

/// Data bytes a track of `total` samples holds (0 if not even the header fits).
pub fn capacity(o: &AudioOptions, total: usize) -> usize {
    let Ok(p) = o.params() else { return 0 };
    let symbols = total / o.ratio;
    let after_head = symbols.saturating_sub(head_symbols() * HEAD.symbol) / p.symbol;
    if symbols < head_symbols() * HEAD.symbol { 0 } else { after_head * p.bits() / 8 }
}

/// A track of exactly `total` samples carrying `data`.
pub fn track(data: &[u8], o: &AudioOptions, total: usize) -> Result<Vec<i16>> {
    let p = o.params()?;
    if data.len() > capacity(o, total) {
        return Err(Error::msg("audio: data does not fit into the track"));
    }
    let data_positions = total.div_ceil(o.ratio);
    let mut rng = Rng::new(u64::from(crc32(data)) ^ total as u64);
    let mut random = |n: usize| -> Vec<u8> { (0..n).map(|_| rng.next_u64() as u8).collect() };
    let mut signal = Vec::with_capacity(data_positions + p.symbol);
    if data_positions >= head_symbols() * HEAD.symbol {
        let mut head = Vec::with_capacity(HEADER);
        head.extend_from_slice(MAGIC);
        head.extend_from_slice(&[3, o.ratio as u8, p.symbol as u8, p.carriers as u8, p.depth as u8, 0]);
        head.extend_from_slice(&(data.len() as u32).to_le_bytes());
        head.extend_from_slice(&crc32(data).to_le_bytes());
        signal.extend(modulate(&head, HEAD));
        if !data.is_empty() {
            signal.extend(modulate(data, p));
        }
    }
    // the rest of the data positions: decoy symbols
    if signal.len() < data_positions {
        let missing = data_positions - signal.len();
        signal.extend(modulate(&random(missing.div_ceil(p.symbol) * p.bits() / 8 + 1), p));
    }
    let decoy = if o.ratio > 1 { modulate(&random(total / p.symbol * p.bits() / 8 + 1), p) } else { Vec::new() };
    let mut out = vec![0i16; total];
    let q = |v: f32| (v * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
    for (i, s) in out.iter_mut().enumerate() {
        let v = if i % o.ratio == 0 { signal[i / o.ratio] } else { decoy[(i - i / o.ratio - 1) % decoy.len()] };
        *s = q(v);
    }
    Ok(out)
}

/// The data of a track made by [`track`].
pub fn read_track(samples: &[i16]) -> Result<Vec<u8>> {
    let all: Vec<f32> = samples.iter().map(|&v| f32::from(v) / 32767.0).collect();
    for ratio in 1..=4usize {
        let x: Vec<f32> = all.iter().step_by(ratio).copied().collect();
        let Some(head) = demodulate(&x, 0, HEADER, HEAD) else { continue };
        if &head[..4] != MAGIC || head[5] as usize != ratio {
            continue;
        }
        let p = Params { symbol: head[6] as usize, carriers: head[7] as usize, depth: head[8] as usize };
        if p.symbol == 0 || p.carriers == 0 || !(1..=8).contains(&p.depth) {
            continue;
        }
        let len = u32::from_le_bytes(head[10..14].try_into().unwrap_or_default()) as usize;
        let crc = u32::from_le_bytes(head[14..18].try_into().unwrap_or_default());
        let data = if len == 0 {
            Vec::new()
        } else {
            demodulate(&x, head_symbols() * HEAD.symbol, len, p).ok_or_else(|| Error::msg("audio: the track ends early"))?
        };
        if crc32(&data) != crc {
            return Err(Error::msg("audio: checksum mismatch"));
        }
        return Ok(data);
    }
    Err(Error::msg("audio: no data found in the sound"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_roundtrip() {
        let data: Vec<u8> = (0..20000u32).map(|i| (i * 13 % 256) as u8).collect();
        for o in [
            AudioOptions::default(),
            AudioOptions { sample_rate: 44100, ratio: 4, symbol: 128, carriers: 60, levels: 256 },
            AudioOptions { sample_rate: 8000, ratio: 1, symbol: 16, carriers: 4, levels: 2 },
            AudioOptions { sample_rate: 22050, ratio: 3, symbol: 32, carriers: 12, levels: 16 },
        ] {
            // the shortest track that holds the data, plus some
            let mut total = 1000;
            while capacity(&o, total) < data.len() {
                total += total / 2;
            }
            let t = track(&data, &o, total).unwrap();
            assert_eq!(t.len(), total);
            assert_eq!(read_track(&t).unwrap(), data, "{o:?}");
        }
        // an empty payload, and a track too short for anything
        let o = AudioOptions::default();
        assert_eq!(read_track(&track(&[], &o, 5000).unwrap()).unwrap(), Vec::<u8>::new());
        assert_eq!(capacity(&o, 100), 0);
        assert!(track(b"x", &o, 100).is_err());
    }

    #[test]
    fn a_changed_track_is_refused() {
        let o = AudioOptions::default();
        let mut t = track(&[7u8; 3000], &o, 40000).unwrap();
        for v in &mut t[2000..2300] {
            *v = v.wrapping_add(3000);
        }
        assert!(read_track(&t).is_err());
    }
}
