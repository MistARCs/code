//! A small baseline JPEG (JFIF) codec with access to the quantized DCT
//! coefficients: what hiding data in a JPEG needs, and enough to write and
//! read the frames of a Motion-JPEG video.
//!
//! Writes: 8-bit baseline, standard Huffman tables, YCbCr 4:2:0, no restart
//! intervals. Reads: baseline/extended sequential files with any Huffman
//! tables and any sampling factors (no restart intervals, no progressive).

use crate::{Error, Result};

/// Zigzag position -> natural (row-major) position in an 8x8 block.
pub const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57,
    50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

const LUMA_Q: [u16; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22,
    37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];
const CHROMA_Q: [u16; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

const DC_LUMA_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_CHROMA_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
const DC_VALUES: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const AC_LUMA_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d];
const AC_LUMA_VALUES: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1,
    0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56,
    0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85,
    0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa,
    0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6,
    0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
    0xfa,
];
const AC_CHROMA_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77];
const AC_CHROMA_VALUES: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42,
    0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19,
    0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55,
    0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83,
    0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
    0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4,
    0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
    0xfa,
];

/// One colour component: its blocks of quantized coefficients in zigzag order.
#[derive(Clone)]
pub struct Component {
    pub id: u8,
    /// sampling factors
    pub h: u8,
    pub v: u8,
    /// quantization table index
    pub tq: u8,
    pub blocks_w: usize,
    pub blocks_h: usize,
    pub blocks: Vec<[i32; 64]>,
}

/// A JPEG image as quantized DCT coefficients.
#[derive(Clone)]
pub struct Coefficients {
    pub width: usize,
    pub height: usize,
    /// quantization tables in zigzag order
    pub quant: Vec<[u16; 64]>,
    pub components: Vec<Component>,
}

/// Quantization tables (zigzag order) for a quality of 1..=100 (IJG scaling).
pub fn quant_tables(quality: u8) -> [[u16; 64]; 2] {
    let q = u32::from(quality.clamp(1, 100));
    let scale = if q < 50 { 5000 / q } else { 200 - 2 * q };
    let mut out = [[0u16; 64]; 2];
    for (t, base) in [LUMA_Q, CHROMA_Q].iter().enumerate() {
        for z in 0..64 {
            out[t][z] = ((u32::from(base[ZIGZAG[z]]) * scale + 50) / 100).clamp(1, 255) as u16;
        }
    }
    out
}

/// cos table for the 8-point DCT: c[u][x] = C(u)/2 * cos((2x+1)u pi/16)
fn cos_table() -> [[f32; 8]; 8] {
    let mut c = [[0f32; 8]; 8];
    for (u, row) in c.iter_mut().enumerate() {
        let cu = if u == 0 { std::f32::consts::FRAC_1_SQRT_2 } else { 1.0 };
        for (x, v) in row.iter_mut().enumerate() {
            *v = cu / 2.0 * ((2 * x + 1) as f32 * u as f32 * std::f32::consts::PI / 16.0).cos();
        }
    }
    c
}

/// Forward DCT of a level-shifted block (natural order in and out).
fn fdct(block: &[f32; 64], c: &[[f32; 8]; 8]) -> [f32; 64] {
    let mut tmp = [0f32; 64];
    for y in 0..8 {
        for u in 0..8 {
            tmp[y * 8 + u] = (0..8).map(|x| block[y * 8 + x] * c[u][x]).sum();
        }
    }
    let mut out = [0f32; 64];
    for u in 0..8 {
        for v in 0..8 {
            out[v * 8 + u] = (0..8).map(|y| tmp[y * 8 + u] * c[v][y]).sum();
        }
    }
    out
}

/// Inverse DCT (natural order in and out), not level-shifted.
fn idct(coef: &[f32; 64], c: &[[f32; 8]; 8]) -> [f32; 64] {
    let mut tmp = [0f32; 64];
    for v in 0..8 {
        for x in 0..8 {
            tmp[v * 8 + x] = (0..8).map(|u| coef[v * 8 + u] * c[u][x]).sum();
        }
    }
    let mut out = [0f32; 64];
    for y in 0..8 {
        for x in 0..8 {
            out[y * 8 + x] = (0..8).map(|v| tmp[v * 8 + x] * c[v][y]).sum();
        }
    }
    out
}

/// A plane of 8-bit samples.
pub struct Plane<'a> {
    pub width: usize,
    pub height: usize,
    pub data: &'a [u8],
}

/// DCT + quantization of a plane into `blocks_w x blocks_h` blocks (edges
/// repeated).
fn plane_blocks(p: &Plane, blocks_w: usize, blocks_h: usize, q: &[u16; 64], c: &[[f32; 8]; 8]) -> Vec<[i32; 64]> {
    let mut out = Vec::with_capacity(blocks_w * blocks_h);
    let mut block = [0f32; 64];
    for by in 0..blocks_h {
        for bx in 0..blocks_w {
            for y in 0..8 {
                let sy = (by * 8 + y).min(p.height - 1);
                for x in 0..8 {
                    let sx = (bx * 8 + x).min(p.width - 1);
                    block[y * 8 + x] = f32::from(p.data[sy * p.width + sx]) - 128.0;
                }
            }
            let d = fdct(&block, c);
            let mut zz = [0i32; 64];
            for z in 0..64 {
                zz[z] = (d[ZIGZAG[z]] / f32::from(q[z])).round() as i32;
            }
            out.push(zz);
        }
    }
    out
}

/// DCT coefficients of an RGB image (interleaved RGB), as YCbCr 4:2:0.
pub fn from_rgb(width: usize, height: usize, rgb: &[u8], quality: u8) -> Coefficients {
    let n = width * height;
    let (mut y, mut cb, mut cr) = (vec![0u8; n], vec![0u8; n], vec![0u8; n]);
    for i in 0..n {
        let (r, g, b) = (f32::from(rgb[3 * i]), f32::from(rgb[3 * i + 1]), f32::from(rgb[3 * i + 2]));
        y[i] = (0.299 * r + 0.587 * g + 0.114 * b).round().clamp(0.0, 255.0) as u8;
        cb[i] = (128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b).round().clamp(0.0, 255.0) as u8;
        cr[i] = (128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b).round().clamp(0.0, 255.0) as u8;
    }
    from_ycbcr(width, height, &y, &cb, &cr, quality)
}

/// DCT coefficients from full-resolution Y, Cb, Cr planes (chroma is
/// subsampled 2x2 here).
pub fn from_ycbcr(width: usize, height: usize, y: &[u8], cb: &[u8], cr: &[u8], quality: u8) -> Coefficients {
    let c = cos_table();
    let q = quant_tables(quality);
    let (mcus_x, mcus_y) = (width.div_ceil(16), height.div_ceil(16));
    let (cw, ch) = (width.div_ceil(2), height.div_ceil(2));
    let sub = |p: &[u8]| -> Vec<u8> {
        let mut out = vec![0u8; cw * ch];
        for yy in 0..ch {
            for xx in 0..cw {
                let mut s = 0u32;
                for (dy, dx) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                    let sy = (2 * yy + dy).min(height - 1);
                    let sx = (2 * xx + dx).min(width - 1);
                    s += u32::from(p[sy * width + sx]);
                }
                out[yy * cw + xx] = ((s + 2) / 4) as u8;
            }
        }
        out
    };
    let (cbs, crs) = (sub(cb), sub(cr));
    let comp = |id, h, v, tq: u8, plane: Plane, bw, bh| Component {
        id,
        h,
        v,
        tq,
        blocks_w: bw,
        blocks_h: bh,
        blocks: plane_blocks(&plane, bw, bh, &q[tq as usize], &c),
    };
    let components = vec![
        comp(1, 2, 2, 0, Plane { width, height, data: y }, mcus_x * 2, mcus_y * 2),
        comp(2, 1, 1, 1, Plane { width: cw, height: ch, data: &cbs }, mcus_x, mcus_y),
        comp(3, 1, 1, 1, Plane { width: cw, height: ch, data: &crs }, mcus_x, mcus_y),
    ];
    Coefficients { width, height, quant: q.to_vec(), components }
}

/// The luminance plane (first component) as pixels, cropped to the image.
pub fn luma(coef: &Coefficients) -> Vec<u8> {
    let c = cos_table();
    let comp = &coef.components[0];
    let q = &coef.quant[comp.tq as usize];
    let mut out = vec![0u8; coef.width * coef.height];
    // a component sampled below the maximum covers more pixels per sample
    let hmax = coef.components.iter().map(|c| c.h).max().unwrap_or(1) as usize;
    let vmax = coef.components.iter().map(|c| c.v).max().unwrap_or(1) as usize;
    let (sx, sy) = (hmax / comp.h as usize, vmax / comp.v as usize);
    for by in 0..comp.blocks_h {
        for bx in 0..comp.blocks_w {
            let zz = &comp.blocks[by * comp.blocks_w + bx];
            let mut nat = [0f32; 64];
            for z in 0..64 {
                nat[ZIGZAG[z]] = (zz[z] * i32::from(q[z])) as f32;
            }
            let px = idct(&nat, &c);
            for y in 0..8 {
                for x in 0..8 {
                    let v = (px[y * 8 + x] + 128.0).round().clamp(0.0, 255.0) as u8;
                    for dy in 0..sy {
                        for dx in 0..sx {
                            let (ix, iy) = ((bx * 8 + x) * sx + dx, (by * 8 + y) * sy + dy);
                            if ix < coef.width && iy < coef.height {
                                out[iy * coef.width + ix] = v;
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// writing

struct Huff {
    code: [u16; 256],
    len: [u8; 256],
}

fn huff(bits: &[u8; 16], values: &[u8]) -> Huff {
    let mut h = Huff { code: [0; 256], len: [0; 256] };
    let mut code = 0u16;
    let mut k = 0;
    for (l, &n) in bits.iter().enumerate() {
        for _ in 0..n {
            h.code[values[k] as usize] = code;
            h.len[values[k] as usize] = l as u8 + 1;
            code += 1;
            k += 1;
        }
        code <<= 1;
    }
    h
}

struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl BitWriter {
    #[inline]
    fn put(&mut self, bits: u32, len: u32) {
        if len == 0 {
            return;
        }
        self.acc = (self.acc << len) | u64::from(bits & ((1u32 << len) - 1));
        self.n += len;
        while self.n >= 8 {
            self.n -= 8;
            let b = (self.acc >> self.n) as u8;
            self.out.push(b);
            if b == 0xff {
                self.out.push(0); // byte stuffing
            }
        }
        self.acc &= (1u64 << self.n) - 1;
    }

    fn flush(&mut self) {
        if self.n > 0 {
            let pad = 8 - self.n;
            self.put((1 << pad) - 1, pad);
        }
    }
}

fn size_of(v: i32) -> u32 {
    32 - v.unsigned_abs().leading_zeros()
}

fn amplitude(v: i32, size: u32) -> u32 {
    if v >= 0 { v as u32 } else { (v + (1 << size) - 1) as u32 }
}

/// The four standard Huffman tables for writing.
struct Tables {
    dcl: Huff,
    acl: Huff,
    dcc: Huff,
    acc: Huff,
}

fn tables() -> &'static Tables {
    static T: std::sync::OnceLock<Tables> = std::sync::OnceLock::new();
    T.get_or_init(|| Tables {
        dcl: huff(&DC_LUMA_BITS, &DC_VALUES),
        acl: huff(&AC_LUMA_BITS, &AC_LUMA_VALUES),
        dcc: huff(&DC_CHROMA_BITS, &DC_VALUES),
        acc: huff(&AC_CHROMA_BITS, &AC_CHROMA_VALUES),
    })
}

#[inline]
fn put_symbol(w: &mut BitWriter, t: &Huff, sym: usize) -> Result<()> {
    if t.len[sym] == 0 {
        return Err(Error::msg("JPEG: coefficient out of range"));
    }
    w.put(u32::from(t.code[sym]), u32::from(t.len[sym]));
    Ok(())
}

#[inline]
fn encode_dc(w: &mut BitWriter, dc: i32, pred: &mut i32, t: &Huff) -> Result<()> {
    let diff = dc - *pred;
    *pred = dc;
    let s = size_of(diff);
    if s > 11 {
        return Err(Error::msg("JPEG: DC difference out of range"));
    }
    put_symbol(w, t, s as usize)?;
    w.put(amplitude(diff, s), s);
    Ok(())
}

fn encode_block(w: &mut BitWriter, zz: &[i32; 64], pred: &mut i32, dc: &Huff, ac: &Huff) -> Result<()> {
    encode_dc(w, zz[0], pred, dc)?;
    let mut run = 0;
    for &c in &zz[1..] {
        if c == 0 {
            run += 1;
            continue;
        }
        while run > 15 {
            put_symbol(w, ac, 0xf0)?;
            run -= 16;
        }
        let s = size_of(c);
        if s > 10 {
            return Err(Error::msg("JPEG: AC coefficient out of range"));
        }
        put_symbol(w, ac, (run << 4) | s as usize)?;
        w.put(amplitude(c, s), s);
        run = 0;
    }
    if run > 0 {
        put_symbol(w, ac, 0x00)?;
    }
    Ok(())
}

fn segment(out: &mut Vec<u8>, marker: u8, body: &[u8]) {
    out.extend_from_slice(&[0xff, marker]);
    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(body);
}

/// Everything up to the start of the image data. `comps`: (id, h, v, tq).
fn write_headers(out: &mut Vec<u8>, width: usize, height: usize, quant: &[[u16; 64]], comps: &[(u8, u8, u8, u8)]) {
    out.extend_from_slice(&[0xff, 0xd8]);
    segment(out, 0xe0, b"JFIF\0\x01\x01\x01\x00\x48\x00\x48\x00\x00");
    for (i, q) in quant.iter().enumerate() {
        let mut b = vec![i as u8];
        b.extend(q.iter().map(|&v| v.min(255) as u8));
        segment(out, 0xdb, &b);
    }
    let mut sof = vec![8];
    sof.extend_from_slice(&(height as u16).to_be_bytes());
    sof.extend_from_slice(&(width as u16).to_be_bytes());
    sof.push(comps.len() as u8);
    for &(id, h, v, tq) in comps {
        sof.extend_from_slice(&[id, (h << 4) | v, tq]);
    }
    segment(out, 0xc0, &sof);
    let tables: [(u8, &[u8; 16], &[u8]); 4] = [
        (0x00, &DC_LUMA_BITS, &DC_VALUES),
        (0x10, &AC_LUMA_BITS, &AC_LUMA_VALUES),
        (0x01, &DC_CHROMA_BITS, &DC_VALUES),
        (0x11, &AC_CHROMA_BITS, &AC_CHROMA_VALUES),
    ];
    for (class_id, bits, values) in tables {
        let mut b = vec![class_id];
        b.extend_from_slice(bits);
        b.extend_from_slice(values);
        segment(out, 0xc4, &b);
    }
    let mut sos = vec![comps.len() as u8];
    for (i, &(id, ..)) in comps.iter().enumerate() {
        sos.extend_from_slice(&[id, if i == 0 { 0x00 } else { 0x11 }]);
    }
    sos.extend_from_slice(&[0, 63, 0]);
    segment(out, 0xda, &sos);
}

/// Writes coefficients as a baseline JFIF file (standard Huffman tables).
pub fn write(coef: &Coefficients) -> Result<Vec<u8>> {
    let comps: Vec<_> = coef.components.iter().map(|c| (c.id, c.h, c.v, c.tq)).collect();
    let mut out = Vec::new();
    write_headers(&mut out, coef.width, coef.height, &coef.quant, &comps);
    let t = tables();
    let mut w = BitWriter { out: Vec::new(), acc: 0, n: 0 };
    let mut preds = vec![0i32; coef.components.len()];
    let (mcus_x, mcus_y) = mcu_grid(coef);
    for my in 0..mcus_y {
        for mx in 0..mcus_x {
            for (ci, c) in coef.components.iter().enumerate() {
                let (dc, ac) = if ci == 0 { (&t.dcl, &t.acl) } else { (&t.dcc, &t.acc) };
                for v in 0..c.v as usize {
                    for h in 0..c.h as usize {
                        let (bx, by) = (mx * c.h as usize + h, my * c.v as usize + v);
                        encode_block(&mut w, &c.blocks[by * c.blocks_w + bx], &mut preds[ci], dc, ac)?;
                    }
                }
            }
        }
    }
    w.flush();
    out.extend_from_slice(&w.out);
    out.extend_from_slice(&[0xff, 0xd9]);
    Ok(out)
}

/// A YCbCr 4:2:0 JPEG whose luminance blocks are flat, given by their DC
/// coefficients (block raster order, `width/8 x height/8`, width and height
/// multiples of 16), with neutral chroma. The DC quantizer is 8, so a block's
/// grey level is `128 + dc`. Written straight from the coefficients, without
/// any pixel work.
pub fn write_luma_dc(width: usize, height: usize, dc: &[i32]) -> Result<Vec<u8>> {
    if !width.is_multiple_of(16) || !height.is_multiple_of(16) || dc.len() != width / 8 * height / 8 {
        return Err(Error::msg("JPEG: frame size must be a multiple of 16"));
    }
    let mut quant = quant_tables(90).to_vec();
    quant[0][0] = 8;
    let mut out = Vec::with_capacity(dc.len() * 3);
    write_headers(&mut out, width, height, &quant, &[(1, 2, 2, 0), (2, 1, 1, 1), (3, 1, 1, 1)]);
    let t = tables();
    let mut w = BitWriter { out: Vec::with_capacity(dc.len() * 3), acc: 0, n: 0 };
    let bw = width / 8;
    let (mut py, mut pc) = (0i32, 0i32);
    let eob_l = (u32::from(t.acl.code[0]), u32::from(t.acl.len[0]));
    for my in 0..height / 16 {
        for mx in 0..width / 16 {
            for (dy, dx) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                encode_dc(&mut w, dc[(2 * my + dy) * bw + 2 * mx + dx], &mut py, &t.dcl)?;
                w.put(eob_l.0, eob_l.1);
            }
            for _ in 0..2 {
                // chroma: DC 0 (difference 0) and end of block
                encode_dc(&mut w, 0, &mut pc, &t.dcc)?;
                put_symbol(&mut w, &t.acc, 0)?;
            }
        }
    }
    w.flush();
    out.extend_from_slice(&w.out);
    out.extend_from_slice(&[0xff, 0xd9]);
    Ok(out)
}

fn mcu_grid(coef: &Coefficients) -> (usize, usize) {
    if coef.components.len() == 1 {
        return (coef.width.div_ceil(8), coef.height.div_ceil(8));
    }
    let hmax = coef.components.iter().map(|c| c.h).max().unwrap_or(1) as usize;
    let vmax = coef.components.iter().map(|c| c.v).max().unwrap_or(1) as usize;
    (coef.width.div_ceil(8 * hmax), coef.height.div_ceil(8 * vmax))
}

// ---------------------------------------------------------------------------
// reading

const LOOKUP_BITS: u32 = 9;

/// A Huffman table for decoding: a lookup table for codes up to 9 bits,
/// the canonical search for longer ones.
#[derive(Clone)]
struct Decode {
    /// indexed by the next 9 bits: (code length, value); length 0 = longer code
    lookup: Vec<(u8, u8)>,
    mincode: [i32; 17],
    maxcode: [i32; 18],
    valptr: [usize; 17],
    values: Vec<u8>,
}

impl Default for Decode {
    fn default() -> Self {
        Self { lookup: vec![(0, 0); 1 << LOOKUP_BITS], mincode: [0; 17], maxcode: [-1; 18], valptr: [0; 17], values: Vec::new() }
    }
}

fn decode_table(bits: &[u8], values: &[u8]) -> Decode {
    let mut d = Decode { values: values.to_vec(), ..Default::default() };
    let (mut code, mut k) = (0i32, 0usize);
    for l in 1..=16 {
        let n = bits[l - 1] as usize;
        if n == 0 {
            d.maxcode[l] = -1;
        } else {
            d.valptr[l] = k;
            d.mincode[l] = code;
            for i in 0..n {
                if l as u32 <= LOOKUP_BITS {
                    let c = (code as usize + i) << (LOOKUP_BITS as usize - l);
                    for e in &mut d.lookup[c..c + (1 << (LOOKUP_BITS as usize - l))] {
                        *e = (l as u8, values[k + i]);
                    }
                }
            }
            code += n as i32;
            k += n;
            d.maxcode[l] = code - 1;
        }
        code <<= 1;
    }
    d.maxcode[17] = i32::MAX;
    d
}

/// Reads the entropy-coded data: 64-bit buffer, byte stuffing removed, zero
/// bits after the end of the data (a marker).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u64,
    n: u32,
    ended: bool,
}

impl BitReader<'_> {
    #[inline]
    fn fill(&mut self) {
        while self.n <= 56 {
            let mut b = 0u8;
            if !self.ended {
                match self.data.get(self.pos) {
                    Some(&0xff) => match self.data.get(self.pos + 1) {
                        Some(0) => {
                            b = 0xff;
                            self.pos += 2;
                        }
                        _ => self.ended = true,
                    },
                    Some(&v) => {
                        b = v;
                        self.pos += 1;
                    }
                    None => self.ended = true,
                }
            }
            self.acc |= u64::from(b) << (56 - self.n);
            self.n += 8;
        }
    }

    #[inline]
    fn bits(&mut self, len: u32) -> u32 {
        if len == 0 {
            return 0;
        }
        if self.n < len {
            self.fill();
        }
        let v = (self.acc >> (64 - len)) as u32;
        self.acc <<= len;
        self.n -= len;
        v
    }

    #[inline]
    fn symbol(&mut self, t: &Decode) -> Result<u8> {
        if self.n < 16 {
            self.fill();
        }
        let (len, value) = t.lookup[(self.acc >> (64 - LOOKUP_BITS)) as usize];
        if len > 0 {
            self.acc <<= len;
            self.n -= u32::from(len);
            return Ok(value);
        }
        let mut code = 0i32;
        for l in 1..=16 {
            code = (code << 1) | (self.acc >> 63) as i32;
            self.acc <<= 1;
            self.n -= 1;
            if t.maxcode[l] >= 0 && code <= t.maxcode[l] && code >= t.mincode[l] {
                return Ok(t.values[t.valptr[l] + (code - t.mincode[l]) as usize]);
            }
        }
        Err(Error::msg("JPEG: invalid Huffman code"))
    }

    /// Where the entropy-coded data ended (the next marker).
    fn end(&self) -> usize {
        let mut pos = self.pos;
        while pos + 1 < self.data.len() && !(self.data[pos] == 0xff && self.data[pos + 1] != 0) {
            pos += 1;
        }
        pos
    }
}

#[inline]
fn extend(v: u32, size: u32) -> i32 {
    if size == 0 {
        0
    } else if v < (1 << (size - 1)) {
        v as i32 - (1 << size) + 1
    } else {
        v as i32
    }
}

/// Reads a baseline JPEG into its quantized coefficients.
pub fn read(data: &[u8]) -> Result<Coefficients> {
    parse(data, false).map(|(c, _)| c)
}

/// Only the DC coefficients of the luminance blocks (block raster order),
/// with the image size: much faster than [`read`] (nothing else is kept).
pub fn read_luma_dc(data: &[u8]) -> Result<(usize, usize, Vec<i32>)> {
    let (c, dc) = parse(data, true)?;
    Ok((c.width, c.height, dc))
}

fn parse(data: &[u8], dc_only: bool) -> Result<(Coefficients, Vec<i32>)> {
    if data.get(..2) != Some(&[0xff, 0xd8]) {
        return Err(Error::msg("not a JPEG file"));
    }
    let mut pos = 2;
    let mut quant: Vec<[u16; 64]> = vec![[1; 64]; 4];
    let mut dc_tables: Vec<Decode> = vec![Decode::default(); 4];
    let mut ac_tables: Vec<Decode> = vec![Decode::default(); 4];
    let mut coef: Option<Coefficients> = None;
    let mut luma_dc = Vec::new();
    loop {
        while data.get(pos) == Some(&0xff) && data.get(pos + 1) == Some(&0xff) {
            pos += 1; // fill bytes
        }
        if data.get(pos) != Some(&0xff) {
            return Err(Error::msg("JPEG: marker expected"));
        }
        let marker = *data.get(pos + 1).ok_or_else(|| Error::msg("JPEG: truncated"))?;
        pos += 2;
        if marker == 0xd9 {
            break;
        }
        let len = u16::from_be_bytes([*data.get(pos).unwrap_or(&0), *data.get(pos + 1).unwrap_or(&0)]) as usize;
        let body = data.get(pos + 2..pos + len).ok_or_else(|| Error::msg("JPEG: truncated segment"))?;
        pos += len;
        match marker {
            0xdb => {
                let mut i = 0;
                while i < body.len() {
                    let (pq, tq) = (body[i] >> 4, (body[i] & 15) as usize);
                    i += 1;
                    let mut t = [0u16; 64];
                    for v in t.iter_mut() {
                        *v = if pq == 0 {
                            i += 1;
                            u16::from(*body.get(i - 1).unwrap_or(&1))
                        } else {
                            i += 2;
                            u16::from_be_bytes([*body.get(i - 2).unwrap_or(&0), *body.get(i - 1).unwrap_or(&1)])
                        };
                    }
                    *quant.get_mut(tq).ok_or_else(|| Error::msg("JPEG: bad table"))? = t;
                }
            }
            0xc4 => {
                let mut i = 0;
                while i + 17 <= body.len() {
                    let (class, id) = (body[i] >> 4, (body[i] & 15) as usize);
                    let bits = &body[i + 1..i + 17];
                    let n: usize = bits.iter().map(|&b| b as usize).sum();
                    let values = body.get(i + 17..i + 17 + n).ok_or_else(|| Error::msg("JPEG: bad Huffman table"))?;
                    let t = decode_table(bits, values);
                    let slot = if class == 0 { dc_tables.get_mut(id) } else { ac_tables.get_mut(id) };
                    *slot.ok_or_else(|| Error::msg("JPEG: bad table"))? = t;
                    i += 17 + n;
                }
            }
            0xc0 | 0xc1 => {
                if body.len() < 6 || body[0] != 8 {
                    return Err(Error::msg("JPEG: only 8-bit images are supported"));
                }
                let height = u16::from_be_bytes([body[1], body[2]]) as usize;
                let width = u16::from_be_bytes([body[3], body[4]]) as usize;
                let n = body[5] as usize;
                let mut components = Vec::new();
                for k in 0..n {
                    let b = body.get(6 + 3 * k..9 + 3 * k).ok_or_else(|| Error::msg("JPEG: bad frame header"))?;
                    if b[1] >> 4 == 0 || b[1] & 15 == 0 {
                        return Err(Error::msg("JPEG: bad sampling factors"));
                    }
                    components.push(Component { id: b[0], h: b[1] >> 4, v: b[1] & 15, tq: b[2], blocks_w: 0, blocks_h: 0, blocks: Vec::new() });
                }
                if components.is_empty() {
                    return Err(Error::msg("JPEG: no components"));
                }
                let mut c = Coefficients { width, height, quant: Vec::new(), components };
                let (mx, my) = mcu_grid(&c);
                let single = c.components.len() == 1;
                for (i, comp) in c.components.iter_mut().enumerate() {
                    let (h, v) = if single { (1, 1) } else { (comp.h as usize, comp.v as usize) };
                    comp.blocks_w = mx * h;
                    comp.blocks_h = my * v;
                    if !dc_only {
                        comp.blocks = vec![[0; 64]; comp.blocks_w * comp.blocks_h];
                    } else if i == 0 {
                        luma_dc = vec![0; comp.blocks_w * comp.blocks_h];
                    }
                }
                coef = Some(c);
            }
            0xc2 | 0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                return Err(Error::msg("JPEG: only baseline (sequential) images are supported"));
            }
            0xdd => {
                if body.len() >= 2 && (body[0] != 0 || body[1] != 0) {
                    return Err(Error::msg("JPEG: restart intervals are not supported"));
                }
            }
            0xda => {
                let c = coef.as_mut().ok_or_else(|| Error::msg("JPEG: scan before frame header"))?;
                let n = *body.first().unwrap_or(&0) as usize;
                let mut scan = Vec::new();
                for k in 0..n {
                    let (id, t) = (*body.get(1 + 2 * k).unwrap_or(&0), *body.get(2 + 2 * k).unwrap_or(&0));
                    let ci = c.components.iter().position(|x| x.id == id).ok_or_else(|| Error::msg("JPEG: unknown component"))?;
                    let (td, ta) = ((t >> 4) as usize, (t & 15) as usize);
                    if td > 3 || ta > 3 {
                        return Err(Error::msg("JPEG: bad table selector"));
                    }
                    scan.push((ci, td, ta));
                }
                let mut r = BitReader { data, pos, acc: 0, n: 0, ended: false };
                let mut preds = vec![0i32; c.components.len()];
                let single = scan.len() == 1;
                let (mx, my) = if single {
                    let comp = &c.components[scan[0].0];
                    (comp.blocks_w, comp.blocks_h)
                } else {
                    mcu_grid(c)
                };
                let mut zz = [0i32; 64];
                for y in 0..my {
                    for x in 0..mx {
                        for &(ci, td, ta) in &scan {
                            let comp = &mut c.components[ci];
                            let (h, v) = if single { (1, 1) } else { (comp.h as usize, comp.v as usize) };
                            for vv in 0..v {
                                for hh in 0..h {
                                    let s = u32::from(r.symbol(&dc_tables[td])?);
                                    if s > 11 {
                                        return Err(Error::msg("JPEG: corrupt block"));
                                    }
                                    preds[ci] += extend(r.bits(s), s);
                                    let keep = !dc_only;
                                    if keep {
                                        zz = [0; 64];
                                        zz[0] = preds[ci];
                                    }
                                    let mut k = 1;
                                    while k < 64 {
                                        let rs = r.symbol(&ac_tables[ta])?;
                                        let (run, size) = ((rs >> 4) as usize, u32::from(rs & 15));
                                        if size == 0 {
                                            if run == 15 {
                                                k += 16;
                                                continue;
                                            }
                                            break;
                                        }
                                        k += run;
                                        if k > 63 {
                                            return Err(Error::msg("JPEG: corrupt block"));
                                        }
                                        let v = extend(r.bits(size), size);
                                        if keep {
                                            zz[k] = v;
                                        }
                                        k += 1;
                                    }
                                    let (bx, by) = (x * h + hh, y * v + vv);
                                    let i = by * comp.blocks_w + bx;
                                    if keep {
                                        comp.blocks[i] = zz;
                                    } else if ci == 0 {
                                        luma_dc[i] = preds[ci];
                                    }
                                }
                            }
                        }
                    }
                }
                pos = r.end();
            }
            _ => {}
        }
    }
    let mut c = coef.ok_or_else(|| Error::msg("JPEG: no image"))?;
    c.quant = quant;
    Ok((c, luma_dc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_coefficients_and_pixels() {
        let (w, h) = (37, 29);
        let rgb: Vec<u8> = (0..w * h * 3).map(|i| ((i * 7919) % 251) as u8).collect();
        let coef = from_rgb(w, h, &rgb, 90);
        let file = write(&coef).unwrap();
        let back = read(&file).unwrap();
        assert_eq!((back.width, back.height), (w, h));
        for (a, b) in coef.components.iter().zip(&back.components) {
            assert_eq!(a.blocks.len(), b.blocks.len());
            assert!(a.blocks == b.blocks, "coefficients differ");
        }
        // a flat grey image decodes to that grey
        let flat = vec![200u8; 64 * 48];
        let c = from_ycbcr(64, 48, &flat, &vec![128; 64 * 48], &vec![128; 64 * 48], 95);
        let y = luma(&read(&write(&c).unwrap()).unwrap());
        assert!(y.iter().all(|&v| v.abs_diff(200) <= 1));
    }

    #[test]
    fn dc_frames_write_and_read_fast() {
        let (w, h) = (64, 48);
        let dc: Vec<i32> = (0..(w / 8) * (h / 8)).map(|i| (i as i32 * 37) % 256 - 128).collect();
        let file = write_luma_dc(w, h, &dc).unwrap();
        let (rw, rh, back) = read_luma_dc(&file).unwrap();
        assert_eq!((rw, rh), (w, h));
        assert_eq!(back, dc);
        // a normal decoder sees the grey levels
        let y = luma(&read(&file).unwrap());
        assert_eq!(y[0], (128 + dc[0]) as u8);
    }
}
