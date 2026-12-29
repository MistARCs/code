//! Test tool for the experimental video transformer (proof of concept):
//!
//!   mistarcs-transform encode <in> <out.avi> [--frame 1280x720] [--fps 25]
//!                      [--rate 22050] [--ratio 2] [--symbol 64] [--carriers 28] [--levels 64]
//!   mistarcs-transform decode <in.avi> <out>
//!   mistarcs-transform selftest [--size BYTES]
//!
//! Every command prints the MD5 of what went in and what came out, and the
//! time it took.

use std::collections::BTreeMap;
use std::time::Instant;

use md5::{Digest, Md5};
use mistarcs_transform::{Rng, audio, video};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn md5(data: &[u8]) -> String {
    Md5::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn mib(n: usize) -> String {
    format!("{:.2} MiB", n as f64 / 1048576.0)
}

fn mib_s(n: usize, secs: f64) -> String {
    format!("{:.1} MiB/s", n as f64 / 1048576.0 / secs.max(1e-9))
}

struct Args {
    pos: Vec<String>,
    opts: BTreeMap<String, String>,
}

impl Args {
    fn parse() -> Self {
        let (mut pos, mut opts) = (Vec::new(), BTreeMap::new());
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            match a.strip_prefix("--") {
                Some(k) => {
                    opts.insert(k.to_string(), it.next().unwrap_or_default());
                }
                None => pos.push(a),
            }
        }
        Self { pos, opts }
    }

    fn num<T: std::str::FromStr>(&self, key: &str, default: T) -> Res<T> {
        match self.opts.get(key) {
            Some(v) => v.parse().map_err(|_| format!("--{key}: not a number: {v}").into()),
            None => Ok(default),
        }
    }

    fn options(&self) -> Res<video::VideoOptions> {
        let d = video::VideoOptions::default();
        let (width, height) = match self.opts.get("frame") {
            Some(v) => {
                let (w, h) = v.split_once('x').ok_or("--frame as WIDTHxHEIGHT")?;
                (w.parse()?, h.parse()?)
            }
            None => (d.width, d.height),
        };
        let a = &d.audio;
        Ok(video::VideoOptions {
            width,
            height,
            fps: self.num("fps", d.fps)?,
            audio: audio::AudioOptions {
                sample_rate: self.num("rate", a.sample_rate)?,
                ratio: self.num("ratio", a.ratio)?,
                symbol: self.num("symbol", a.symbol)?,
                carriers: self.num("carriers", a.carriers)?,
                levels: self.num("levels", a.levels)?,
            },
        })
    }
}

const USAGE: &str = "usage:
  mistarcs-transform encode <in> <out.avi> [--frame 1280x720] [--fps 25]
                     [--rate 22050] [--ratio 2] [--symbol 64] [--carriers 28] [--levels 64]
  mistarcs-transform decode <in.avi> <out>
  mistarcs-transform selftest [--size BYTES]";

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Res<()> {
    let a = Args::parse();
    let p: Vec<&str> = a.pos.iter().map(String::as_str).collect();
    match p.as_slice() {
        ["encode", input, output] => encode(&a, input, output),
        ["decode", input, output] => decode(input, output),
        ["selftest"] => selftest(&a),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

fn encode(a: &Args, input: &str, output: &str) -> Res<()> {
    let data = std::fs::read(input)?;
    let o = a.options()?;
    let p = video::plan(data.len(), &o)?;
    let t = Instant::now();
    let avi = video::encode(&data, &o)?;
    let secs = t.elapsed().as_secs_f64();
    std::fs::write(output, &avi)?;
    println!("input   {}  {}  md5 {}", input, mib(data.len()), md5(&data));
    println!(
        "video   {}  {} ({:.2} x the data), {} frames {}x{} at {} fps = {:.2} s",
        output,
        mib(avi.len()),
        avi.len() as f64 / data.len().max(1) as f64,
        p.frames,
        o.width,
        o.height,
        o.fps,
        p.frames as f64 / f64::from(o.fps)
    );
    println!(
        "        picture {}, sound {} ({} Hz, data on every {}. sample, {:.1} kbit/s)",
        mib(p.video_bytes),
        mib(p.audio_bytes),
        o.audio.sample_rate,
        o.audio.ratio,
        o.audio.bits_per_second() / 1000.0
    );
    println!("time    {secs:.2} s ({})", mib_s(data.len(), secs));
    Ok(())
}

fn decode(input: &str, output: &str) -> Res<()> {
    let file = std::fs::read(input)?;
    let t = Instant::now();
    let (data, r) = video::decode(&file)?;
    let secs = t.elapsed().as_secs_f64();
    std::fs::write(output, &data)?;
    println!("video   {input}");
    println!(
        "frames  {} read, {} ok, {} unreadable, {} duplicates; picture {}, sound {}",
        r.frames,
        r.frames_ok,
        r.frames_unreadable,
        r.duplicates,
        mib(r.video_bytes),
        mib(r.audio_bytes)
    );
    println!("output  {}  {}  md5 {}", output, mib(data.len()), md5(&data));
    println!("time    {secs:.2} s ({})", mib_s(data.len(), secs));
    Ok(())
}

/// Random data through the transformer and back, in memory.
fn selftest(a: &Args) -> Res<()> {
    let size: usize = a.num("size", 4 << 20)?;
    let mut rng = Rng::new(42);
    let data: Vec<u8> = (0..size).map(|_| rng.next_u64() as u8).collect();
    let o = video::VideoOptions::default();
    let t = Instant::now();
    let avi = video::encode(&data, &o)?;
    let enc = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let (back, r) = video::decode(&avi)?;
    let dec = t.elapsed().as_secs_f64();
    println!("data    {}  md5 {}", mib(size), md5(&data));
    println!(
        "video   {}  md5 {}  {}  ({} frames, sound {})",
        mib(avi.len()),
        md5(&back),
        if back == data { "IDENTICAL" } else { "MISMATCH" },
        r.frames,
        mib(r.audio_bytes)
    );
    println!("time    encode {enc:.2} s ({}), decode {dec:.2} s ({})", mib_s(size, enc), mib_s(size, dec));
    Ok(())
}
