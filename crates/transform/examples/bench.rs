//! Timing of the video transformer in memory:
//!   cargo run --release -p mistarcs-transform --example bench [MiB]
use std::time::Instant;

use mistarcs_transform::{Rng, video};

fn main() {
    let mib: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(100);
    let mut rng = Rng::new(1);
    let data: Vec<u8> = (0..mib << 20).map(|_| rng.next_u64() as u8).collect();
    let speed = |secs: f64| format!("{secs:6.2} s {:7.1} MiB/s", data.len() as f64 / 1048576.0 / secs);
    let o = video::VideoOptions::default();
    let t = Instant::now();
    let file = video::encode(&data, &o).unwrap();
    let enc = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let (back, r) = video::decode(&file).unwrap();
    let dec = t.elapsed().as_secs_f64();
    assert_eq!(back, data);
    println!(
        "{mib} MiB -> {} frames {}x{}, {:.1} MiB file ({:.2} x), sound {} bytes",
        r.frames,
        o.width,
        o.height,
        file.len() as f64 / 1048576.0,
        file.len() as f64 / data.len() as f64,
        r.audio_bytes
    );
    println!("  encode {}", speed(enc));
    println!("  decode {}", speed(dec));
}
