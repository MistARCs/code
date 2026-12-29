//! Reed-Solomon erasure coding of a single segment.
//!
//! A segment is split into `k` equally sized data shards (zero padded at the
//! end) and `n - k` recovery shards are computed. Any `k` of the `n` shards are
//! enough to restore the segment.

use anyhow::{Context, Result, bail, ensure};

/// Validates erasure coding parameters.
pub fn validate_params(k: usize, n: usize) -> Result<()> {
    ensure!(k >= 1, "k must be at least 1");
    ensure!(n > k, "n ({n}) must be greater than k ({k}) to tolerate any failure");
    ensure!(n <= 255, "n must not exceed 255");
    Ok(())
}

/// Shard length for a segment of `segment_len` bytes split into `k` shards.
/// Always non-zero and even, as required by the Reed-Solomon implementation.
pub fn shard_len(segment_len: usize, k: usize) -> usize {
    let len = segment_len.div_ceil(k).max(2);
    len + (len % 2)
}

/// Encodes a segment into `n` shards. Index `0..k` are data shards,
/// `k..n` are recovery shards.
pub fn encode_segment(segment: &[u8], k: usize, n: usize) -> Result<Vec<Vec<u8>>> {
    validate_params(k, n)?;
    let len = shard_len(segment.len(), k);
    let mut shards: Vec<Vec<u8>> = (0..k)
        .map(|i| {
            let start = (i * len).min(segment.len());
            let end = ((i + 1) * len).min(segment.len());
            let mut s = segment[start..end].to_vec();
            s.resize(len, 0);
            s
        })
        .collect();
    let recovery = reed_solomon_simd::encode(k, n - k, &shards).context("erasure encoding failed")?;
    shards.extend(recovery);
    Ok(shards)
}

/// Restores all `k` data shards from any `k` available shards.
/// `shards` must have length `n`; missing shards are `None`.
pub fn restore_data_shards(shards: &[Option<Vec<u8>>], k: usize, n: usize) -> Result<Vec<Vec<u8>>> {
    validate_params(k, n)?;
    ensure!(shards.len() == n, "expected {n} shard slots, got {}", shards.len());
    let available = shards.iter().filter(|s| s.is_some()).count();
    if available < k {
        bail!("not enough shards: {available} available, {k} required");
    }

    let data_complete = shards[..k].iter().all(|s| s.is_some());
    if data_complete {
        return Ok(shards[..k].iter().map(|s| s.clone().unwrap()).collect());
    }

    let originals = shards[..k]
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.as_ref().map(|d| (i, d.as_slice())));
    let recovery = shards[k..]
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.as_ref().map(|d| (i, d.as_slice())));
    let restored = reed_solomon_simd::decode(k, n - k, originals, recovery).context("erasure decoding failed")?;

    let mut out = Vec::with_capacity(k);
    for (i, slot) in shards.iter().take(k).enumerate() {
        match (slot, restored.get(&i)) {
            (Some(d), _) => out.push(d.clone()),
            (None, Some(d)) => out.push(d.clone()),
            (None, None) => bail!("decoder did not restore data shard {i}"),
        }
    }
    Ok(out)
}

/// Restores the original segment bytes.
pub fn decode_segment(shards: &[Option<Vec<u8>>], k: usize, n: usize, segment_len: usize) -> Result<Vec<u8>> {
    let data = restore_data_shards(shards, k, n)?;
    let mut out = Vec::with_capacity(segment_len);
    for d in data {
        out.extend_from_slice(&d);
    }
    ensure!(out.len() >= segment_len, "restored data shorter than segment length");
    out.truncate(segment_len);
    Ok(out)
}

/// Restores every shard (data and recovery) from any `k` available shards.
/// Used for self-healing, where missing recovery shards must be recreated too.
pub fn restore_all_shards(shards: &[Option<Vec<u8>>], k: usize, n: usize) -> Result<Vec<Vec<u8>>> {
    let mut data = restore_data_shards(shards, k, n)?;
    let recovery = reed_solomon_simd::encode(k, n - k, &data).context("erasure re-encoding failed")?;
    data.extend(recovery);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn any_k_of_n_restores() {
        let seg = sample(10_001);
        let (k, n) = (2, 4);
        let shards = encode_segment(&seg, k, n).unwrap();
        // try every pair of surviving shards
        for a in 0..n {
            for b in (a + 1)..n {
                let slots: Vec<Option<Vec<u8>>> =
                    (0..n).map(|i| (i == a || i == b).then(|| shards[i].clone())).collect();
                let out = decode_segment(&slots, k, n, seg.len()).unwrap();
                assert_eq!(out, seg, "failed with shards {a},{b}");
            }
        }
    }

    #[test]
    fn too_few_shards_fails() {
        let seg = sample(1000);
        let shards = encode_segment(&seg, 3, 4).unwrap();
        let slots = vec![Some(shards[0].clone()), None, None, Some(shards[3].clone())];
        assert!(decode_segment(&slots, 3, 4, seg.len()).is_err());
    }

    #[test]
    fn restore_all_recreates_recovery() {
        let seg = sample(4096);
        let shards = encode_segment(&seg, 2, 4).unwrap();
        let slots = vec![None, Some(shards[1].clone()), None, Some(shards[3].clone())];
        let all = restore_all_shards(&slots, 2, 4).unwrap();
        assert_eq!(all, shards);
    }

    #[test]
    fn tiny_and_empty_segments() {
        for len in [0usize, 1, 2, 3] {
            let seg = sample(len);
            let shards = encode_segment(&seg, 2, 3).unwrap();
            let slots = vec![None, Some(shards[1].clone()), Some(shards[2].clone())];
            assert_eq!(decode_segment(&slots, 2, 3, len).unwrap(), seg);
        }
    }
}
