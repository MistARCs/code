//! Choosing nodes for new data.
//!
//! Rules, in order:
//! 1. **Independence:** no jurisdiction should hold `k` or more fragments of
//!    one file, otherwise a single state (or provider) could restore it alone.
//!    Nodes without a configured jurisdiction count as independent of each
//!    other, but produce a warning.
//! 2. **Sites:** storages on the same server or at the same provider (node
//!    option `site`) fail together; no site should hold more than `n - k`
//!    fragments of a file, otherwise losing that one site loses the file.
//!    Placement spreads over sites first and warns when it cannot.
//! 3. **Speed:** among equally good choices, faster nodes first (speed chart).
//! 4. **Randomness:** with `random`, ties are broken randomly; used for the
//!    wandering database so its location is not predictable.

use std::collections::HashMap;

use anyhow::{Result, bail, ensure};

use crate::crypto::random_bytes;

#[derive(Debug, Clone)]
pub struct Candidate {
    pub name: String,
    /// e.g. "US", "DE", "CH"; None = unknown
    pub jurisdiction: Option<String>,
    /// download capacity in bytes/s (speed x streams), if measured
    pub capacity: Option<f64>,
    /// relative share of fragments this node should receive in weighted
    /// placement (default 1.0; faster/more trusted nodes get more)
    pub weight: f64,
    /// failure domain (server or provider); None = a site of its own
    pub site: Option<String>,
    /// share of the storage in use (0..1) when placement balances by fill
    /// level; None = unknown or not balancing
    pub fill: Option<f64>,
}

/// Fill level in steps of 1 %: storages that are as full count as equal,
/// and speed decides between them.
fn fill_step(c: &Candidate) -> Option<u32> {
    c.fill.map(|f| (f.clamp(0.0, 1.0) * 100.0).floor() as u32)
}

fn site_of(c: &Candidate) -> String {
    match &c.site {
        Some(s) => s.to_ascii_lowercase(),
        None => format!("?{}", c.name),
    }
}

#[derive(Debug, Clone)]
pub struct Placement {
    pub nodes: Vec<String>,
    pub warnings: Vec<String>,
}

/// Cryptographically random shuffle (Fisher-Yates).
pub fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let r = u64::from_le_bytes(random_bytes::<8>());
        v.swap(i, (r % (i as u64 + 1)) as usize);
    }
}

fn bucket(c: &Candidate) -> String {
    match &c.jurisdiction {
        Some(j) => j.to_ascii_uppercase(),
        None => format!("?{}", c.name),
    }
}

/// Chooses `n` of the candidates for a file that needs `k` fragments.
pub fn choose(candidates: &[Candidate], n: usize, k: usize, random: bool) -> Result<Placement> {
    ensure!(candidates.len() >= n, "{n} nodes needed, only {} available", candidates.len());
    let mut pool: Vec<Candidate> = candidates.to_vec();
    if random {
        shuffle(&mut pool);
    } else {
        // emptiest first (in 1 % steps; unknown fill after known), then
        // fastest; unmeasured nodes after measured ones
        pool.sort_by(|a, b| {
            let by_fill = match (fill_step(a), fill_step(b)) {
                (Some(x), Some(y)) => x.cmp(&y),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            };
            by_fill.then(match (a.capacity, b.capacity) {
                (Some(x), Some(y)) => y.total_cmp(&x),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.name.cmp(&b.name),
            })
        });
    }

    let mut chosen: Vec<Candidate> = Vec::with_capacity(n);
    let mut per_bucket: HashMap<String, usize> = HashMap::new();
    let mut per_site: HashMap<String, usize> = HashMap::new();
    while chosen.len() < n {
        // the candidate whose site, then jurisdiction is least used so far (stable order)
        let (idx, _) = pool
            .iter()
            .enumerate()
            .min_by_key(|(i, c)| (per_site.get(&site_of(c)).copied().unwrap_or(0), per_bucket.get(&bucket(c)).copied().unwrap_or(0), *i))
            .expect("pool has enough candidates");
        let c = pool.remove(idx);
        *per_bucket.entry(bucket(&c)).or_default() += 1;
        *per_site.entry(site_of(&c)).or_default() += 1;
        chosen.push(c);
    }
    let names: Vec<String> = chosen.iter().map(|c| c.name.clone()).collect();
    let warnings = check(&chosen, k);
    Ok(Placement { nodes: names, warnings })
}

/// Warnings for an existing or user-chosen set of nodes.
pub fn check(nodes: &[Candidate], k: usize) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut per: HashMap<String, Vec<&str>> = HashMap::new();
    for c in nodes {
        if let Some(j) = &c.jurisdiction {
            per.entry(j.to_ascii_uppercase()).or_default().push(&c.name);
        }
    }
    let mut over: Vec<_> = per.iter().filter(|(_, v)| v.len() >= k).collect();
    over.sort();
    for (j, v) in over {
        warnings.push(format!(
            "{} of {} fragments are in jurisdiction {j} ({}); {k} are enough to restore the file",
            v.len(),
            nodes.len(),
            v.join(", ")
        ));
    }
    let unknown: Vec<&str> = nodes.iter().filter(|c| c.jurisdiction.is_none()).map(|c| c.name.as_str()).collect();
    if !unknown.is_empty() {
        warnings.push(format!("no jurisdiction configured for: {} (option jurisdiction=XX)", unknown.join(", ")));
    }
    warnings.extend(site_warnings(nodes.iter().map(|c| (c, 1)), nodes.len(), k));
    warnings
}

/// Sites holding more fragments than may be lost (`n - k`): losing that one
/// site would lose the file.
fn site_warnings<'a>(held: impl Iterator<Item = (&'a Candidate, usize)>, n: usize, k: usize) -> Vec<String> {
    let mut per: HashMap<String, (usize, Vec<&str>)> = HashMap::new();
    for (c, cnt) in held {
        if let Some(s) = &c.site
            && cnt > 0
        {
            let e = per.entry(s.to_ascii_lowercase()).or_default();
            e.0 += cnt;
            e.1.push(&c.name);
        }
    }
    let mut over: Vec<_> = per.into_iter().filter(|(_, (cnt, _))| *cnt > n.saturating_sub(k)).collect();
    over.sort();
    over.into_iter()
        .map(|(s, (cnt, names))| {
            format!(
                "site {s} holds {cnt} of {n} fragments ({}): if it fails, {} remain and {k} are needed; add storages elsewhere or lower k",
                names.join(", "),
                n - cnt
            )
        })
        .collect()
}

/// Weighted placement: assigns `n` fragments across the candidates, letting a
/// stronger node (higher `weight`) hold several, and returns one node name per
/// shard index (so the returned vector has length `n` and may repeat a name).
///
/// Invariants:
/// * **Durability (hard):** no node and no jurisdiction holds more than `n - k`
///   fragments, so losing any single one still leaves `k` survivors. If the
///   candidates cannot satisfy this, it errors.
/// * **Independence (warned):** if a node or jurisdiction ends up with `k` or
///   more fragments it could restore the file alone; that is reported as a
///   warning, not an error (as with plain `choose`).
///
/// Distinct nodes are filled before any node is doubled up, to spread as widely
/// as the pool allows; beyond that, `weight` decides who holds the extras.
pub fn spread(candidates: &[Candidate], n: usize, k: usize, random: bool) -> Result<Placement> {
    ensure!(k < n, "k ({k}) must be smaller than n ({n})");
    ensure!(!candidates.is_empty(), "no nodes available");
    let cap = n - k; // max fragments one node or jurisdiction may hold

    let mut pool: Vec<Candidate> = candidates.to_vec();
    // balancing by fill level: an emptier storage gets a bigger share
    for c in &mut pool {
        if let Some(f) = c.fill {
            c.weight *= (1.0 - f.clamp(0.0, 1.0)).max(0.05);
        }
    }
    if random {
        shuffle(&mut pool);
    } else {
        // heaviest first, then fastest, then by name for a stable order
        pool.sort_by(|a, b| {
            b.weight
                .total_cmp(&a.weight)
                .then(b.capacity.unwrap_or(0.0).total_cmp(&a.capacity.unwrap_or(0.0)))
                .then(a.name.cmp(&b.name))
        });
    }

    // feasibility: enough distinct nodes, and enough jurisdiction capacity
    ensure!(
        pool.len() * cap >= n,
        "{n} fragments need more nodes: {} node(s) can hold at most {} with k={k}",
        pool.len(),
        pool.len() * cap
    );
    let mut bucket_room: HashMap<String, usize> = HashMap::new();
    for c in &pool {
        *bucket_room.entry(bucket(c)).or_default() += cap;
    }
    let total_room: usize = bucket_room.values().sum();
    ensure!(
        total_room >= n,
        "{n} fragments cannot stay independent: the jurisdictions can hold at most {total_room} with k={k}"
    );

    let sum_w: f64 = pool.iter().map(|c| c.weight.max(0.0)).sum();
    let sum_w = if sum_w > 0.0 { sum_w } else { pool.len() as f64 };

    // soft limit keeps a node (and jurisdiction) below k so none can restore
    // alone; the hard limit `cap` only protects durability. We fill up to the
    // soft limit everywhere before we let anyone cross it.
    let soft = (k - 1).min(cap);
    let mut node_count = vec![0usize; pool.len()];
    let mut per_bucket: HashMap<String, usize> = HashMap::new();
    let mut per_site: HashMap<String, usize> = HashMap::new();
    let mut assignment: Vec<String> = Vec::with_capacity(n);

    for _ in 0..n {
        let best_under = |limit: usize| -> Option<usize> {
            (0..pool.len())
                .filter(|&i| {
                    node_count[i] < limit
                        && *per_bucket.get(&bucket(&pool[i])).unwrap_or(&0) < limit
                        // a site may never hold more than may be lost (durability)
                        && *per_site.get(&site_of(&pool[i])).unwrap_or(&0) < cap
                })
                .min_by(|&a, &b| {
                    // prefer an unused node (wider spread), then the biggest
                    // deficit relative to weight, then the pool's own order
                    let unused = |i: usize| if node_count[i] == 0 { 0 } else { 1 };
                    let deficit = |i: usize| pool[i].weight.max(0.0) / sum_w * n as f64 - node_count[i] as f64;
                    unused(a).cmp(&unused(b)).then(deficit(b).total_cmp(&deficit(a))).then(a.cmp(&b))
                })
        };
        // stay below k if we still can; only then spend durability headroom
        let Some(i) = best_under(soft).or_else(|| best_under(cap)) else {
            bail!("{n} fragments cannot be placed while keeping every node, jurisdiction and site within n-k={cap} (k={k})");
        };
        node_count[i] += 1;
        *per_bucket.entry(bucket(&pool[i])).or_default() += 1;
        *per_site.entry(site_of(&pool[i])).or_default() += 1;
        assignment.push(pool[i].name.clone());
    }

    // warnings: independence (>= k on one node or jurisdiction) and unknowns
    let mut warnings = Vec::new();
    let mut over_nodes: Vec<(String, usize)> =
        pool.iter().enumerate().filter(|(i, _)| node_count[*i] >= k).map(|(i, c)| (c.name.clone(), node_count[i])).collect();
    over_nodes.sort();
    for (name, cnt) in over_nodes {
        warnings.push(format!("node '{name}' holds {cnt} of {n} fragments; {k} are enough to restore the file"));
    }
    let mut over_j: Vec<(String, usize)> =
        per_bucket.iter().filter(|(b, c)| **c >= k && !b.starts_with('?')).map(|(b, c)| (b.clone(), *c)).collect();
    over_j.sort();
    for (j, cnt) in over_j {
        warnings.push(format!("{cnt} of {n} fragments are in jurisdiction {j}; {k} are enough to restore the file"));
    }
    let unknown: Vec<&str> =
        pool.iter().enumerate().filter(|(i, c)| c.jurisdiction.is_none() && node_count[*i] > 0).map(|(_, c)| c.name.as_str()).collect();
    if !unknown.is_empty() {
        warnings.push(format!("no jurisdiction configured for: {} (option jurisdiction=XX)", unknown.join(", ")));
    }

    Ok(Placement { nodes: assignment, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(name: &str, j: Option<&str>, cap: Option<f64>) -> Candidate {
        Candidate { name: name.into(), jurisdiction: j.map(Into::into), capacity: cap, weight: 1.0, site: None, fill: None }
    }

    fn cw(name: &str, j: Option<&str>, weight: f64) -> Candidate {
        Candidate { name: name.into(), jurisdiction: j.map(Into::into), capacity: None, weight, site: None, fill: None }
    }

    fn cf(name: &str, fill: Option<f64>, cap: Option<f64>) -> Candidate {
        Candidate { name: name.into(), jurisdiction: None, capacity: cap, weight: 1.0, site: None, fill }
    }

    #[test]
    fn the_emptiest_storages_are_chosen_first() {
        let pool = [cf("full", Some(0.80), Some(9e9)), cf("half", Some(0.50), None), cf("empty", Some(0.10), None), cf("unknown", None, Some(9e9))];
        let p = choose(&pool, 2, 1, false).unwrap();
        assert_eq!(p.nodes, vec!["empty", "half"]);
        // as full (same 1 % step): the faster one wins
        let pool = [cf("slow", Some(0.421), Some(1.0)), cf("fast", Some(0.428), Some(5.0)), cf("other", Some(0.90), Some(9.0))];
        assert_eq!(choose(&pool, 1, 1, false).unwrap().nodes, vec!["fast"]);
    }

    #[test]
    fn weighted_placement_gives_emptier_storages_more() {
        let pool = [cf("empty", Some(0.0), None), cf("full", Some(0.75), None), cf("mid", Some(0.5), None)];
        let p = spread(&pool, 8, 4, false).unwrap();
        let count = |n: &str| p.nodes.iter().filter(|x| *x == n).count();
        assert!(count("empty") >= count("mid") && count("mid") >= count("full"), "{:?}", p.nodes);
    }

    fn cs(name: &str, site: Option<&str>) -> Candidate {
        Candidate { name: name.into(), jurisdiction: None, capacity: None, weight: 1.0, site: site.map(Into::into), fill: None }
    }

    #[test]
    fn spreads_over_sites_first() {
        // a, b, c share one server; d and e stand alone
        let pool = [cs("a", Some("srv")), cs("b", Some("srv")), cs("c", Some("srv")), cs("d", None), cs("e", None)];
        let p = choose(&pool, 3, 2, false).unwrap();
        assert_eq!(p.nodes, ["a", "d", "e"]);
        assert!(!p.warnings.iter().any(|w| w.contains("site")), "{:?}", p.warnings);
    }

    #[test]
    fn warns_when_one_site_holds_too_much() {
        // all five, three on one server, k=3: if it fails, only 2 remain
        let pool = [cs("s3", Some("Ubuntu-1")), cs("smb", Some("ubuntu-1")), cs("mail", Some("ubuntu-1")), cs("gd", None), cs("od", None)];
        let w = check(&pool, 3);
        assert!(w.iter().any(|w| w.contains("site ubuntu-1 holds 3 of 5") && w.contains("2 remain")), "{w:?}");
        // k=2 leaves 2 after losing the site: fine
        assert!(!check(&pool, 2).iter().any(|w| w.contains("site")));
    }

    #[test]
    fn weighted_placement_never_overloads_a_site() {
        // n=4, k=2: no site may hold more than 2
        let pool = [cs("a", Some("srv")), cs("b", Some("srv")), cs("c", Some("srv")), cs("d", None)];
        let p = spread(&pool, 4, 2, false).unwrap();
        let on_srv = p.nodes.iter().filter(|n| ["a", "b", "c"].contains(&n.as_str())).count();
        assert!(on_srv <= 2, "{:?}", p.nodes);
        // n=5, k=3: site and d may hold 2 each, 4 in all: impossible
        assert!(spread(&pool, 5, 3, false).is_err());
    }

    #[test]
    fn spreads_jurisdictions() {
        let cands = vec![
            c("us1", Some("US"), Some(100.0)),
            c("us2", Some("US"), Some(90.0)),
            c("us3", Some("US"), Some(80.0)),
            c("de", Some("DE"), Some(10.0)),
            c("ch", Some("CH"), Some(5.0)),
            c("is", Some("IS"), Some(1.0)),
        ];
        let p = choose(&cands, 4, 2, false).unwrap();
        // fastest US node first, then the other jurisdictions before a second US node
        assert_eq!(p.nodes, vec!["us1", "de", "ch", "is"]);
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    }

    #[test]
    fn warns_when_unavoidable() {
        let cands = vec![c("a", Some("US"), None), c("b", Some("US"), None), c("x", Some("DE"), None)];
        let p = choose(&cands, 3, 2, true).unwrap();
        assert_eq!(p.nodes.len(), 3);
        assert!(p.warnings.iter().any(|w| w.contains("US")));
    }

    #[test]
    fn random_choice_varies() {
        let cands: Vec<Candidate> = (0..10).map(|i| c(&format!("n{i}"), Some(&format!("J{i}")), None)).collect();
        let first = choose(&cands, 4, 2, true).unwrap().nodes;
        let differs = (0..20).any(|_| choose(&cands, 4, 2, true).unwrap().nodes != first);
        assert!(differs);
    }

    fn counts(names: &[String]) -> HashMap<&str, usize> {
        let mut m: HashMap<&str, usize> = HashMap::new();
        for x in names {
            *m.entry(x.as_str()).or_default() += 1;
        }
        m
    }

    #[test]
    fn spread_uses_distinct_nodes_first() {
        // 5 fragments over 5 nodes: one each, no doubling, no warnings
        let cands: Vec<Candidate> =
            (0..5).map(|i| cw(&format!("n{i}"), Some(&format!("J{i}")), 1.0)).collect();
        let p = spread(&cands, 5, 2, false).unwrap();
        assert_eq!(p.nodes.len(), 5);
        assert!(counts(&p.nodes).values().all(|&c| c == 1));
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    }

    #[test]
    fn spread_gives_extras_to_heavier_node() {
        // 7 fragments, k=4: soft limit = k-1 = 3, so a node may hold up to 3
        // without being able to restore alone. The fast node should take the
        // most, and no node should reach k (=4).
        let cands = vec![
            cw("fast", Some("DE"), 8.0),
            cw("mid", Some("CH"), 2.0),
            cw("slow", Some("IS"), 1.0),
        ];
        let p = spread(&cands, 7, 4, false).unwrap();
        assert_eq!(p.nodes.len(), 7);
        let c = counts(&p.nodes);
        assert!(c["fast"] > c["slow"], "fast should carry more than slow: {c:?}");
        assert!(c.values().all(|&n| n < 4), "a node holds k or more: {c:?}");
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    }

    #[test]
    fn spread_never_exceeds_durability_cap() {
        // cap = n-k = 2; even a very heavy node must stop at 2
        let cands = vec![
            cw("huge", Some("DE"), 1000.0),
            cw("b", Some("CH"), 1.0),
            cw("c", Some("IS"), 1.0),
            cw("d", Some("FR"), 1.0),
        ];
        let p = spread(&cands, 6, 4, false).unwrap();
        assert!(counts(&p.nodes).values().all(|&n| n <= 2), "{:?}", counts(&p.nodes));
    }

    #[test]
    fn spread_errors_when_too_few_nodes() {
        // 5 fragments, k=4 → cap=1, so 2 nodes can hold at most 2: impossible
        let cands = vec![cw("a", Some("DE"), 1.0), cw("b", Some("CH"), 1.0)];
        assert!(spread(&cands, 5, 4, false).is_err());
    }

    #[test]
    fn spread_warns_when_doubling_reaches_k() {
        // 4 fragments over 2 nodes, k=2, cap=2: each ends with 2 = k → warn
        let cands = vec![cw("a", Some("DE"), 1.0), cw("b", Some("CH"), 1.0)];
        let p = spread(&cands, 4, 2, false).unwrap();
        assert_eq!(p.nodes.len(), 4);
        assert_eq!(counts(&p.nodes)["a"], 2);
        assert!(p.warnings.iter().any(|w| w.contains("holds 2 of 4")), "{:?}", p.warnings);
    }
}
