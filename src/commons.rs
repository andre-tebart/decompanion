//! The common area (tentative definitions `T x;`): its order follows from two rules, read from LINK.EXE 6.00.8447
//! and C1.DLL 12.00 and checked against links (`dcp data commons`).
//!
//! - LINK places commons without sorting: the first module that sees a COMM symbol owns it (prepended to its list),
//!   modules are prepended to their library, and the commons are allocated library by library (the command-line
//!   objects first), modules newest first, each module's list in order; every common aligned to the next power of
//!   two of its size, at most 32. So the groups lie in reverse load order, a group in the reverse of its object's
//!   COFF symbol order.
//! - cl writes an object's commons in the reverse of C1's symbol-table walk: 1024 buckets, bucket = fold16(h) &
//!   0x3ff with h = (h >> 4) + h * 4 + c over the name (fold16 = (h >> 16) ^ (h & 0xffff)), each chain prepended at
//!   the name's first declaration (an extern counts), walked bucket 0..1023, chain newest first. The two reversals
//!   cancel: inside a group the commons lie in ascending bucket order, a bucket's newest declaration first.
//! - cl's COMM bump: a common of size S >= 0x2000 with S % 0x2000 < 0x40 is written as S + (65 - S % 64) / 2 when
//!   the next common of its object in that walk (the next one up in its group) has 0x1000 bytes or more.
//!
//! Renaming a common changes no code, so a group whose names do not ascend in bucket order is a naming question:
//! the fewest renames that give strictly ascending buckets, each renamed name with the window of buckets its place
//! needs.

/// C1's bucket of a C identifier (no leading underscore), 0..1023.
pub fn bucket(name: &str) -> u32 {
    let mut h: u32 = 0;
    for c in name.bytes() {
        h = (h >> 4).wrapping_add(h.wrapping_mul(4)).wrapping_add(c as u32);
    }
    ((h >> 16) ^ (h & 0xffff)) & 0x3ff
}

/// cl's extra COMM bytes for a common of `size` whose next common in C1's walk has `next` bytes (None: none).
pub fn bump(size: u32, next: Option<u32>) -> u32 {
    match next {
        Some(n) if n >= 0x1000 && size >= 0x2000 && size % 0x2000 < 0x40 => (65 - size % 64) / 2,
        _ => 0,
    }
}

/// LINK's alignment of a common: the next power of two of its size, at most 32.
pub fn align(size: u32) -> u32 {
    let mut a = 1;
    while a < size && a < 32 {
        a *= 2;
    }
    a
}

/// The positions of `keys` (buckets in the original's order) that can keep their names: the longest run that
/// ascends strictly with room for the renamed ones between them (bucket[j] - bucket[i] >= j - i, room before the
/// first and after the last).
pub fn strict_keep(keys: &[u32]) -> Vec<usize> {
    let n = keys.len();
    let mut best: Vec<Option<(usize, Option<usize>)>> = vec![None; n];
    for j in 0..n {
        let kj = keys[j] as i64;
        if !(kj >= j as i64 && kj + (n - 1 - j) as i64 <= 1023) {
            continue;
        }
        let mut cand = (1usize, None);
        for i in 0..j {
            if let Some((len, _)) = best[i] {
                if kj - keys[i] as i64 >= (j - i) as i64 && len + 1 > cand.0 {
                    cand = (len + 1, Some(i));
                }
            }
        }
        best[j] = Some(cand);
    }
    let Some(mut j) = (0..n).filter(|&i| best[i].is_some()).max_by_key(|&i| (best[i].unwrap().0, std::cmp::Reverse(i))) else { return vec![] };
    let mut keep = vec![j];
    while let Some(i) = best[j].unwrap().1 {
        keep.push(i);
        j = i;
    }
    keep.reverse();
    keep
}

/// The bucket window (lo, hi) each position not kept needs for its place between the kept ones.
pub fn windows(keys: &[u32], keep: &[usize]) -> Vec<(usize, u32, u32)> {
    let n = keys.len();
    let mut out = vec![];
    for j in 0..n {
        if keep.contains(&j) {
            continue;
        }
        let lo = keep.iter().rev().find(|&&i| i < j).map(|&i| keys[i] + (j - i) as u32).unwrap_or(j as u32);
        let hi = keep.iter().find(|&&i| i > j).map(|&i| keys[i] - (i - j) as u32).unwrap_or(1023 - (n - 1 - j) as u32);
        out.push((j, lo, hi));
    }
    out
}

/// The bucket window position `j` of a group needs for its place: between the kept names before and after it (the
/// position itself not counted as kept).
pub fn place_window(keys: &[u32], keep: &[usize], j: usize) -> (u32, u32) {
    let others: Vec<usize> = keep.iter().copied().filter(|&i| i != j).collect();
    let w = windows(keys, &others);
    w.iter().find(|x| x.0 == j).map(|x| (x.1, x.2)).unwrap_or((0, 1023))
}

/// For each common of the original by name: (its group's unit, the bucket window its place needs).
pub fn name_windows(gs: &[Group]) -> std::collections::HashMap<String, (String, u32, u32)> {
    let mut out = std::collections::HashMap::new();
    for g in gs {
        let keys: Vec<u32> = g.commons.iter().map(|c| bucket(&c.name)).collect();
        for (j, c) in g.commons.iter().enumerate() {
            let (lo, hi) = place_window(&keys, &g.keep, j);
            out.insert(c.name.clone(), (g.unit.clone(), lo, hi));
        }
    }
    out
}

/// One common of the original: its address, name, declared size, the unit whose object owns it (defines it
/// tentatively), its declaration's rank in that unit (earlier first; ties of a bucket: the newest first).
#[derive(Clone, Debug, PartialEq)]
pub struct Common {
    pub addr: u32,
    pub name: String,
    pub size: u32,
    pub unit: String,
    pub rank: u32,
}

/// A group of the original's common area (the commons one object owns), in the original's order.
#[derive(Debug, PartialEq)]
pub struct Group {
    pub unit: String,
    pub commons: Vec<Common>,
    /// the positions whose names can stay
    pub keep: Vec<usize>,
    /// (position, lo, hi): the renames, each with the bucket window its place needs
    pub renames: Vec<(usize, u32, u32)>,
    /// the positions where the order our names give (C1's walk) is not the original's
    pub name_order: Vec<usize>,
    /// the gaps the alignment and cl's bump along the original's order do not explain: (position, expected
    /// address of the next common)
    pub gaps: Vec<(usize, u32)>,
    /// commons that lie inside this group's run in the original but are another unit's in ours: (name, our unit)
    pub moved_in: Vec<(String, String)>,
}

/// The groups of the original's common area: the commons by owning unit, a short run of one unit between two runs of
/// another moved to that other unit (its object defined them tentatively; the reader's unit only declared them).
pub fn groups(commons: &[Common]) -> Vec<Group> {
    let mut seq: Vec<Common> = commons.to_vec();
    seq.sort_by_key(|c| c.addr);
    // runs of one unit in address order
    let mut runs: Vec<(String, Vec<usize>)> = vec![];
    for (k, c) in seq.iter().enumerate() {
        match runs.last_mut() {
            Some((u, v)) if *u == c.unit => v.push(k),
            _ => runs.push((c.unit.clone(), vec![k])),
        }
    }
    let mut biggest: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (u, v) in &runs {
        let b = biggest.entry(u.as_str()).or_default();
        *b = (*b).max(v.len());
    }
    let mut owner: Vec<String> = seq.iter().map(|c| c.unit.clone()).collect();
    let mut moved: Vec<(usize, String)> = vec![];
    for i in 1..runs.len().saturating_sub(1) {
        let (u, v) = &runs[i];
        if runs[i - 1].0 == runs[i + 1].0 && runs[i - 1].0 != *u && v.len() < biggest[u.as_str()] {
            for &k in v {
                owner[k] = runs[i - 1].0.clone();
                moved.push((k, u.clone()));
            }
        }
    }
    let mut order: Vec<String> = vec![];
    for o in &owner {
        if !order.contains(o) {
            order.push(o.clone());
        }
    }
    let mut out = vec![];
    for u in order {
        let idx: Vec<usize> = (0..seq.len()).filter(|&k| owner[k] == u).collect();
        let cs: Vec<Common> = idx.iter().map(|&k| seq[k].clone()).collect();
        let keys: Vec<u32> = cs.iter().map(|c| bucket(&c.name)).collect();
        let keep = strict_keep(&keys);
        let renames = windows(&keys, &keep);
        let mut walk: Vec<usize> = (0..cs.len()).collect();
        walk.sort_by_key(|&k| (keys[k], std::cmp::Reverse(cs[k].rank)));
        let name_order = (0..cs.len()).filter(|&k| walk[k] != k).collect();
        let mut gaps = vec![];
        for k in 0..cs.len().saturating_sub(1) {
            let (a, b) = (&cs[k], &cs[k + 1]);
            let al = align(b.size);
            let end = a.addr + a.size + bump(a.size, Some(b.size));
            let exp = end.div_ceil(al) * al;
            if exp != b.addr {
                gaps.push((k, exp));
            }
        }
        let moved_in = moved.iter().filter(|(k, _)| idx.contains(k)).map(|(k, from)| (seq[*k].name.clone(), from.clone())).collect();
        out.push(Group { unit: u, commons: cs, keep, renames, name_order, gaps, moved_in });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c1_buckets() {
        // the hash by hand: "a" = 97 -> fold16(97) = 97
        assert_eq!(bucket("a"), 97);
        // "ab": h = (97 >> 4) + 97 * 4 + 98 = 6 + 388 + 98 = 492
        assert_eq!(bucket("ab"), 492);
        let long = "gm_QueryStackOfTheWholeGameState";
        assert!(bucket(long) < 1024);
    }

    #[test]
    fn the_comm_bump() {
        // gm_QueryStack: an int[20488] (0x14020 bytes) before a common of 0x1000 bytes or more is written 0x14030
        assert_eq!(bump(0x14020, Some(0x1000)), 0x10);
        assert_eq!(bump(0x14020, Some(0xfff)), 0);
        assert_eq!(bump(0x14020, None), 0);
        assert_eq!(bump(0x14040, Some(0x2000)), 0);
        assert_eq!(bump(0x1000, Some(0x2000)), 0);
        assert_eq!((align(1), align(3), align(16), align(100)), (1, 4, 16, 32));
    }

    #[test]
    fn renames_and_their_windows() {
        let keys = [10, 5, 20, 30];
        let keep = strict_keep(&keys);
        assert_eq!(keep, [0, 2, 3]);
        assert_eq!(windows(&keys, &keep), [(1, 11, 19)]);
        assert_eq!(strict_keep(&[1, 2, 3]), [0, 1, 2]);
        // no room between 5 and 6 for one more name
        assert_eq!(place_window(&[10, 5, 20, 30], &[0, 2, 3], 1), (11, 19));
        assert_eq!(place_window(&[10, 5, 20, 30], &[0, 2, 3], 2), (12, 29));
        let keys = [5, 3, 6];
        let keep = strict_keep(&keys);
        assert_eq!(keep.len(), 2);
    }

    fn c(addr: u32, name: &str, size: u32, unit: &str, rank: u32) -> Common {
        Common { addr, name: name.into(), size, unit: unit.into(), rank }
    }

    #[test]
    fn groups_gaps_and_ownership() {
        // b's two commons ascend in bucket order, the gap after the 0x14020-byte array is cl's bump
        let (n1, n2) = if bucket("big") < bucket("tail") { ("big", "tail") } else { ("tail", "big") };
        let cs = vec![c(0x1000, "x", 4, "a", 0), c(0x1004, "lent", 4, "b", 0), c(0x1008, "y", 4, "a", 1),
                      c(0x2000, n1, 0x14020, "b", 0), c(0x16040, n2, 0x1000, "b", 1)];
        let gs = groups(&cs);
        assert_eq!(gs.iter().map(|g| g.unit.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        // `lent` lies inside a's run: a's object owns it
        assert_eq!(gs[0].commons.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["x", "lent", "y"]);
        assert_eq!(gs[0].moved_in, [("lent".to_string(), "b".to_string())]);
        assert!(gs[1].gaps.is_empty(), "{:?}", gs[1].gaps);
        assert!(gs[1].name_order.is_empty());
        // without the bump the next one would be expected at 0x16020
        let cs = vec![c(0x2000, n1, 0x14020, "b", 0), c(0x16040, n2, 0x100, "b", 1)];
        assert_eq!(groups(&cs)[0].gaps, [(0, 0x16020)]);
    }
}
