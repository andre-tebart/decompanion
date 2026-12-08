//! The data tooling (`dcp data map`, `dcp data commons`): a reading view of a unit's data and of the original's
//! common area.
//!
//! The model (data_model): every data declaration of the sources with an address (the scan's) joined with the facts
//! of its address: the `global` symbol M.data.site / .content / .draft placed (level, extent, section kind, size)
//! and the next start of any symbol after it (the room it has); the conflicts D1 / D4 / D5 at it.

use crate::error::{Error, Result};
use crate::cliread::{record, Tok};
use crate::project::Project;
use crate::store::{self, Claim};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

pub const CHECKS: [&str; 3] = ["D5", "D1", "D4"];

fn err(e: impl std::fmt::Display) -> Error {
    Error::runtime(e.to_string())
}

fn s(x: impl Into<String>) -> Tok {
    Tok::S(x.into())
}

// ------------------------------------------------------------------------------------------------ the model

#[derive(Clone)]
pub struct DataDef {
    pub unit: String,
    pub name: String,
    pub file: String,
    pub line: i64,
    pub kind: String, // def | extern
    pub addr: i64,
    pub statik: bool,
    pub level: String,   // the support of the `global` symbol at addr (reproduced / declared)
    pub extent: String,  // site / content / draft
    pub section: String, // data / rdata / bss / common, the object's section kind
    pub size: Option<i64>,
    pub next_start: Option<i64>,
    pub conflicts: Vec<(String, String)>, // (check, message) of the errors at it
    pub warnings: Vec<(String, String)>,  // (check, message) of the warnings at it
}

fn vstr(f: &Claim, k: &str) -> String {
    match f.value.get(k) {
        None | Some(serde_json::Value::Null) => "-".into(),
        Some(serde_json::Value::String(x)) => x.clone(),
        Some(v) => v.to_string(),
    }
}

/// Every data declaration of the current target with an address, joined with its facts (module docs).
pub fn data_model(p: &Project, scan: &crate::frontend::Scan) -> Result<Vec<DataDef>> {
    let db = p.store_path();
    let default = p.targets[0].name.clone();
    let mut out = vec![];
    for part in &scan.parts {
        for (file, line, unit, name, kind, addrs, _, statik, _, _, ts) in &part.data {
            let a = addrs.iter().find(|(t, _)| t.as_deref().unwrap_or(&default) == p.target_name).map(|x| x.1 as i64)
                .filter(|_| crate::srcscan::held_by(ts, &p.target_name));
            if let Some(a) = a {
                out.push(DataDef { unit: unit.clone(), name: name.clone(), file: file.clone(), line: *line, kind: kind.clone(), addr: a,
                                   statik: *statik, level: "-".into(), extent: "-".into(), section: "-".into(), size: None,
                                   next_start: None, conflicts: vec![], warnings: vec![] });
            }
        }
    }
    let img = crate::image(&p.target.path)?;
    let code: Vec<(i64, i64)> = img.sections.iter().filter(|s| s.holds_code()).map(|s| (s.va as i64, s.end() as i64)).collect();
    let syms = crate::with_db(&db, |c| store::claims_of(c, &db, "symbol", None, |_| true))?;
    let mut glob: HashMap<i64, Rc<Claim>> = HashMap::new();
    let mut starts: BTreeSet<i64> = BTreeSet::new();
    for f in syms.iter() {
        let sk = f.s("skind");
        if sk == Some("unknown.data") || code.iter().any(|&(lo, hi)| lo <= f.lo && f.lo < hi) {
            continue;
        }
        starts.insert(f.lo);
        if sk == Some("global") {
            glob.entry(f.lo).or_insert_with(|| f.clone());
        }
    }
    let mut by_addr: HashMap<i64, Vec<(String, String, String, String)>> = HashMap::new();
    for (sev, check, lo, _, msg, a, _) in crate::storedb::st_findings(&db, None, None)? {
        if CHECKS.contains(&check.as_str()) || check == "M.data.content" {
            by_addr.entry(lo).or_default().push((sev, check, msg, a));
        }
    }
    for d in &mut out {
        if let Some(g) = glob.get(&d.addr).filter(|_| d.kind == "def") {
            d.level = g.support.name().into();
            d.extent = vstr(g, "extent");
            d.section = vstr(g, "kind");
            d.size = Some(g.hi - g.lo);
        }
        d.next_start = starts.range(d.addr + 1..).next().copied();
        for (sev, check, msg, a) in by_addr.get(&d.addr).into_iter().flatten() {
            if *a == format!("src:{}:{}", d.file, d.line) || check == "D4" {
                let x = (check.clone(), msg.clone());
                if sev == "error" || sev == "bug" { d.conflicts.push(x) } else { d.warnings.push(x) }
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ the commands

fn scan_of(p: &Project) -> Result<Rc<crate::frontend::Scan>> {
    let tree = p.input_hash("src").map_err(err)?;
    crate::frontend::scan(&p.root.to_string_lossy(), tree.as_deref()).map_err(err)
}

/// `dcp data map [UNIT]`: (the lines, the exit status).
pub fn data_map(p: &crate::project::Project, unit: Option<String>, externs: bool) -> Result<(Vec<String>, i32)> {
    crate::storedb::st_open(&p.store_path())?;
    let model = data_model(p, &*scan_of(p)?)?;
    let mut out = vec![];
    let Some(unit) = unit.filter(|u| !u.is_empty()) else {
        let mut per: Vec<(&str, Vec<&DataDef>)> = vec![];
        for d in &model {
            match per.iter_mut().find(|x| x.0 == d.unit) {
                Some(x) => x.1.push(d),
                None => per.push((&d.unit, vec![d])),
            }
        }
        out.push(record(&[("target", s(p.target_name.clone())), ("units", Tok::I(per.len() as i64)), ("declarations", Tok::I(model.len() as i64)),
                          ("conflicts", Tok::I(model.iter().map(|d| d.conflicts.len() as i64).sum()))]));
        per.sort_by_key(|x| x.1.iter().map(|d| d.addr).min());
        for (u, ds) in per {
            let defs: Vec<&&DataDef> = ds.iter().filter(|d| d.kind == "def").collect();
            let sec = |k: &str| defs.iter().filter(|d| d.section == k).count() as i64;
            let mut checks: BTreeMap<&str, usize> = BTreeMap::new();
            for d in &ds {
                for (c, _) in &d.conflicts {
                    *checks.entry(c).or_default() += 1;
                }
            }
            let checks = checks.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",");
            out.push(format!("  {}", record(&[("unit", s(u)), ("defs", Tok::I(defs.len() as i64)),
                                              ("externs", Tok::I(ds.iter().filter(|d| d.kind == "extern").count() as i64)), ("data", Tok::I(sec("data"))),
                                              ("rdata", Tok::I(sec("rdata"))), ("bss", Tok::I(sec("bss"))), ("common", Tok::I(sec("common"))),
                                              ("reproduced", Tok::I(defs.iter().filter(|d| d.level == "reproduced" || d.level == "observed").count() as i64)),
                                              ("findings", if checks.is_empty() { Tok::No } else { s(checks) })])));
        }
        return Ok((out, 0));
    };
    let mut ds: Vec<&DataDef> = model.iter().filter(|d| d.unit == unit && (d.kind == "def" || externs)).collect();
    ds.sort_by(|a, b| (a.addr, &a.file).cmp(&(b.addr, &b.file)));
    if ds.is_empty() {
        out.push(record(&[("unit", s(unit)), ("error", s("no data declarations with an address"))]));
        return Ok((out, 1));
    }
    out.push(record(&[("unit", s(unit)), ("declarations", Tok::I(ds.len() as i64))]));
    // the original's absolute memory operands (no register: D9's), target -> sites, for the rooms
    let img = crate::image(&p.target.path)?;
    let db = p.store_path();
    let mut into: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for f in crate::with_db(&db, |c| store::claims_of(c, &db, "ref", None, |f| f.s("rkind") == Some("operand")))? {
        if let Some(t) = f.value.get("to").and_then(|v| v.as_i64()) {
            into.entry(t).or_default().push(f.lo);
        }
    }
    for d in ds {
        let room = d.next_start.map(|n| n - d.addr);
        let over = match (d.size, room) { (Some(sz), Some(r)) if sz != 0 && sz > r => Some(sz - r), _ => None };
        // sizes are counts: decimal at any size (Tok::I prints 1 MB and more as an address)
        let oi = |x: Option<i64>| x.map(|n| Tok::S(n.to_string())).unwrap_or(Tok::No);
        out.push(format!("  {}", record(&[("at", Tok::I(d.addr)), ("name", s(d.name.clone())), ("kind", if d.kind != "def" { s(d.kind.clone()) } else { Tok::No }),
                                          ("section", s(d.section.clone())), ("size", oi(d.size)), ("room", oi(room)), ("over", oi(over)),
                                          ("level", s(d.level.clone())), ("by", s(d.extent.clone())), ("static", if d.statik { Tok::B(true) } else { Tok::No }),
                                          ("src", s(format!("{}:{}", d.file, d.line)))])));
        for (c, m) in &d.conflicts {
            out.push(format!("    {c}: {m}"));
        }
        // under the room: the addresses in it the original's code refers to, with their uses
        if let (Some(sz), Some(n)) = (d.size, d.next_start) {
            for (t, sites) in into.range(d.addr + sz..n) {
                let users = sites.iter().filter(|&&x| crate::rules::bare_operand(&img, x, *t)).count();
                if users > 0 {
                    out.push(format!("    {}", record(&[("room_ref", Tok::I(*t)), ("off", s(format!("+{:#x}", t - d.addr))), ("users", Tok::I(users as i64))])));
                }
            }
        }
    }
    Ok((out, 0))
}

/// The original's commons of the data model: the tentative definitions the common area holds (their declared sizes;
/// a declaration's line as its rank).
pub fn commons_of(model: &[DataDef]) -> Vec<crate::commons::Common> {
    model.iter().filter(|d| d.kind == "def" && d.section == "common")
        .map(|d| crate::commons::Common { addr: d.addr as u32, name: d.name.clone(), size: d.size.unwrap_or(0) as u32, unit: d.unit.clone(),
                                          rank: d.line as u32 })
        .collect()
}

/// `dcp data commons [UNIT]` (commons.rs): the original's common area by group (the unit whose object owns each
/// common), each group's names against C1's bucket order: the renames its order needs (with the bucket window of
/// each), where our names' order is not the original's, the gaps the alignment and cl's COMM bump do not explain,
/// the commons another unit's object owned in the original. With a unit or `verbose`: one row per common.
pub fn data_commons(p: &crate::project::Project, unit: Option<String>, verbose: bool) -> Result<(Vec<String>, i32)> {
    crate::storedb::st_open(&p.store_path())?;
    let model = data_model(p, &*scan_of(p)?)?;
    let cs = commons_of(&model);
    let gs = crate::commons::groups(&cs);
    let sum = |f: &dyn Fn(&crate::commons::Group) -> usize| gs.iter().map(f).sum::<usize>() as i64;
    let mut out = vec![record(&[("target", s(p.target_name.clone())), ("commons", Tok::I(cs.len() as i64)), ("groups", Tok::I(gs.len() as i64)),
                                ("renames", Tok::I(sum(&|g| g.renames.len()))), ("name_order", Tok::I(sum(&|g| g.name_order.len()))),
                                ("gaps", Tok::I(sum(&|g| g.gaps.len()))), ("moved", Tok::I(sum(&|g| g.moved_in.len())))])];
    let unit = unit.filter(|u| !u.is_empty());
    if let Some(u) = &unit {
        if !gs.iter().any(|g| &g.unit == u) {
            out.push(record(&[("unit", s(u.clone())), ("error", s("no commons of this unit in the original's common area"))]));
            return Ok((out, 1));
        }
    }
    for g in gs.iter().filter(|g| unit.as_ref().is_none_or(|u| &g.unit == u)) {
        out.push(format!("  {}", record(&[("group", s(g.unit.clone())), ("start", Tok::I(g.commons[0].addr as i64)), ("n", Tok::I(g.commons.len() as i64)),
                                          ("renames", Tok::I(g.renames.len() as i64)), ("name_order", Tok::I(g.name_order.len() as i64)),
                                          ("gaps", Tok::I(g.gaps.len() as i64))])));
        for (n, from) in &g.moved_in {
            out.push(format!("    note: {n} (ours: {from}'s) lies in {}'s group in the original: {}'s object defined it tentatively", g.unit, g.unit));
        }
        for &(k, exp) in &g.gaps {
            let (a, b) = (&g.commons[k], &g.commons[k + 1]);
            out.push(format!("    gap: {} ({:#x} bytes) -> {}: expected at {exp:#x}, the original has {:#x}", a.name, a.size, b.name, b.addr));
        }
        if unit.is_none() && !verbose {
            continue;
        }
        for (k, c) in g.commons.iter().enumerate() {
            let rename = g.renames.iter().find(|r| r.0 == k).map(|r| s(format!("{}..{}", r.1, r.2))).unwrap_or(Tok::No);
            let next = g.commons.get(k + 1).map(|n| n.size);
            let b = crate::commons::bump(c.size, next);
            out.push(format!("    {}", record(&[("at", Tok::I(c.addr as i64)), ("name", s(c.name.clone())), ("size", s(c.size.to_string())),
                                                ("bucket", Tok::I(crate::commons::bucket(&c.name) as i64)), ("rename", rename),
                                                ("name_order", if g.name_order.contains(&k) { Tok::B(true) } else { Tok::No }),
                                                ("bump", if b > 0 { s(format!("+{b}")) } else { Tok::No })])));
        }
    }
    Ok((out, 0))
}

#[cfg(test)]
mod tests {
    /// An object's size runs to the next symbol, padding included: the least size drops what the alignment of that
    /// end may have added (at most 7 bytes at an 8-aligned end).
    #[test]
    fn least_size() {
        use crate::rules::least;
        assert_eq!(least(Some(0x10), 8), 1); // int x = 0; followed by an 8-aligned symbol
        assert_eq!(least(Some(0x10), 6), 5); // ends at 0x16: 2-aligned, at most 1 byte padding
        assert_eq!(least(Some(0x11), 6), 6); // ends at an odd offset: no padding
        assert_eq!(least(None, 8), 8);
    }

    /// M.data.content: `float x = 1.75f;` whose next symbol is 8-aligned has an object size of 8 (4 bytes of padding)
    /// and a least size of 1: every zero byte from byte 1 on may be padding and is masked.
    #[test]
    fn content_masks_possible_padding() {
        use crate::rules::{least, padding_masked};
        let data = [0, 0, 0xe0, 0x3f, 0, 0, 0, 0]; // 1.75f, then 4 zero bytes of padding
        assert_eq!(padding_masked(&data, &[0; 8], least(Some(0x18), 8) as usize), [0, 1, 0, 0, 1, 1, 1, 1]);
        let data2 = [0, 0, 0xe0, 0x3f, 0, 0, 0, 0x40]; // a nonzero byte in the possible padding is the symbol's own: compared
        assert_eq!(padding_masked(&data2, &[0; 8], 1)[7], 0);
    }
}
