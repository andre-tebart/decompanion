//! The full link of a target (`dcp link`; `classify` sorts the unresolved externals): every object of the target through the toolchain's linker.

use crate::error::Result;
use crate::fsmemo;
use crate::project::{native_path, sha256_parts, Project};
use crate::store::{self, canon, Claim};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

pub const CLASSES: [&str; 5] = ["data", "renames", "aliases", "undrafted", "other"];

#[derive(Default)]
pub struct LinkReport {
    pub target: String,
    pub ok: bool,
    pub skipped: String,
    pub objects: usize,
    /// the functions of the sources with an address of the image that /OPT:REF discarded (dropped_lines)
    pub dropped: Vec<String>,
    pub unresolved: Vec<(String, Vec<String>)>, // class -> lines, in CLASSES order
    pub errors: Vec<String>,
    pub notes: Vec<String>,
    pub out: String,
    pub cached: bool,
    pub ms: i64,
    /// the linked game objects (unit, path) and the link map: the record layout check reads them (layoutcheck.rs)
    pub linked: Vec<(String, String)>,
    pub map: String,
    /// what the target's view of its units compiles that its image has no address of (unaddressed)
    pub unaddressed: Vec<Unaddressed>,
    /// the functions of `unaddressed` our link kept (kept_lines)
    pub kept: Vec<String>,
}

/// One unit's part of what the target's compile holds and the target's image does not: the functions and data its
/// view of the unit's file defines without an address of the target (a datum no other declaration maps either).
#[derive(Default, Debug, PartialEq)]
pub struct Unaddressed {
    pub unit: String,
    pub file: String,
    pub functions: Vec<String>,
    pub data: Vec<String>,
}

/// The per-target fact: for each unit of the target (plan.rs), the functions its view of the file defines without an
/// address of the target (an unlinked one excepted: its comment says so) and the data it defines without one whose
/// name no other declaration of the target maps (`mapped`). Units with none are left out.
pub fn unaddressed(scan: &crate::frontend::Scan, tus: &[crate::plan::Tu], target: &str, default: &str, mapped: &HashSet<String>) -> Vec<Unaddressed> {
    let by_file: HashMap<&str, &crate::srcscan::FilePart> = scan.parts.iter().map(|p| (p.rel.as_str(), &**p)).collect();
    let addr = |a: &[(Option<String>, u64)]| a.iter().any(|(t, _)| t.as_deref().unwrap_or(default) == target);
    let mut out = vec![];
    for t in tus {
        let Some(part) = by_file.get(t.file.as_str()) else { continue };
        let functions: Vec<String> = part.functions.iter()
            .filter(|f| crate::srcscan::held_by(&f.1 .3, target) && !f.0 .5 && !addr(&f.0 .4)).map(|f| f.0 .3.clone()).collect();
        let data: Vec<String> = part.data.iter()
            .filter(|d| d.4 == "def" && crate::srcscan::held_by(&d.10, target) && !addr(&d.5) && !mapped.contains(&d.3)).map(|d| d.3.clone()).collect();
        if !functions.is_empty() || !data.is_empty() {
            out.push(Unaddressed { unit: t.unit.clone(), file: t.file.clone(), functions, data });
        }
    }
    out
}

/// After a link: the functions of `unaddressed` the link map holds in their unit's object (something references
/// them, so /OPT:REF kept them): code the target's image does not have. `unit_of`: object file name -> unit.
pub fn kept_lines(map_text: &str, unaddressed: &[Unaddressed], unit_of: &dyn Fn(&str) -> Option<String>, target: &str) -> Vec<String> {
    let mut linked: HashMap<(String, String), u32> = HashMap::new();
    for (va, _, name, obj) in crate::debugger::map_rows(map_text).0 {
        if let Some(u) = unit_of(&obj) {
            linked.entry((u, crate::debugger::c_name(&name))).or_insert(va);
        }
    }
    let mut out = vec![];
    for u in unaddressed {
        for f in &u.functions {
            if let Some(va) = linked.get(&(u.unit.clone(), f.clone())) {
                out.push(format!("{f} ({}): linked at {va:#010x}, something of ours references it; {target}'s image has no address of it", u.file));
            }
        }
    }
    out
}

/// A unit the target's image holds (image_units): its file, the evidence (`code` at the least function address of
/// the target, else `data`), its address, and for a unit of data only where its data lies among the code units'.
#[derive(Debug, PartialEq)]
pub struct ImageUnit {
    pub file: String,
    pub kind: &'static str,
    pub at: i64,
    pub note: String,
}

/// The units a target's image holds, from the address comments of every unit file, in the image's order: the units
/// with code by their least function address; a unit of data only (its code all removed by /OPT:REF) by where its
/// data lies among the code units' data, per section (`sections`: name, lo, hi): after the code unit with the last
/// data before its own, before the one with the first data after it. Data: the data definitions with an address of
/// the target and the image's literals (`lits`: address, its first user's address: the unit of that function's;
/// `held`: a literal a unit without code holds, by its object: that unit's). Sections that disagree are named; the
/// unit is then placed by the first of them (by its lowest address). A unit no section of whose data lies among the
/// code units' data follows them all.
pub fn image_units(scan: &crate::frontend::Scan, target: &str, default: &str, sections: &[(String, i64, i64)], lits: &[(i64, i64)],
                   held: &[(i64, String)]) -> Vec<ImageUnit> {
    let addr = |a: &[(Option<String>, u64)]| a.iter().find(|(t, _)| t.as_deref().unwrap_or(default) == target).map(|x| x.1 as i64);
    let section = |a: i64| sections.iter().find(|s| s.1 <= a && a < s.2).map(|s| s.0.as_str()).unwrap_or("");
    let mut code: Vec<(String, i64)> = vec![];
    let mut data_only: Vec<String> = vec![];
    let mut fns: Vec<(i64, &str)> = vec![];
    // file -> its data: (section, address)
    let mut data: HashMap<&str, Vec<(&str, i64)>> = HashMap::new();
    for part in scan.parts.iter().filter(|p| p.rel.starts_with("src/") && p.rel.ends_with(".c")) {
        let fs: Vec<i64> = part.functions.iter().filter_map(|f| addr(&f.0 .4)).collect();
        let ds: Vec<(&str, i64)> = part.data.iter().filter(|d| d.4 == "def").filter_map(|d| addr(&d.5)).map(|a| (section(a), a)).collect();
        match fs.iter().min() {
            Some(&c) => code.push((part.rel.clone(), c)),
            None if !ds.is_empty() || held.iter().any(|h| h.1 == part.rel) => data_only.push(part.rel.clone()),
            None => continue,
        }
        fns.extend(fs.iter().map(|&a| (a, part.rel.as_str())));
        data.entry(part.rel.as_str()).or_default().extend(ds);
    }
    fns.sort();
    let held_at: HashMap<i64, &str> = held.iter().filter(|h| data_only.contains(&h.1)).map(|h| (h.0, h.1.as_str())).collect();
    for &(lo, first) in lits {
        let file = held_at.get(&lo).copied().or_else(|| fns[..fns.partition_point(|f| f.0 <= first)].last().map(|f| f.1));
        if let Some(f) = file {
            data.entry(f).or_default().push((section(lo), lo));
        }
    }
    code.sort_by_key(|x| x.1);
    let n = code.len();
    let name = |k: usize| crate::project::unit_stem(&code[k].0).to_string();
    // gap g: after code unit g - 1, before code unit g (0 ..= n); (gap, the address it is placed by, the unit, note)
    let mut placed: Vec<(usize, i64, String, i64, String)> = vec![];
    for f in data_only {
        let Some(own) = data.get(f.as_str()) else { continue };
        let mut secs: Vec<&str> = own.iter().map(|x| x.0).collect();
        secs.sort_by_key(|s| own.iter().filter(|x| x.0 == *s).map(|x| x.1).min());
        secs.dedup();
        // per section: (its lowest address, the gaps it allows lo..=hi: None when no code unit's data is there, the
        // text)
        let mut per: Vec<(&str, i64, Option<(usize, usize)>, String)> = vec![];
        for s in secs {
            let (lo, hi) = own.iter().filter(|x| x.0 == s).fold((i64::MAX, i64::MIN), |(l, h), x| (l.min(x.1), h.max(x.1)));
            let mut before: Option<(i64, usize)> = None;
            let mut after: Option<(i64, usize)> = None;
            for (k, (cf, _)) in code.iter().enumerate() {
                for &(_, a) in data.get(cf.as_str()).into_iter().flatten().filter(|x| x.0 == s) {
                    if a < lo && before.is_none_or(|b| a > b.0) {
                        before = Some((a, k));
                    }
                    if a > hi && after.is_none_or(|b| a < b.0) {
                        after = Some((a, k));
                    }
                }
            }
            let gaps = (before.is_some() || after.is_some()).then(|| (before.map(|b| b.1 + 1).unwrap_or(0), after.map(|b| b.1).unwrap_or(n)));
            let place = match (before, after) {
                (Some(b), Some(a)) => format!("between {} and {}", name(b.1), name(a.1)),
                (Some(b), None) => format!("after {}", name(b.1)),
                (None, Some(a)) => format!("before {}", name(a.1)),
                (None, None) => "no code unit's data there".to_string(),
            };
            let sec = if s.is_empty() { String::new() } else { format!("{s} ") };
            per.push((s, lo, gaps, format!("{sec}{lo:#x} {place}")));
        }
        let constrained: Vec<&(&str, i64, Option<(usize, usize)>, String)> = per.iter().filter(|x| x.2.is_some()).collect();
        let (g0, g1) = constrained.iter().filter_map(|x| x.2).fold((0, n), |(l, h), (a, b)| (l.max(a), h.min(b)));
        let mut note = per.iter().map(|x| x.3.clone()).collect::<Vec<_>>().join(", ");
        // no section's data among the code units' says nothing: after them all
        let (gap, by) = match constrained.first() {
            None => (n, per[0].1),
            Some(_) if constrained.iter().all(|x| x.2.is_some_and(|(a, b)| a <= b)) && g0 <= g1 => (g0, constrained[0].1),
            Some(first) => {
                note.push_str(&format!("; the sections disagree: placed by {}", if first.0.is_empty() { "the lowest address" } else { first.0 }));
                let (a, b) = first.2.unwrap();
                (a.min(b), first.1)
            }
        };
        placed.push((gap, by, f, by, note));
    }
    placed.sort();
    let mut out = vec![];
    let mut it = placed.into_iter().peekable();
    for g in 0..=n {
        while let Some((_, _, f, at, note)) = it.next_if(|x| x.0 == g) {
            out.push(ImageUnit { file: f, kind: "data", at, note });
        }
        if g < n {
            out.push(ImageUnit { file: code[g].0.clone(), kind: "code", at: code[g].1, note: String::new() });
        }
    }
    out
}

/// The notes of a target's units against its image (image_units): a unit the build links that the image shows no
/// trace of, a unit the image holds that the build does not link, and the image's units in its order when the
/// build's link order differs (always for a target other than the default one before its build is configured).
pub fn units_notes(image: &[ImageUnit], linked: Option<&[String]>, target: &str, default_target: bool) -> Vec<String> {
    let mut out = vec![];
    let held: Vec<&str> = image.iter().map(|x| x.file.as_str()).collect();
    if let Some(d) = linked {
        for f in d.iter().filter(|f| !held.contains(&f.as_str())) {
            out.push(format!("units: {target}'s image shows no trace of {f} (no function or datum of it has an address of {target})"));
        }
        for u in image.iter().filter(|x| !d.contains(&x.file)) {
            out.push(format!("units: {target}'s image holds {} of {} (at {:#010x}); the build does not link it", u.kind, u.file, u.at));
        }
        let order: Vec<&str> = d.iter().map(|s| s.as_str()).filter(|f| held.contains(f)).collect();
        if out.is_empty() && order == held {
            return out;
        }
    } else if default_target || image.is_empty() {
        return out;
    }
    let line = held.iter().map(|f| format!("\"{f}\"")).collect::<Vec<_>>().join(", ");
    let evidence = image.iter().map(|u| {
        if u.note.is_empty() { format!("{} {} {:#x}", u.file, u.kind, u.at) } else { format!("{} {} {:#x} ({})", u.file, u.kind, u.at, u.note) }
    }).collect::<Vec<_>>().join(", ");
    let why = if linked.is_some() { "the build's link order differs" } else { "the build is not configured" };
    out.push(format!("units of {target}'s image in its order: {line}  ({why}; evidence: {evidence})"));
    out
}

/// The image's literals for image_units: (address, its first user's address) of each (L.analyze's lit evidence), and
/// those a unit without an address of a function holds by its object's literals (layout::obj_literals): (address, its
/// file).
fn image_literals(x: &Ctx, root: &str, plan: &[crate::plan::Tu], tus: &HashMap<String, crate::compile::TuRow>)
                  -> Result<(Vec<(i64, i64)>, Vec<(i64, String)>), String> {
    let ev = x.facts("evidence")?;
    let lits = crate::layout::lits_of(&ev);
    let mut held = vec![];
    let mut at: HashMap<Vec<u8>, Vec<i64>> = HashMap::new();
    for l in &lits {
        at.entry(x.img.read(l.lo as u32, (l.hi - l.lo) as usize)).or_default().push(l.lo);
    }
    for t in plan.iter().filter(|t| t.first_addr().is_none()) {
        let Some(row) = tus.get(&t.unit).filter(|r| r.ok && !r.obj_hash.is_empty()) else { continue };
        let Some(o) = crate::object_if(&crate::compile::obj_path(root, &row.obj_hash)).map_err(|e| e.to_string())? else { continue };
        for (b, _) in crate::layout::obj_literals(&o.0) {
            held.extend(at.get(&b).into_iter().flatten().map(|&lo| (lo, t.file.clone())));
        }
    }
    Ok((lits.iter().map(|l| (l.lo, l.first)).collect(), held))
}

fn name_of(p: &str) -> String {
    Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// A C symbol's source name: `_f`, `_f@8` (stdcall) and `@f@8` (fastcall) are `f`.
fn undecorated(s: &str) -> &str {
    let s = s.strip_prefix('_').or_else(|| s.strip_prefix('@')).unwrap_or(s);
    match s.rfind('@') {
        Some(k) if k > 0 && s[k + 1..].chars().all(|c| c.is_ascii_digit()) && k + 1 < s.len() => &s[..k],
        _ => s,
    }
}

fn file_digest(p: &str) -> String {
    match std::fs::read(p) {
        Ok(d) => fsmemo::hex(&<sha2::Sha256 as sha2::Digest>::digest(&d)),
        Err(_) => "missing".into(),
    }
}

struct Ctx<'a> {
    p: &'a Project,
    root: String,
    db: String,
    img: Rc<crate::pe::Image>,
}

impl Ctx<'_> {
    fn facts(&self, kind: &str) -> Result<Vec<Rc<Claim>>, String> {
        crate::with_db(&self.db, |c| store::claims_of(c, &self.db, kind, None, |_| true)).map_err(|e| e.to_string())
    }

    /// The comp ids (prodid << 16 | build; 0 for a member without @comp.id) of an archive's COFF members (short
    /// import members left out), kept by its content hash in the store.
    fn archive_comp_ids(&self, path: &str) -> Result<BTreeSet<u32>, String> {
        let h = fsmemo::sha256(path).map_err(|e| format!("{path}: {e}"))?;
        let key = sha256_parts(&["archive.compids", "1", &h]);
        let hit: Option<BTreeSet<u32>> = crate::with_db(&self.db, |c| {
            use rusqlite::OptionalExtension;
            c.query_row("SELECT data FROM blob WHERE hash=?", [&key], |r| r.get::<_, Vec<u8>>(0)).optional()
        }).map_err(|e| e.to_string())?.and_then(|d| serde_json::from_slice(&d).ok());
        if let Some(ids) = hit {
            return Ok(ids);
        }
        let data = fsmemo::read_bytes(path).map_err(|e| format!("{path}: {e}"))?;
        let ids: BTreeSet<u32> = crate::coff::archive_members(&data)?.iter().filter(|(_, d)| !crate::coff::is_import_member(d))
            .filter_map(|(_, d)| crate::coff::Obj::parse(d).ok()).map(|o| o.comp_id().unwrap_or(0)).collect();
        let mut s = String::new();
        canon(&mut s, &json!(ids));
        crate::with_db(&self.db, |c| c.execute("INSERT OR IGNORE INTO blob (hash, kind, data) VALUES (?, 'archive.compids', ?)",
                                               rusqlite::params![key, s.as_bytes()]).map(|_| ())).map_err(|e| e.to_string())?;
        Ok(ids)
    }

    /// The five classes of the unresolved externals, one line per symbol.
    fn classify(&self, unresolved: &[String]) -> Result<Vec<(String, Vec<String>)>, String> {
        let starts: HashSet<i64> = self.facts("start")?.iter().map(|f| f.lo).collect();
        let names = self.facts("name")?;
        let mut registered: HashMap<String, BTreeSet<i64>> = HashMap::new();
        for f in &names {
            if matches!(f.s("origin"), Some("decl" | "export" | "entry")) {
                registered.entry(f.s("name").unwrap_or("").to_string()).or_default().insert(f.lo);
            }
        }
        let (mut data_names, mut func_at): (HashSet<String>, HashMap<i64, String>) = (HashSet::new(), HashMap::new());
        for f in self.facts("source")?.iter().filter(|f| &*f.rule == "L.src") {
            match f.s("what") {
                Some("func") => {
                    func_at.insert(f.lo, f.s("symbol").unwrap_or("").to_string());
                }
                Some("data") => {
                    data_names.insert(f.s("symbol").unwrap_or("").to_string());
                }
                _ => {}
            }
        }
        let (mut name_at, mut data_at): (HashMap<String, BTreeSet<i64>>, HashMap<i64, String>) = (HashMap::new(), HashMap::new());
        for f in names.iter().filter(|f| &*f.rule == "L.src") {
            let n = f.s("name").unwrap_or("").to_string();
            name_at.entry(n.clone()).or_default().insert(f.lo);
            if !func_at.contains_key(&f.lo) {
                data_at.entry(f.lo).or_insert(n);
            }
        }
        let src = self.p.input_hash("src")?.unwrap_or_default();
        let scan = crate::frontend::scan(&self.root, Some(&src))?;
        for part in &scan.parts {
            data_names.extend(part.data.iter().map(|d| d.3.clone()));
        }
        let mut out: BTreeMap<&str, Vec<String>> = CLASSES.iter().map(|c| (*c, vec![])).collect();
        let mut rest: Vec<(String, Vec<i64>)> = vec![];
        for u in unresolved {
            let cn = crate::coff::undecorate(u);
            let mut addrs: BTreeSet<i64> = name_at.get(&cn).cloned().unwrap_or_default();
            if let Some(v) = crate::srcscan::placeholder_whole(&cn) {
                addrs.insert(v as i64);
            }
            if let Some(&a) = addrs.iter().find(|a| func_at.get(a).is_some_and(|n| *n != cn)) {
                out.get_mut("renames").unwrap().push(format!("{u}  ->  {}  ({a:#010x})", func_at[&a]));
                continue;
            }
            if let Some(&a) = addrs.iter().find(|a| data_at.get(a).is_some_and(|n| *n != cn)) {
                // another name of a datum the sources define under one name: no object resolves it (no generated
                // alias object); one name per datum, or a view, which is a macro and no symbol
                let d = &data_at[&a];
                out.get_mut("aliases").unwrap().push(format!("{u}  ->  {d}  ({a:#010x}; one name per datum: dcp rename {cn} {d}, or a view \
                                                              #define {cn} (*(T *)&{d}))"));
                continue;
            }
            if addrs.is_empty() {
                if let Some(r) = registered.get(&cn) {
                    addrs = r.clone();
                }
                // the image's name of a function the sources name otherwise (the user entry the CRT start-up calls,
                // an export, a declared name)
                if let Some(&a) = addrs.iter().find(|a| func_at.get(a).is_some_and(|n| *n != cn)) {
                    out.get_mut("renames").unwrap().push(format!("{u}  ->  {}  ({a:#010x}, the image's name {cn}: dcp rename {} {cn})", func_at[&a], func_at[&a]));
                    continue;
                }
            }
            let open_at: Vec<i64> = addrs.iter().copied().filter(|a| {
                !func_at.contains_key(a) && !data_at.contains_key(a)
                    && self.img.section_of(*a as u32).is_some_and(|s| starts.contains(a) || !s.holds_code())
            }).collect();
            if let Some(&a) = open_at.first() {
                let what = if starts.contains(&a) { "no source" } else { "no definition" };
                out.get_mut("undrafted").unwrap().push(format!("{u}  ({what} at {a:#010x} yet)"));
                continue;
            }
            if data_names.contains(&cn) {
                out.get_mut("data").unwrap().push(u.clone());
                continue;
            }
            rest.push((u.clone(), addrs.iter().copied().filter(|a| !func_at.contains_key(a)).collect()));
        }
        for (u, where_) in rest {
            out.get_mut("other").unwrap().push(match where_.first() {
                Some(a) => format!("{u}  (no source at {a:#010x})"),
                None => u,
            });
        }
        Ok(CLASSES.iter().map(|c| (c.to_string(), out.remove(c).unwrap())).collect())
    }

    /// What the image says about the library search order (LINK places library contributions in the order it
    /// searches the libraries), per source -> [(library key, rank)]: the import directory (`import_libs` in its
    /// descriptor order: LINK pulls each DLL's descriptor when it searches its import library first), every section
    /// (the first contribution of each library: its placed members, import thunks, library units), the Rich header
    /// (`lib_ids`: the comp ids only one library carries, rich_library_order). Facts to check and propose an order
    /// with, never the build's order.
    fn library_facts(&self, lib_units: &[(i64, String)], import_libs: &[String], lib_ids: &[(String, BTreeSet<u32>)], own: &BTreeSet<u32>)
                     -> Result<BTreeMap<String, Vec<(String, i64)>>, String> {
        let mut first: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
        if import_libs.len() > 1 {
            first.insert("import directory".into(), import_libs.iter().enumerate().map(|(k, l)| (name_of(l).to_lowercase(), k as i64)).collect());
        }
        let rich: Vec<u32> = self.img.rich().iter().map(|e| e.0 << 16 | e.1).collect();
        let by_rich = rich_library_order(&rich, lib_ids, own);
        if by_rich.len() > 1 {
            first.insert("Rich".into(), by_rich.iter().map(|(k, l)| (l.to_string(), *k as i64)).collect());
        }
        let seen = |k: String, at: i64, first: &mut BTreeMap<String, Vec<(String, i64)>>| {
            if let Some(sec) = self.img.section_of(at as u32) {
                let d = first.entry(sec.name.clone()).or_default();
                match d.iter_mut().find(|x| x.0 == k) {
                    Some(x) => x.1 = x.1.min(at),
                    None => d.push((k, at)),
                }
            }
        };
        for f in self.facts("unit")? {
            if let Some(l) = f.s("lib") {
                seen(l.to_lowercase(), f.lo, &mut first);
            }
        }
        let tc = crate::toolchain::Vc6;
        for f in self.facts("name")? {
            let n = f.s("name").unwrap_or("");
            if f.s("origin") == Some("import") && n.starts_with("thunk:") {
                seen(tc.import_library_name(n[6..].split('!').next().unwrap_or("")), f.lo, &mut first);
            }
        }
        for (lo, lib) in lib_units {
            seen(lib.to_lowercase(), *lo, &mut first);
        }
        Ok(first)
    }
}

/// The image's chains over the link's libraries (`facts`: source -> [(library key, rank)]): per source, the
/// libraries of the link it orders, by rank; only the ones that order two or more.
pub fn image_chains(libs: &[String], facts: &BTreeMap<String, Vec<(String, i64)>>) -> Vec<(String, Vec<String>)> {
    let keys: HashSet<String> = libs.iter().map(|l| name_of(l).to_lowercase()).collect();
    let mut out = vec![];
    for (src, d) in facts {
        let mut d = d.clone();
        d.sort_by_key(|x| x.1);
        let chain: Vec<String> = d.into_iter().map(|x| x.0).filter(|k| keys.contains(k)).collect();
        if chain.len() > 1 {
            out.push((src.clone(), chain));
        }
    }
    out
}

/// The libraries in an order every chain holds (each pair that follows one another in a chain is a precedence): a
/// topological sort that keeps the given order wherever the chains say nothing. None when the chains contradict each
/// other.
pub fn order_libraries(libs: &[String], chains: &[(String, Vec<String>)]) -> Option<Vec<String>> {
    let key = |x: &str| name_of(x).to_lowercase();
    let mut keys: Vec<String> = vec![];
    for x in libs {
        if !keys.contains(&key(x)) {
            keys.push(key(x));
        }
    }
    let pos: HashMap<&str, usize> = keys.iter().enumerate().map(|(i, k)| (k.as_str(), i)).collect();
    let mut succ: HashMap<&str, BTreeSet<&str>> = keys.iter().map(|k| (k.as_str(), BTreeSet::new())).collect();
    for (_, chain) in chains {
        let chain: Vec<&str> = chain.iter().filter_map(|k| pos.get_key_value(k.as_str()).map(|x| *x.0)).collect();
        for w in chain.windows(2) {
            succ.get_mut(w[0]).unwrap().insert(w[1]);
        }
    }
    let mut indeg: HashMap<&str, usize> = keys.iter().map(|k| (k.as_str(), 0)).collect();
    for a in &keys {
        for b in &succ[a.as_str()] {
            *indeg.get_mut(b).unwrap() += 1;
        }
    }
    let mut ready: Vec<&str> = keys.iter().map(|k| k.as_str()).filter(|k| indeg[k] == 0).collect();
    ready.sort_by_key(|k| pos[k]);
    let mut out: Vec<&str> = vec![];
    while !ready.is_empty() {
        let k = ready.remove(0);
        out.push(k);
        for b in &succ[k] {
            let d = indeg.get_mut(b).unwrap();
            *d -= 1;
            if *d == 0 {
                ready.push(b);
            }
        }
        ready.sort_by_key(|k| pos[k]);
    }
    if out.len() != keys.len() {
        return None;
    }
    let rank: HashMap<&str, usize> = out.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let mut libs = libs.to_vec();
    libs.sort_by_key(|x| rank[key(x).as_str()]);
    Some(libs)
}

/// The search order of the client's link line against the image: `libs` are the libraries of the link line in their
/// order, `needed` the import libraries of the image's DLLs no library of the link line provides. The image's chains
/// (`facts`, library_facts) are checked against the order and give the order the image implies, with the needed
/// libraries among them. The order against the import directory's descriptor order is an error: LINK pulls the
/// descriptors in the order it searches the import libraries, so the import directory would not be the image's. Any
/// other contradiction is a note: what a section's first contributions or the Rich order show can also come from
/// members the link does not pull as the original's did. (errors, notes)
pub fn library_search_order(libs: &[String], needed: &[String], facts: &BTreeMap<String, Vec<(String, i64)>>) -> (Vec<String>, Vec<String>) {
    let key = |x: &str| name_of(x).to_lowercase();
    let mut all: Vec<String> = libs.to_vec();
    all.extend(needed.iter().filter(|n| !libs.iter().any(|l| key(l) == key(n))).cloned());
    let chains = image_chains(&all, facts);
    let proposal = order_libraries(&all, &chains);
    let mut errors = vec![];
    let order = libs.iter().map(|l| key(l)).collect::<Vec<_>>().join(" < ");
    let mut notes = vec![format!("library order of the link line: {order}")];
    // the chains the order breaks: the first pair out of order of each, among the libraries of the link
    let at: HashMap<String, usize> = libs.iter().enumerate().map(|(i, l)| (key(l), i)).collect();
    let mut against = vec![];
    for (src, chain) in &chains {
        let ours: Vec<&String> = chain.iter().filter(|k| at.contains_key(*k)).collect();
        if let Some(w) = ours.windows(2).find(|w| at[w[0]] > at[w[1]]) {
            if src == "import directory" {
                errors.push(format!("the link line: {} before {}, but the image's import directory holds the descriptor of {} first (LINK pulls the \
                                     descriptors in the order it searches the import libraries)", w[1], w[0], w[0]));
            } else {
                against.push(format!("{src} ({} before {})", w[1], w[0]));
            }
        }
    }
    if !chains.is_empty() || !needed.is_empty() {
        let mut line = if chains.is_empty() {
            "library order of the image: no chain orders the libraries".to_string()
        } else {
            format!("library order of the image: {}", chains.iter().map(|(s, c)| format!("{s}: {}", c.join(" < "))).collect::<Vec<_>>().join("; "))
        };
        if !against.is_empty() {
            line += &format!("; ours against {}", against.join(", "));
        }
        match &proposal {
            Some(o) if !against.is_empty() || !errors.is_empty() || !needed.is_empty() => {
                line += &format!("; the image implies the search order {}", o.iter().map(|l| key(l)).collect::<Vec<_>>().join(" < "));
                if !needed.is_empty() {
                    line += &format!(" (with {}: the import libraries of the image's DLLs no library of the link line provides)",
                                     needed.iter().map(|n| key(n)).collect::<Vec<_>>().join(", "));
                }
            }
            Some(_) => {}
            None => line += "; the image's chains contradict each other: no order holds them all",
        }
        notes.push(line);
    }
    (errors, notes)
}

/// The functions the original's /OPT:REF removed (`/* removed by /OPT:REF: ... */`) that our link holds after all
/// (something of ours references them): one line each. The original had them and its link dropped them, so a
/// linked one is code the original does not have.
pub fn removed_but_linked(p: &Project, map_path: &str) -> Result<Vec<String>, String> {
    let Ok(text) = std::fs::read_to_string(map_path) else { return Ok(vec![]) };
    let src = p.input_hash("src")?.unwrap_or_default();
    let scan = crate::frontend::scan(&p.root.to_string_lossy(), Some(&src))?;
    let mut removed: Vec<(String, String, i64)> = vec![];
    for ((file, line, _, name, _, unlinked, what), (_, _, _, ts)) in scan.functions() {
        if *unlinked && crate::srcscan::REMOVED.is_match(what) && crate::srcscan::held_by(ts, &p.target_name) {
            removed.push((name.clone(), file.clone(), *line));
        }
    }
    if removed.is_empty() {
        return Ok(vec![]);
    }
    let map = crate::layoutcheck::map_addresses(&text);
    Ok(removed.into_iter().filter_map(|(n, f, l)| {
        map.get(&n).map(|va| format!("removed: {n} ({f}:{l}) is linked at {va:#010x}: the original's /OPT:REF removed it, so nothing of the \
                                       original references it; find our reference (dcp refs {n})"))
    }).collect())
}

/// One Rich entry of the original against the link's: (prodid, build, the original's count, ours).
pub type RichRow = (u32, u32, u32, u32);

/// The Rich entries of both images by (prodid, build): the original's in its order, then the ones only ours has in
/// ours. LINK counts every object it loads (library members /OPT:REF drops later included), so a count that differs
/// is an object too many or too few of that tool.
pub fn rich_rows(original: &[(u32, u32, u32)], ours: &[(u32, u32, u32)]) -> Vec<RichRow> {
    let count = |v: &[(u32, u32, u32)], p: u32, b: u32| v.iter().filter(|e| e.0 == p && e.1 == b).map(|e| e.2).sum::<u32>();
    let mut out: Vec<RichRow> = vec![];
    for e in original.iter().chain(ours) {
        if !out.iter().any(|r| r.0 == e.0 && r.1 == e.1) {
            out.push((e.0, e.1, count(original, e.0, e.1), count(ours, e.0, e.1)));
        }
    }
    out
}

/// `dcp rich` / `dcp link --rich`: the Rich header of the link (build/link/<target>/<exe>) against the original's,
/// one row per entry; (the lines, whether every count is the original's). None without a linked image.
pub fn rich_report(p: &Project) -> Result<Option<(Vec<String>, bool)>, String> {
    use crate::cliread::{record, Tok};
    let img = crate::image(&p.target.path).map_err(|e| e.to_string())?;
    let out = native_path(&format!("{}/build/link/{}/{}", p.root.to_string_lossy(), p.target_name, name_of(&p.target.path)));
    let Ok(data) = std::fs::read(&out) else { return Ok(None) };
    let ours = crate::pe::Image::parse(data)?;
    let rows = rich_rows(&img.rich(), &ours.rich());
    let tc = crate::toolchain::Vc6;
    let differ = rows.iter().filter(|r| r.2 != r.3).count();
    let mut lines = vec![record(&[("rich", Tok::S(p.target_name.clone())), ("entries", Tok::I(rows.len() as i64)), ("differ", Tok::I(differ as i64)),
                                  ("original_order", Tok::B(img.rich().iter().map(|e| (e.0, e.1)).eq(ours.rich().iter().map(|e| (e.0, e.1)))))])];
    for &(prodid, build, a, b) in &rows {
        let prod = tc.rich_product(prodid);
        let d = b as i64 - a as i64;
        lines.push(format!("  {}", record(&[("entry", Tok::S(format!("{prodid}.{build}"))), ("tool", Tok::S(prod.name)), ("original", Tok::I(a as i64)),
                                            ("ours", Tok::I(b as i64)), ("diff", if d == 0 { Tok::No } else { Tok::S(format!("{d:+}")) })])));
    }
    Ok(Some((lines, differ == 0)))
}

/// The libraries in the order a Rich header (`seq`: its comp ids, prodid << 16 | build, in its order) implies: LINK
/// lists the comp ids in reverse order of the first object that carries each, so a comp id only one library carries
/// (`libs`: each library's comp ids; the ids of our own objects and 0.0 left out) places that library, by its first
/// position from the end. (that position, library)
pub fn rich_library_order<'a>(seq: &[u32], libs: &'a [(String, BTreeSet<u32>)], own: &BTreeSet<u32>) -> Vec<(usize, &'a str)> {
    let unique = |l: &(String, BTreeSet<u32>)| -> Vec<u32> {
        l.1.iter().copied().filter(|c| *c != 0 && !own.contains(c) && !libs.iter().any(|o| o.0 != l.0 && o.1.contains(c))).collect()
    };
    let mut v: Vec<(usize, &str)> = libs.iter().filter_map(|l| {
        unique(l).iter().filter_map(|c| seq.iter().rposition(|x| x == c).map(|i| seq.len() - 1 - i)).min().map(|p| (p, l.0.as_str()))
    }).collect();
    v.sort();
    v
}

/// The Rich entries' order of our link against the image's (none when equal). LINK lists the comp ids in reverse
/// order of the first object that carries each, so a comp id only one library carries (`libs`: each library's comp
/// ids, packed prodid << 16 | build; the ids of our own objects and 0.0 left out) places that library in LINK's
/// search order: the order the image's Rich header implies for these libraries, against ours.
pub fn rich_order_note(image: &[(u32, u32, u32)], ours: &[(u32, u32, u32)], libs: &[(String, BTreeSet<u32>)], own: &BTreeSet<u32>) -> Option<String> {
    let seq = |r: &[(u32, u32, u32)]| -> Vec<u32> { r.iter().map(|e| e.0 << 16 | e.1).collect() };
    let (a, b) = (seq(image), seq(ours));
    if a == b {
        return None;
    }
    let text = |v: &[u32]| v.iter().map(|c| format!("{}.{}", c >> 16, c & 0xffff)).collect::<Vec<_>>().join(" ");
    let mut sa = a.clone();
    let mut sb = b.clone();
    sa.sort();
    sb.sort();
    let mut line = if sa == sb {
        format!("Rich order: ours {}; the image's {}", text(&b), text(&a))
    } else {
        "Rich: other entries than the image's (dcp rich)".to_string()
    };
    let (oa, ob) = (rich_library_order(&a, libs, own), rich_library_order(&b, libs, own));
    let names = |v: &[(usize, &str)]| v.iter().map(|x| x.1).collect::<Vec<_>>().join(" < ");
    let common: Vec<&str> = oa.iter().map(|x| x.1).filter(|n| ob.iter().any(|y| y.1 == *n)).collect();
    let ob_common: Vec<&str> = ob.iter().map(|x| x.1).filter(|n| common.contains(n)).collect();
    if common.len() > 1 && common != ob_common {
        line += &format!("; read backwards as LINK's load order, the comp ids only one library carries give the image's search order {} (ours: {}): \
                          the link line's library order gives it", names(&oa), names(&ob));
    }
    Some(line)
}

/// The linked image's headers (file bytes 0..SizeOfHeaders: the DOS header and stub, the Rich header, the PE file and
/// optional headers, the section table) against the image's: `the image's` when byte for byte, else the fields that
/// differ.
pub fn header_note(ours: &crate::pe::Image, image: &crate::pe::Image) -> String {
    let (x, y) = (&ours.data[..(ours.headers_size as usize).min(ours.data.len())], &image.data[..(image.headers_size as usize).min(image.data.len())]);
    if x == y {
        return format!("header: the image's ({} bytes byte for byte)", y.len());
    }
    let n = x.len().max(y.len());
    let differ: Vec<usize> = (0..n).filter(|&i| x.get(i) != y.get(i)).collect();
    let mut head = format!("header: {} of {} bytes differ", differ.len(), y.len());
    let u32_of = |d: &[u8], o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (pa, pb) = (u32_of(x, 0x3c).unwrap_or(0) as usize, u32_of(y, 0x3c).unwrap_or(0) as usize);
    let rich_label = {
        let (ra, rb) = (ours.rich(), image.rich());
        let key = |r: &[(u32, u32, u32)]| {
            let mut v = r.to_vec();
            v.sort();
            v
        };
        if ra == rb { "Rich".to_string() } else if key(&ra) == key(&rb) { "Rich entry order".to_string() } else { "Rich entries (dcp rich)".to_string() }
    };
    if pa != pb {
        head += &format!(": the PE header at {pa:#x} (the image's {pb:#x}), {rich_label}");
        return head;
    }
    let rich = image.rich_range().map(|(a, b)| ((a - image.base) as usize, (b - image.base) as usize));
    let rich_ours = ours.rich_range().map(|(a, b)| ((a - ours.base) as usize, (b - ours.base) as usize));
    let pe = pb;
    let opt = pe + 24;
    let optsz = y.get(pe + 20..pe + 22).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).unwrap_or(0xe0);
    let table = opt + optsz;
    const FILE: [(usize, usize, &str); 7] = [(4, 2, "Machine"), (6, 2, "NumberOfSections"), (8, 4, "TimeDateStamp"), (12, 4, "PointerToSymbolTable"),
                                             (16, 4, "NumberOfSymbols"), (20, 2, "SizeOfOptionalHeader"), (22, 2, "Characteristics")];
    const OPT: [(usize, usize, &str); 26] = [(0, 2, "Magic"), (2, 2, "LinkerVersion"), (4, 4, "SizeOfCode"), (8, 4, "SizeOfInitializedData"),
        (12, 4, "SizeOfUninitializedData"), (16, 4, "AddressOfEntryPoint"), (20, 4, "BaseOfCode"), (24, 4, "BaseOfData"), (28, 4, "ImageBase"),
        (32, 4, "SectionAlignment"), (36, 4, "FileAlignment"), (40, 4, "OperatingSystemVersion"), (44, 4, "ImageVersion"),
        (48, 4, "SubsystemVersion"), (52, 4, "Win32VersionValue"), (56, 4, "SizeOfImage"), (60, 4, "SizeOfHeaders"), (64, 4, "CheckSum"),
        (68, 2, "Subsystem"), (70, 2, "DllCharacteristics"), (72, 4, "SizeOfStackReserve"), (76, 4, "SizeOfStackCommit"),
        (80, 4, "SizeOfHeapReserve"), (84, 4, "SizeOfHeapCommit"), (88, 4, "LoaderFlags"), (92, 4, "NumberOfRvaAndSizes")];
    const SEC: [(usize, usize, &str); 10] = [(0, 8, "Name"), (8, 4, "VirtualSize"), (12, 4, "VirtualAddress"), (16, 4, "SizeOfRawData"),
        (20, 4, "PointerToRawData"), (24, 4, "PointerToRelocations"), (28, 4, "PointerToLinenumbers"), (32, 2, "NumberOfRelocations"),
        (34, 2, "NumberOfLinenumbers"), (36, 4, "Characteristics")];
    let value = |d: &[u8], o: usize, w: usize| -> String {
        match w {
            2 => d.get(o..o + 2).map(|b| format!("{:#x}", u16::from_le_bytes([b[0], b[1]]))).unwrap_or_else(|| "none".into()),
            4 => u32_of(d, o).map(|v| format!("{v:#x}")).unwrap_or_else(|| "none".into()),
            _ => d.get(o..o + w).map(|b| format!("{:?}", String::from_utf8_lossy(b).trim_end_matches('\0'))).unwrap_or_else(|| "none".into()),
        }
    };
    // the fields an option of the link sets (/SUBSYSTEM, /DLL, /BASE): the option that gives the image's value
    let declares = |name: &str, o: usize| -> String {
        let dll_bit = |d: &[u8]| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) & 0x2000);
        match name {
            "ImageBase" => u32_of(y, o).map(|b| format!(": the link's /BASE:{b:#x} gives it")).unwrap_or_default(),
            "Subsystem" => format!(": the link's /SUBSYSTEM gives it (the image is {})", image.kind()),
            "Characteristics" if dll_bit(x) != dll_bit(y) => format!(": the link's /DLL gives it (the image is {})", image.kind()),
            _ => String::new(),
        }
    };
    let field = |name: String, o: usize, w: usize| format!("{name} (ours {}, the image's {}{})", value(x, o, w), value(y, o, w), declares(&name, o));
    let in_rich = |i: usize| rich.is_some_and(|(a, b)| a <= i && i < b) || rich_ours.is_some_and(|(a, b)| a <= i && i < b);
    let mut labels: Vec<String> = vec![];
    for &i in &differ {
        let l = if in_rich(i) {
            rich_label.clone()
        } else if i < 0x40 {
            "DOS header".into()
        } else if i < pe {
            "DOS stub".into()
        } else if i < pe + 4 {
            "PE signature".into()
        } else if i < opt {
            FILE.iter().find(|f| pe + f.0 <= i && i < pe + f.0 + f.1).map(|f| field(f.2.into(), pe + f.0, f.1)).unwrap_or_default()
        } else if i < opt + 96 {
            OPT.iter().find(|f| opt + f.0 <= i && i < opt + f.0 + f.1).map(|f| field(f.2.into(), opt + f.0, f.1)).unwrap_or_default()
        } else if i < table {
            let k = (i - opt - 96) / 8;
            let o = opt + 96 + 8 * k + if (i - opt - 96) % 8 < 4 { 0 } else { 4 };
            let what = if o == opt + 96 + 8 * k { "address" } else { "size" };
            field(format!("{} directory {what}", crate::pe::DIRECTORY_NAMES.get(k).copied().unwrap_or("?")), o, 4)
        } else if i < table + 40 * image.sections.len().max(ours.sections.len()) {
            let k = (i - table) / 40;
            let s = image.sections.get(k).or(ours.sections.get(k)).map(|s| s.name.clone()).unwrap_or_default();
            let f = SEC.iter().find(|f| table + 40 * k + f.0 <= i && i < table + 40 * k + f.0 + f.1).unwrap();
            field(format!("section {s} {}", f.2), table + 40 * k + f.0, f.1)
        } else {
            "the padding after the section table".into()
        };
        if !labels.contains(&l) {
            labels.push(l);
        }
    }
    if x.len() != y.len() {
        labels.push(format!("{} bytes of headers (the image's {})", x.len(), y.len()));
    }
    format!("{head}: {}", labels.join(", "))
}

/// A data member of an archive of the link line: an object of COMDAT data only (no code, no relocations, every section a
/// COMDAT that defines one external), GUID libraries (dxguid.lib, strmiids.lib) for one, whose data the image holds.
pub struct DataMember {
    pub lib: String,
    pub member: String,
    pub comp: Option<u32>,
    /// the image's data in its order: (the address, the member's (section number, symbol) of those bytes: several
    /// when the member defines the same bytes under several names)
    pub data: Vec<(u32, Vec<(usize, String)>)>,
}

/// The data members of an archive (none for an import library): each datum of at least 8 bytes that the image's
/// initialised data hold exactly once, by its address. Read from the archive and the image only; the link takes the
/// archive unchanged.
pub fn data_members(img: &crate::pe::Image, archive: &str) -> Result<Vec<DataMember>, String> {
    let bytes = fsmemo::read_bytes(archive).map_err(|e| format!("{archive}: {e}"))?;
    let members = crate::coff::archive_members(&bytes)?;
    if members.iter().any(|(_, d)| crate::coff::is_import_member(d)) {
        return Ok(vec![]);
    }
    let datas: Vec<&crate::pe::Section> = img.sections.iter().filter(|s| !s.holds_code() && !s.uninitialized()).collect();
    let mut out = vec![];
    'member: for (member, d) in &members {
        let Ok(o) = crate::coff::Obj::parse(d) else { continue };
        let mut at: BTreeMap<u32, Vec<(usize, String)>> = BTreeMap::new();
        for k in 1..o.sections.len() {
            let s = &o.sections[k];
            if s.discard() || s.chars & 0x0200_0000 != 0 {
                continue; // .drectve, .debug$S
            }
            if s.code() || !s.relocs.is_empty() || s.chars & 0x1000 == 0 {
                continue 'member;
            }
            let Some(d) = s.data.as_deref().filter(|d| d.len() >= 8) else { continue };
            let Some(sym) = o.symbols.iter().find(|s| s.secnum as usize == k && s.cls == 2) else { continue 'member };
            let mut hits = vec![];
            for sec in &datas {
                hits.extend(memchr::memmem::find_iter(img.section_data(sec), d).map(|p| sec.va + p as u32).take(2));
            }
            if let [va] = hits.as_slice() {
                at.entry(*va).or_default().push((k, sym.name.clone()));
            }
        }
        if !at.is_empty() {
            out.push(DataMember { lib: name_of(archive), member: member.rsplit(['/', '\\']).next().unwrap_or(member).to_string(), comp: o.comp_id(),
                                  data: at.into_iter().collect() });
        }
    }
    Ok(out)
}

/// The positions (into `v`) of a longest strictly increasing subsequence of `v`.
fn increasing_run(v: &[u32]) -> Vec<usize> {
    let (mut tails, mut prev): (Vec<usize>, Vec<Option<usize>>) = (vec![], vec![None; v.len()]);
    for i in 0..v.len() {
        let j = tails.partition_point(|&t| v[t] < v[i]);
        prev[i] = j.checked_sub(1).map(|j| tails[j]);
        if j == tails.len() {
            tails.push(i);
        } else {
            tails[j] = i;
        }
    }
    let mut out = vec![];
    let mut at = tails.last().copied();
    while let Some(i) = at {
        out.push(i);
        at = prev[i];
    }
    out.reverse();
    out
}

/// After the link: one note per data member of an archive of the link line (data_members), the linked image's placement of
/// the image's data against the image's. `map`: the link map's symbols (decorated name -> (address, object)).
/// LINK places the data an object contributes in its section order, so the image's order comes from the objects that
/// define the data: the member's own section order (a name of the same bytes picks another section: the note says
/// which), another build of the library (the Rich entry tells), or a unit of ours that defines them in the image's
/// order (VC6 places a unit's data in definition order: INITGUID / DEFINE_GUID). No byte of the image is linked.
pub fn data_member_notes(m: &DataMember, map: &HashMap<String, (u32, String)>, rich: &[(u32, u32, u32)]) -> String {
    let n = m.data.len();
    let what = format!("data of {} ({})", m.lib, m.member);
    // per address of the image: the linked name of those bytes (the first the map has) and its address
    let linked: Vec<Option<(&str, u32, bool)>> = m.data.iter().map(|(_, alts)| {
        alts.iter().find_map(|(_, s)| map.get(s).map(|(va, obj)| (s.as_str(), *va, !obj.contains(':'))))
    }).collect();
    let nl = linked.iter().flatten().count();
    let at = m.data.iter().zip(&linked).filter(|(d, l)| l.is_some_and(|l| l.1 == d.0)).count();
    let own = linked.iter().flatten().filter(|l| l.2).count();
    let rich_text = m.comp.map(|c| {
        let (prodid, build) = (c >> 16, c & 0xffff);
        if rich.iter().any(|e| e.0 == prodid && e.1 == build) {
            format!("Rich {prodid}.{build} the image's")
        } else {
            let others: Vec<String> = rich.iter().filter(|e| e.0 == prodid).map(|e| format!("{prodid}.{}", e.1)).collect();
            if others.is_empty() {
                format!("Rich {prodid}.{build} not in the image's Rich header")
            } else {
                format!("Rich {prodid}.{build}, the image's {}: the image was linked with that build of the library", others.join(", "))
            }
        }
    });
    let mut parts: Vec<String> = vec![];
    if at == n {
        parts.push(format!("{what}: the image's {n} at the image's addresses"));
    } else {
        let vas: Vec<(usize, u32)> = linked.iter().enumerate().filter_map(|(i, l)| l.map(|l| (i, l.1))).collect();
        let run = increasing_run(&vas.iter().map(|v| v.1).collect::<Vec<_>>());
        let mut line = format!("{what}: {nl} of the image's {n} linked, {at} at the image's addresses, {} in the image's order", run.len());
        if let Some(&(i, va)) = vas.iter().enumerate().find(|(j, _)| !run.contains(j)).map(|(_, v)| v) {
            line += &format!("; first out of order: {} at {va:#x} (the image's {:#x})", crate::debugger::c_name(linked[i].unwrap().0), m.data[i].0);
        }
        parts.push(line);
        // the member's section order with one name per address: the smallest section after the one before
        let mut prev = 0usize;
        let mut picks: Vec<(usize, &str)> = vec![];
        for (i, (_, alts)) in m.data.iter().enumerate() {
            match alts.iter().filter(|a| a.0 > prev).min_by_key(|a| a.0) {
                Some(a) => {
                    prev = a.0;
                    picks.push((i, &a.1));
                }
                None => break,
            }
        }
        if picks.len() == n {
            let other: Vec<String> = picks.iter().filter_map(|&(i, s)| linked[i].filter(|l| l.0 != s)
                .map(|l| format!("{} for {} (the same bytes)", crate::debugger::c_name(s), crate::debugger::c_name(l.0)))).collect();
            if !other.is_empty() {
                parts.push(format!("the member's section order is the image's with {}", other.join(", ")));
            }
        } else {
            parts.push("the member's section order is not the image's: another build of the library, or a unit of ours defining \
                        them in the image's order".into());
        }
    }
    if own > 0 {
        parts.push(format!("{own} defined by our objects"));
    }
    parts.extend(rich_text);
    parts.join("; ")
}

/// The unresolved `__imp_` symbols of the link that name an import of the image (`__imp__f@8`: the import f or
/// `_f@8`), as one error per DLL. `libs`: DLL lower case -> the library of the link line that provides it (its
/// library defines none of them).
pub fn unresolved_imports(unresolved: &[String], imports: &[crate::pe::Import], libs: &HashMap<String, String>) -> Vec<String> {
    let mut per: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for u in unresolved {
        let Some(sym) = u.strip_prefix(crate::coff::IMPORT_PREFIX) else { continue };
        let plain = crate::coff::undecorate(sym);
        let Some(i) = imports.iter().find(|i| i.name.as_deref().is_some_and(|n| n == sym || n == plain)) else { continue };
        per.entry(i.dll.clone()).or_default().push(u);
    }
    let tc = crate::toolchain::Vc6;
    per.into_iter().map(|(dll, syms)| {
        let more = if syms.len() > 8 { format!(" (+{} more)", syms.len() - 8) } else { String::new() };
        let list = format!("{}{more}", syms.iter().take(8).copied().collect::<Vec<_>>().join(", "));
        let name = tc.import_library_name(&dll);
        match libs.get(&dll.to_lowercase()) {
            Some(lib) => format!("the import library of {dll} ({lib}) defines none of {} unresolved import symbol(s): {list}", syms.len()),
            None => format!("no library of the link line provides {dll} ({} unresolved import symbol(s): {list}): the build links no {name}", syms.len()),
        }
    }).collect()
}

/// After the link: the linked image's resources against the image's, one note (none when neither has any). A
/// resource is its path (type / name / language) and its data; the count of the entries only one side has and of
/// the ones of both with other data. With the same entries the blocks are compared, each with its data entries
/// relative to the block (Resources::relative): `the image's` is the block byte for byte, else the bytes that
/// differ and the first of them.
pub fn resource_notes(ours: Result<Option<crate::pe::Resources>, String>, image: Result<Option<crate::pe::Resources>, String>) -> Vec<String> {
    use crate::pe::Resources;
    let size = |r: &Resources| format!("{} entries, {} bytes", r.entries.len(), r.data_bytes());
    let (ours, image) = match (ours, image) {
        (Err(e), _) => return vec![format!("resources: ours: {e}")],
        (_, Err(e)) => return vec![format!("resources: the image's: {e}")],
        (Ok(a), Ok(b)) => (a, b),
    };
    let (a, b) = match (ours, image) {
        (None, None) => return vec![],
        (None, Some(b)) => return vec![format!("resources: none (the image's: {})", size(&b))],
        (Some(a), None) => return vec![format!("resources: {} (the image has none)", size(&a))],
        (Some(a), Some(b)) => (a, b),
    };
    let by_path = |r: &Resources| -> HashMap<Vec<String>, Vec<u8>> {
        r.entries.iter().map(|e| (e.path.clone(), r.data(e).to_vec())).collect()
    };
    let (ma, mb) = (by_path(&a), by_path(&b));
    let only_image = mb.keys().filter(|k| !ma.contains_key(*k)).count();
    let only_ours = ma.keys().filter(|k| !mb.contains_key(*k)).count();
    let other = ma.iter().filter(|(k, d)| mb.get(*k).is_some_and(|e| e != *d)).count();
    if only_image + only_ours + other == 0 {
        let order = a.entries.iter().map(|e| &e.path).eq(b.entries.iter().map(|e| &e.path));
        let (ra, rb) = (a.relative(), b.relative());
        if order && ra == rb {
            return vec![format!("resources: the image's ({}, a block of {} bytes byte for byte)", size(&b), rb.len())];
        }
        let n = ra.len().max(rb.len());
        let differ: Vec<usize> = (0..n).filter(|&i| ra.get(i) != rb.get(i)).collect();
        let first = differ.first().map(|i| format!(" from +{i:#x}")).unwrap_or_default();
        return vec![format!("resources: the image's entries ({}){}; the block: {} of {} bytes differ{first} (the image's: {} bytes)",
                            size(&b), if order { "" } else { " in another tree order" }, differ.len(), ra.len(), rb.len())];
    }
    vec![format!("resources: {} (the image's: {}): {only_image} only the image's, {only_ours} only ours, {other} with other data",
                 size(&a), size(&b))]
}

/// The notes of the link line's archives' data members (data_member_notes), the link map read for our placement.
fn data_notes(img: &crate::pe::Image, archives: &[String], map_file: &str) -> Vec<String> {
    let mut members = vec![];
    let mut out = vec![];
    for a in archives {
        match data_members(img, a) {
            Ok(ms) => members.extend(ms),
            Err(e) => out.push(format!("data of {}: {e}", name_of(a))),
        }
    }
    if members.is_empty() {
        return out;
    }
    let text = std::fs::read_to_string(map_file).unwrap_or_default();
    let mut map: HashMap<String, (u32, String)> = HashMap::new();
    for (va, _, name, obj) in crate::debugger::map_rows(&text).0 {
        map.entry(name).or_insert((va, obj));
    }
    let rich = img.rich();
    out.extend(members.iter().map(|m| data_member_notes(m, &map, &rich)));
    out
}

/// The image's exports whose function has no source yet ((address, line)) added to the undrafted class, but for
/// the ones whose address LINK's unresolved names list already (the export module definition names them).
fn add_open_exports(unresolved: &mut [(String, Vec<String>)], open: &[(u32, String)]) {
    let u = &mut unresolved.iter_mut().find(|x| x.0 == "undrafted").unwrap().1;
    for (va, line) in open {
        let at = format!("at {va:#010x} yet)");
        if !u.iter().any(|l| l.ends_with(&at)) {
            u.push(line.clone());
        }
    }
}

/// The user entries the CRT start-up calls ((address, the name it calls: WinMain, main, DllMain)) that the sources
/// name otherwise: one error each. No stub calls them under the other name: a stub is code the original does not
/// have, so the sources name the function as the CRT does.
pub fn entry_errors(entries: &[(i64, String)], src_names: &HashMap<i64, String>) -> Vec<String> {
    entries.iter().filter_map(|(a, want)| {
        let have = src_names.get(a).filter(|h| *h != want)?;
        Some(format!("the CRT start-up calls {want}; the function at the image's {a:#010x} is named {have} in the sources: name it {want} \
                      (dcp rename {have} {want})"))
    }).collect()
}

/// The functions of the sources with an address of the image that /OPT:REF discarded: LINK's /VERBOSE log lists
/// `Discarded _f from <object>` for each, an object of the command line by its file name (`unit`: the unit of an
/// object of ours, None for another; `addr`: a function's address by its C name, None for one the image does not
/// have). The original's link kept them, so something of the original referenced them that our sources lack: one
/// line each, by address.
pub fn dropped_lines(log: &str, unit: &dyn Fn(&str) -> Option<String>, addr: &dyn Fn(&str) -> Option<i64>) -> Vec<String> {
    let mut out: BTreeMap<i64, String> = BTreeMap::new();
    for l in log.lines() {
        let Some((sym, obj)) = l.trim().strip_prefix("Discarded ").and_then(|r| r.split_once(" from ")) else { continue };
        if obj.contains('(') {
            continue; // a library member: LIB(member.obj)
        }
        let obj = obj.trim();
        let Some(u) = unit(obj.rsplit(['/', '\\']).next().unwrap_or(obj)) else { continue };
        let name = undecorated(sym);
        if let Some(a) = addr(name) {
            out.entry(a).or_insert_with(|| format!("{name}  ({a:#010x}, unit {u}: /OPT:REF discarded it, nothing of ours references it; the original's \
                                                    link kept it, so something of the original references it that the sources lack)"));
        }
    }
    out.into_values().collect()
}

/// Our export table against the image's: `exports: the image's (N: names, ordinals, functions)` when every export
/// has the image's name and ordinal and names the function the sources have at the image's address (`ours_at`: the
/// C name at an address of our link, the map's; `src_at`: the source name at an address of the image), else what
/// differs. Nothing when neither has exports.
pub fn exports_note(ours: &[crate::pe::Export], image: &[crate::pe::Export], names: (Option<String>, Option<String>),
                    ours_at: &dyn Fn(u32) -> Option<String>, src_at: &dyn Fn(u32) -> Option<String>) -> Option<String> {
    if ours.is_empty() && image.is_empty() {
        return None;
    }
    let key = |e: &crate::pe::Export| e.name.clone().unwrap_or_else(|| format!("#{}", e.ordinal));
    let find = |e: &crate::pe::Export| ours.iter().find(|o| if e.name.is_some() { o.name == e.name } else { o.name.is_none() && o.ordinal == e.ordinal });
    let (mut only_image, mut ordinal, mut function, mut forwarder) = (vec![], vec![], vec![], vec![]);
    for e in image {
        let Some(o) = find(e) else {
            only_image.push(key(e));
            continue;
        };
        if o.ordinal != e.ordinal {
            ordinal.push(format!("{} @{} (the image's @{})", key(e), o.ordinal, e.ordinal));
        }
        if o.forwarder != e.forwarder {
            forwarder.push(format!("{} {} (the image's {})", key(e), o.forwarder.as_deref().unwrap_or("no forwarder"), e.forwarder.as_deref().unwrap_or("none")));
        } else if e.forwarder.is_none() {
            let want = src_at(e.va);
            let have = ours_at(o.va);
            if want.is_some() && have != want {
                function.push(format!("{} {} (the image's {})", key(e), have.unwrap_or_else(|| format!("{:#010x}", o.va)), want.unwrap_or_default()));
            }
        }
    }
    let only_ours: Vec<String> = ours.iter().filter(|o| !image.iter().any(|e| find(e).is_some_and(|f| std::ptr::eq(f, *o)))).map(key).collect();
    let list = |v: &[String]| format!("{}{}", v.iter().take(5).cloned().collect::<Vec<_>>().join(", "), if v.len() > 5 { format!(" (+{})", v.len() - 5) } else { String::new() });
    let mut parts = vec![];
    if names.0 != names.1 {
        parts.push(format!("the module name {} (the image's {}: the definition's LIBRARY)", names.0.unwrap_or_else(|| "none".into()),
                           names.1.unwrap_or_else(|| "none".into())));
    }
    for (what, v) in [("only the image's", &only_image), ("only ours", &only_ours), ("another ordinal", &ordinal), ("another function", &function),
                      ("another forwarder", &forwarder)] {
        if !v.is_empty() {
            parts.push(format!("{} {what}: {}", v.len(), list(v)));
        }
    }
    if parts.is_empty() {
        return Some(format!("exports: the image's ({}: names, ordinals, functions)", image.len()));
    }
    Some(format!("exports: {} (the image's {}): {}", ours.len(), image.len(), parts.join("; ")))
}

/// The draft of the image's export module definition: LIBRARY (the export directory's module name, `.dll` left
/// out), EXPORTS each export by ordinal with its name, the source symbol when it is another one (`src_at`: the C
/// name the sources give an address), NONAME, DATA for an export outside the code, a forwarder, the address as a
/// comment.
pub fn draft_exports_def(img: &crate::pe::Image, src_at: &dyn Fn(u32) -> Option<String>, rel: &str) -> String {
    let module = img.export_dll_name().unwrap_or_default();
    let library = module.strip_suffix(".dll").unwrap_or(&module);
    let head = vec![format!("{module}: the module definition dcp exports def drafted from the image's export table ({rel}); commit it and"),
                    "pass it to the build's link as /DEF.".into(),
                    "An entry NAME exports the function or datum the sources name NAME; NAME=SYMBOL one they name SYMBOL; @N is the".into(),
                    "ordinal, NONAME an export by ordinal only, DATA a datum.".into()];
    let exports: Vec<crate::vc6::DefExport> = img.exports().into_iter().map(|e| {
        let src = if e.forwarder.is_none() { src_at(e.va) } else { None };
        let data = e.forwarder.is_none() && img.section_of(e.va).is_some_and(|s| !s.holds_code());
        let comment = match (&e.forwarder, &src) {
            (Some(_), _) => String::new(),
            (None, Some(_)) => format!("{:#010x}", e.va),
            (None, None) => format!("{:#010x}, no source yet", e.va),
        };
        let internal = src.filter(|s| e.name.as_deref() != Some(s.as_str()));
        crate::vc6::DefExport { name: e.name, ordinal: e.ordinal, internal, data, forwarder: e.forwarder, comment }
    }).collect();
    crate::vc6::module_definition(library, &head, &exports)
}

/// What `dcp exports def` did: its lines, and the draft to print when the file is there already.
pub struct ExportsDraft {
    pub lines: Vec<String>,
    pub draft: Vec<String>,
}

/// `dcp exports def`: the draft of the target's export module definition (draft_exports_def, the source names of
/// the store's last refresh), written to the link line's /DEF, else src/<target>.def, when no file is there
/// yet; else returned to print.
pub fn exports_def_command(p: &Project) -> Result<ExportsDraft, String> {
    use crate::cliread::{record, Tok};
    let img = crate::image(&p.target.path).map_err(|e| e.to_string())?;
    let exports = img.exports();
    if exports.is_empty() {
        return Err("the image exports nothing: its link takes no module definition".into());
    }
    let db = p.store_path();
    crate::storedb::st_open(&db).map_err(|e| e.to_string())?;
    let src: HashMap<i64, String> = crate::with_db(&db, |c| store::claims_of(c, &db, "source", None, |_| true)).map_err(|e| e.to_string())?
        .iter().filter(|f| &*f.rule == "L.src" && matches!(f.s("what"), Some("func" | "data"))).map(|f| (f.lo, f.s("symbol").unwrap_or("").to_string())).collect();
    let decl = p.target.build.as_ref().and_then(|tb| tb.def.clone()).map(|d| crate::vc6::rel_to(&p.root.to_string_lossy(), &d).replace('\\', "/"));
    let rel = decl.clone().unwrap_or_else(|| format!("src/{}.def", p.target_name));
    let text = draft_exports_def(&img, &|va| src.get(&(va as i64)).cloned(), &rel);
    let named = exports.iter().filter(|e| e.name.is_some()).count();
    let open = exports.iter().filter(|e| e.forwarder.is_none() && !src.contains_key(&(e.va as i64))).count();
    let mut lines = vec![record(&[("exports", Tok::S(img.export_dll_name().unwrap_or_default())), ("entries", Tok::I(exports.len() as i64)),
                                  ("by_name", Tok::I(named as i64)), ("by_ordinal", Tok::I((exports.len() - named) as i64)),
                                  ("forwarders", Tok::I(exports.iter().filter(|e| e.forwarder.is_some()).count() as i64)), ("no_source", Tok::I(open as i64))])];
    let path = p.expand(&rel);
    if Path::new(&path).exists() {
        lines.push(format!("def: {rel} exists: the draft follows (not written)"));
        return Ok(ExportsDraft { lines, draft: text.lines().map(String::from).collect() });
    }
    if let Some(parent) = Path::new(&path).parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(&path, &text).map_err(|e| format!("{path}: {e}"))?;
    lines.push(format!("def: wrote the draft {rel}{}", if decl.is_some() { String::new() } else {
        format!(" (pass it to the build's link: /DEF:{rel})")
    }));
    Ok(ExportsDraft { lines, draft: vec![] })
}

/// The full link of the current target.
pub fn full_link(p: &Project) -> Result<LinkReport, String> {
    full_link_with(p, None)
}

/// The full link, of a build variant (run.rs) when `variant` names one: (name, unit -> object path of the units the
/// variant compiled); the other units link the main build's objects, the output goes to
/// build/link/<target>/<variant>/.
pub fn full_link_with(p: &Project, variant: Option<(&str, &HashMap<String, String>)>) -> Result<LinkReport, String> {
    let t0 = std::time::Instant::now();
    let root = p.root.to_string_lossy().into_owned();
    let db = p.store_path();
    crate::storedb::st_open(&db).map_err(|e| e.to_string())?;
    let img = crate::image(&p.target.path).map_err(|e| e.to_string())?;
    let x = Ctx { p, root: root.clone(), db: db.clone(), img: img.clone() };
    let mut rep = LinkReport { target: p.target_name.clone(), unresolved: CLASSES.iter().map(|c| (c.to_string(), vec![])).collect(), ..Default::default() };
    let out_dir = match variant {
        Some((v, _)) => native_path(&format!("{root}/build/link/{}/{v}", p.target_name)),
        None => native_path(&format!("{root}/build/link/{}", p.target_name)),
    };
    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    // the per-target fact and the units the image holds, from the target's plan and the scan
    let src = p.input_hash("src")?.unwrap_or_default();
    let scan = crate::frontend::scan(&root, Some(&src))?;
    let plan = crate::plan::plan(p)?;
    let default = p.targets[0].name.clone();
    let mapped: HashSet<String> = x.facts("name")?.iter().filter_map(|f| f.s("name").map(|n| n.to_string())).collect();
    rep.unaddressed = unaddressed(&scan, &plan, &p.target_name, &default, &mapped);
    let tus = crate::compile::tu_rows(&db).map_err(|e| e.to_string())?;
    if !p.is_default_target() || p.target.units.is_some() {
        let (lits, held) = image_literals(&x, &root, &plan, &tus)?;
        let sections: Vec<(String, i64, i64)> = img.sections.iter()
            .map(|s| (s.name.clone(), (img.base + s.va) as i64, (img.base + s.va + s.vsize.max(s.raw_size)) as i64)).collect();
        let image = image_units(&scan, &p.target_name, &default, &sections, &lits, &held);
        rep.notes.extend(units_notes(&image, p.target.units.as_deref(), &p.target_name, p.is_default_target()));
    }
    client_link(&x, rep, variant, &out_dir, &tus, t0)
}

/// The full link of a target of the client's build (ninja.rs): its link command replayed with /VERBOSE and /MAP into
/// build/link/<target>/ (a variant's objects in place of its units'), then the report: the
/// classes of the unresolved names, the image's library order, imports, hints, resources, data, header, exports and
/// Rich against the original's, what /OPT:REF dropped and kept. Its own notes: the replay against the client's image
/// (the same bytes: the replay changes nothing of the image) and the client's image against the original.
fn client_link(x: &Ctx, mut rep: LinkReport, variant: Option<(&str, &HashMap<String, String>)>, out_dir: &str,
               tus: &HashMap<String, crate::compile::TuRow>, t0: std::time::Instant) -> Result<LinkReport, String> {
    let p = x.p;
    let root = &x.root;
    let img = &x.img;
    let Some(tb) = p.target.build.clone() else {
        rep.skipped = format!("the client's build is not configured (no build.ninja in {})", p.client.dir);
        return Ok(rep);
    };
    let key_of = |s: &str| s.to_lowercase();
    let mut failed = vec![];
    let mut objs: Vec<(String, String)> = vec![];
    let mut subst: HashMap<String, String> = HashMap::new();
    for u in tb.units.iter().filter(|u| u.linked) {
        let unit = crate::project::unit_stem(&u.file).to_string();
        if tus.get(&unit).is_some_and(|t| !t.ok) {
            failed.push(unit.clone());
        }
        let path = match variant.and_then(|(_, m)| m.get(&unit)) {
            Some(v) => {
                subst.insert(key_of(&u.object), v.clone());
                v.clone()
            }
            None => u.object.clone(),
        };
        objs.push((unit, path));
    }
    if !failed.is_empty() {
        rep.errors.push(format!("units that do not compile: {}", failed.join(", ")));
    }
    rep.objects = objs.len();
    rep.linked = objs.clone();
    let parsed: Vec<crate::coff::Obj> = objs.iter().filter_map(|(_, path)| std::fs::read(path).ok().and_then(|d| crate::coff::Obj::parse(&d).ok())).collect();
    let names = x.facts("name")?;
    let src_names: HashMap<i64, String> = x.facts("source")?.iter().filter(|f| f.s("what") == Some("func") && &*f.rule == "L.src")
        .map(|f| (f.lo, f.s("symbol").unwrap_or("").to_string())).collect();
    let entries: Vec<(i64, String)> = names.iter().filter(|f| f.s("origin") == Some("entry")).map(|f| (f.lo, f.s("name").unwrap_or("").to_string())).collect();
    rep.errors.extend(entry_errors(&entries, &src_names));
    let archives: Vec<String> = p.lib_archives();
    let imports = img.imports();
    let dlls = crate::implib::dlls_of(&imports);
    let tc = crate::toolchain::Vc6;
    let libs: Vec<String> = tb.libraries.iter().map(|l| l.0.clone()).collect();
    let provider = crate::implib::library_of_dlls(&dlls, &libs);
    let lib_of_dll: HashMap<String, String> = provider.iter().map(|(d, l)| (d.clone(), crate::vc6::rel_to(root, l).replace('\\', "/"))).collect();
    let needed: Vec<String> = dlls.iter().filter(|d| !provider.contains_key(*d)).map(|d| tc.import_library_name(d)).collect();
    let data_archives: Vec<String> = archives.iter().filter(|a| !provider.values().any(|l| l == *a)).cloned().collect();
    let mut lib_ids = vec![];
    let mut rich = vec![];
    for l in &libs {
        match x.archive_comp_ids(l) {
            Ok(ids) => lib_ids.push((name_of(l).to_lowercase(), ids)),
            Err(e) => rich.push(format!("Rich: {e}")),
        }
    }
    let own: BTreeSet<u32> = parsed.iter().map(|o| o.comp_id().unwrap_or(0)).collect();
    let targets: Vec<String> = p.targets.iter().map(|t| t.name.clone()).collect();
    let (decls, _) = crate::decl::load(&crate::decl::files(root), root, &targets);
    let lib_units: Vec<(i64, String)> = crate::decl::lib_units(&decls, &p.target_name, &targets[0]).values()
        .filter_map(|d| d.key("lib").map(|k| (d.lo, k.s().to_string()))).collect();
    let image_import_libs: Vec<String> = dlls.iter().map(|d| tc.import_library_name(d)).collect();
    let facts = x.library_facts(&lib_units, &image_import_libs, &lib_ids, &own)?;
    let (order_errors, order_notes) = library_search_order(&libs, &needed, &facts);
    rep.errors.extend(order_errors);
    rep.notes.extend(order_notes);
    let image_exports = img.exports();
    if tb.def.is_none() && !image_exports.is_empty() {
        rep.errors.push(format!("the image exports {} name(s) and the link line has no /DEF (dcp exports def drafts the module definition)", image_exports.len()));
    }
    let open_exports: Vec<(u32, String)> = image_exports.iter().filter(|e| e.forwarder.is_none() && !src_names.contains_key(&(e.va as i64)))
        .map(|e| (e.va, format!("{}  (export, no source at {:#010x} yet)", e.name.clone().unwrap_or_else(|| format!("#{}", e.ordinal)), e.va))).collect();
    let (cmd, out, map_file) = crate::ninja::link_command(&tb, out_dir, &subst)?;
    rep.out = crate::vc6::rel_to(root, &out);
    rep.map = map_file.clone();
    let mut parts = vec!["client-link:1".to_string(), cmd.clone()];
    for f in tb.inputs.iter().map(|i| subst.get(&key_of(i)).unwrap_or(i)).chain(tb.def.iter()) {
        parts.push(format!("{f}:{}", file_digest(f)));
    }
    let key = sha256_parts(&parts);
    let cache = native_path(&format!("{out_dir}/link.json"));
    let hit: Option<Value> = std::fs::read_to_string(&cache).ok().and_then(|t| serde_json::from_str(&t).ok());
    let lines = |v: &Value| -> Vec<String> { v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(|s| s.to_string())).collect() };
    let unit_of: HashMap<String, String> = objs.iter().map(|(u, o)| (name_of(o).to_lowercase(), u.clone())).collect();
    let settle = |rep: &mut LinkReport, link_ok: bool, raw_nonempty: bool| {
        let others = rep.unresolved.iter().any(|(k, v)| k != "undrafted" && !v.is_empty());
        rep.ok = rep.errors.is_empty() && (link_ok || (raw_nonempty && !others));
    };
    if let Some(h) = hit.filter(|h| h["key"] == key.as_str() && (Path::new(&out).exists() || h["link_ok"].as_bool() != Some(true))) {
        let raw = lines(&h["raw"]);
        rep.unresolved = x.classify(&raw)?;
        rep.cached = true;
        add_open_exports(&mut rep.unresolved, &open_exports);
        rep.notes.extend(lines(&h["notes"]));
        rep.dropped = lines(&h["dropped"]);
        if h["link_ok"].as_bool() == Some(true) {
            let map_text = std::fs::read_to_string(&map_file).unwrap_or_default();
            rep.kept = kept_lines(&map_text, &rep.unaddressed, &|o| unit_of.get(&o.to_lowercase()).cloned(), &p.target_name);
        }
        rep.errors.extend(lines(&h["errors"]));
        rep.errors.extend(unresolved_imports(&raw, &imports, &lib_of_dll));
        settle(&mut rep, h["link_ok"].as_bool() == Some(true), !raw.is_empty());
        rep.ms = t0.elapsed().as_millis() as i64;
        return Ok(rep);
    }
    let _ = std::fs::remove_file(&out);
    let (code, log) = crate::ninja::run_command(&tb.dir, &cmd)?;
    std::fs::write(native_path(&format!("{out_dir}/link.cmd")), format!("{}\n{cmd}\n", tb.dir)).map_err(|e| e.to_string())?;
    let mut res = crate::vc6::link_result(code, log);
    std::fs::write(native_path(&format!("{out_dir}/link.log")), &res.log).map_err(|e| e.to_string())?;
    let mut notes = vec![];
    if res.ok {
        match std::fs::read(&out).map_err(|e| format!("{out}: {e}")) {
            Ok(bytes) => {
                if variant.is_none() {
                    notes.push(match std::fs::read(&tb.image) {
                        Ok(theirs) if theirs == bytes => format!("replay: the same bytes as the build's {}", crate::vc6::rel_to(root, &tb.image)),
                        Ok(theirs) => {
                            res.errors.push(format!("the replayed link differs from the build's {} ({}): its command depends on more than its \
                                                     inputs, or the build's image is not current (run the build)", crate::vc6::rel_to(root, &tb.image), first_difference(&bytes, &theirs)));
                            format!("replay: not the build's {}", crate::vc6::rel_to(root, &tb.image))
                        }
                        Err(e) => format!("replay: the build's {} cannot be read: {e}", tb.image),
                    });
                }
                let original = fsmemo::read_bytes(&p.target.path).map(|b| b.to_vec()).unwrap_or_default();
                notes.push(if original == bytes {
                    format!("image: the original's byte for byte ({} bytes)", bytes.len())
                } else {
                    format!("image: not the original's ({})", first_difference(&bytes, &original))
                });
                match crate::pe::Image::parse(bytes) {
                    Ok(ours) => {
                        if !imports.is_empty() {
                            let theirs = ours.imports();
                            notes.push(crate::importfix::descriptor_note(&theirs, &imports));
                            notes.extend(crate::importfix::iat_notes(&crate::importfix::iat_order(&theirs, &imports)));
                            notes.extend(crate::importfix::hint_notes(&crate::importfix::hint_rows(&theirs, &imports), &lib_of_dll));
                        }
                        notes.extend(resource_notes(ours.resources(), img.resources()));
                        notes.extend(data_notes(img, &data_archives, &map_file));
                        notes.push(header_note(&ours, img));
                        let map_text = std::fs::read_to_string(&map_file).unwrap_or_default();
                        let mut at: HashMap<u32, String> = HashMap::new();
                        for (va, _, name, _) in crate::debugger::map_rows(&map_text).0 {
                            at.entry(va).or_insert_with(|| crate::debugger::c_name(&name));
                        }
                        notes.extend(exports_note(&ours.exports(), &image_exports, (ours.export_dll_name(), img.export_dll_name()), &|va| at.get(&va).cloned(),
                                                  &|va| src_names.get(&(va as i64)).cloned()));
                        rich.extend(rich_order_note(&img.rich(), &ours.rich(), &lib_ids, &own));
                    }
                    Err(e) => res.errors.push(format!("the linked image: {e}")),
                }
            }
            Err(e) => res.errors.push(e),
        }
        notes.extend(rich);
        rep.notes.extend(notes.iter().cloned());
    }
    let addr_of: HashMap<&str, i64> = src_names.iter().map(|(a, n)| (n.as_str(), *a)).collect();
    rep.dropped = dropped_lines(&res.log, &|o| unit_of.get(&o.to_lowercase()).cloned(), &|n| addr_of.get(n).copied());
    if res.ok {
        let map_text = std::fs::read_to_string(&map_file).unwrap_or_default();
        rep.kept = kept_lines(&map_text, &rep.unaddressed, &|o| unit_of.get(&o.to_lowercase()).cloned(), &p.target_name);
    }
    rep.unresolved = x.classify(&res.unresolved)?;
    add_open_exports(&mut rep.unresolved, &open_exports);
    rep.errors.extend(res.errors.iter().cloned());
    rep.errors.extend(unresolved_imports(&res.unresolved, &imports, &lib_of_dll));
    settle(&mut rep, res.ok, !res.unresolved.is_empty());
    for (k, ls) in &rep.unresolved {
        std::fs::write(native_path(&format!("{out_dir}/unresolved-{k}.txt")), ls.iter().map(|l| format!("{l}\n")).collect::<String>()).map_err(|e| e.to_string())?;
    }
    let j = json!({"key": key, "ok": rep.ok, "link_ok": res.ok, "raw": res.unresolved, "errors": res.errors, "notes": notes, "dropped": rep.dropped});
    std::fs::write(&cache, serde_json::to_string(&j).unwrap_or_default()).map_err(|e| e.to_string())?;
    rep.ms = t0.elapsed().as_millis() as i64;
    Ok(rep)
}

/// Where two images first differ: "N of M bytes differ, first at file offset X" (sizes named when they differ).
fn first_difference(ours: &[u8], theirs: &[u8]) -> String {
    let n = ours.iter().zip(theirs).filter(|(a, b)| a != b).count() + ours.len().abs_diff(theirs.len());
    let first = ours.iter().zip(theirs).position(|(a, b)| a != b).unwrap_or(ours.len().min(theirs.len()));
    let size = if ours.len() == theirs.len() { String::new() } else { format!(", {} bytes against {}", ours.len(), theirs.len()) };
    format!("{n} of {} bytes differ, first at file offset {first:#x}{size}", theirs.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resources_against_the_image() {
        use crate::pe::{Resource, Resources};
        // a block: one data entry (OffsetToData an RVA of the block at `va`, size) per resource, then the data
        let res_at = |va: u32, es: &[(&str, &[u8])]| {
            let mut bytes = vec![0u8; 16 * es.len()];
            let entries = es.iter().enumerate().map(|(i, (p, d))| {
                let at = bytes.len() as u32;
                bytes[16 * i..16 * i + 4].copy_from_slice(&(va + at).to_le_bytes());
                bytes.extend_from_slice(d);
                Resource { path: p.split('/').map(String::from).collect(), at, size: d.len() as u32, entry: 16 * i as u32 }
            }).collect();
            Ok(Some(Resources { va, bytes, entries }))
        };
        let res = |es: &[(&str, &[u8])]| res_at(0x5000, es);
        let image = || res(&[("#3/#1/#1033", b"ICON"), ("#5/#100/#1033", b"DIALOG")]);
        assert_eq!(resource_notes(Ok(None), Ok(None)), Vec::<String>::new());
        assert_eq!(resource_notes(Ok(None), image()), ["resources: none (the image's: 2 entries, 10 bytes)"]);
        assert_eq!(resource_notes(image(), Ok(None)), ["resources: 2 entries, 10 bytes (the image has none)"]);
        assert_eq!(resource_notes(image(), image()), ["resources: the image's (2 entries, 10 bytes, a block of 42 bytes byte for byte)"]);
        // another address of the block: the data entries' RVAs differ, the block relative to itself does not
        assert_eq!(resource_notes(res_at(0x9000, &[("#3/#1/#1033", b"ICON"), ("#5/#100/#1033", b"DIALOG")]), image()),
                   ["resources: the image's (2 entries, 10 bytes, a block of 42 bytes byte for byte)"]);
        assert_eq!(resource_notes(res(&[("#5/#100/#1033", b"DIALOG"), ("#3/#1/#1033", b"ICON")]), image()),
                   ["resources: the image's entries (2 entries, 10 bytes) in another tree order; the block: 10 of 42 bytes differ from +0x10 (the image's: 42 bytes)"]);
        assert_eq!(resource_notes(res(&[("#3/#1/#1033", b"ICOn"), ("#6/#1/#1033", b"S")]), image()),
                   ["resources: 2 entries, 5 bytes (the image's: 2 entries, 10 bytes): 1 only the image's, 1 only ours, 1 with other data"]);
        assert_eq!(resource_notes(Ok(None), Err("x".into())), ["resources: the image's: x"]);
    }

    #[test]
    fn unresolved_imports_name_the_library() {
        let imp = |dll: &str, n: &str| crate::pe::Import { dll: dll.into(), name: Some(n.into()), ordinal: None, slot: 0, hint: None };
        let imports = [imp("mss32.dll", "_AIL_startup@0"), imp("DDRAW.dll", "DirectDrawCreate"), imp("KERNEL32.dll", "Sleep")];
        let libs: HashMap<String, String> = [("mss32.dll".to_string(), "build/implib/t/mss32.lib".to_string())].into();
        // DDRAW.dll and KERNEL32.dll: no library of the link line provides them
        let un: Vec<String> = ["__imp__AIL_startup@0", "__imp__DirectDrawCreate@12", "_f@4", "__imp__Other@4", "__imp__Sleep@4"].iter().map(|s| s.to_string()).collect();
        assert_eq!(unresolved_imports(&un, &imports, &libs),
                   ["no library of the link line provides DDRAW.dll (1 unresolved import symbol(s): __imp__DirectDrawCreate@12): the build links no ddraw.lib",
                    "no library of the link line provides KERNEL32.dll (1 unresolved import symbol(s): __imp__Sleep@4): the build links no kernel32.lib",
                    "the import library of mss32.dll (build/implib/t/mss32.lib) defines none of 1 unresolved import symbol(s): __imp__AIL_startup@0"]);
    }

    #[test]
    fn rich_rows_of_both_images() {
        let orig = [(0x30, 9044, 157), (6, 1735, 1), (1, 0, 191)];
        let ours = [(1, 0, 215), (0x30, 9044, 116), (4, 8447, 4)];
        assert_eq!(rich_rows(&orig, &ours), [(0x30, 9044, 157, 116), (6, 1735, 1, 0), (1, 0, 191, 215), (4, 8447, 0, 4)]);
    }

    #[test]
    fn undecorated_names() {
        assert_eq!(undecorated("_deflateParams"), "deflateParams");
        assert_eq!(undecorated("_WinMain@16"), "WinMain");
        assert_eq!(undecorated("@f@8"), "f");
        assert_eq!(undecorated("__tr_init"), "_tr_init");
        assert_eq!(undecorated("_a@b"), "a@b");
    }

    #[test]
    fn data_members_against_the_image() {
        assert_eq!(increasing_run(&[1, 5, 2, 3, 0, 4]), [0, 2, 3, 5]);
        // strmiids.obj: the image's 0x40 holds the bytes both CLSID_FilgraphManager (section 476) and
        // CLSID_FilterGraph (728) define; the link took FilgraphManager, LINK placed it in its section order
        let m = DataMember { lib: "strmiids.lib".into(), member: "strmiids.obj".into(), comp: Some(28 << 16 | 9178),
                             data: vec![(0x10, vec![(370, "_IID_IGraphBuilder".into())]), (0x20, vec![(480, "_IID_IBasicVideo".into())]),
                                        (0x30, vec![(486, "_IID_IMediaControl".into())]),
                                        (0x40, vec![(476, "_CLSID_FilgraphManager".into()), (728, "_CLSID_FilterGraph".into())])] };
        let lib = |va: u32| (va, "strmiids:strmiids.obj".to_string());
        let map: HashMap<String, (u32, String)> = [("_IID_IGraphBuilder".to_string(), lib(0x10)), ("_CLSID_FilgraphManager".into(), lib(0x20)),
                                                   ("_IID_IBasicVideo".into(), lib(0x30)), ("_IID_IMediaControl".into(), lib(0x40))].into();
        let rich = [(28, 9178, 1), (29, 9178, 1)];
        assert_eq!(data_member_notes(&m, &map, &rich),
                   "data of strmiids.lib (strmiids.obj): 4 of the image's 4 linked, 1 at the image's addresses, 3 in the image's order; first out of \
                    order: CLSID_FilgraphManager at 0x20 (the image's 0x40); the member's section order is the image's with CLSID_FilterGraph for \
                    CLSID_FilgraphManager (the same bytes); Rich 28.9178 the image's");
        let placed: HashMap<String, (u32, String)> = [("_IID_IGraphBuilder".to_string(), lib(0x10)), ("_IID_IBasicVideo".into(), lib(0x20)),
                                                      ("_IID_IMediaControl".into(), lib(0x30)), ("_CLSID_FilterGraph".into(), lib(0x40))].into();
        assert_eq!(data_member_notes(&m, &placed, &[(28, 8830, 1)]),
                   "data of strmiids.lib (strmiids.obj): the image's 4 at the image's addresses; Rich 28.9178, the image's 28.8830: the image was \
                    linked with that build of the library");
        // defined by a unit of ours in another order than the member's sections
        let ours = |va: u32| (va, "u.obj".to_string());
        let m2 = DataMember { data: vec![(0x10, vec![(2, "_B".into())]), (0x20, vec![(1, "_A".into())])], comp: None, ..m };
        let map2: HashMap<String, (u32, String)> = [("_B".to_string(), ours(0x10)), ("_A".into(), ours(0x30))].into();
        assert_eq!(data_member_notes(&m2, &map2, &rich),
                   "data of strmiids.lib (strmiids.obj): 2 of the image's 2 linked, 1 at the image's addresses, 2 in the image's order; the member's \
                    section order is not the image's: another build of the library, or a unit of ours defining them in the image's order; 2 defined \
                    by our objects");
    }

    #[test]
    fn library_order_from_the_image() {
        // per source, the libraries by rank (placed members, import thunks, library units: their first address);
        // libraries no chain orders keep their given place
        let mut first: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
        first.insert(".text".into(), vec![("libc.lib".into(), 0x5de4a0), ("dinput.lib".into(), 0x5dd3e0), ("ddraw.lib".into(), 0x5de486),
                                          ("mss32.lib".into(), 0x5de460), ("zlib.lib".into(), 0x5dd000)]);
        first.insert(".rdata".into(), vec![("libc.lib".into(), 0x5eef50), ("strmiids.lib".into(), 0x5eeee0)]);
        let libs: Vec<String> = ["C:/x/LIBC.LIB", "C:/x/DINPUT.LIB", "C:/x/STRMIIDS.LIB", "b/ddraw.lib", "b/gdi32.lib", "b/mss32.lib"].iter().map(|s| s.to_string()).collect();
        let chains = image_chains(&libs, &first);
        // zlib.lib is no library of the link: left out
        assert_eq!(chains, [(".rdata".to_string(), vec!["strmiids.lib".to_string(), "libc.lib".into()]),
                            (".text".into(), vec!["dinput.lib".into(), "mss32.lib".into(), "ddraw.lib".into(), "libc.lib".into()])]);
        let out = order_libraries(&libs, &chains).unwrap();
        assert_eq!(out.iter().map(|p| name_of(p).to_lowercase()).collect::<Vec<_>>(), ["dinput.lib", "strmiids.lib", "gdi32.lib", "mss32.lib", "ddraw.lib", "libc.lib"]);
        // chains that contradict each other: no order
        assert!(order_libraries(&libs, &[("a".into(), vec!["libc.lib".into(), "ddraw.lib".into()]), ("b".into(), vec!["ddraw.lib".into(), "libc.lib".into()])]).is_none());
    }

    #[test]
    fn library_order_of_the_link_line() {
        let mut facts: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
        facts.insert("import directory".into(), vec![("user32.lib".into(), 0), ("mss32.lib".into(), 1), ("ddraw.lib".into(), 2), ("kernel32.lib".into(), 3)]);
        facts.insert("Rich".into(), vec![("dxguid.lib".into(), 3), ("ddraw.lib".into(), 5)]);
        facts.insert(".text".into(), vec![("libc.lib".into(), 0x5000), ("mss32.lib".into(), 0x4000)]);
        let paths = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        // the import libraries of the image's DLLs no library of the link line provides are in the implied order
        let needed = paths(&["user32.lib", "mss32.lib", "ddraw.lib", "kernel32.lib"]);
        let (errors, notes) = library_search_order(&paths(&["C:/vc/LIBC.LIB", "C:/dx/dxguid.lib"]), &needed, &facts);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(notes, ["library order of the link line: libc.lib < dxguid.lib",
                           "library order of the image: .text: mss32.lib < libc.lib; Rich: dxguid.lib < ddraw.lib; import directory: user32.lib < \
                            mss32.lib < ddraw.lib < kernel32.lib; the image implies the search order dxguid.lib < user32.lib < mss32.lib < libc.lib < \
                            ddraw.lib < kernel32.lib (with user32.lib, mss32.lib, ddraw.lib, kernel32.lib: the import libraries of the image's DLLs no \
                            library of the link line provides)"]);
        // the image's order: nothing against it, no proposal
        let libs = paths(&["C:/sdk/user32.lib", "C:/dx/mss32.lib", "C:/vc/LIBC.LIB", "C:/dx/dxguid.lib", "C:/dx/DDRAW.LIB", "C:/sdk/kernel32.lib"]);
        let (errors, notes) = library_search_order(&libs, &[], &facts);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(!notes[1].contains("ours against") && !notes[1].contains("implies"), "{notes:?}");
        // against the import directory: an error; against Rich: a note with the implied order
        let libs = paths(&["C:/sdk/kernel32.lib", "C:/sdk/user32.lib", "C:/dx/mss32.lib", "C:/dx/DDRAW.LIB", "C:/dx/dxguid.lib", "C:/vc/LIBC.LIB"]);
        let (errors, notes) = library_search_order(&libs, &[], &facts);
        assert_eq!(errors, ["the link line: kernel32.lib before ddraw.lib, but the image's import directory holds the descriptor of ddraw.lib \
                             first (LINK pulls the descriptors in the order it searches the import libraries)"]);
        assert!(notes[1].contains("ours against Rich (ddraw.lib before dxguid.lib); the image implies the search order "), "{notes:?}");
    }

    #[test]
    fn rich_order_names_the_library_order() {
        let c = |p: u32, b: u32| p << 16 | b;
        // ours: ddraw searched before dxguid; the image's Rich has dxguid's 29.9178 after ddraw's 25.9210 (read backwards: first)
        let ours = [(28, 9178, 1), (29, 9178, 1), (25, 9210, 2), (4, 8447, 53), (1, 0, 191), (48, 9044, 157)];
        let image = [(28, 9178, 1), (25, 9210, 2), (29, 9178, 1), (4, 8447, 53), (1, 0, 191), (48, 9044, 157)];
        let libs = vec![("mss32.lib".to_string(), BTreeSet::from([c(4, 8447), c(48, 9044)])), ("ddraw.lib".into(), BTreeSet::from([c(25, 9210)])),
                        ("dxguid.lib".into(), BTreeSet::from([c(29, 9178)])), ("strmiids.lib".into(), BTreeSet::from([c(28, 9178)]))];
        let own = BTreeSet::from([c(48, 9044)]);
        assert_eq!(rich_order_note(&image, &ours, &libs, &own).unwrap(),
                   "Rich order: ours 28.9178 29.9178 25.9210 4.8447 1.0 48.9044; the image's 28.9178 25.9210 29.9178 4.8447 1.0 48.9044; read \
                    backwards as LINK's load order, the comp ids only one library carries give the image's search order mss32.lib < dxguid.lib < \
                    ddraw.lib < strmiids.lib (ours: mss32.lib < ddraw.lib < dxguid.lib < strmiids.lib): the link line's library order gives it");
        assert!(rich_order_note(&image, &image, &libs, &own).is_none());
    }

    #[test]
    fn header_against_the_image() {
        use crate::pe::testpe::build;
        let parse = |d: Vec<u8>| crate::pe::Image::parse(d).unwrap();
        let image = parse(build(Some(&[(1, 0, 3), (6, 1735, 1)])));
        assert_eq!(header_note(&parse(build(Some(&[(1, 0, 3), (6, 1735, 1)]))), &image), "header: the image's (1024 bytes byte for byte)");
        // another time stamp and the Rich entries in another order
        let mut ours = build(Some(&[(6, 1735, 1), (1, 0, 3)]));
        let pe = u32::from_le_bytes(ours[0x3c..0x40].try_into().unwrap()) as usize;
        ours[pe + 8..pe + 12].copy_from_slice(&0x6000_0000u32.to_le_bytes());
        assert_eq!(header_note(&parse(ours), &image),
                   "header: 10 of 1024 bytes differ: Rich entry order, TimeDateStamp (ours 0x60000000, the image's 0x3f7a0000)");
    }

    /// The fields a link option sets name it: ImageBase (/BASE), Subsystem and the DLL characteristic (/DLL).
    #[test]
    fn header_names_the_link_option() {
        use crate::pe::testpe::build;
        let parse = |d: Vec<u8>| crate::pe::Image::parse(d).unwrap();
        let image = parse(build(None));
        let mut ours = build(None);
        let pe = u32::from_le_bytes(ours[0x3c..0x40].try_into().unwrap()) as usize;
        ours[pe + 23] &= !0x20; // Characteristics: the DLL bit (0x2000) cleared
        ours[pe + 24 + 28..pe + 24 + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        let note = header_note(&parse(ours), &image);
        assert!(note.contains(&format!("ImageBase (ours 0x400000, the image's {:#x}: the link's /BASE:{:#x} gives it)", image.base, image.base)), "{note}");
        assert!(note.contains("Characteristics (ours ") && note.contains(": the link's /DLL gives it (the image is dll))"), "{note}");
    }

    #[test]
    fn entry_named_as_the_crt_calls_it() {
        let src: HashMap<i64, String> = [(0x53ccf0, "main_Unk53ccf0".to_string()), (0x401000, "WinMain".to_string())].into();
        assert_eq!(entry_errors(&[(0x53ccf0, "WinMain".into())], &src),
                   ["the CRT start-up calls WinMain; the function at the image's 0x0053ccf0 is named main_Unk53ccf0 in the sources: name it \
                     WinMain (dcp rename main_Unk53ccf0 WinMain)"]);
        assert!(entry_errors(&[(0x401000, "WinMain".into())], &src).is_empty());
        // no source at the entry yet: LINK's unresolved name says it
        assert!(entry_errors(&[(0x402000, "DllMain".into())], &src).is_empty());
    }

    /// The units notes: a linked unit without trace, a unit the image holds that the build does not link, the image's
    /// order; nothing when the link order is the image's; the default target without a build gets none.
    #[test]
    fn units_against_the_image() {
        let iu = |file: &str, kind: &'static str, at: i64| ImageUnit { file: file.into(), kind, at, note: String::new() };
        let image = vec![iu("src/srv/ai.c", "code", 0x10001000), iu("src/gs.c", "data", 0x10003000), iu("src/cm.c", "code", 0x10002000)];
        let d = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(units_notes(&image, Some(&d(&["src/srv/ai.c", "src/x.c", "src/gs.c", "src/cm.c"])), "server", false)
            == ["units: server's image shows no trace of src/x.c (no function or datum of it has an address of server)",
                "units of server's image in its order: \"src/srv/ai.c\", \"src/gs.c\", \"src/cm.c\"  (the build's link order differs; evidence: \
                 src/srv/ai.c code 0x10001000, src/gs.c data 0x10003000, src/cm.c code 0x10002000)"]);
        let n = units_notes(&image, Some(&d(&["src/cm.c", "src/srv/ai.c"])), "server", false);
        assert_eq!(n[0], "units: server's image holds data of src/gs.c (at 0x10003000); the build does not link it");
        assert!(n[1].starts_with("units of server's image in its order: \"src/srv/ai.c\", \"src/gs.c\", \"src/cm.c\""));
        assert!(units_notes(&image, Some(&d(&["src/srv/ai.c", "src/gs.c", "src/cm.c"])), "server", false).is_empty());
        assert_eq!(units_notes(&image, None, "server", false).len(), 1);
        assert!(units_notes(&image, None, "exe", true).is_empty());
        // a unit of data only carries where its data lies
        let net = ImageUnit { file: "src/net.c".into(), kind: "data", at: 0x10027950, note: ".data 0x10027950 between mem and trees".into() };
        assert!(units_notes(&[iu("src/mem.c", "code", 0x10001000), net, iu("src/trees.c", "code", 0x10002000)], None, "server", false)[0]
            .ends_with("evidence: src/mem.c code 0x10001000, src/net.c data 0x10027950 (.data 0x10027950 between mem and trees), src/trees.c code 0x10002000)"));
    }

    /// The unaddressed functions the link map holds in their unit's object are kept; one another object defines is not.
    #[test]
    fn kept_by_the_link() {
        let map = " 0001:00000000       _ai_Think                  10001000 f   a1.obj\n 0001:00000040       _gs_Step                   10001040 f   b2.obj\n\
                   \x200001:00000080       _cm_Exe                    10001080 f   LIBC.LIB\n";
        let un = [Unaddressed { unit: "gs".into(), file: "src/gs.c".into(), functions: vec!["gs_Step".into(), "gs_Other".into()], data: vec![] },
                  Unaddressed { unit: "cm".into(), file: "src/cm.c".into(), functions: vec!["cm_Exe".into()], data: vec![] }];
        let unit = |o: &str| match o { "a1.obj" => Some("ai".to_string()), "b2.obj" => Some("gs".to_string()), _ => None };
        assert_eq!(kept_lines(map, &un, &unit, "server"),
                   ["gs_Step (src/gs.c): linked at 0x10001040, something of ours references it; server's image has no address of it"]);
    }

    #[test]
    fn dropped_by_opt_ref() {
        let log = "Start Pass1\n    Discarded _helper from aa.obj\n    Discarded _spare@4 from aa.obj\n    Discarded __fileno from \
                   LIBC.LIB(fileno.obj)\n    Discarded ??_C@_03ABC@x?$AA@ from aa.obj\n    Discarded _helper from aa.obj\n\
                   \x20   Discarded _GetACP@0 from kernel32.lib(KERNEL32.dll)\n";
        let unit = |o: &str| (o == "aa.obj").then(|| "net".to_string());
        let addr = |n: &str| match n { "helper" => Some(0x401000), "spare" => Some(0x400f00), _ => None };
        assert_eq!(dropped_lines(log, &unit, &addr),
                   ["spare  (0x00400f00, unit net: /OPT:REF discarded it, nothing of ours references it; the original's link kept it, so something \
                     of the original references it that the sources lack)",
                    "helper  (0x00401000, unit net: /OPT:REF discarded it, nothing of ours references it; the original's link kept it, so something \
                     of the original references it that the sources lack)"]);
    }

    #[test]
    fn exports_against_the_image() {
        use crate::pe::Export;
        let e = |o: u32, n: Option<&str>, va: u32| Export { ordinal: o, name: n.map(String::from), va, forwarder: None };
        let image = [e(1, Some("Init"), 0x1000_1000), e(2, Some("Run"), 0x1000_1020), e(3, None, 0x1000_1040)];
        let src = |va: u32| match va { 0x1000_1000 => Some("Init".to_string()), 0x1000_1020 => Some("server_Run".into()), 0x1000_1040 => Some("hidden".into()), _ => None };
        let ours_at = |va: u32| match va { 0x1000_2000 => Some("Init".to_string()), 0x1000_2020 => Some("server_Run".into()), 0x1000_2040 => Some("hidden".into()), _ => None };
        let n = || (Some("server.dll".to_string()), Some("server.dll".to_string()));
        let ours = [e(1, Some("Init"), 0x1000_2000), e(2, Some("Run"), 0x1000_2020), e(3, None, 0x1000_2040)];
        assert_eq!(exports_note(&ours, &image, n(), &ours_at, &src).unwrap(), "exports: the image's (3: names, ordinals, functions)");
        let other = [e(2, Some("Init"), 0x1000_2000), e(1, Some("Run"), 0x1000_2040), e(4, Some("Extra"), 0x1000_2020)];
        assert_eq!(exports_note(&other, &image, (Some("SERVER.dll".into()), Some("server.dll".into())), &ours_at, &src).unwrap(),
                   "exports: 3 (the image's 3): the module name SERVER.dll (the image's server.dll: the definition's LIBRARY); 1 only the image's: #3; \
                    1 only ours: Extra; 2 another ordinal: Init @2 (the image's @1), Run @1 (the image's @2); 1 another function: Run hidden (the \
                    image's server_Run)");
        assert!(exports_note(&[], &[], (None, None), &ours_at, &src).is_none());
        let mut u = vec![("undrafted".to_string(), vec!["_Run  (no source at 0x10001020 yet)".to_string()])];
        add_open_exports(&mut u, &[(0x1000_1020, "Run  (export, no source at 0x10001020 yet)".into()), (0x1000_1040, "#3  (export, no source at 0x10001040 yet)".into())]);
        assert_eq!(u[0].1, ["_Run  (no source at 0x10001020 yet)", "#3  (export, no source at 0x10001040 yet)"]);
    }

    #[test]
    fn exports_draft_of_the_image() {
        let img = crate::pe::Image::parse(crate::pe::testpe::build(None)).unwrap();
        let ex = img.exports();
        let start = ex[0].va;
        let text = draft_exports_def(&img, &|va| (va == start).then(|| "net_Start".to_string()), "src/net.def");
        let body: Vec<&str> = text.lines().filter(|l| !l.starts_with(';')).collect();
        assert_eq!(body, ["LIBRARY net", "EXPORTS", &format!("    Start=net_Start @1 ; {start:#010x}"),
                          &format!("    ord2 @2 NONAME ; {:#010x}, no source yet", ex[1].va), "    Fwd = K32.Sleep @3"]);
        assert!(text.starts_with("; net.dll: the module definition dcp exports def drafted") && text.contains("(src/net.def)"), "{text}");
    }
}
