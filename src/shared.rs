//! `dcp --target T layout shared [--from F] [--write]`: the functions of the sources that target T holds byte for
//! byte, found by the objects another target of the project was built from.
//!
//! The targets of a project are built from one source tree, so most functions of a second target exist already as
//! the source of the first. Each function of F's objects (build/obj/<hash>.obj, as F's last build left them) is
//! searched in T's code: every byte no relocation covers is equal, and where T keeps its base relocations an
//! absolute reference of the object lies on one of them, a relative one on none, and the range holds no other. A
//! function with exactly one such place, which no other function claims, is placed: `--write` adds `T:0xADDR` to its
//! address comment (an `unlinked` function of F gets the address in place of the word). A function found more than
//! once (identical bodies), or at a place another function's bytes fit too, is decided by the facts (`decide`): the
//! call of a placed caller names its address, or exactly one of its places lies between its placed neighbours in the
//! unit order. What stays ambiguous `-v` lists with the facts that bear on it; one that differs in T (its `#if`,
//! another constant) or one T does not hold is left to the layout.
//!
//! The files searched are F's units (its declared `units`, else every src/<unit>.c); with T's declared `units`, a file
//! they do not name is not T's and not searched (`outside`), and the unit order is T's link order of them.
//!
//! The addresses are declarations as any address comment is: `dcp --target T build` compiles the units they make
//! units of T, and the grade says whether T's own compile of each function is byte-identical.

use crate::coff::FunctionCode;
use crate::error::{Error, Result};
use crate::project::{native_path, Project};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

const IMAGE_REL_I386_DIR32: u16 = 6;
const IMAGE_REL_I386_REL32: u16 = 0x14;
/// The fewest bytes outside relocations a function is searched by: below it a place proves nothing.
const MIN_LITERAL: usize = 12;

/// A code section of the image to search: its address, its bytes.
pub struct Code<'a> {
    pub va: u32,
    pub data: &'a [u8],
}

/// Whether the function's bytes lie at `start` of the code section: every literal byte equal; with `relocs`, the
/// absolute references (`absolute`: their offsets) on relocations and no other relocation in the range.
fn fits(f: &FunctionCode, c: &Code, start: usize, absolute: &[u32], relocs: Option<&[u32]>) -> bool {
    let (data, mask) = (&f.data, &f.mask);
    if start + data.len() > c.data.len() {
        return false;
    }
    let there = &c.data[start..start + data.len()];
    if !(0..data.len()).all(|k| mask[k] != 0 || data[k] == there[k]) {
        return false;
    }
    let va = c.va + start as u32;
    match relocs {
        Some(rs) => {
            let lo = rs.partition_point(|&r| r < va);
            let hi = rs.partition_point(|&r| r < va + data.len() as u32);
            hi - lo == absolute.len() && absolute.iter().all(|o| rs[lo..hi].binary_search(&(va + o)).is_ok())
        }
        None => true,
    }
}

fn absolute_offsets(f: &FunctionCode) -> Vec<u32> {
    f.relocs.iter().filter(|(_, r)| r.typ == IMAGE_REL_I386_DIR32).map(|(o, _)| *o).collect()
}

/// Whether the function's bytes lie at va of the code (as `places` finds them).
pub fn fits_at(f: &FunctionCode, code: &[Code], relocs: Option<&[u32]>, va: u32) -> bool {
    let absolute = absolute_offsets(f);
    code.iter().any(|c| va >= c.va && ((va - c.va) as usize) < c.data.len() && fits(f, c, (va - c.va) as usize, &absolute, relocs))
}

/// The places of a function's bytes in the code: every literal byte equal; with `relocs` (the image's base
/// relocations, sorted: None when the image keeps none), the absolute references on relocations and no other
/// relocation in the range.
pub fn places(f: &FunctionCode, code: &[Code], relocs: Option<&[u32]>) -> Vec<u32> {
    let (data, mask) = (&f.data, &f.mask);
    // the longest run of literal bytes is the needle
    let (mut best, mut i) = ((0usize, 0usize), 0usize);
    while i < data.len() {
        if mask[i] != 0 {
            i += 1;
            continue;
        }
        let j = (i..data.len()).find(|&j| mask[j] != 0).unwrap_or(data.len());
        if j - i > best.1 {
            best = (i, j - i);
        }
        i = j;
    }
    let (at, len) = best;
    if len < 4 {
        return vec![];
    }
    let absolute = absolute_offsets(f);
    let finder = memchr::memmem::Finder::new(&data[at..at + len]);
    let mut out = vec![];
    for c in code {
        for hit in finder.find_iter(c.data) {
            let Some(start) = hit.checked_sub(at) else { continue };
            if fits(f, c, start, &absolute, relocs) {
                out.push(c.va + start as u32);
            }
        }
    }
    out
}

/// A function's symbol as a call names it: (Some(unit) for a static of that unit, its C name).
type Sym = (Option<String>, String);

/// The symbol of a relocation of an object of unit `unit`: None for a section symbol or a label.
fn reloc_sym(obj: &crate::coff::Obj, unit: &str, r: &crate::coff::Reloc) -> Option<Sym> {
    let s = obj.symbol_at(r.symbol_index)?;
    if s.name.starts_with('.') || s.name.starts_with('$') || !s.named() {
        return None;
    }
    Some(((s.cls == 3).then(|| unit.to_string()), crate::coff::undecorate(&s.name)))
}

fn read32(code: &[Code], va: u32) -> Option<u32> {
    let c = code.iter().find(|c| va >= c.va && ((va - c.va) as usize) + 4 <= c.data.len())?;
    let o = (va - c.va) as usize;
    Some(u32::from_le_bytes([c.data[o], c.data[o + 1], c.data[o + 2], c.data[o + 3]]))
}

/// The calls of a function the image holds at `at` (its bytes there): (callee, the image's address of it, the
/// call's address) per relative relocation of the object.
fn calls_at(obj: &crate::coff::Obj, unit: &str, f: &FunctionCode, code: &[Code], at: u32) -> Vec<(Sym, u32, u32)> {
    f.relocs.iter().filter(|(_, r)| r.typ == IMAGE_REL_I386_REL32).filter_map(|(o, r)| {
        let sym = reloc_sym(obj, unit, r)?;
        let site = at + o;
        let disp = read32(code, site)?;
        Some((sym, site.wrapping_add(4).wrapping_add(disp).wrapping_sub(obj.addend(f.secnum, r)), site))
    }).collect()
}

/// How a function of the other target got its place: the only place of its bytes, the place a placed caller's call
/// names, or the only place between its placed neighbours in the unit order.
#[derive(Clone, Debug, PartialEq)]
pub enum How {
    Only,
    Caller { caller: String, site: u32 },
    Order { prev: Option<(String, u32)>, next: Option<(String, u32)> },
}

/// A function the image holds at an address (declared or placed), at its place in the unit order: (the order's
/// sequence, the unit's position in it, the function's line).
#[derive(Clone, Debug)]
pub struct Known {
    pub ord: (usize, usize, i64),
    pub addr: u32,
    pub name: String,
}

/// A candidate to decide: its place in the unit order, its symbol, the places of its bytes.
#[derive(Clone, Debug)]
pub struct Cand {
    pub ord: (usize, usize, i64),
    pub sym: Sym,
    pub places: Vec<u32>,
}

/// The known functions nearest before and after `ord` in its sequence.
pub fn neighbours<'a>(known: &'a [Known], ord: (usize, usize, i64)) -> (Option<&'a Known>, Option<&'a Known>) {
    let same = known.iter().filter(|k| k.ord.0 == ord.0);
    let prev = same.clone().filter(|k| k.ord < ord).max_by_key(|k| k.ord);
    let next = same.filter(|k| k.ord > ord).min_by_key(|k| k.ord);
    (prev, next)
}

fn within(b: (Option<&Known>, Option<&Known>), a: u32) -> bool {
    b.0.is_none_or(|k| a > k.addr) && b.1.is_none_or(|k| a < k.addr)
}

/// The candidates' places as the facts decide them, to a fixed point: `how[i]` Some((addr, how)) for one decided
/// (those given placed on entry). A call of a placed function (one of `known` or decided: its calls by `calls`)
/// names its callee's address: a candidate whose symbol all such calls name at one of its places is there. The
/// functions of a unit lie in its text order (and with declared units the units in theirs): a candidate with
/// exactly one place between its known neighbours, which no other candidate of that place has between its own
/// (nor is decided at), is there. Nothing is concluded from a place being another's: /OPT:ICF folds identical
/// functions onto one address.
pub fn decide(cands: &[Cand], how: &mut [Option<(u32, How)>], known: &mut Vec<Known>, names: &[String], calls: &mut HashMap<Sym, Vec<(u32, String, u32)>>,
              mut calls_of: impl FnMut(usize, u32) -> Vec<(Sym, u32, u32)>) {
    loop {
        let mut changed = false;
        for i in 0..cands.len() {
            if how[i].is_some() || cands[i].places.is_empty() {
                continue;
            }
            let c = &cands[i];
            let mut got = None;
            if let Some(cs) = calls.get(&c.sym) {
                let mut ts: Vec<u32> = cs.iter().map(|x| x.0).collect();
                ts.sort();
                ts.dedup();
                if ts.len() == 1 && c.places.contains(&ts[0]) {
                    let x = cs.iter().find(|x| x.0 == ts[0]).unwrap();
                    got = Some((ts[0], How::Caller { caller: x.1.clone(), site: x.2 }));
                }
            }
            if got.is_none() {
                let b = neighbours(known, c.ord);
                let inside: Vec<u32> = c.places.iter().copied().filter(|&a| within(b, a)).collect();
                if let [a] = inside[..] {
                    let alone = cands.iter().enumerate().filter(|(j, g)| *j != i && g.places.contains(&a)).all(|(j, g)| match &how[j] {
                        Some((at, _)) => *at != a,
                        None => !within(neighbours(known, g.ord), a),
                    });
                    if alone {
                        let n = |k: Option<&Known>| k.map(|k| (k.name.clone(), k.addr));
                        got = Some((a, How::Order { prev: n(b.0), next: n(b.1) }));
                    }
                }
            }
            if let Some((a, h)) = got {
                how[i] = Some((a, h));
                known.push(Known { ord: c.ord, addr: a, name: names[i].clone() });
                for (s, t, site) in calls_of(i, a) {
                    calls.entry(s).or_default().push((t, names[i].clone(), site));
                }
                changed = true;
            }
        }
        if !changed {
            return;
        }
    }
}

static LEAD: LazyLock<Regex> = LazyLock::new(|| {
    let item = r"(?:[A-Za-z][A-Za-z0-9_-]*:)?0x[0-9a-fA-F]+";
    Regex::new(&format!(r"\A(\s*{item}(?:\s*[,/]\s*{item})*)")).unwrap()
});
static UNLINKED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A(\s*)unlinked\b").unwrap());

/// The line of an address comment with `target:0xADDR` added: after the addresses it lists, or in place of the
/// word `unlinked`. None when the line opens no such comment.
pub fn with_address(line: &str, target: &str, addr: u32) -> Option<String> {
    let open = line.find("/*")? + 2;
    let (head, rest) = line.split_at(open);
    let item = format!("{target}:{addr:#x}");
    if let Some(m) = LEAD.captures(rest) {
        let end = m.get(1).unwrap().end();
        return Some(format!("{head}{}, {item}{}", &rest[..end], &rest[end..]));
    }
    let m = UNLINKED.captures(rest)?;
    Some(format!("{head}{}{item}{}", &m[1], &rest[m.get(0).unwrap().end()..]))
}

struct Found {
    unit: String,
    name: String,
    file: String,
    comment: i64,
    size: usize,
    from_addr: Option<u64>,
    code: FunctionCode,
    obj: crate::ObjIndex,
}

/// `dcp --target T layout shared`: (lines, error, exit code).
pub fn shared_command(p: &Project, from: Option<&str>, write: bool, verbose: bool) -> Result<(Vec<String>, Option<String>, i32)> {
    let err = |m: String| Error::runtime(m);
    let fail = |m: String| Ok((vec![], Some(m), 1));
    let default = p.targets[0].name.clone();
    let target = p.target_name.clone();
    let from_t = match from {
        Some(f) => p.target_named(f).map_err(Error::config)?,
        None => &p.targets[0],
    };
    let from_name = from_t.name.clone();
    if from_name == target {
        return fail(format!("target {target} is the one to search by: name the target to place in (dcp --target NAME layout shared) or another one to search by (--from NAME); targets: {}",
                            p.target_names().join(", ")));
    }
    let root = p.root.to_string_lossy().into_owned();
    let from_db = native_path(&p.root.join("build").join(format!("{from_name}.sqlite")).to_string_lossy());
    if !std::path::Path::new(&from_db).exists() {
        return fail(format!("target {from_name} has no build yet: dcp --target {from_name} build"));
    }
    crate::storedb::st_open(&from_db)?;
    let rows = crate::compile::tu_rows(&from_db)?;
    let scan = crate::frontend::scan(&root, Some(&p.input_hash("src").map_err(err)?.unwrap_or_default())).map_err(err)?;
    let img = crate::image(&p.target.path)?;
    let code: Vec<Code> = img.sections.iter().filter(|s| s.code()).map(|s| Code { va: s.va, data: img.section_data(s) }).collect();
    let relocs = img.relocations();
    let relocs = (!relocs.is_empty()).then_some(relocs.as_slice());
    let addr_of = |addrs: &[(Option<String>, u64)], t: &str| addrs.iter().find(|(x, _)| x.as_deref().unwrap_or(&default) == t).map(|x| x.1);
    // the files the other target compiles (its declared units, else every src/<unit>.c)
    let compiles = |t: &crate::project::Target, rel: &str| match &t.units {
        Some(u) => u.iter().any(|f| f == rel),
        None => crate::frontend::is_unit_file(rel),
    };

    let (mut found, mut already, mut small, mut stale, mut outside) = (vec![], 0usize, 0usize, vec![], BTreeMap::<String, usize>::new());
    let (mut known, mut cands_ord) = (vec![], vec![]);
    let mut calls: HashMap<Sym, Vec<(u32, String, u32)>> = HashMap::new(); // callee -> (its address, caller, call site)
    let mut called_by: HashMap<Sym, Vec<String>> = HashMap::new(); // callee -> the other target's callers
    let mut parts: Vec<&crate::srcscan::FilePart> = scan.parts.iter().map(|x| &**x).filter(|x| compiles(from_t, &x.rel)).collect();
    parts.sort_by(|a, b| a.rel.cmp(&b.rel));
    for (file_k, part) in parts.into_iter().enumerate() {
        let unit = crate::project::unit_stem(&part.rel);
        if part.functions.is_empty() {
            continue;
        }
        let Some(row) = rows.get(unit).filter(|r| r.ok) else { continue }; // no unit of the other target, or one that did not compile
        if row.src_hash != crate::fsmemo::sha256(&native_path(&format!("{root}/{}", part.rel))).unwrap_or_default() {
            stale.push(unit.to_string());
        }
        let Some(obj) = crate::object_if(&crate::compile::obj_path(&root, &row.obj_hash))? else { continue };
        // the unit order: with declared units T's link order (one sequence), else the unit file alone
        let seq = match &p.target.units {
            Some(us) => us.iter().position(|f| *f == part.rel).map(|k| (0, k)),
            None => Some((file_k + 1, 0)),
        };
        let mut fns: Vec<&crate::srcscan::FnRow> = part.functions.iter().collect();
        fns.sort_by_key(|f| f.0 .1);
        for f in fns {
            let (name, addrs, line) = (&f.0 .3, &f.0 .4, f.0 .1);
            let Some(&k) = obj.1.get(name) else { continue }; // the other target's compile does not hold it
            let fc = obj.0.function_code(k);
            for (_, r) in &fc.relocs {
                if r.typ == IMAGE_REL_I386_REL32 && let Some(s) = reloc_sym(&obj.0, unit, r) {
                    called_by.entry(s).or_default().push(name.clone());
                }
            }
            let Some((sq, up)) = seq else {
                if addr_of(addrs, &target).is_none() {
                    *outside.entry(part.rel.clone()).or_default() += 1;
                }
                continue;
            };
            let ord = (sq, up, line);
            if let Some(ta) = addr_of(addrs, &target) {
                already += 1;
                known.push(Known { ord, addr: ta as u32, name: name.clone() });
                if fits_at(&fc, &code, relocs, ta as u32) {
                    for (s, t, site) in calls_at(&obj.0, unit, &fc, &code, ta as u32) {
                        calls.entry(s).or_default().push((t, name.clone(), site));
                    }
                }
                continue;
            }
            if fc.mask.iter().filter(|&&m| m == 0).count() < MIN_LITERAL {
                small += 1;
                continue;
            }
            let sym = ((obj.0.symbols[k].cls == 3).then(|| unit.to_string()), name.clone());
            cands_ord.push(Cand { ord, sym, places: places(&fc, &code, relocs) });
            found.push(Found { unit: unit.to_string(), name: name.clone(), file: part.rel.clone(), comment: f.1 .0, size: fc.data.len(),
                               from_addr: addr_of(addrs, &from_name), code: fc, obj: obj.clone() });
        }
    }
    let cands = cands_ord;
    // a place is a function's when it is its only one and no other function has it
    let mut claims: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, c) in cands.iter().enumerate() {
        for a in &c.places {
            claims.entry(*a).or_default().push(i);
        }
    }
    let mut how: Vec<Option<(u32, How)>> = cands.iter().map(|c| (c.places.len() == 1 && claims[&c.places[0]].len() == 1).then(|| (c.places[0], How::Only))).collect();
    let names: Vec<String> = found.iter().map(|f| f.name.clone()).collect();
    let calls_of = |i: usize, a: u32| calls_at(&found[i].obj.0, &found[i].unit, &found[i].code, &code, a);
    for i in 0..cands.len() {
        if let Some((a, _)) = how[i] {
            known.push(Known { ord: cands[i].ord, addr: a, name: names[i].clone() });
            for (s, t, site) in calls_of(i, a) {
                calls.entry(s).or_default().push((t, names[i].clone(), site));
            }
        }
    }
    decide(&cands, &mut how, &mut known, &names, &mut calls, calls_of);

    let n_only = how.iter().filter(|h| matches!(h, Some((_, How::Only)))).count();
    let n_decided = how.iter().filter(|h| h.is_some()).count() - n_only;
    let n_absent = cands.iter().filter(|c| c.places.is_empty()).count();
    let n_amb = found.len() - n_only - n_decided - n_absent;
    let mut head = format!("target={target}  from={from_name}  searched={}  placed={n_only}  decided={n_decided}  ambiguous={n_amb}  absent={n_absent}  already={already}  small={small}",
                           found.len());
    if p.target.units.is_some() {
        head += &format!("  outside={}", outside.values().sum::<usize>());
    }
    let mut out = vec![head];
    if !stale.is_empty() {
        out.push(format!("  warning: {} unit(s) changed since {from_name}'s build, searched by the older object (dcp --target {from_name} build): {}", stale.len(),
                         stale.iter().take(8).cloned().collect::<Vec<_>>().join(", ")));
    }
    if !outside.is_empty() {
        out.push(format!("  outside: functions of files {target}'s units do not name, not searched: {}",
                         outside.iter().map(|(f, n)| format!("{f} ({n})")).collect::<Vec<_>>().join(", ")));
    }
    let open = |i: usize| how[i].is_none() && !cands[i].places.is_empty();
    let mut units: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut by_unit: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, f) in found.iter().enumerate() {
        by_unit.entry(f.unit.as_str()).or_default().push(i);
    }
    for (unit, fs) in &by_unit {
        let mut here: Vec<(u32, usize)> = fs.iter().filter_map(|&i| how[i].as_ref().map(|h| (h.0, i))).collect();
        here.sort();
        let amb = fs.iter().filter(|&&i| open(i)).count();
        let Some(&(first, _)) = here.first() else {
            if amb > 0 && verbose {
                units.entry(u32::MAX).or_default().push(format!("  unit={unit}  placed=0/{}  ambiguous={amb}", fs.len()));
            }
            continue;
        };
        let &(last, li) = here.last().unwrap();
        let mut lines = vec![format!("  unit={unit}  placed={}/{}  range={first:#x}..{:#x}  ambiguous={amb}", here.len(), fs.len(), last + found[li].size as u32)];
        if verbose {
            lines.extend(here.iter().map(|&(a, i)| {
                let by = match &how[i].as_ref().unwrap().1 {
                    How::Only => String::new(),
                    How::Caller { caller, site } => format!("  by=caller {caller} calls it at {site:#x}"),
                    How::Order { prev, next } => format!("  by=order the only place between {} and {}", nb(prev), nb(next)),
                };
                format!("    {a:#x}  {}  size={}{by}", found[i].name, found[i].size)
            }));
        }
        units.entry(first).or_default().extend(lines);
    }
    out.extend(units.into_values().flatten());
    if verbose {
        out.extend(ambiguous_lines(&found, &cands, &how, &known, &calls, &called_by, &target, &from_name));
    }
    let decided: Vec<(usize, u32)> = how.iter().enumerate().filter_map(|(i, h)| h.as_ref().map(|h| (i, h.0))).collect();
    if !write {
        if !decided.is_empty() {
            out.push(format!("nothing written: --write adds `{target}:0xADDR` to the {} address comments (then: dcp --target {target} build)", decided.len()));
        }
        return Ok((out, None, 0));
    }
    let mut by_file: BTreeMap<&str, Vec<(usize, u32)>> = BTreeMap::new();
    for &(i, a) in &decided {
        by_file.entry(found[i].file.as_str()).or_default().push((i, a));
    }
    let (mut written, mut skipped) = (0usize, vec![]);
    for (rel, fs) in &by_file {
        let path = native_path(&format!("{root}/{rel}"));
        let text = crate::edit::read(&path);
        let mut lines: Vec<String> = text.split_inclusive('\n').map(|l| l.to_string()).collect();
        for &(i, a) in fs {
            let f = &found[i];
            let k = (f.comment - 1) as usize;
            match lines.get(k).and_then(|l| with_address(l, &target, a)) {
                Some(l) => {
                    lines[k] = l;
                    written += 1;
                }
                None => skipped.push(format!("{rel}:{} {}", f.comment, f.name)),
            }
        }
        crate::edit::write(&path, &lines.concat()).map_err(err)?;
    }
    crate::fsmemo::new_epoch();
    p.forget_input("src");
    out.push(format!("wrote {written} address comments in {} files (then: dcp --target {target} build)", by_file.len()));
    for s in skipped.iter().take(20) {
        out.push(format!("  not written (the line opens no address comment): {s}"));
    }
    Ok((out, None, 0))
}

fn nb(k: &Option<(String, u32)>) -> String {
    match k {
        Some((n, a)) => format!("{n}@{a:#x}"),
        None => "-".into(),
    }
}

/// The ambiguous candidates, a group per set of places they share: the places, the candidates (their address of the
/// other target, name, unit, size), why they tie, and per candidate the facts that bear on it: its known neighbours
/// in the unit order and which places lie between them, and its callers (a placed caller's call decides it).
#[allow(clippy::too_many_arguments)]
fn ambiguous_lines(found: &[Found], cands: &[Cand], how: &[Option<(u32, How)>], known: &[Known], calls: &HashMap<Sym, Vec<(u32, String, u32)>>,
                   called_by: &HashMap<Sym, Vec<String>>, target: &str, from: &str) -> Vec<String> {
    let open: Vec<usize> = (0..cands.len()).filter(|&i| how[i].is_none() && !cands[i].places.is_empty()).collect();
    // the groups: candidates joined by a shared place
    let mut group: HashMap<usize, usize> = open.iter().map(|&i| (i, i)).collect();
    fn top(g: &mut HashMap<usize, usize>, i: usize) -> usize {
        let mut r = i;
        while g[&r] != r {
            r = g[&r];
        }
        g.insert(i, r);
        r
    }
    let mut first_at: HashMap<u32, usize> = HashMap::new();
    for &i in &open {
        for &a in &cands[i].places {
            match first_at.get(&a) {
                Some(&j) => {
                    let (x, y) = (top(&mut group, i), top(&mut group, j));
                    group.insert(x.max(y), x.min(y));
                }
                None => {
                    first_at.insert(a, i);
                }
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &i in &open {
        let r = top(&mut group, i);
        groups.entry(r).or_default().push(i);
    }
    let mut groups: Vec<Vec<usize>> = groups.into_values().collect();
    groups.sort_by_key(|g| g.iter().flat_map(|&i| cands[i].places.iter().copied()).min());
    let mut out = vec![];
    for g in groups {
        let mut at: Vec<u32> = g.iter().flat_map(|&i| cands[i].places.iter().copied()).collect();
        at.sort();
        at.dedup();
        let mut why = vec![];
        if g.len() > 1 {
            let f0 = &found[g[0]].code;
            let same = g.iter().all(|&i| {
                let f = &found[i].code;
                f.data.len() == f0.data.len() && f.mask == f0.mask && (0..f.data.len()).all(|k| f.mask[k] != 0 || f.data[k] == f0.data[k])
            });
            why.push(if same { "candidates' bytes identical outside relocations".to_string() } else { "each candidate's bytes found at a shared place".to_string() });
        }
        if g.iter().any(|&i| cands[i].places.len() > 1) {
            why.push(format!("{target} holds the bytes more than once"));
        }
        out.push(format!("  ambiguous  {}  = {}  tie: {}", at.iter().map(|a| format!("{target}:{a:#x}")).collect::<Vec<_>>().join(" | "),
                         g.iter().map(|&i| {
                             let f = &found[i];
                             format!("{} {} ({}, size={})", f.from_addr.map_or("unlinked".to_string(), |a| format!("{from}:{a:#x}")), f.name, f.unit, f.size)
                         }).collect::<Vec<_>>().join(" | "), why.join("; ")));
        for &i in &g {
            let c = &cands[i];
            let b = neighbours(known, c.ord);
            let n = |k: Option<&Known>| k.map_or("-".to_string(), |k| format!("{}@{:#x}", k.name, k.addr));
            let inside: Vec<String> = c.places.iter().filter(|&&a| within(b, a)).map(|a| format!("{a:#x}")).collect();
            let mut facts = vec![format!("order: between {} and {}, places there: {}", n(b.0), n(b.1), if inside.is_empty() { "none".to_string() } else { inside.join(", ") })];
            if let Some(cs) = calls.get(&c.sym) {
                facts.push(format!("calls: {}", cs.iter().map(|(t, caller, site)| format!("{caller} at {site:#x} -> {t:#x}{}", if c.places.contains(t) { "" } else { " (none of its places)" }))
                    .collect::<Vec<_>>().join(", ")));
            }
            let mut callers: Vec<&String> = called_by.get(&c.sym).map(|v| v.iter().filter(|n| **n != found[i].name).collect()).unwrap_or_default();
            callers.sort();
            callers.dedup();
            let placed: Vec<&str> = calls.get(&c.sym).map(|v| v.iter().map(|x| x.1.as_str()).collect()).unwrap_or_default();
            let rest: Vec<String> = callers.iter().filter(|s| !placed.contains(&s.as_str())).map(|s| match known.iter().find(|k| k.name == **s) {
                Some(k) => format!("{s} ({target}:{:#x}, its bytes differ there)", k.addr),
                None => format!("{s} (no address of {target})"),
            }).collect();
            facts.push(format!("other callers: {}", if rest.is_empty() { "none".to_string() } else { rest.join(", ") }));
            out.push(format!("    {}  {}", found[i].name, facts.join("; ")));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coff::Reloc;

    fn function(data: &[u8], relocs: &[(u32, u16)]) -> FunctionCode {
        let mut mask = vec![0u8; data.len()];
        for (o, _) in relocs {
            mask[*o as usize..*o as usize + 4].fill(1);
        }
        FunctionCode { secnum: 1, data: data.to_vec(), mask, relocs: relocs.iter().map(|(o, t)| (*o, Reloc { offset: *o, symbol_index: 0, typ: *t })).collect(),
                       code_len: None, start: 0 }
    }

    #[test]
    fn places_by_literal_bytes_and_relocations() {
        // mov eax, [abs32]; add eax, 0x11223344; call rel32; ret
        let f = function(&[0xa1, 0, 0, 0, 0, 0x05, 0x44, 0x33, 0x22, 0x11, 0xe8, 0, 0, 0, 0, 0xc3], &[(1, 6), (11, 20)]);
        let mut text = vec![0x90u8; 0x40];
        let body = [0xa1, 0x10, 0x20, 0x00, 0x10, 0x05, 0x44, 0x33, 0x22, 0x11, 0xe8, 0x70, 0xff, 0xff, 0xff, 0xc3];
        text[0x10..0x20].copy_from_slice(&body);
        text[0x30..0x40].copy_from_slice(&body);
        let code = [Code { va: 0x1000_1000, data: &text }];
        // an image without relocations: both places
        assert_eq!(places(&f, &code, None), [0x1000_1010, 0x1000_1030]);
        // with them: the absolute reference lies on one, the range holds no other
        assert_eq!(places(&f, &code, Some(&[0x1000_1011])), [0x1000_1010]);
        assert_eq!(places(&f, &code, Some(&[0x1000_1011, 0x1000_1031, 0x1000_1036])), [0x1000_1010]);
        assert!(places(&f, &code, Some(&[0x1000_101b])).is_empty()); // a relocation on the relative call
        // another literal byte
        text[0x16] = 0x45;
        assert_eq!(places(&f, &[Code { va: 0x1000_1000, data: &text }], None), [0x1000_1030]);
    }

    fn cand(line: i64, name: &str, places: &[u32]) -> Cand {
        Cand { ord: (1, 0, line), sym: (None, name.to_string()), places: places.to_vec() }
    }

    fn known(line: i64, name: &str, addr: u32) -> Known {
        Known { ord: (1, 0, line), addr, name: name.to_string() }
    }

    #[test]
    fn decided_by_unit_order_and_callers() {
        // f and g identical, both at 0x100 and 0x200; their placed neighbours in the unit put f at 0x100, g at 0x200
        let cands = [cand(10, "f", &[0x100, 0x200]), cand(30, "g", &[0x100, 0x200])];
        let names: Vec<String> = ["f", "g"].map(String::from).to_vec();
        let mut how = vec![None, None];
        let mut ks = vec![known(5, "a", 0x50), known(20, "b", 0x150), known(40, "c", 0x300)];
        decide(&cands, &mut how, &mut ks, &names, &mut HashMap::new(), |_, _| vec![]);
        assert_eq!(how[0], Some((0x100, How::Order { prev: Some(("a".into(), 0x50)), next: Some(("b".into(), 0x150)) })));
        assert_eq!(how[1].as_ref().map(|h| h.0), Some(0x200));
        // both between the same neighbours: the order decides neither (one may be unlinked, /OPT:ICF may fold them)
        let mut how = vec![None, None];
        let mut ks = vec![known(5, "a", 0x50), known(40, "c", 0x300)];
        decide(&cands, &mut how, &mut ks, &names, &mut HashMap::new(), |_, _| vec![]);
        assert_eq!(how, [None, None]);
        // a placed caller's call names g's address; g, once placed, calls f: f follows
        let mut calls: HashMap<Sym, Vec<(u32, String, u32)>> = HashMap::new();
        calls.insert((None, "g".into()), vec![(0x200, "main".into(), 0x404)]);
        let mut how = vec![None, None];
        let mut ks = vec![];
        decide(&cands, &mut how, &mut ks, &names, &mut calls, |i, _| if i == 1 { vec![((None, "f".into()), 0x100, 0x210)] } else { vec![] });
        assert_eq!(how[1], Some((0x200, How::Caller { caller: "main".into(), site: 0x404 })));
        assert_eq!(how[0], Some((0x100, How::Caller { caller: "g".into(), site: 0x210 })));
        // a call to an address that is none of its places decides nothing
        let mut calls: HashMap<Sym, Vec<(u32, String, u32)>> = HashMap::new();
        calls.insert((None, "g".into()), vec![(0x180, "main".into(), 0x404)]);
        let mut how = vec![None, None];
        decide(&cands, &mut how, &mut vec![], &names, &mut calls, |_, _| vec![]);
        assert_eq!(how, [None, None]);
    }

    #[test]
    fn address_comments() {
        let a = |l: &str| with_address(l, "server", 0x10001000);
        assert_eq!(a("/* 0x4616d0, computes the checksum */\n").unwrap(), "/* 0x4616d0, server:0x10001000, computes the checksum */\n");
        assert_eq!(a("/* 0x4616d0 */").unwrap(), "/* 0x4616d0, server:0x10001000 */");
        assert_eq!(a("/* 0x4616d0, tl:0x4720a0, both */").unwrap(), "/* 0x4616d0, tl:0x4720a0, server:0x10001000, both */");
        assert_eq!(a("  /* unlinked, dropped by /OPT:REF */").unwrap(), "  /* server:0x10001000, dropped by /OPT:REF */");
        assert!(a("/* computes the checksum */").is_none() && a("int f(void)").is_none());
    }
}
