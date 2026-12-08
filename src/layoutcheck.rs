//! Record layout across the relink: symbols of ours
//! that one function addresses through the same register expression are fields of one record of the original's
//! (`mov [eax*4 + g_KindRun], ..; mov [eax*4 + g_KindCheck], ..` with eax = kind*5: a table of 0x14-byte records).
//! The original keeps them at fixed distances; our link must keep the same distances, or every record but the
//! first reads its neighbour's fields. Byte-identical code does not show it: each field's reference agrees with φ
//! at the original's layout, and the relink is what moves them apart (seen: g_KindCheck 0x14 after g_KindRun where
//! the original has 0x10; the program crashed).
//!
//! The groups come from our objects: within a straight run of code (a branch target, a jump or a return ends it),
//! the relocated displacements of memory operands with a register in the address, per (base, index, scale), until
//! an instruction writes one of those registers. A group of two or more named data objects is a constraint: each
//! pair's distance in our link map must equal its distance in φ.

use crate::coff::Obj;
use crate::dis::{self, Flow, OpType, Reg};
use crate::phi::Phi;
use crate::refcheck::Target;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The objects of ours one function addresses through one register expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub function: String,
    /// the register expression, as it reads (`[eax*4 + X]`)
    pub expr: String,
    /// (object, our offset into it), in first-seen order, each object once
    pub objects: Vec<(String, i64)>,
    /// the objects that are commons (tentative definitions) in the function's object: LINK places them, in an
    /// order of its own
    pub commons: BTreeSet<String>,
}

fn expr(base: Reg, index: Reg, scale: u8) -> String {
    let mut parts = vec![];
    if base != Reg::None {
        parts.push(format!("{base:?}").to_lowercase());
    }
    if index != Reg::None {
        parts.push(if scale > 1 { format!("{:?}*{scale}", index).to_lowercase() } else { format!("{index:?}").to_lowercase() });
    }
    parts.push("X".into());
    format!("[{}]", parts.join(" + "))
}

/// The groups of one object's functions.
pub fn groups(obj: &Obj) -> Vec<Group> {
    let mut out = vec![];
    let commons: BTreeSet<String> = obj.symbols.iter().filter(|s| s.common()).map(|s| crate::coff::undecorate(&s.name)).collect();
    for (name, k) in obj.function_index() {
        let code = obj.function_code(k);
        let ins = dis::decode(code.code().0, 0);
        out.extend(function_groups(obj, &name, &code, &ins, &commons));
    }
    out
}

/// The groups of one function (`ins`: its code decoded at offset 0).
pub fn function_groups(obj: &Obj, name: &str, code: &crate::coff::FunctionCode, ins: &[dis::Ins], commons: &BTreeSet<String>) -> Vec<Group> {
    let mut out = vec![];
    {
        let (cd, _) = code.code();
        let end = code.code_len.unwrap_or(cd.len() as u32);
        let relocs: HashMap<u32, usize> = code.relocs.iter().enumerate().filter(|(_, (off, _))| *off < end).map(|(i, (off, _))| (*off, i)).collect();
        let targets: HashSet<u32> = ins.iter().filter(|i| matches!(i.flow, Flow::Jump | Flow::CondJump)).filter_map(|i| i.target).collect();
        // open groups: (base, index, scale) -> the objects
        let mut open: HashMap<(Reg, Reg, u8), Vec<(String, i64)>> = HashMap::new();
        let close = |open: &mut HashMap<(Reg, Reg, u8), Vec<(String, i64)>>, keep: &dyn Fn(&(Reg, Reg, u8)) -> bool, out: &mut Vec<Group>| {
            let mut gone: Vec<(Reg, Reg, u8)> = open.keys().filter(|k| !keep(k)).copied().collect();
            gone.sort_by_key(|k| (k.0 as u32, k.1 as u32, k.2));
            for k in gone {
                let objs = open.remove(&k).unwrap_or_default();
                if objs.len() >= 2 {
                    let cs = objs.iter().filter(|o| commons.contains(&o.0)).map(|o| o.0.clone()).collect();
                    out.push(Group { function: name.to_string(), expr: expr(k.0, k.1, k.2), objects: objs, commons: cs });
                }
            }
        };
        for i in ins {
            if targets.contains(&i.addr) {
                close(&mut open, &|_| false, &mut out);
            }
            if i.disp.size == 4 {
                if let Some(&ri) = relocs.get(&(i.addr + i.disp.at as u32)) {
                    if let Some(m) = i.ops.iter().find(|o| o.typ == OpType::Mem && (o.base != Reg::None || o.index != Reg::None) && o.base != Reg::ESP) {
                        if let Target::Name { name: obj_name, delta } = crate::refcheck::target(obj, code, &code.relocs[ri].1) {
                            let within = obj.addend(code.secnum, &code.relocs[ri].1).wrapping_sub(delta) as i32 as i64;
                            let key = (m.base, m.index, m.scale);
                            let g = open.entry(key).or_default();
                            if !g.iter().any(|(n, _)| *n == obj_name) {
                                g.push((obj_name, within));
                            }
                        }
                    }
                }
            }
            // a register of a group's expression written: that group ends
            let defs = i.defs;
            close(&mut open, &|k: &(Reg, Reg, u8)| defs & (dis::gpr_bit(k.0) | dis::gpr_bit(k.1)) == 0, &mut out);
            if matches!(i.flow, Flow::Jump | Flow::Ret | Flow::IndirectJump | Flow::Trap) {
                close(&mut open, &|_| false, &mut out);
            }
        }
        close(&mut open, &|_| false, &mut out);
    }
    out
}

/// One pair of objects whose distance our link does not keep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    pub function: String,
    pub expr: String,
    pub a: String,
    pub b: String,
    pub theirs: i64,
    pub ours: i64,
    /// our distance is the one object's (both in one section: every link keeps it), else the link map's
    pub object: bool,
}

impl Violation {
    pub fn line(&self) -> String {
        let off = |x: i64| if x < 0 { format!("-{:#x}", -x) } else { format!("+{x:#x}") };
        let ours = if self.object { "our object (one section: every link)" } else { "our link" };
        format!("M.layout: {} addresses {} and {} through one register expression {}: the original keeps {} at {}{}, {ours} at {}{}; \
                 they are fields of one record table: declare the record (a struct array) instead of separate objects",
                self.function, self.a, self.b, self.expr, self.b, self.a, off(self.theirs), self.a, off(self.ours))
    }
}

/// How far apart two fields of one record lie at most, for the check to call them a record's: objects further apart
/// are parallel arrays indexed alike (txt_Ptrs[i], txt_Random[i]) or buffers addressed through one computed offset,
/// unless one of them is declared as a single element (indexing a one-element object only makes sense for a split
/// table).
const RECORD_SPAN: i64 = 0x100;

/// The violations of every group: our link map's addresses (`map`: name -> address) against φ's. A pair of two
/// commons is not judged: LINK 6.00 allocates an object's commons after every .bss contribution in an order of
/// its own (a hash of the names, not the definition order), so with reconstructed names our order cannot follow
/// the original's; the fields of a record are no commons (one definition), and the original's distance between
/// two commons is LINK's, not the source's.
pub fn check(groups: &[Group], map: &HashMap<String, u32>, phi: &Phi) -> Vec<Violation> {
    judge(groups, phi, false, |a, b| Some(*map.get(b)? as i64 - *map.get(a)? as i64))
}

/// The violations one object shows before any link (dcp build, dcp try): a pair the object defines in one section
/// keeps its distance in every link (LINK places a section contribution whole), so the object's symbol values give
/// our distance; a pair in two sections or objects, or a common, is the full link's (`check`, dcp check).
pub fn in_object(obj: &Obj, groups: &[Group], phi: &Phi) -> Vec<Violation> {
    let at: HashMap<String, (i16, u32)> = obj.symbols.iter().filter(|s| s.defined() && s.named())
        .map(|s| (crate::coff::undecorate(&s.name), (s.secnum, s.value))).collect();
    judge(groups, phi, true, |a, b| {
        let (sa, va) = at.get(a)?;
        let (sb, vb) = at.get(b)?;
        (sa == sb).then_some(*vb as i64 - *va as i64)
    })
}

/// The groups' pairs whose distance in φ is not ours (`ours(a, b)`: b's address less a's, None: not known).
fn judge(groups: &[Group], phi: &Phi, object: bool, ours: impl Fn(&str, &str) -> Option<i64>) -> Vec<Violation> {
    let phi_one = |n: &str| -> Option<i64> {
        let m = phi.of(n)?;
        (m.len() == 1).then(|| *m.keys().next().unwrap())
    };
    let mut out = vec![];
    let mut seen = BTreeSet::new();
    for g in groups {
        let Some((a, _)) = g.objects.first() else { continue };
        let Some(pa) = phi_one(a) else { continue };
        for (b, _) in &g.objects[1..] {
            let (Some(pb), Some(ours)) = (phi_one(b), ours(a, b)) else { continue };
            if g.commons.contains(a) && g.commons.contains(b) {
                continue;
            }
            let theirs = pb - pa;
            let single = |n: &str| phi.size_of(n).is_some_and(|z| z <= 4);
            let record = theirs.abs() <= RECORD_SPAN || single(a) || single(b);
            if theirs != ours && record && seen.insert((a.clone(), b.clone())) {
                out.push(Violation { function: g.function.clone(), expr: g.expr.clone(), a: a.clone(), b: b.clone(), theirs, ours, object });
            }
        }
    }
    out
}

/// Our link map's data and function addresses by C name (debugger::map_rows: publics and statics).
pub fn map_addresses(text: &str) -> HashMap<String, u32> {
    let (rows, _) = crate::debugger::map_rows(text);
    let mut m = HashMap::new();
    for (va, _, name, _) in rows {
        m.entry(crate::debugger::c_name(&name)).or_insert(va);
    }
    m
}

/// One object's groups and its commons.
type ObjGroups = std::rc::Rc<(Vec<Group>, BTreeSet<String>)>;

thread_local! {
    // build/obj/<content hash>.obj -> its groups and commons: a compiled object never changes (a new compile is a new
    // file), so memory holds them by that identity, as lib.rs holds the parsed object (`dcp build` runs the check
    // after every link; an unchanged object is not decoded again)
    static GROUPS: std::cell::RefCell<HashMap<String, ObjGroups>> = std::cell::RefCell::new(HashMap::new());
}

/// The groups and commons of the object at `path` (build/obj/<content hash>.obj), decoded once; None for a file
/// that is missing or no object.
fn object_groups(path: &str) -> Option<ObjGroups> {
    if let Some(g) = GROUPS.with(|m| m.borrow().get(path).cloned()) {
        return Some(g);
    }
    let o = crate::object(path).ok()?;
    let commons = o.0.symbols.iter().filter(|s| s.common()).map(|s| crate::coff::undecorate(&s.name)).collect();
    let g: ObjGroups = std::rc::Rc::new((groups(&o.0), commons));
    GROUPS.with(|m| m.borrow_mut().insert(path.to_string(), g.clone()));
    Some(g)
}

/// The groups of the linked objects (unit, path), every linked object's commons marked; the memo keeps only these
/// objects.
pub fn linked_groups(objects: &[(String, String)]) -> Vec<Group> {
    let mut gs = vec![];
    let mut all_commons = BTreeSet::new();
    for (_, path) in objects {
        if let Some(g) = object_groups(path) {
            all_commons.extend(g.1.iter().cloned());
            gs.extend(g.0.iter().cloned());
        }
    }
    let live: HashSet<&str> = objects.iter().map(|(_, p)| p.as_str()).collect();
    GROUPS.with(|m| m.borrow_mut().retain(|k, _| live.contains(k.as_str())));
    mark_commons(&mut gs, &all_commons);
    gs
}

/// The check over the linked objects (unit, path) and the link map: the violation lines.
pub fn run(objects: &[(String, String)], map_path: &str, phi: &Phi) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(map_path) else { return vec![] };
    let map = map_addresses(&text);
    check(&linked_groups(objects), &map, phi).iter().map(|v| v.line()).collect()
}

/// A group's commons are the objects that are commons in any linked object, not only in the function's own: a
/// unit that reads a common another unit defines tentatively (d3s.c's `extern int d3s_EdgeX[4]` against
/// d3_engine.c's `int d3s_EdgeX[4];`) addresses it as an external, but LINK still places it as a common.
pub fn mark_commons(gs: &mut [Group], commons: &BTreeSet<String>) {
    for g in gs {
        for (o, _) in &g.objects {
            if commons.contains(o) {
                g.commons.insert(o.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::rc::Rc;

    /// `mov [eax+A], ecx; mov [eax+B], edx; mov eax, 1; mov [eax+C], ecx; ret`: A and B through one expression, C after
    /// eax is written (another group).
    fn obj() -> Obj {
        let code = [0x89u8, 0x88, 0, 0, 0, 0, 0x89, 0x90, 0, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0x89, 0x88, 0, 0, 0, 0, 0xc3];
        let relocs = [(2u32, 2u32, 6u16), (8, 3, 6), (19, 4, 6)];
        let syms = [(".text", 0, 1, 3), ("_f", 0, 1, 2), ("_g_a", 0, 0, 2), ("_g_b", 0, 0, 2), ("_g_c", 0, 0, 2)];
        Obj::parse(&crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap()
    }

    fn phi(at: &[(u32, &str, i64)]) -> Phi {
        let claims: Vec<Rc<crate::store::Claim>> = at.iter().map(|&(lo, n, size)| {
            let v = json!({"name": n, "origin": "source", "size": size});
            Rc::new(crate::store::Claim { id: lo as i64, rule: Rc::from("L.src"), lo: lo as i64, hi: lo as i64 + 1, text: String::new(), value: v,
                                          support: crate::store::DECLARED, by: "t".into(), reason: None })
        }).collect();
        Phi::new(&claims, &[])
    }

    #[test]
    fn fields_of_one_record_keep_their_distance() {
        let gs = groups(&obj());
        assert_eq!(gs.len(), 1, "{gs:?}");
        assert_eq!(gs[0].objects.iter().map(|o| o.0.as_str()).collect::<Vec<_>>(), ["g_a", "g_b"]);
        assert_eq!(gs[0].expr, "[eax + X]");
        // the original: g_b 0x10 after g_a (one record), our link: 0x14 after (g_KindRun / g_KindCheck)
        let p = phi(&[(0x92c500, "g_a", 4), (0x92c510, "g_b", 0xf0)]);
        let map: HashMap<String, u32> = [("g_a".to_string(), 0x7000), ("g_b".to_string(), 0x7014)].into_iter().collect();
        let v = check(&gs, &map, &p);
        assert_eq!(v.len(), 1);
        assert!(v[0].line().contains("the original keeps g_b at g_a+0x10, our link at g_a+0x14"), "{}", v[0].line());
        // the same distance: nothing
        let map: HashMap<String, u32> = [("g_a".to_string(), 0x7000), ("g_b".to_string(), 0x7010)].into_iter().collect();
        assert!(check(&gs, &map, &p).is_empty());
        // parallel arrays far apart (each sized for its elements): nothing whatever the link does
        let p = phi(&[(0x500000, "g_a", 0x400), (0x600000, "g_b", 0x400)]);
        let map: HashMap<String, u32> = [("g_a".to_string(), 0x7000), ("g_b".to_string(), 0x9000)].into_iter().collect();
        assert!(check(&gs, &map, &p).is_empty());
    }

    /// One object defines both fields in one section (bug report layout-check-only-at-wrap: sv_SeasonClimate read
    /// past its end into sv_Weather): every link keeps their distance, so the object shows it before any link; a
    /// pair in two sections is the link's.
    #[test]
    fn fields_in_one_section_are_judged_from_the_object() {
        use crate::coff::{Section, Symbol};
        let gs = groups(&obj());
        let p = phi(&[(0x760484, "g_a", 4), (0x760488, "g_b", 4)]);
        let sec = |name: &str| Section { name: name.into(), chars: 0xc000_0040, data: None, size: 0x20, relocs: vec![], syms: vec![] };
        let sym = |index: usize, name: &str, value: u32, secnum: i16| Symbol { index, name: name.into(), value, secnum, typ: 0, cls: 2 };
        let with = |vb: u32, sb: i16| Obj { name: String::new(), sections: vec![sec(""), sec(".data"), sec(".data")],
                                            symbols: vec![sym(0, "_g_a", 0x10, 1), sym(1, "_g_b", vb, sb)], by_index: Default::default() };
        let v = in_object(&with(0x18, 1), &gs, &p);
        assert_eq!(v.len(), 1);
        assert!(v[0].line().contains("the original keeps g_b at g_a+0x4, our object (one section: every link) at g_a+0x8"), "{}", v[0].line());
        assert!(in_object(&with(0x14, 1), &gs, &p).is_empty());
        assert!(in_object(&with(0x18, 2), &gs, &p).is_empty()); // two sections: the link decides
    }

    /// Two commons indexed by one register expression (d3s_EdgeX / d3s_EdgeY): LINK orders them by its own hash
    /// of the names, so our link's order is no evidence; a common next to a defined datum is still judged.
    #[test]
    fn commons_are_placed_by_link() {
        let mut gs = groups(&obj());
        assert!(gs[0].commons.is_empty());
        let p = phi(&[(0x92c500, "g_a", 0x40), (0x92c540, "g_b", 0x40)]);
        let map: HashMap<String, u32> = [("g_a".to_string(), 0x7040), ("g_b".to_string(), 0x7000)].into_iter().collect();
        assert_eq!(check(&gs, &map, &p).len(), 1);
        gs[0].commons = ["g_a".to_string(), "g_b".to_string()].into_iter().collect();
        assert!(check(&gs, &map, &p).is_empty());
        gs[0].commons = ["g_b".to_string()].into_iter().collect();
        assert_eq!(check(&gs, &map, &p).len(), 1);
    }

    /// The pair is defined tentatively by another object (the reader holds both as plain externals): the commons
    /// of every linked object exempt it, a pair with one defined datum is still judged.
    #[test]
    fn commons_of_another_object_are_placed_by_link() {
        let mut gs = groups(&obj());
        assert!(gs[0].commons.is_empty());
        let p = phi(&[(0x92c500, "g_a", 0x40), (0x92c540, "g_b", 0x40)]);
        let map: HashMap<String, u32> = [("g_a".to_string(), 0x7040), ("g_b".to_string(), 0x7000)].into_iter().collect();
        mark_commons(&mut gs, &["g_a".to_string()].into_iter().collect());
        assert_eq!(check(&gs, &map, &p).len(), 1);
        mark_commons(&mut gs, &["g_a".to_string(), "g_b".to_string(), "g_z".to_string()].into_iter().collect());
        assert!(check(&gs, &map, &p).is_empty());
    }

    /// groups() reads the commons off the object's symbols (external, no section, the value its size).
    #[test]
    fn groups_mark_commons() {
        let code = [0x89u8, 0x88, 0, 0, 0, 0, 0x89, 0x90, 0, 0, 0, 0, 0xc3];
        let relocs = [(2u32, 2u32, 6u16), (8, 3, 6)];
        let syms = [(".text", 0, 1, 3), ("_f", 0, 1, 2), ("_g_a", 0x40, 0, 2), ("_g_b", 0, 0, 2)];
        let gs = groups(&Obj::parse(&crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap());
        assert_eq!(gs.len(), 1, "{gs:?}");
        assert_eq!(gs[0].commons.iter().map(|s| s.as_str()).collect::<Vec<_>>(), ["g_a"]);
    }
    /// The full link's check at a realistic size (gildegold: ~150 objects, ~1 MB of code, a map of ~20k rows),
    /// cold and warm: `dcp build` runs it after every link. The groups are decoded once per object (content-hashed
    /// path); a warm run decodes nothing. Timings print with --nocapture.
    #[test]
    fn the_link_check_decodes_an_object_once() {
        let dir = std::env::temp_dir().join(format!("dcp-layoutcheck-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // 150 objects of 40 functions, each 25 stores `mov [eax*4 + g_K], ecx` to 25 of 100 data objects and a ret
        let (nobj, nfun, nins, ndata) = (150usize, 40usize, 25usize, 100usize);
        let names: Vec<String> = (0..ndata).map(|k| format!("_g_{k}")).collect();
        let fnames: Vec<String> = (0..nfun).map(|f| format!("_f{f}")).collect();
        let mut objects = vec![];
        for o in 0..nobj {
            let (mut code, mut relocs) = (vec![], vec![]);
            let mut syms: Vec<(&str, u32, i16, u8)> = vec![(".text", 0, 1, 3)];
            for (f, fname) in fnames.iter().enumerate() {
                syms.push((fname, code.len() as u32, 1, 2));
                for i in 0..nins {
                    code.extend([0x89, 0x0c, 0x85]);
                    relocs.push((code.len() as u32, (1 + nfun + (o + f + i) % ndata) as u32, 6u16));
                    code.extend([0, 0, 0, 0]);
                }
                code.push(0xc3);
            }
            syms.extend(names.iter().map(|n| (n.as_str(), 0, 0, 2)));
            let path = dir.join(format!("{o:03}.obj")).to_string_lossy().into_owned();
            std::fs::write(&path, crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap();
            objects.push((format!("u{o}"), path));
        }
        let mut map = String::new();
        for k in 0..20_000u32 {
            map.push_str(&format!(" 0003:{:08x}       _g_{k}                     {:08x}     u.obj
", k * 4, 0x0060_0000 + k * 4));
        }
        let at: Vec<(u32, &str, i64)> = (0..ndata).map(|k| (0x0060_0000 + k as u32 * 4, names[k].trim_start_matches('_'), 4)).collect();
        let p = phi(&at);
        let t = std::time::Instant::now();
        let cold = linked_groups(&objects);
        let t_cold = t.elapsed();
        let t = std::time::Instant::now();
        let warm = linked_groups(&objects);
        let t_warm = t.elapsed();
        let t = std::time::Instant::now();
        let m = map_addresses(&map);
        let t_map = t.elapsed();
        let t = std::time::Instant::now();
        let v = check(&warm, &m, &p);
        let t_check = t.elapsed();
        eprintln!("layoutcheck: groups cold {t_cold:?}, warm {t_warm:?}; map {t_map:?}; check {t_check:?} ({} groups, {} violations)", warm.len(), v.len());
        assert_eq!(cold, warm);
        assert_eq!(warm.len(), nobj * nfun);
        assert!(v.is_empty(), "{:?}", v.first());
        assert_eq!(GROUPS.with(|g| g.borrow().len()), nobj);
        // the memo keeps the linked objects only
        linked_groups(&objects[..1]);
        assert_eq!(GROUPS.with(|g| g.borrow().len()), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
