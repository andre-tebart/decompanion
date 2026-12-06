//! `dcp layout icf`: the /OPT:ICF groups of the last full link, from LINK's /VERBOSE log (link.rs passes it), each
//! with the copy LINK kept and the one the original kept.
//!
//! LINK 6 keeps the first identical copy after an unstable qsort (the host msvcrt's) of every code COMDAT by raw size
//! and relocation count: one function added or removed anywhere can change which copy survives in every group, and
//! with it the placement of everything after the survivors. The original's survivor is the copy whose unit's range
//! holds the address the original's callers reach (the members' common address).

use crate::cliread::{record, Tok};
use crate::project::{native_path, Project};
use crate::store::{self, Claim};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// One ICF group as LINK prints it: the selected copy, then the replaced ones; each (symbol, from) where from is the
/// object file or `LIB(member)`.
#[derive(Debug, PartialEq)]
pub struct Fold {
    pub selected: (String, String),
    pub replaced: Vec<(String, String)>,
}

/// The ICF groups of a /VERBOSE log and its `ICF total savings` (None without the line).
pub fn parse_verbose(log: &str) -> (Vec<Fold>, Option<u32>) {
    let mut out: Vec<Fold> = vec![];
    let mut savings = None;
    let mut state = 0; // 1: after "Selected symbol:", 2: in "Replaced symbol(s):"
    let entry = |l: &str| -> Option<(String, String)> {
        let (sym, from) = l.trim().rsplit_once(" from ")?;
        Some((sym.trim_matches('"').to_string(), from.trim().to_string()))
    };
    for line in log.lines() {
        let t = line.trim();
        if t == "Selected symbol:" {
            state = 1;
        } else if t == "Replaced symbol(s):" {
            state = 2;
        } else if let Some(v) = t.strip_prefix("ICF total savings:") {
            savings = v.trim().trim_end_matches("bytes").trim().parse().ok();
            state = 0;
        } else if t.is_empty() {
            state = 0;
        } else if state == 1 {
            if let Some(e) = entry(t) {
                out.push(Fold { selected: e, replaced: vec![] });
            }
            state = 0;
        } else if state == 2 {
            if let (Some(e), Some(f)) = (entry(t), out.last_mut()) {
                f.replaced.push(e);
            }
        }
    }
    (out, savings)
}

fn claims(db: &str, kind: &str) -> crate::error::Result<Vec<Rc<Claim>>> {
    crate::with_db(db, |c| store::claims_of(c, db, kind, None, |_| true))
}

/// `dcp layout icf`: (the lines, the exit status).
pub fn icf_command(p: &Project, all: bool) -> crate::error::Result<(Vec<String>, i32)> {
    let root = p.root.to_string_lossy().into_owned();
    let db = p.store_path();
    crate::storedb::st_open(&db)?;
    let log_path = native_path(&format!("{root}/build/link/{}/link.log", p.target_name));
    let Ok(log) = std::fs::read_to_string(&log_path) else {
        return Ok((vec![record(&[("icf", Tok::S(p.target_name.clone())), ("error", Tok::S("no link log yet (dcp link)".into()))])], 1));
    };
    let (folds, savings) = parse_verbose(&log);
    if folds.is_empty() && !log.contains("Start Pass1") {
        return Ok((vec![record(&[("icf", Tok::S(p.target_name.clone())), ("error", Tok::S("the link log is not a /VERBOSE one (dcp link again)".into()))])], 1));
    }
    // object file -> unit
    let unit_of_obj: HashMap<String, String> = crate::compile::tu_rows(&db)?.into_iter().map(|(u, t)| (format!("{}.obj", t.obj_hash), u)).collect();
    let from_unit = |from: &str| -> String {
        let base = from.rsplit(['/', '\\']).next().unwrap_or(from);
        unit_of_obj.get(base).cloned().unwrap_or_else(|| from.to_string())
    };
    // C name -> the original's addresses of its sources; address -> unit
    let mut at: HashMap<String, BTreeSet<i64>> = HashMap::new();
    for f in claims(&db, "source")?.iter().filter(|f| &*f.rule == "L.src" && f.s("what") == Some("func")) {
        at.entry(f.s("symbol").unwrap_or("").to_string()).or_default().insert(f.lo);
    }
    let units: Vec<(i64, i64, String)> = claims(&db, "unit")?.iter().map(|f| (f.lo, f.hi, f.s("tu").unwrap_or("").to_string())).collect();
    let unit_at = |a: i64| units.iter().find(|u| u.0 <= a && a < u.1).map(|u| u.2.clone());
    let mut lines = vec![];
    let (mut differ, mut split, mut members) = (0, 0, 0);
    for (k, f) in folds.iter().enumerate() {
        let all_members: Vec<&(String, String)> = std::iter::once(&f.selected).chain(&f.replaced).collect();
        members += all_members.len();
        let cname = |sym: &str| -> Option<String> { (sym != ".text").then(|| crate::coff::undecorate(sym)) };
        let mut addrs: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        for (sym, _) in &all_members {
            if let Some(n) = cname(sym) {
                for a in at.get(&n).into_iter().flatten() {
                    addrs.entry(*a).or_default().push(n.clone());
                }
            }
        }
        let ours_unit = from_unit(&f.selected.1);
        // the original's survivor: the member(s) of the unit whose range holds the members' address
        let orig: Vec<(i64, Option<String>)> = addrs.keys().map(|&a| (a, unit_at(a))).collect();
        let theirs_unit = orig.first().and_then(|o| o.1.clone());
        let survivor_ok = theirs_unit.as_deref().is_none_or(|u| u == ours_unit);
        if !survivor_ok {
            differ += 1;
        }
        if addrs.len() > 1 {
            split += 1;
        }
        let show = all || !survivor_ok || addrs.len() > 1;
        let label = |(sym, from): &(String, String)| -> String {
            let u = from_unit(from);
            match cname(sym) {
                Some(n) => format!("{n} ({u})"),
                None => format!("(static) ({u})"),
            }
        };
        let orig_tok = match (orig.first(), &theirs_unit) {
            (Some((a, _)), Some(u)) => Tok::S(format!("{a:#010x} ({u})")),
            (Some((a, _)), None) => Tok::S(format!("{a:#010x}")),
            _ => Tok::No,
        };
        lines.push(format!("  {}", record(&[("group", Tok::I(k as i64 + 1)), ("members", Tok::I(all_members.len() as i64)),
                                             ("ours", Tok::S(label(&f.selected))), ("original", orig_tok),
                                             ("survivor", Tok::S(if theirs_unit.is_none() { "unknown".into() } else if survivor_ok { "same".into() } else { "differs".into() }))])));
        if !show {
            continue;
        }
        for m in &all_members {
            let a = cname(&m.0).and_then(|n| at.get(&n).and_then(|s| s.iter().next().copied()));
            lines.push(format!("    {}", record(&[("member", Tok::S(label(m))), ("at", a.map(Tok::I).unwrap_or(Tok::No)),
                                                  ("kept", if std::ptr::eq(*m, &f.selected) { Tok::B(true) } else { Tok::No })])));
        }
        if addrs.len() > 1 {
            lines.push(format!("    note: the members lie at {} addresses in the original ({}): there they were {} groups; a static COMDAT folds \
                                only with static ones, so the members at the other address(es) need another storage class (static / extern) than ours",
                               addrs.len(), addrs.keys().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(", "), addrs.len()));
        }
        if !survivor_ok {
            if let Some(u) = &theirs_unit {
                lines.push(format!("    note: the original kept {u}'s copy, LINK keeps {ours_unit}'s: LINK's order of the code COMDATs (an unstable qsort by \
                                    raw size and relocation count) decides, so everything after the survivor moves; not an order of the sources"));
            }
        }
    }
    let mut out = vec![record(&[("icf", Tok::S(p.target_name.clone())), ("groups", Tok::I(folds.len() as i64)), ("members", Tok::I(members as i64)),
                                ("survivor_differs", Tok::I(differ)), ("split", Tok::I(split)), ("savings", savings.map(|s| Tok::S(s.to_string())).unwrap_or(Tok::No))])];
    out.extend(lines);
    Ok((out, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbose_icf_blocks() {
        let log = "Start Pass1\n    Discarded _x from a.obj\n\n    Selected symbol:\n        _he_NoHandler from build/obj/aa.obj\n    Replaced symbol(s):\n        \
                   _cm_SceneNothing from build/obj/bb.obj\n        _main_Nothing from bb.obj\n\n    Selected symbol:\n        \".text\" from LIBC.LIB(a_cmp.obj)\n    \
                   Replaced symbol(s):\n        \".text\" from LIBC.LIB(a_map.obj)\n\n    ICF total savings: 667 bytes\n\nStart Pass2\n";
        let (folds, savings) = parse_verbose(log);
        assert_eq!(savings, Some(667));
        assert_eq!(folds.len(), 2);
        assert_eq!(folds[0].selected, ("_he_NoHandler".to_string(), "build/obj/aa.obj".to_string()));
        assert_eq!(folds[0].replaced.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(), ["_cm_SceneNothing", "_main_Nothing"]);
        assert_eq!(folds[1].selected, (".text".to_string(), "LIBC.LIB(a_cmp.obj)".to_string()));
        assert_eq!(folds[1].replaced.len(), 1);
    }
}
