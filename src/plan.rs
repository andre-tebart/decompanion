//! The translation units of a target (the compile's plan): one source file per unit, compiled as it stands.
//!
//! A target that declares `units` (decompanion.toml: source files, "src/NAME.c" or any file under src/) has exactly
//! those, in the declared order, which is its link order: a shared file, a file of this target only, a target's own
//! copy of another target's file (src/srv/ai.c beside src/ai.c), a unit of data only. dcp prescribes none of these
//! structures. A unit's name is its file's stem, distinct among one target's units.
//!
//! Without the declaration a target's units are the files src/<unit>.c that hold a function or a datum with an
//! address of that target, in the order of their least function address (link.rs). A unit file none of whose
//! definitions has an address of any target is one of every target without the declaration when it holds an
//! unlinked function, or code at all (ill-formed, the scan's L.src; it is still compiled, so the build shows it),
//! unless another target's `units` names it: then it is that target's file (a unit of its whose code /OPT:REF removed
//! all of), and a target without the declaration takes it only by an address of its own. A head alone (`dcp unit
//! new`) is no unit yet.
//!
//! A unit's functions are those the target's view of the file holds (its `#if` on the target's macros chooses); one
//! without an address of the target is listed with no address, as an unlinked function is: code the target's
//! compile holds and its image does not (link.rs unaddressed; /OPT:REF drops it unless something references it).
//!
//! The flags of a unit: the target's declared cflags, then the cflags of the first [[toolchain.unit]] whose glob
//! matches the unit name (and whose `targets`, when given, list the target), then the target's defines
//! (`/DDCP_TARGET_<name>`, then its declared `defines`).
//!
//! `__FILE__` and `__LINE__`: the file carries the original's `#line 1 "<path>"` and its `#line N` pins itself; the
//! compiler reports a diagnostic at the name and line the directives give; `locate` maps it back to the file's
//! physical line.

use crate::error::Result;
use crate::frontend;
use crate::fsmemo;
use crate::project::{native_path, Project};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

/// A translation unit of a target.
#[derive(Clone)]
pub struct Tu {
    pub target: String,
    pub unit: String,
    pub file: String,                             // src/<unit>.c (or the declared file), project-relative posix
    pub functions: Vec<(Option<i64>, String)>,    // (address, None for one not linked into the target; name) in text order
    pub file_name: Option<String>,                // the declared original file name
    pub src_hash: String,
    /// the unit's place in the target's declared `units` (its link order); None without the declaration
    pub order: Option<usize>,
}

impl Tu {
    /// The least address of the target's functions in the unit.
    pub fn first_addr(&self) -> Option<i64> {
        self.functions.iter().filter_map(|f| f.0).min()
    }
}

/// unit -> its declared original file name (`file` declarations of one target; the first per unit).
pub fn unit_files(decls: &[crate::decl::Decl], target: &str, default: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for d in decls {
        if d.kind == "file" && d.target.as_deref().unwrap_or(default) == target {
            if let (Some(tu), Some(path)) = (d.key("tu"), d.key("path")) {
                out.entry(tu.s().to_string()).or_insert_with(|| path.s().to_string());
            }
        }
    }
    out
}

fn address_for(addrs: &[(Option<String>, u64)], target: &str, default: &str) -> Option<i64> {
    addrs.iter().find(|(t, _)| t.as_deref().unwrap_or(default) == target).map(|x| x.1 as i64)
}

/// The functions of a unit file the target's view holds, in text order: (its address of the target, None for one
/// without; name). Without `all`, one with no address of any target and not unlinked is left out (the scan's L.src
/// names it).
fn functions_of(part: &crate::srcscan::FilePart, target: &str, default: &str, all: bool) -> Vec<(Option<i64>, String)> {
    let mut fs: Vec<&crate::srcscan::FnRow> = part.functions.iter().filter(|f| crate::srcscan::held_by(&f.1 .3, target)).collect();
    fs.sort_by_key(|f| f.0 .1);
    fs.iter().filter_map(|f| {
        let a = address_for(&f.0 .4, target, default);
        (all || a.is_some() || f.0 .5 || !f.0 .4.is_empty()).then(|| (a, f.0 .3.clone()))
    }).collect()
}

/// The translation units of one target. With `declared` (the target's `units`), those files in that order, each
/// with the functions the target's view of it holds; a file the scan does not hold is an error. Without it, in unit
/// name order, planned from the file list: every `src/<unit>.c` with a function or a datum addressed for the target,
/// and every one without a definition addressed for any target that holds an unlinked function or code at all
/// (ill-formed, L.src), so its compile shows what is wrong instead of its row going, unless `claimed` (the files other
/// targets' `units` name) holds it: a file of another target without an address of this one is none of its units.
pub fn units(root: &str, scan: &frontend::Scan, target: &str, default: &str, names: &HashMap<String, String>, declared: Option<&[String]>,
             claimed: &HashSet<&str>) -> Result<Vec<Tu>, String> {
    let by_file: BTreeMap<&str, &crate::srcscan::FilePart> = scan.parts.iter().map(|p| (p.rel.as_str(), &**p)).collect();
    let tu = |rel: &str, unit: &str, functions: Vec<(Option<i64>, String)>, order: Option<usize>| -> Result<Tu, String> {
        let path = native_path(&format!("{root}/{rel}"));
        let src_hash = fsmemo::sha256(&path).map_err(|e| format!("{path}: {e}"))?;
        Ok(Tu { target: target.into(), unit: unit.into(), file: rel.into(), functions, file_name: names.get(unit).cloned(), src_hash, order })
    };
    let mut out = vec![];
    if let Some(files) = declared {
        for (k, rel) in files.iter().enumerate() {
            let Some(part) = by_file.get(rel.as_str()) else {
                return Err(format!("target {target}: units names {rel}, which does not exist (a source file under src/)"));
            };
            out.push(tu(rel, crate::project::unit_stem(rel), functions_of(part, target, default, true), Some(k))?);
        }
        return Ok(out);
    }
    for (rel, part) in by_file {
        let Some(unit) = rel.strip_prefix("src/").and_then(|r| r.strip_suffix(".c")).filter(|u| !u.contains('/')) else { continue };
        // a function addressed for another target only, which this target's compile holds (no `#if` leaves it out),
        // is in the list without an address: not linked into this target
        let fns = functions_of(part, target, default, false);
        let data = || part.data.iter().filter(|d| d.4 == "def" && crate::srcscan::held_by(&d.10, target));
        let addressed_anywhere = part.functions.iter().any(|f| !f.0 .4.is_empty()) || data().any(|d| !d.5.is_empty());
        let of_target = if addressed_anywhere {
            fns.iter().any(|f| f.0.is_some()) || data().any(|d| address_for(&d.5, target, default).is_some())
        } else {
            (!fns.is_empty() || part.no_unit.is_some()) && !claimed.contains(rel)
        };
        if of_target {
            out.push(tu(rel, unit, fns, None)?);
        }
    }
    Ok(out)
}

/// The files the other targets' `units` name (a target without the declaration takes one only by an address of its).
pub fn claimed(p: &Project) -> HashSet<&str> {
    p.targets.iter().filter(|t| t.name != p.target_name).flat_map(|t| t.units.iter().flatten()).map(|f| f.as_str()).collect()
}

/// The file of a unit of the target: its declared file, else src/<unit>.c.
pub fn unit_file(p: &Project, unit: &str) -> String {
    p.target.units.iter().flatten().find(|f| crate::project::unit_stem(f) == unit).cloned().unwrap_or_else(|| format!("src/{unit}.c"))
}

thread_local! {
    static PLANS: RefCell<Vec<(Vec<String>, Rc<Vec<Tu>>)>> = const { RefCell::new(Vec::new()) };
}

/// The translation units of the project's current target, memoised by the root, the target and the hashes of what
/// they depend on (the sources, the declarations, the target list).
pub fn plan(p: &Project) -> Result<Rc<Vec<Tu>>, String> {
    let h = |n: &str| p.input_hash(n).map(|x| x.unwrap_or_default());
    let root = p.root.to_string_lossy().into_owned();
    let key = vec![root.clone(), p.target_name.clone(), p.targets[0].name.clone(), h("src")?, h("decl")?, h("targets")?];
    if let Some(hit) = PLANS.with(|c| c.borrow().iter().find(|x| x.0 == key).map(|x| x.1.clone())) {
        return Ok(hit);
    }
    let scan = frontend::scan(&root, Some(&key[3]))?;
    let targets: Vec<String> = p.targets.iter().map(|t| t.name.clone()).collect();
    let (decls, _) = crate::decl::load(&crate::decl::files(&root), &root, &targets);
    let names = unit_files(&decls, &p.target_name, &targets[0]);
    let out = Rc::new(units(&root, &scan, &p.target_name, &targets[0], &names, p.target.units.as_deref(), &claimed(p))?);
    PLANS.with(|c| {
        let mut c = c.borrow_mut();
        if c.len() > 2 {
            c.clear();
        }
        c.push((key, out.clone()));
    });
    Ok(out)
}

/// The [[toolchain.unit]] tables: glob (on the unit name), cflags, reason, optional targets.
pub fn unit_overrides(p: &Project) -> Vec<toml::Table> {
    p.cfg.get("toolchain").and_then(|t| t.get("unit")).and_then(|u| u.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_table().cloned()).collect()).unwrap_or_default()
}

fn strings(v: Option<&toml::Value>) -> Vec<String> {
    v.and_then(|x| x.as_array()).map(|a| a.iter().map(|s| s.as_str().map(|s| s.to_string()).unwrap_or_else(|| crate::project::toml_json(s).to_string())).collect()).unwrap_or_default()
}

/// (flags, the override table that applied): the target's declared cflags, then the cflags of the first
/// [[toolchain.unit]] whose glob matches the unit name (and whose `targets`, when given, list the target).
pub fn flags_for(p: &Project, target: &str, unit: &str) -> Result<(Vec<String>, Option<toml::Table>), String> {
    if let Some(u) = p.target_named(target)?.build.as_ref().and_then(|tb| tb.unit_named(unit)) {
        return Ok((u.flags.iter().filter(|f| !f.starts_with("/D")).cloned().collect(), None));
    }
    let decl = p.toolchain_decl()?;
    let mut flags: Vec<String> = decl["cflags"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    for o in unit_overrides(p) {
        let ts = strings(o.get("targets"));
        if !ts.is_empty() && !ts.iter().any(|t| t == target) {
            continue;
        }
        let glob = o.get("glob").map(|g| g.as_str().map(|s| s.to_string()).unwrap_or_else(|| crate::project::toml_json(g).to_string())).unwrap_or_default();
        if fsmemo::fnmatch(unit.as_bytes(), glob.as_bytes()) {
            flags.extend(strings(o.get("cflags")));
            return Ok((flags, Some(o)));
        }
    }
    Ok((flags, None))
}

/// The flags a unit compiles with: flags_for's and the target's defines (DCP_TARGET_<name>, its declared `defines`).
pub fn compile_flags(p: &Project, target: &str, unit: &str) -> Result<Vec<String>, String> {
    if let Some(u) = p.target_named(target)?.build.as_ref().and_then(|tb| tb.unit_named(unit)) {
        return Ok(u.flags.clone()); // the client's command's, /D and /I among them
    }
    let mut f = flags_for(p, target, unit)?.0;
    let t = p.target_named(target)?;
    f.extend(frontend::target_defines(t).iter().map(|d| format!("/D{d}")));
    Ok(f)
}

/// (name, first reported line, n lines, first physical line) of every stretch of the text one `#line` directive
/// numbers (the file's own name and line 1 before the first).
pub fn segments(text: &str, rel: &str) -> Vec<(String, i64, i64, i64)> {
    use std::sync::LazyLock;
    static LINE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"^[ \t]*#[ \t]*line[ \t]+(\d+)(?:[ \t]+"((?:\\.|[^"\\])*)")?"#).unwrap());
    let (mut out, mut name, mut first, mut phys) = (vec![], rel.to_string(), 1i64, 1i64);
    let lines: Vec<&str> = text.split('\n').collect();
    for (k, s) in lines.iter().enumerate() {
        let k = k as i64 + 1;
        if let Some(m) = LINE.captures(s) {
            out.push((name.clone(), first, k - phys, phys));
            if let Some(n) = m.get(2) {
                name = n.as_str().replace("\\\\", "\\");
            }
            first = m[1].parse().unwrap_or(1);
            phys = k + 1;
        }
    }
    out.push((name, first, lines.len() as i64 + 1 - phys, phys));
    out.retain(|s| s.2 > 0);
    out
}

fn same_file(a: &str, b: &str) -> bool {
    let (na, nb) = (a.replace('\\', "/").to_lowercase(), b.replace('\\', "/").to_lowercase());
    na == nb || na.ends_with(&format!("/{nb}")) || nb.ends_with(&format!("/{na}"))
}

/// The physical lines of a file a compiler position (the name and line its `#line` directives give) stands for.
pub fn locate(text: &str, rel: &str, name: &str, line: i64) -> Vec<i64> {
    segments(text, rel).into_iter().filter(|(n, first, k, _)| same_file(n, name) && *first <= line && line < first + k)
        .map(|(_, first, _, phys)| phys + line - first).collect()
}

// ------------------------------------------------------------------------------------------------ entry points

#[cfg(test)]
type TuRow = (String, String, String, Vec<(Option<i64>, String)>, Option<String>, String);

#[cfg(test)]
fn rows(units: &[Tu]) -> Vec<TuRow> {
    units.iter().map(|a| (a.target.clone(), a.unit.clone(), a.file.clone(), a.functions.clone(), a.file_name.clone(), a.src_hash.clone())).collect()
}

/// The translation units of one target of a scan (tu.units).
#[cfg(test)]
pub fn plan_scan_units(root: &str, scan: &frontend::Scan, target: &str, default: &str, names: Option<HashMap<String, String>>) -> Result<Vec<TuRow>> {
    Ok(rows(&units(&native_path(root), scan, target, default, &names.unwrap_or_default(), None, &HashSet::new()).map_err(crate::error::Error::runtime)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_directives() {
        let text = "#line 1 \"c:\\\\src\\\\net.c\"\nint a;\nint b;\n#line 40\nint c;\n";
        assert_eq!(locate(text, "src/net.c", "c:\\src\\net.c", 2), vec![3]);
        assert_eq!(locate(text, "src/net.c", "net.c", 40), vec![5]);
        assert!(locate(text, "src/net.c", "other.c", 2).is_empty());
        // a unit with its original file name and a `__LINE__` pin
        let text = "int x;\n#line 1 \"D:\\\\dev\\\\u.c\"\nint a(void)\n{\n#line 200\n    return 1;\n}\n";
        assert_eq!(locate(text, "src/u.c", "src/u.c", 1), vec![1]);
        assert_eq!(locate(text, "src/u.c", "src\\u.c", 1), vec![1]);
        assert_eq!(locate(text, "src/u.c", "D:\\dev\\u.c", 1), vec![3]); // `int a(void)`
        assert_eq!(locate(text, "src/u.c", "d:/dev/U.C", 200), vec![6]); // after the pin
        assert!(locate(text, "src/u.c", "D:\\dev\\u.c", 5).is_empty());
    }
}
