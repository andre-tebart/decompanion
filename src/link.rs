//! The full link of a target (`dcp link`; `classify` sorts the unresolved externals): every object of the target through the toolchain's linker.

use crate::error::Result;
use crate::fsmemo;
use crate::project::{native_path, sha256_parts, Project};
use crate::store::{self, canon, Claim};
use crate::vc6::{LinkJob, Tools};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub const CLASSES: [&str; 6] = ["data", "renames", "aliases", "undrafted", "library", "other"];

#[derive(Default)]
pub struct LinkReport {
    pub target: String,
    pub ok: bool,
    pub skipped: String,
    pub objects: usize,
    pub includes: usize,
    pub unresolved: Vec<(String, Vec<String>)>, // class -> lines, in CLASSES order
    pub errors: Vec<String>,
    pub notes: Vec<String>,
    pub out: String,
    pub cached: bool,
    pub ms: i64,
    /// the linked game objects (unit, path) and the link map: the record layout check reads them (layoutcheck.rs)
    pub linked: Vec<(String, String)>,
    pub map: String,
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
    tools: Tools,
}

impl Ctx<'_> {
    fn facts(&self, kind: &str) -> Result<Vec<Rc<Claim>>, String> {
        crate::with_db(&self.db, |c| store::claims_of(c, &self.db, kind, None, |_| true)).map_err(|e| e.to_string())
    }

    /// Where an archive of the link may come from: the project's libs/, then the toolchain's library directories.
    fn library_dirs(&self) -> Vec<String> {
        crate::implib::library_dirs(self.p, &self.tools)
    }

    fn find_library(&self, name: &str) -> Option<String> {
        for d in self.library_dirs() {
            for c in [format!("{d}\\{name}"), format!("{d}\\{}", name.to_uppercase())] {
                if Path::new(&c).exists() {
                    return Some(c);
                }
            }
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    if e.file_name().to_string_lossy().to_lowercase() == name.to_lowercase() {
                        return Some(native_path(&e.path().to_string_lossy()));
                    }
                }
            }
        }
        None
    }

    /// The public symbols of an archive (its first linker member), kept by its content hash in the store.
    fn archive_symbols(&self, path: &str) -> Result<HashSet<String>, String> {
        let h = fsmemo::sha256(path).map_err(|e| e.to_string())?;
        let key = sha256_parts(&["archive.symbols", "1", &h]);
        let hit: Option<Vec<String>> = crate::with_db(&self.db, |c| {
            use rusqlite::OptionalExtension;
            c.query_row("SELECT data FROM blob WHERE hash=?", [&key], |r| r.get::<_, Vec<u8>>(0)).optional()
        }).map_err(|e| e.to_string())?.and_then(|d| serde_json::from_slice(&d).ok());
        let names = match hit {
            Some(n) => n,
            None => {
                let data = fsmemo::read_bytes(path).map_err(|e| e.to_string())?;
                let n: BTreeSet<String> = crate::coff::archive_symbol_table(&data).unwrap_or_default().into_iter().collect();
                let n: Vec<String> = n.into_iter().collect();
                let mut s = String::new();
                canon(&mut s, &json!(n));
                crate::with_db(&self.db, |c| c.execute("INSERT OR IGNORE INTO blob (hash, kind, data) VALUES (?, 'archive.symbols', ?)",
                                                       rusqlite::params![key, s.as_bytes()]).map(|_| ())).map_err(|e| e.to_string())?;
                n
            }
        };
        Ok(names.into_iter().collect())
    }

    /// symbol -> the archives (*.lib directly in library_dirs, in search order) whose symbol table defines it, of the
    /// archives the target does not declare.
    fn undeclared_definers(&self, names: &[String]) -> Result<HashMap<String, Vec<String>>, String> {
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        if names.is_empty() {
            return Ok(out);
        }
        let canon_path = |p: &str| crate::vc6::resolved("", p).to_lowercase();
        let declared: HashSet<String> = self.p.lib_archives().unwrap_or_default().iter().map(|a| canon_path(a)).collect();
        let want: HashSet<&String> = names.iter().collect();
        let mut seen = HashSet::new();
        for d in self.library_dirs() {
            if !Path::new(&d).is_dir() {
                continue;
            }
            let mut files: Vec<PathBuf> = std::fs::read_dir(&d).into_iter().flatten().flatten().map(|e| e.path()).collect();
            files.sort_by_key(|x| name_of(&x.to_string_lossy()).to_lowercase());
            for p in files {
                if !p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lib")) || !p.is_file() {
                    continue;
                }
                let ps = native_path(&p.to_string_lossy());
                let rp = canon_path(&ps);
                if declared.contains(&rp) || !seen.insert(rp) {
                    continue;
                }
                let syms = self.archive_symbols(&ps)?;
                for n in want.iter().filter(|n| syms.contains(n.as_str())) {
                    out.entry((*n).clone()).or_default().push(ps.clone());
                }
            }
        }
        Ok(out)
    }

    /// The six classes of the unresolved externals, one line per symbol.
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
                out.get_mut("aliases").unwrap().push(format!("{u}  ->  {}  ({a:#010x})", data_at[&a]));
                continue;
            }
            if addrs.is_empty() {
                if let Some(r) = registered.get(&cn) {
                    addrs = r.clone();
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
        let definers = self.undeclared_definers(&rest.iter().map(|r| r.0.clone()).collect::<Vec<_>>())?;
        for (u, where_) in rest {
            if let Some(libs) = definers.get(&u) {
                let posix: Vec<String> = libs.iter().map(|l| l.replace('\\', "/")).collect();
                let more = if posix.len() > 3 { format!(" (+{})", posix.len() - 3) } else { String::new() };
                out.get_mut("library").unwrap().push(format!("{u}  ->  {}{more}  (undeclared: dcp libs declare <the declared archives> {} --why \"...\")",
                                                             posix.iter().take(3).cloned().collect::<Vec<_>>().join(", "), posix[0]));
                continue;
            }
            out.get_mut("other").unwrap().push(match where_.first() {
                Some(a) => format!("{u}  (no source at {a:#010x})"),
                None => u,
            });
        }
        Ok(CLASSES.iter().map(|c| (c.to_string(), out.remove(c).unwrap())).collect())
    }

    /// The libraries in the order the image shows (LINK places library contributions in the order it searches the
    /// libraries); (libraries, the chains used).
    fn library_order(&self, libs: Vec<String>, lib_units: &[(i64, String)], import_libs: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
        let mut first: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
        // LINK pulls each DLL's import descriptor in the order it searches the import libraries: the import
        // directory's order is the command line's
        if import_libs.len() > 1 {
            first.insert("import directory".into(), import_libs.iter().enumerate().map(|(k, l)| (name_of(l).to_lowercase(), k as i64)).collect());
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
        Ok(order_libraries(libs, &first))
    }
}

/// The libraries ordered by the image's sections' first contributions (section -> [(library key, first address)]
/// in the order they were seen): every pair that follows one another in a section is a precedence; a topological
/// sort keeps the given order wherever the image says nothing; a contradiction keeps the given order and says so.
pub fn order_libraries(libs: Vec<String>, first: &BTreeMap<String, Vec<(String, i64)>>) -> (Vec<String>, Vec<String>) {
    let key = |x: &str| name_of(x).to_lowercase();
    let mut keys: Vec<String> = vec![];
    for x in &libs {
        if !keys.contains(&key(x)) {
            keys.push(key(x));
        }
    }
    let pos: HashMap<&str, usize> = keys.iter().enumerate().map(|(i, k)| (k.as_str(), i)).collect();
    let mut succ: HashMap<&str, BTreeSet<&str>> = keys.iter().map(|k| (k.as_str(), BTreeSet::new())).collect();
    let mut chains = vec![];
    for (sec, d) in first {
        let mut d = d.clone();
        d.sort_by_key(|x| x.1);
        let chain: Vec<&str> = d.iter().filter_map(|(k, _)| pos.get_key_value(k.as_str()).map(|x| *x.0)).collect();
        if chain.len() > 1 {
            chains.push(format!("{sec}: {}", chain.join(" < ")));
        }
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
        chains.push("the image's orders contradict each other: the given order is kept".into());
        return (libs, chains);
    }
    let rank: HashMap<&str, usize> = out.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let mut libs = libs;
    libs.sort_by_key(|x| rank[key(x).as_str()]);
    (libs, chains)
}

/// The functions the original's /OPT:REF removed (`/* removed by /OPT:REF: ... */`) that our link holds after all
/// (something of ours references them): one line each. The original had them and its link dropped them, so a
/// linked one is code the original does not have.
pub fn removed_but_linked(p: &Project, map_path: &str) -> Result<Vec<String>, String> {
    let Ok(text) = std::fs::read_to_string(map_path) else { return Ok(vec![]) };
    let src = p.input_hash("src")?.unwrap_or_default();
    let scan = crate::frontend::scan(&p.root.to_string_lossy(), Some(&src))?;
    let mut removed: Vec<(String, String, i64)> = vec![];
    for ((file, line, _, name, _, unlinked, what), _) in scan.functions() {
        if *unlinked && crate::srcscan::REMOVED.is_match(what) {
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

/// The COMDAT data of a data-only object (no code, no relocations, every section a COMDAT that defines one external)
/// that the image holds once each: (the section numbers in the image's order, the ones the image does not hold).
fn image_order_of(o: &crate::coff::Obj, img: &crate::pe::Image) -> Option<(Vec<usize>, Vec<usize>)> {
    let mut found: Vec<(u32, usize)> = vec![];
    let mut rest = vec![];
    let datas: Vec<&crate::pe::Section> = img.sections.iter().filter(|s| !s.holds_code() && !s.uninitialized()).collect();
    for k in 1..o.sections.len() {
        let s = &o.sections[k];
        if s.discard() || s.chars & 0x0200_0000 != 0 {
            continue; // .drectve, .debug$S
        }
        if s.code() || !s.relocs.is_empty() || s.chars & 0x1000 == 0 {
            return None;
        }
        let d = s.data.as_deref()?;
        let mut hits = vec![];
        if d.len() >= 8 {
            for sec in &datas {
                hits.extend(memchr::memmem::find_iter(img.section_data(sec), d).map(|p| sec.va + p as u32).take(2));
            }
        }
        match hits.as_slice() {
            [a] => found.push((*a, k)),
            _ => rest.push(k),
        }
    }
    found.sort();
    Some((found.into_iter().map(|x| x.1).collect(), rest))
}

/// A declared data library as the image orders it: when an object of the archive holds COMDAT data only and the
/// image holds some of it in another order than the object's sections, the object is written again with its
/// sections in the image's order (the data the image does not hold after them) and with the comp id of the Rich
/// entry of its tool where the image names another build of it than the stock object's, and the archive is copied
/// with that member replaced. Some((the archive, a note)), None when the stock archive is right.
fn data_library(x: &Ctx, img: &crate::pe::Image, archive: &str, out_dir: &str) -> Result<Option<(String, String)>, String> {
    let data = fsmemo::read_bytes(archive).map_err(|e| e.to_string())?;
    let members = crate::coff::archive_members(&data)?;
    if members.is_empty() || members.iter().any(|(_, d)| crate::coff::is_import_member(d)) {
        return Ok(None);
    }
    let rich = img.rich();
    let mut regen: Vec<(String, Vec<u8>, usize)> = vec![];
    for (member, d) in &members {
        let Ok(o) = crate::coff::Obj::parse(d) else { continue };
        let Some((order, rest)) = image_order_of(&o, img) else { continue };
        if order.len() < 2 || order.windows(2).all(|w| w[0] < w[1]) {
            continue;
        }
        let sym_of = |k: usize| o.symbols.iter().find(|s| s.secnum as usize == k && s.cls == 2).map(|s| s.name.clone());
        let mut secs = vec![];
        for k in order.iter().chain(&rest) {
            let s = &o.sections[*k];
            let Some(sym) = sym_of(*k) else { return Ok(None) };
            secs.push((s.name.clone(), s.chars, s.data.clone().unwrap_or_default(), sym));
        }
        let comp = o.comp_id().map(|c| {
            let (prodid, build) = (c >> 16, c & 0xffff);
            let same: Vec<u32> = rich.iter().filter(|e| e.0 == prodid).map(|e| e.1).collect();
            match same.as_slice() {
                [b] if !same.contains(&build) => prodid << 16 | b,
                _ => c,
            }
        });
        regen.push((member.clone(), crate::coff::comdat_data_object(&secs, comp), order.len()));
    }
    if regen.is_empty() {
        return Ok(None);
    }
    let dest = native_path(&format!("{out_dir}/{}", name_of(archive)));
    let mut key_parts = vec![fsmemo::hex(&<sha2::Sha256 as sha2::Digest>::digest(&data[..]))];
    key_parts.extend(regen.iter().map(|r| fsmemo::hex(&<sha2::Sha256 as sha2::Digest>::digest(&r.1))));
    let key = sha256_parts(&key_parts);
    let key_file = format!("{dest}.key");
    let note = format!("{}: {} in the image's order", name_of(archive),
                       regen.iter().map(|r| format!("{} ({} data)", r.0, r.2)).collect::<Vec<_>>().join(", "));
    if Path::new(&dest).exists() && std::fs::read_to_string(&key_file).ok().as_deref() == Some(key.as_str()) {
        return Ok(Some((dest, note)));
    }
    let mut args = vec!["/NOLOGO".to_string(), format!("/OUT:{}", name_of(&dest)), crate::vc6::resolved("", archive)];
    args.extend(regen.iter().map(|r| format!("/REMOVE:{}", r.0)));
    let (code, o, e) = x.tools.run("LIB.EXE", &args, out_dir)?;
    if code != 0 {
        return Err(format!("LIB.EXE failed: {}", format!("{o}{e}").trim().chars().take(300).collect::<String>()));
    }
    let mut objs = vec![];
    for (member, obj, _) in &regen {
        let file = native_path(&format!("{out_dir}/{}", member.rsplit(['/', '\\']).next().unwrap_or(member)));
        std::fs::write(&file, obj).map_err(|e| e.to_string())?;
        objs.push(file);
    }
    if let Some(why) = x.tools.add_library_members(&dest, &objs)? {
        return Err(why);
    }
    std::fs::write(&key_file, &key).map_err(|e| e.to_string())?;
    Ok(Some((dest, note)))
}

/// The unresolved `__imp_` symbols of the link that name an import of the image (`__imp__f@8`: the import f or
/// `_f@8`), as one error per DLL naming its import library (`libs`: DLL lower case -> library): the library linked
/// for it defines none of them.
pub fn unresolved_imports(unresolved: &[String], imports: &[crate::pe::Import], libs: &HashMap<String, String>) -> Vec<String> {
    let mut per: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for u in unresolved {
        let Some(sym) = u.strip_prefix(crate::coff::IMPORT_PREFIX) else { continue };
        let plain = crate::coff::undecorate(sym);
        let Some(i) = imports.iter().find(|i| i.name.as_deref().is_some_and(|n| n == sym || n == plain)) else { continue };
        per.entry(i.dll.clone()).or_default().push(u);
    }
    per.into_iter().map(|(dll, syms)| {
        let lib = libs.get(&dll.to_lowercase()).cloned().unwrap_or_else(|| "none".into());
        let more = if syms.len() > 8 { format!(" (+{} more)", syms.len() - 8) } else { String::new() };
        format!("the import library of {dll} ({lib}) defines none of {} unresolved import symbol(s): {}{more}", syms.len(),
                syms.iter().take(8).copied().collect::<Vec<_>>().join(", "))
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
    let target = p.target.clone();
    let img = crate::image(&target.path).map_err(|e| e.to_string())?;
    let x = Ctx { p, root: root.clone(), db: db.clone(), img: img.clone(), tools: Tools::of(p) };
    let mut rep = LinkReport { target: p.target_name.clone(), unresolved: CLASSES.iter().map(|c| (c.to_string(), vec![])).collect(), ..Default::default() };
    let out_dir = match variant {
        Some((v, _)) => native_path(&format!("{root}/build/link/{}/{v}", p.target_name)),
        None => native_path(&format!("{root}/build/link/{}", p.target_name)),
    };
    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let tus = crate::compile::tu_rows(&db).map_err(|e| e.to_string())?;
    let mut builds = x.facts("build")?;
    builds.sort_by(|a, b| (a.lo, a.s("tu")).cmp(&(b.lo, b.s("tu"))));
    let ok = |f: &Claim| f.value.get("ok").and_then(|v| v.as_bool()) == Some(true);
    let failed: Vec<&str> = builds.iter().filter(|f| !ok(f)).filter_map(|f| f.s("tu")).collect();
    if !failed.is_empty() {
        rep.errors.push(format!("units that do not compile: {}", failed.join(", ")));
    }
    let mut objs: Vec<(String, String)> = vec![];
    for f in builds.iter().filter(|f| ok(f)) {
        let u = f.s("tu").unwrap_or("");
        if let Some(path) = variant.and_then(|(_, m)| m.get(u)) {
            objs.push((u.to_string(), path.clone()));
        } else if let Some(t) = tus.get(u) {
            let path = crate::compile::obj_path(&root, &t.obj_hash);
            if Path::new(&path).exists() {
                objs.push((u.to_string(), path));
            }
        }
    }
    rep.objects = objs.len();
    if objs.is_empty() {
        rep.skipped = "no compiled unit".into();
        return Ok(rep);
    }
    let parsed: Vec<(String, crate::coff::Obj)> = objs.iter()
        .filter_map(|(u, path)| std::fs::read(path).ok().and_then(|d| crate::coff::Obj::parse(&d).ok()).map(|o| (u.clone(), o))).collect();
    // library units (decl `libunit`): their objects go into their archive, not the object list
    let targets: Vec<String> = p.targets.iter().map(|t| t.name.clone()).collect();
    let (decls, _) = crate::decl::load(&crate::decl::files(&root), &root, &targets);
    let lu = crate::decl::lib_units(&decls, &p.target_name, &targets[0]);
    let lib_of = |u: &str| lu.get(u).and_then(|d| d.key("lib")).map(|k| k.s().to_string());
    let mut members: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (u, path) in &objs {
        if let Some(l) = lib_of(u) {
            members.entry(l.to_lowercase()).or_default().push((u.clone(), path.clone()));
        }
    }
    let lib_units: Vec<(i64, String)> = lu.values().filter_map(|d| d.key("lib").map(|k| (d.lo, k.s().to_string()))).collect();
    objs.retain(|(u, _)| lib_of(u).is_none());
    rep.objects = objs.len();
    rep.linked = objs.clone();
    rep.map = native_path(&format!("{out_dir}/{}.map", p.target_name));
    let mut defined: HashSet<String> = HashSet::new();
    let mut includes: Vec<String> = vec![];
    for (u, o) in &parsed {
        for s in &o.symbols {
            if s.defined() && s.external() {
                defined.insert(s.name.clone());
            }
        }
        if lib_of(u).is_some() {
            continue;
        }
        for k in o.functions() {
            if o.symbols[k].external() {
                includes.push(o.symbols[k].name.clone());
            }
        }
    }
    let kind = img.kind();
    let names = x.facts("name")?;
    let entry_at: BTreeSet<i64> = names.iter().filter(|f| f.s("origin") == Some("entry")).map(|f| f.lo).collect();
    let src_names: HashMap<i64, String> = x.facts("source")?.iter().filter(|f| f.s("what") == Some("func") && &*f.rule == "L.src")
        .map(|f| (f.lo, f.s("symbol").unwrap_or("").to_string())).collect();
    // /INCLUDE keeps a function /OPT:REF would drop: only the functions the original has (a source with an address).
    // A function of ours without one (zlib's API the game never calls, `/* unlinked */`) goes through /OPT:REF as in
    // the original's link: kept when something references it, dropped otherwise.
    let in_original: HashSet<&str> = src_names.values().map(|s| s.as_str()).collect();
    includes.retain(|s| in_original.contains(undecorated(s)));
    rep.includes = includes.len();
    let user = entry_at.iter().find_map(|a| src_names.get(a)).cloned();
    let mut extra: Vec<String> = vec![];
    if let Some(e) = x.tools.entry_object(kind, &out_dir, user.as_deref())? {
        extra.push(e);
    }
    // aliases: several source names of one data address
    let mut by_addr: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
    for f in names.iter().filter(|f| f.s("origin") == Some("source") && &*f.rule == "L.src" && !src_names.contains_key(&f.lo)) {
        by_addr.entry(f.lo).or_default().insert(f.s("name").unwrap_or("").to_string());
    }
    let mut aliases: Vec<(String, String)> = vec![];
    for ns in by_addr.values() {
        let syms: Vec<String> = ns.iter().map(|n| format!("_{n}")).collect();
        let Some(canon) = syms.iter().find(|s| defined.contains(*s)).cloned() else { continue };
        aliases.extend(syms.iter().filter(|s| **s != canon && !defined.contains(*s)).map(|s| (s.clone(), canon.clone())));
    }
    if !aliases.is_empty() {
        let path = native_path(&format!("{out_dir}/aliases.obj"));
        std::fs::write(&path, crate::coff::alias_object(&aliases)).map_err(|e| e.to_string())?;
        extra.push(path);
    }
    let mut declared: Vec<String> = p.lib_archives().unwrap_or_default();
    let mut missing_libs = vec![];
    let imports = img.imports();
    // the DLLs in the import directory's order (the order LINK searched their import libraries)
    let dlls = crate::implib::dlls_of(&imports);
    // the import library of each DLL, unchanged (implib.rs): a declared module definition's, a declared archive of
    // its name, the first of its name in the library directories
    let tc = crate::toolchain::Vc6;
    let defs = match crate::implib::compile_defs(p, &x.tools) {
        Ok(d) => d,
        Err(e) => {
            rep.errors.push(e);
            vec![]
        }
    };
    let mut import_libs: Vec<String> = vec![];
    let mut lib_of_dll: HashMap<String, String> = HashMap::new();
    for dll in &dlls {
        let name = tc.import_library_name(dll);
        let def = defs.iter().find(|d| name_of(&d.lib).eq_ignore_ascii_case(&name));
        let archive = declared.iter().position(|a| name_of(a).eq_ignore_ascii_case(&name));
        let path = match (def, archive) {
            (Some(d), Some(k)) => {
                rep.errors.push(format!("{name} of {dll} is declared twice: import_defs {} and the archive {}", d.rel, declared.remove(k).replace('\\', "/")));
                continue;
            }
            (Some(d), None) => Some(d.lib.clone()),
            (None, Some(k)) => Some(declared.remove(k)),
            (None, None) => x.find_library(&name),
        };
        match path {
            Some(l) => {
                lib_of_dll.insert(dll.to_lowercase(), crate::vc6::rel_to(&root, &l).replace('\\', "/"));
                import_libs.push(l);
            }
            None => missing_libs.push(format!("no import library {name} for {dll}: none in the library directories ({}) or the target's archives, \
                                               and no import_defs makes it (dcp libs def {dll} drafts one)",
                                              x.library_dirs().iter().map(|d| d.replace('\\', "/")).collect::<Vec<_>>().join(", "))),
        }
    }
    for d in defs.iter().filter(|d| !dlls.iter().any(|dll| tc.import_library_name(dll).eq_ignore_ascii_case(&name_of(&d.lib)))) {
        rep.errors.push(format!("import_defs {}: the image imports no DLL whose import library is {}", d.rel, name_of(&d.lib)));
    }
    // a data library (GUIDs: one COMDAT per datum) whose data the image orders otherwise is linked as an object of
    // its own in the image's order
    for a in declared.iter_mut() {
        match data_library(&x, &img, a, &out_dir) {
            Ok(Some((path, note))) => {
                rep.notes.push(note);
                *a = path;
            }
            Ok(None) => {}
            Err(e) => rep.errors.push(format!("{}: {e}", name_of(a))),
        }
    }
    let mut libs: Vec<String> = import_libs.clone();
    libs.extend(declared);
    for (key, units) in &members {
        let Some(k) = libs.iter().position(|l| name_of(l).to_lowercase() == *key) else {
            rep.errors.push(format!("library unit(s) {}: the archive {key} is not linked", units.iter().map(|u| u.0.as_str()).collect::<Vec<_>>().join(", ")));
            continue;
        };
        let dest = native_path(&format!("{out_dir}/{}", name_of(&libs[k])));
        if crate::vc6::resolved("", &libs[k]).to_lowercase() != crate::vc6::resolved("", &dest).to_lowercase() {
            std::fs::copy(&libs[k], &dest).map_err(|e| e.to_string())?;
            libs[k] = dest.clone();
        }
        let us = units.iter().map(|u| u.0.as_str()).collect::<Vec<_>>().join(", ");
        match x.tools.add_library_members(&dest, &units.iter().map(|u| u.1.clone()).collect::<Vec<_>>())? {
            Some(why) => rep.errors.push(format!("library unit(s) {us}: {why}")),
            None => rep.notes.push(format!("{} holds the library unit(s) {us}", name_of(&dest))),
        }
    }
    let (libs, chains) = x.library_order(libs, &lib_units, &import_libs)?;
    if !chains.is_empty() {
        rep.notes.push(format!("library order from the image: {}", chains.join("; ")));
    }
    rep.errors.extend(missing_libs);
    let stem = Path::new(&target.path).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut def_file = None;
    let mut open_exports = vec![];
    if img.is_dll {
        let path = native_path(&format!("{out_dir}/{}.def", p.target_name));
        let exports = img.exports();
        let exports: Vec<&crate::pe::Export> = exports.iter().filter(|e| e.forwarder.is_none()).collect();
        open_exports = exports.iter().filter(|e| !src_names.contains_key(&(e.va as i64)))
            .map(|e| format!("{}  (export, no source at {:#010x} yet)", e.name.clone().unwrap_or_else(|| format!("#{}", e.ordinal)), e.va)).collect();
        let mine: Vec<&crate::pe::Export> = exports.iter().copied().filter(|e| src_names.contains_key(&(e.va as i64))).collect();
        let text = crate::vc6::module_definition(&stem, &mine);
        if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
            std::fs::write(&path, &text).map_err(|e| e.to_string())?;
        }
        def_file = Some(path);
    }
    // the declared resource scripts through RC (resources.rs): the .res files go last, LINK runs CVTRES on them
    let mut res_files: Vec<String> = vec![];
    let mut res_keys: Vec<String> = vec![];
    match crate::resources::compile_scripts(p, &x.tools) {
        Ok(cs) => {
            for c in cs {
                res_files.push(c.res);
                res_keys.push(c.key);
            }
        }
        Err(e) => {
            res_keys.push(e.clone());
            rep.errors.push(e);
        }
    }
    let out = native_path(&format!("{out_dir}/{}", name_of(&target.path)));
    let objects: Vec<String> = extra.iter().cloned().chain(objs.iter().map(|o| o.1.clone())).chain(res_files).collect();
    let job = LinkJob {
        cwd: root.clone(), out: out.clone(), objects: objects.clone(), libraries: libs.clone(), dll: img.is_dll, base: img.base,
        map_file: native_path(&format!("{out_dir}/{}.map", p.target_name)), def_file: def_file.clone(), includes: includes.clone(),
        subsystem: if kind == "gui" || kind == "console" { kind.to_string() } else { String::new() },
        rsp: native_path(&format!("{out_dir}/link.rsp")),
    };
    rep.out = crate::vc6::rel_to(&root, &out);
    let mut parts = vec![serde_json::to_string(&objects.iter().chain(&libs).chain(&includes).collect::<Vec<_>>()).unwrap_or_default()];
    parts.extend(objects.iter().chain(&libs).map(|f| file_digest(f)));
    parts.push(def_file.as_deref().map(file_digest).unwrap_or_default());
    parts.push(img.base.to_string());
    parts.push("iat-notes:verbose".into());
    parts.push("hint-notes:1".into());
    parts.push(format!("implib:{}", defs.iter().map(|d| d.key.as_str()).collect::<Vec<_>>().join(",")));
    parts.push("rsrc-notes:block".into());
    parts.push(format!("rc:{}", res_keys.join("
")));
    let key = sha256_parts(&parts);
    let cache = native_path(&format!("{out_dir}/link.json"));
    let hit: Option<Value> = std::fs::read_to_string(&cache).ok().and_then(|t| serde_json::from_str(&t).ok());
    let lines = |v: &Value| -> Vec<String> { v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(|s| s.to_string())).collect() };
    let settle = |rep: &mut LinkReport, link_ok: bool, raw_nonempty: bool| {
        let others = rep.unresolved.iter().any(|(k, v)| k != "undrafted" && !v.is_empty());
        rep.ok = rep.errors.is_empty() && (link_ok || (raw_nonempty && !others));
    };
    let unresolved_json = |u: &[(String, Vec<String>)]| -> Value { Value::Object(u.iter().map(|(k, v)| (k.clone(), json!(v))).collect()) };
    if let Some(mut h) = hit.filter(|h| h["key"] == key.as_str() && h.get("raw").is_some()
        && (Path::new(&out).exists() || h["link_ok"].as_bool() != Some(true))) {
        let raw = lines(&h["raw"]);
        rep.unresolved = x.classify(&raw)?;
        rep.cached = true;
        rep.unresolved.iter_mut().find(|x| x.0 == "undrafted").unwrap().1.extend(open_exports);
        let now = unresolved_json(&rep.unresolved);
        if h.get("unresolved") != Some(&now) {
            h["unresolved"] = now;
            std::fs::write(&cache, serde_json::to_string(&h).unwrap_or_default()).map_err(|e| e.to_string())?;
        }
        rep.notes.extend(lines(&h["iat"]).into_iter().chain(lines(&h["hints"])).chain(lines(&h["rsrc"])));
        rep.errors.extend(lines(&h["errors"]));
        settle(&mut rep, h["link_ok"].as_bool() == Some(true), !raw.is_empty());
        rep.ms = t0.elapsed().as_millis() as i64;
        return Ok(rep);
    }
    let _ = std::fs::remove_file(&out);
    let mut res = x.tools.link(&job)?;
    std::fs::write(native_path(&format!("{out_dir}/link.log")), &res.log).map_err(|e| e.to_string())?;
    let (mut iat, mut hints, mut rsrc) = (vec![], vec![], vec![]);
    if res.ok {
        match std::fs::read(&out).map_err(|e| format!("{out}: {e}")).and_then(crate::pe::Image::parse) {
            Ok(ours) => {
                if !imports.is_empty() {
                    let theirs = ours.imports();
                    iat = crate::importfix::iat_notes(&crate::importfix::iat_order(&theirs, &imports));
                    hints = crate::importfix::hint_notes(&crate::importfix::hint_rows(&theirs, &imports), &lib_of_dll);
                }
                rsrc = resource_notes(ours.resources(), img.resources());
            }
            Err(e) => res.errors.push(format!("the linked image: {e}")),
        }
        rep.notes.extend(iat.iter().chain(&hints).chain(&rsrc).cloned());
    }
    res.errors.extend(unresolved_imports(&res.unresolved, &imports, &lib_of_dll));
    rep.unresolved = x.classify(&res.unresolved)?;
    rep.unresolved.iter_mut().find(|x| x.0 == "undrafted").unwrap().1.extend(open_exports);
    rep.errors.extend(res.errors.iter().cloned());
    settle(&mut rep, res.ok, !res.unresolved.is_empty());
    for (k, ls) in &rep.unresolved {
        std::fs::write(native_path(&format!("{out_dir}/unresolved-{k}.txt")), ls.iter().map(|l| format!("{l}\n")).collect::<String>()).map_err(|e| e.to_string())?;
    }
    let j = json!({"key": key, "ok": rep.ok, "link_ok": res.ok, "raw": res.unresolved, "unresolved": unresolved_json(&rep.unresolved), "errors": res.errors, "iat": iat, "hints": hints, "rsrc": rsrc});
    std::fs::write(&cache, serde_json::to_string(&j).unwrap_or_default()).map_err(|e| e.to_string())?;
    rep.ms = t0.elapsed().as_millis() as i64;
    Ok(rep)
}

/// link.classify: the classes of these unresolved externals.
#[cfg(test)]
pub fn link_classify(p: &crate::project::Project, names: Vec<String>) -> Result<Vec<(String, Vec<String>)>> {
    let db = p.store_path();
    crate::storedb::st_open(&db)?;
    let img = crate::image(&p.target.path)?;
    let x = Ctx { p, root: p.root.to_string_lossy().into_owned(), db, img, tools: Tools::of(p) };
    Ok(x.classify(&names).map_err(crate::error::Error::runtime)?.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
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
        let un: Vec<String> = ["__imp__AIL_startup@0", "__imp__DirectDrawCreate@12", "_f@4", "__imp__Other@4"].iter().map(|s| s.to_string()).collect();
        assert_eq!(unresolved_imports(&un, &imports, &libs),
                   ["the import library of DDRAW.dll (none) defines none of 1 unresolved import symbol(s): __imp__DirectDrawCreate@12",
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
    fn library_order_from_the_image() {
        // per section, the first contributions follow one another (placed members, import thunks, library units);
        // unconstrained libraries keep their given place
        let mut first: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
        first.insert(".text".into(), vec![("libc.lib".into(), 0x5de4a0), ("dinput.lib".into(), 0x5dd3e0), ("ddraw.lib".into(), 0x5de486),
                                          ("mss32.lib".into(), 0x5de460)]);
        first.insert(".rdata".into(), vec![("libc.lib".into(), 0x5eef50), ("strmiids.lib".into(), 0x5eeee0)]);
        let libs: Vec<String> = ["C:/x/LIBC.LIB", "C:/x/DINPUT.LIB", "C:/x/STRMIIDS.LIB", "b/ddraw.lib", "b/gdi32.lib", "b/mss32.lib"].iter().map(|s| s.to_string()).collect();
        let (out, chains) = order_libraries(libs, &first);
        assert_eq!(out.iter().map(|p| name_of(p).to_lowercase()).collect::<Vec<_>>(), ["dinput.lib", "strmiids.lib", "gdi32.lib", "mss32.lib", "ddraw.lib", "libc.lib"]);
        assert!(chains.contains(&".text: dinput.lib < mss32.lib < ddraw.lib < libc.lib".to_string()), "{chains:?}");
    }
}
