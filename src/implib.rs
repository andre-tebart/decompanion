//! Import libraries: the libraries of the full link from declarations only (resolve_libraries), which of them
//! provides each DLL the image imports (library_of_dlls; the DLLs none provides are the open obligation
//! libs.imports), the module definitions a target declares (`import_defs = ["lib/NAME.def"]`) made into import
//! libraries by the toolchain's LIB.EXE, the draft of one from the image's imports (`dcp libs def DLL`), and
//! `dcp libs hints`: which import libraries carry the image's hints. No import library is written from the image or
//! changed after the toolchain wrote it, and the image's import directory never adds a library to the link.
//!
//! The libraries of the link are the ones `library_order` names, in its order, each resolved by its file name: the
//! import library LIB makes of a declared module definition of that stem (lib/kernel32.def: kernel32.lib), a
//! declared archive of that name, the first of that name in the library directories (the project's libs/,
//! [toolchain] lib_dirs, VC98/Lib). Without `library_order`: the import libraries of the declared module definitions
//! by file name, then the declared archives as declared. A library provides a DLL when its file name is the one the
//! toolchain names for it (KERNEL32.dll: kernel32.lib, Toolchain.import_library_name), else when its first linker
//! member names the DLL's import descriptor (`__IMPORT_DESCRIPTOR_<stem>`).
//!
//! VC6 LIB /DEF (6.00.8447), by experiment: one short import member per EXPORTS entry;
//! - the symbol is `_NAME` and the name type NOPREFIX: the member imports NAME and a caller links it through
//!   `__imp__NAME`. LIB writes no other name type for an entry imported by name, so an entry `_f@4` is the symbol
//!   `__f@4` importing `_f@4`: a DLL that exports decorated names (mss32.dll: `_AIL_startup@0`) is imported under
//!   them only by callers of `__imp___AIL_startup@0`, and the callers of `_AIL_startup@0` import `AIL_startup@0`;
//! - an entry with `@ordinal`, NONAME or not, is imported by that ordinal (name type ORDINAL);
//! - the hint of an entry imported by name is the index of its name among the file's names sorted byte by byte (every
//!   entry but the NONAME ones, PRIVATE and `@ordinal` entries included); the file's own order does not count.
//!
//! So a module definition gives the DLL's own hints only when its names are the DLL's whole export name table; a
//! list of the image's imports gives the indices among themselves. The link report says which (importfix.rs).
//!
//! The full link runs LIB for each declared definition in build/implib/<target>/ (`/OUT:<stem>.lib`), again only when
//! its key (the toolchain root, the path, the content) changed. LIB stamps its members with the clock; LINK copies
//! no stamp of an import library into the image.

use crate::cliread::{record, Tok};
use crate::importfix::LibImport;
use crate::pe::Import;
use crate::project::{native_path, sha256_parts, Project};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

fn name_of(p: &str) -> String {
    Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn stem_of(p: &str) -> String {
    Path::new(p).file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Where an archive of the link may come from: the project's libs/, then the toolchain's library directories.
pub fn library_dirs(p: &Project, tools: &crate::vc6::Tools) -> Vec<String> {
    let mut v = vec![native_path(&format!("{}/libs", p.root.to_string_lossy()))];
    v.extend(tools.lib_path());
    v
}

/// The DLLs of the image's import directory, in its order, once (case ignored).
pub fn dlls_of(imports: &[Import]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for i in imports {
        if !out.iter().any(|d| d.eq_ignore_ascii_case(&i.dll)) {
            out.push(i.dll.clone());
        }
    }
    out
}

/// The first library of this file name (case ignored) in the directories, in their order.
pub fn find_library(dirs: &[String], name: &str) -> Option<String> {
    for d in dirs {
        for c in [format!("{d}\\{name}"), format!("{d}\\{}", name.to_uppercase())] {
            if Path::new(&c).is_file() {
                return Some(c);
            }
        }
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().eq_ignore_ascii_case(name) {
                    return Some(native_path(&e.path().to_string_lossy()));
                }
            }
        }
    }
    None
}

/// The libraries of the link from declarations only: `order` (library_order, file names as written) resolved name
/// by name (`defs`: (the module definition as declared, its import library); `archives`: the declared archives;
/// `find`: the library directories), or without it the definitions' import libraries by file name, then the
/// archives as declared. (libraries, errors): a name that resolves to nothing, a name twice, a declared library the
/// order does not name, and a file name both a definition and an archive make are errors.
pub fn resolve_libraries(order: &[String], defs: &[(String, String)], archives: &[String], find: &dyn Fn(&str) -> Option<String>) -> (Vec<String>, Vec<String>) {
    let key = |x: &str| name_of(x).to_lowercase();
    let mut errors = vec![];
    for (rel, lib) in defs {
        if let Some(a) = archives.iter().find(|a| key(a) == key(lib)) {
            errors.push(format!("{} is declared twice: import_defs {rel} and the archive {}", name_of(lib), a.replace('\\', "/")));
        }
    }
    if order.is_empty() {
        let mut libs: Vec<String> = defs.iter().map(|d| d.1.clone()).collect();
        libs.sort_by_key(|l| key(l));
        libs.extend(archives.iter().filter(|a| !defs.iter().any(|d| key(&d.1) == key(a))).cloned());
        return (libs, errors);
    }
    let (mut libs, mut named): (Vec<String>, Vec<String>) = (vec![], vec![]);
    for n in order {
        let k = key(n);
        if named.contains(&k) {
            errors.push(format!("library_order names {n} twice"));
            continue;
        }
        named.push(k.clone());
        let hit = defs.iter().find(|d| key(&d.1) == k).map(|d| d.1.clone()).or_else(|| archives.iter().find(|a| key(a) == k).cloned()).or_else(|| find(n));
        match hit {
            Some(l) => libs.push(l),
            None => errors.push(format!("library_order: {n} is no library: no import_defs makes it, no declared archive has that name, and the library \
                                         directories (libs/, [toolchain] lib_dirs, VC98/Lib) hold none (dcp libs hints DIR... finds import libraries, \
                                         dcp libs def DLL drafts a module definition)")),
        }
    }
    let unnamed: Vec<String> = defs.iter().map(|d| name_of(&d.1)).chain(archives.iter().map(|a| name_of(a)))
        .filter(|n| !named.contains(&n.to_lowercase())).collect();
    if !unnamed.is_empty() {
        errors.push(format!("library_order does not name the declared {} (it names every library of the link, searched in its order)", unnamed.join(", ")));
    }
    (libs, errors)
}

/// DLL (lower case) -> the library of `libs` that provides it: the one of the toolchain's name for it, else the first
/// whose first linker member names the DLL's import descriptor (read only for a DLL no name matches).
pub fn library_of_dlls(dlls: &[String], libs: &[String]) -> HashMap<String, String> {
    let tc = crate::toolchain::Vc6;
    let mut out = HashMap::new();
    let mut stems: Vec<Option<HashSet<String>>> = vec![None; libs.len()];
    for dll in dlls {
        let name = tc.import_library_name(dll);
        if let Some(l) = libs.iter().find(|l| name_of(l).eq_ignore_ascii_case(&name)) {
            out.insert(dll.to_lowercase(), l.clone());
            continue;
        }
        let stem = stem_of(dll).to_lowercase();
        for (i, l) in libs.iter().enumerate() {
            let s = stems[i].get_or_insert_with(|| descriptor_stems(Path::new(l)).flatten().unwrap_or_default());
            if s.contains(&stem) {
                out.insert(dll.to_lowercase(), l.clone());
                break;
            }
        }
    }
    out
}

/// The libraries of the target's link as declared (resolve_libraries; a module definition's import library by its
/// path in build/implib/, whether LIB made it yet or not), its errors left to the link.
pub fn declared_libraries(p: &Project, tools: &crate::vc6::Tools) -> Vec<String> {
    let defs: Vec<(String, String)> = p.import_defs_decl().0.iter().map(|r| (r.clone(), def_lib(p, r))).collect();
    let archives: Vec<String> = p.archives_decl().0.unwrap_or_default().iter().map(|a| p.expand(a)).collect();
    let dirs = library_dirs(p, tools);
    resolve_libraries(&p.library_order_decl().0, &defs, &archives, &|n| find_library(&dirs, n)).0
}

/// The DLLs of `dlls` no library of `libs` provides (library_of_dlls), each with the library of its name `find`
/// finds (the library directories), in the given order.
pub fn undeclared_dlls(dlls: &[String], libs: &[String], find: &dyn Fn(&str) -> Option<String>) -> Vec<(String, Option<String>)> {
    let have = library_of_dlls(dlls, libs);
    let tc = crate::toolchain::Vc6;
    dlls.iter().filter(|d| !have.contains_key(&d.to_lowercase())).map(|d| (d.clone(), find(&tc.import_library_name(d)))).collect()
}

/// The DLLs of the image the declared libraries provide no import library for (the obligation libs.imports), each
/// with the library of its name in the library directories.
pub fn dlls_without_declared_library(p: &Project, img: &crate::pe::Image) -> Vec<(String, Option<String>)> {
    let tools = crate::vc6::Tools::of(p);
    let dirs = library_dirs(p, &tools);
    undeclared_dlls(&dlls_of(&img.imports()), &declared_libraries(p, &tools), &|n| find_library(&dirs, n))
}

// ------------------------------------------------------------------------------------------------ declared .def files

/// One declared module definition made into its import library: the path as declared, the library and the key of
/// its inputs (the link's cache key digests the library).
pub struct Made {
    pub rel: String,
    pub lib: String,
    pub key: String,
}

/// build/implib/<target>/: the import libraries of the declared module definitions.
pub fn implib_dir(p: &Project) -> PathBuf {
    p.build_dir().join("implib").join(&p.target_name)
}

/// The import library a declared definition makes: build/implib/<target>/<stem>.lib.
pub fn def_lib(p: &Project, rel: &str) -> String {
    native_path(&format!("{}/{}.lib", implib_dir(p).to_string_lossy(), stem_of(&p.expand(rel))))
}

/// A declared definition's library (build/implib/<target>/<stem>.lib) and the key of its inputs: the toolchain root,
/// the path as declared and the file's content. A file that is not there is an error.
pub fn def_key(p: &Project, root: Option<&str>, rel: &str) -> Result<(String, String), String> {
    let text = std::fs::read(p.expand(rel)).map_err(|e| format!("import_defs: {rel}: {e}"))?;
    let lib = def_lib(p, rel);
    let parts = ["implib".to_string(), "1".into(), root.unwrap_or("").to_string(), rel.to_string(), crate::fsmemo::hex(&<sha2::Sha256 as sha2::Digest>::digest(&text))];
    Ok((lib, sha256_parts(&parts)))
}

/// The declared module definitions made into import libraries by LIB.EXE /DEF /MACHINE:IX86, run in
/// build/implib/<target>/; a library again only when its key (def_key) changed. Two definitions of one stem are an
/// error.
pub fn compile_defs(p: &Project, tools: &crate::vc6::Tools) -> Result<Vec<Made>, String> {
    let (defs, _) = p.import_defs_decl();
    let dir = native_path(&implib_dir(p).to_string_lossy());
    let mut out: Vec<Made> = vec![];
    for rel in &defs {
        let (lib, key) = def_key(p, tools.root.as_deref(), rel)?;
        if let Some(o) = out.iter().find(|o| name_of(&o.lib).eq_ignore_ascii_case(&name_of(&lib))) {
            return Err(format!("import_defs: {} and {rel} both make {}", o.rel, name_of(&lib)));
        }
        let key_file = format!("{lib}.key");
        if Path::new(&lib).exists() && std::fs::read_to_string(&key_file).ok().as_deref() == Some(key.as_str()) {
            out.push(Made { rel: rel.clone(), lib, key });
            continue;
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
        let _ = std::fs::remove_file(&lib);
        let args = vec!["/NOLOGO".to_string(), format!("/DEF:{}", native_path(&p.expand(rel))), "/MACHINE:IX86".into(), format!("/OUT:{}", name_of(&lib))];
        let (code, o, e) = tools.run("LIB.EXE", &args, &dir)?;
        if code != 0 || !Path::new(&lib).exists() {
            return Err(format!("import_defs: LIB.EXE failed on {rel}: {}", format!("{o}{e}").replace("\r\n", "\n").trim()));
        }
        std::fs::write(&key_file, &key).map_err(|e| format!("{key_file}: {e}"))?;
        out.push(Made { rel: rel.clone(), lib, key });
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ dcp libs def

/// The draft of a module definition of one DLL's imports: LIBRARY (the DLL's stem when it ends in `.dll`), EXPORTS
/// the image's import names sorted byte by byte (as LIB sorts them), each with the image's hint as a comment, then
/// the imports by ordinal (`ordN @N NONAME`: the callers name them).
pub fn draft_def(dll: &str, imports: &[&Import], rel: &str) -> String {
    let library = dll.strip_suffix(".dll").unwrap_or(dll);
    let mut named: Vec<(&str, Option<u16>)> = imports.iter().filter_map(|i| i.name.as_deref().map(|n| (n, i.hint))).collect();
    named.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    named.dedup_by(|a, b| a.0 == b.0);
    let mut ords: Vec<u32> = imports.iter().filter(|i| i.name.is_none()).filter_map(|i| i.ordinal).collect();
    ords.sort();
    ords.dedup();
    let mut lines = vec![
        format!("; {dll}: the module definition dcp libs def drafted from the image's imports; commit it and declare it in"),
        format!("; decompanion.toml (import_defs = [\"{rel}\"]). The link makes its import library with LIB /DEF."),
        "; VC6 LIB: an entry NAME is the symbol _NAME importing NAME; NAME @N imports by ordinal N; the hint of NAME is".to_string(),
        "; its index among this file's names sorted byte by byte (NONAME entries left out): the image's hints, in the".to_string(),
        "; comments, need the DLL's whole export name table.".to_string(),
        format!("LIBRARY {library}"),
        "EXPORTS".to_string(),
    ];
    for (n, h) in named {
        lines.push(match h {
            Some(h) => format!("    {n} ; the image's hint {h}"),
            None => format!("    {n}"),
        });
    }
    for o in ords {
        lines.push(format!("    ord{o} @{o} NONAME ; imported by ordinal"));
    }
    lines.join("\n") + "\n"
}

/// What `dcp libs def` did: its lines, and the draft to print when the file is there already.
pub struct DefDraft {
    pub lines: Vec<String>,
    pub draft: Vec<String>,
}

/// `dcp libs def DLL`: the draft of the DLL's module definition (DLL: its name as the image spells it, case
/// ignored, `.dll` optional), written to the declared definition of its stem, else lib/<stem>.def, when no file is
/// there yet; else returned to print.
pub fn def_command(p: &Project, dll: &str) -> Result<DefDraft, String> {
    let img = crate::image(&p.target.path).map_err(|e| e.to_string())?;
    let imports = img.imports();
    let dlls = dlls_of(&imports);
    let want = dll.to_lowercase();
    let Some(d) = dlls.iter().find(|d| d.to_lowercase() == want || d.to_lowercase() == format!("{want}.dll")) else {
        return Err(format!("the image imports no DLL {dll} (it imports {})", dlls.join(", ")));
    };
    let mine: Vec<&Import> = imports.iter().filter(|i| i.dll == *d).collect();
    let stem = crate::toolchain::Vc6.import_library_name(d).trim_end_matches(".lib").to_string();
    let (decl, _) = p.import_defs_decl();
    let rel = decl.iter().find(|r| stem_of(r).eq_ignore_ascii_case(&stem)).cloned().unwrap_or_else(|| format!("lib/{stem}.def"));
    let text = draft_def(d, &mine, &rel);
    let path = p.expand(&rel);
    let named = mine.iter().filter(|i| i.name.is_some()).count();
    let mut lines = vec![record(&[("def", Tok::S(d.clone())), ("imports", Tok::I(mine.len() as i64)), ("by_name", Tok::I(named as i64)),
                                  ("by_ordinal", Tok::I((mine.len() - named) as i64))])];
    if Path::new(&path).exists() {
        lines.push(format!("def: {rel} exists: the draft follows (not written)"));
        return Ok(DefDraft { lines, draft: text.lines().map(String::from).collect() });
    }
    if let Some(parent) = Path::new(&path).parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(&path, &text).map_err(|e| format!("{path}: {e}"))?;
    lines.push(format!("def: wrote the draft {rel}{}", if decl.contains(&rel) { String::new() } else {
        format!(" (declare it: import_defs = [\"{rel}\"] in [target] of decompanion.toml)")
    }));
    Ok(DefDraft { lines, draft: vec![] })
}

// ------------------------------------------------------------------------------------------------ dcp libs hints

/// The DLL stems (lower case) whose import descriptor an archive's first linker member names
/// (`__IMPORT_DESCRIPTOR_<stem>`), read from the file's head only; None when the file is no archive, Some(all) when
/// it has no first linker member (the members tell then).
fn descriptor_stems(path: &Path) -> Option<Option<HashSet<String>>> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut head = [0u8; 68];
    f.read_exact(&mut head).ok()?;
    if &head[..8] != b"!<arch>\n" {
        return None;
    }
    if &head[8..10] != b"/ " {
        return Some(None);
    }
    let size: usize = std::str::from_utf8(&head[56..66]).ok()?.trim().parse().ok()?;
    let mut table = vec![0u8; size];
    f.read_exact(&mut table).ok()?;
    const TAG: &[u8] = b"__IMPORT_DESCRIPTOR_";
    let mut out = HashSet::new();
    for at in memchr::memmem::find_iter(&table, TAG) {
        let rest = &table[at + TAG.len()..];
        let end = memchr::memchr(0, rest).unwrap_or(rest.len());
        out.insert(String::from_utf8_lossy(&rest[..end]).to_lowercase());
    }
    Some(Some(out))
}

/// Every *.lib file under the directories (recursively), each once, in path order.
fn lib_files(dirs: &[String]) -> Vec<PathBuf> {
    let mut out: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut stack: Vec<PathBuf> = dirs.iter().map(PathBuf::from).collect();
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let path = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(path),
                Ok(_) if path.extension().is_some_and(|x| x.eq_ignore_ascii_case("lib")) => {
                    out.entry(crate::vc6::resolved("", &path.to_string_lossy()).to_lowercase()).or_insert(path);
                }
                _ => {}
            }
        }
    }
    let mut v: Vec<PathBuf> = out.into_values().collect();
    v.sort();
    v
}

/// One import library against one DLL's imports: how many it provides (an import by name: an import of that name;
/// by ordinal: of that ordinal), how many of those with the image's hint (by ordinal: every one), its format.
#[derive(Debug, PartialEq)]
pub struct LibHints {
    pub lib: String,
    pub provides: usize,
    pub hints: usize,
    pub short: bool,
}

/// The import libraries against the image's imports, per DLL in the import directory's order: the libraries that
/// provide any of its imports, the most hints first, then the most provided, then by path.
pub fn hints_of(imports: &[Import], libs: &[(String, Vec<LibImport>)]) -> Vec<(String, Vec<LibHints>)> {
    let mut out = vec![];
    for dll in dlls_of(imports) {
        let mine: Vec<&Import> = imports.iter().filter(|i| i.dll.eq_ignore_ascii_case(&dll)).collect();
        let mut rows = vec![];
        for (lib, entries) in libs {
            let of: Vec<&LibImport> = entries.iter().filter(|e| e.dll.eq_ignore_ascii_case(&dll)).collect();
            if of.is_empty() {
                continue;
            }
            let by_name: HashMap<&str, u16> = of.iter().filter_map(|e| e.name.as_deref().map(|n| (n, e.hint))).collect();
            let ords: HashSet<u16> = of.iter().filter(|e| e.name.is_none()).map(|e| e.hint).collect();
            let (mut provides, mut hints) = (0, 0);
            for i in &mine {
                match (&i.name, i.ordinal) {
                    (Some(n), _) => {
                        if let Some(&h) = by_name.get(n.as_str()) {
                            provides += 1;
                            hints += (i.hint == Some(h)) as usize;
                        }
                    }
                    (None, Some(o)) if ords.contains(&(o as u16)) => {
                        provides += 1;
                        hints += 1;
                    }
                    _ => {}
                }
            }
            if provides > 0 {
                rows.push(LibHints { lib: lib.clone(), provides, hints, short: of.iter().all(|e| e.short) });
            }
        }
        rows.sort_by(|a, b| (b.hints, b.provides).cmp(&(a.hints, a.provides)).then_with(|| a.lib.cmp(&b.lib)));
        out.push((dll, rows));
    }
    out
}

/// `dcp libs hints [DIR...]`: every import library under the directories (default: the library directories of the
/// link) against the image's imports (hints_of), one record per DLL and one per library that provides any of its
/// imports. Only the archives whose first linker member names an import descriptor of one of the image's DLLs are
/// read whole.
pub fn hints_command(p: &Project, dirs: &[String]) -> Result<Vec<String>, String> {
    let t0 = std::time::Instant::now();
    let img = crate::image(&p.target.path).map_err(|e| e.to_string())?;
    let imports = img.imports();
    let dirs: Vec<String> = if dirs.is_empty() { library_dirs(p, &crate::vc6::Tools::of(p)) } else { dirs.iter().map(|d| native_path(d)).collect() };
    let stems: HashSet<String> = dlls_of(&imports).iter().map(|d| stem_of(d).to_lowercase()).collect();
    let files = lib_files(&dirs);
    let mut libs: Vec<(String, Vec<LibImport>)> = vec![];
    for f in &files {
        let wanted = match descriptor_stems(f) {
            None => false,
            Some(None) => true,
            Some(Some(s)) => s.iter().any(|x| stems.contains(x)),
        };
        if !wanted {
            continue;
        }
        let data = std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
        let entries = crate::importfix::library_imports(&data);
        if !entries.is_empty() {
            libs.push((f.to_string_lossy().replace('\\', "/"), entries));
        }
    }
    let rows = hints_of(&imports, &libs);
    let mut out = vec![record(&[("hints", Tok::S(p.target_name.clone())), ("dirs", Tok::I(dirs.len() as i64)), ("libraries", Tok::I(files.len() as i64)),
                                 ("import_libraries", Tok::I(libs.len() as i64)), ("ms", Tok::I(t0.elapsed().as_millis() as i64))])];
    for (dll, ls) in rows {
        let mine: Vec<&Import> = imports.iter().filter(|i| i.dll.eq_ignore_ascii_case(&dll)).collect();
        let named = mine.iter().filter(|i| i.name.is_some()).count();
        out.push(format!("  {}", record(&[("dll", Tok::S(dll.clone())), ("imports", Tok::I(mine.len() as i64)), ("by_name", Tok::I(named as i64)),
                                          ("libraries", Tok::I(ls.len() as i64))])));
        for l in ls {
            out.push(format!("    {}", record(&[("lib", Tok::S(l.lib)), ("hints", Tok::I(l.hints as i64)), ("provides", Tok::I(l.provides as i64)),
                                                ("format", Tok::S(if l.short { "short" } else { "long" }.into()))])));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn imp(dll: &str, n: Option<&str>, ordinal: Option<u32>, hint: Option<u16>) -> Import {
        Import { dll: dll.into(), name: n.map(String::from), ordinal, slot: 0, hint }
    }

    #[test]
    fn the_draft_of_a_definition() {
        let is = [imp("mss32.dll", Some("_AIL_startup@0"), None, Some(0x13c)), imp("mss32.dll", Some("AIL_x"), None, Some(2)),
                  imp("mss32.dll", None, Some(9), None), imp("mss32.dll", Some("_AIL_end_sample@4"), None, Some(0x63))];
        let refs: Vec<&Import> = is.iter().collect();
        let d = draft_def("mss32.dll", &refs, "lib/mss32.def");
        let body: Vec<&str> = d.lines().skip_while(|l| l.starts_with(';')).collect();
        assert_eq!(body, ["LIBRARY mss32", "EXPORTS", "    AIL_x ; the image's hint 2", "    _AIL_end_sample@4 ; the image's hint 99",
                          "    _AIL_startup@0 ; the image's hint 316", "    ord9 @9 NONAME ; imported by ordinal"]);
        assert!(d.contains("import_defs = [\"lib/mss32.def\"]"));
        assert!(draft_def("X.DRV", &refs, "lib/x.def").contains("LIBRARY X.DRV\n"));
    }

    #[test]
    fn hints_per_library() {
        let imports = [imp("KERNEL32.dll", Some("Sleep"), None, Some(839)), imp("KERNEL32.dll", Some("Beep"), None, Some(20)),
                       imp("WS2_32.dll", None, Some(9), None), imp("mss32.dll", Some("_AIL_startup@0"), None, Some(316))];
        let li = |dll: &str, n: Option<&str>, hint: u16| LibImport { dll: dll.into(), name: n.map(String::from), hint, short: true };
        let libs = vec![
            ("a/KERNEL32.LIB".to_string(), vec![li("KERNEL32.dll", Some("Sleep"), 662), li("KERNEL32.dll", Some("Beep"), 20)]),
            ("b/kernel32.lib".to_string(), vec![li("kernel32.dll", Some("Sleep"), 839), li("kernel32.dll", Some("Beep"), 20)]),
            ("c/ws2_32.lib".to_string(), vec![li("WS2_32.dll", None, 9), li("WS2_32.dll", Some("bind"), 1)]),
            ("d/old.lib".to_string(), vec![LibImport { dll: "KERNEL32.dll".into(), name: Some("Sleep".into()), hint: 839, short: false }]),
        ];
        let rows = hints_of(&imports, &libs);
        let flat: Vec<(String, Vec<(&str, usize, usize, bool)>)> = rows.iter()
            .map(|(d, ls)| (d.clone(), ls.iter().map(|l| (l.lib.as_str(), l.hints, l.provides, l.short)).collect())).collect();
        assert_eq!(flat, [("KERNEL32.dll".to_string(), vec![("b/kernel32.lib", 2, 2, true), ("a/KERNEL32.LIB", 1, 2, true), ("d/old.lib", 1, 1, false)]),
                          ("WS2_32.dll".to_string(), vec![("c/ws2_32.lib", 1, 1, true)]),
                          ("mss32.dll".to_string(), vec![])]);
    }

    /// The libraries of the link are the declared ones: library_order resolved name by name (a definition's import
    /// library, a declared archive, the library directories), else the definitions' and the archives.
    #[test]
    fn libraries_from_declarations_only() {
        let defs = vec![("lib/mss32.def".to_string(), "C:/p/build/implib/t/mss32.lib".to_string())];
        let archives = vec!["C:/vc/VC98/Lib/LIBC.LIB".to_string(), "C:/dx7/lib/dinput.lib".to_string()];
        let find = |n: &str| ["kernel32.lib", "ddraw.lib"].contains(&n.to_lowercase().as_str()).then(|| format!("C:/sdk/{}", n.to_lowercase()));
        // nothing declared: the definitions' import libraries by file name, then the archives as declared; nothing of
        // the library directories
        let (libs, errors) = resolve_libraries(&[], &defs, &archives, &find);
        assert_eq!(libs, ["C:/p/build/implib/t/mss32.lib", "C:/vc/VC98/Lib/LIBC.LIB", "C:/dx7/lib/dinput.lib"]);
        assert!(errors.is_empty(), "{errors:?}");
        // declared: in its order, each by its file name
        let order: Vec<String> = ["KERNEL32.LIB", "dinput.lib", "mss32.lib", "ddraw.lib", "libc.lib"].iter().map(|s| s.to_string()).collect();
        let (libs, errors) = resolve_libraries(&order, &defs, &archives, &find);
        assert_eq!(libs, ["C:/sdk/kernel32.lib", "C:/dx7/lib/dinput.lib", "C:/p/build/implib/t/mss32.lib", "C:/sdk/ddraw.lib", "C:/vc/VC98/Lib/LIBC.LIB"]);
        assert!(errors.is_empty(), "{errors:?}");
        // a name that resolves to nothing, a name twice, a declared library not named, a name two declarations make
        let order: Vec<String> = ["kernel32.lib", "zlib.lib", "Kernel32.lib", "libc.lib", "mss32.lib"].iter().map(|s| s.to_string()).collect();
        let twice = vec!["C:/x/mss32.lib".to_string()];
        let (libs, errors) = resolve_libraries(&order, &defs, &[archives.clone(), twice].concat(), &find);
        assert_eq!(libs, ["C:/sdk/kernel32.lib", "C:/vc/VC98/Lib/LIBC.LIB", "C:/p/build/implib/t/mss32.lib"]);
        assert_eq!(errors.len(), 4, "{errors:?}");
        assert_eq!(errors[0], "mss32.lib is declared twice: import_defs lib/mss32.def and the archive C:/x/mss32.lib");
        assert!(errors[1].starts_with("library_order: zlib.lib is no library: no import_defs makes it, no declared archive has that name"), "{errors:?}");
        assert_eq!(errors[2], "library_order names Kernel32.lib twice");
        assert_eq!(errors[3], "library_order does not name the declared dinput.lib (it names every library of the link, searched in its order)");
    }

    /// libs.imports: the DLLs the declared libraries provide no import library for, by the library's name or its
    /// import descriptor; what the library directories hold of the name is evidence, never a library of the link.
    #[test]
    fn dlls_without_a_declared_library() {
        let d = crate::testkit::scratch("implib-undeclared");
        std::fs::create_dir_all(d.join("sdk")).unwrap();
        std::fs::write(d.join("sdk/KERNEL32.LIB"), b"").unwrap();
        // an import library of another name: its first linker member names DSOUND's descriptor
        let mut table = vec![0u8; 4];
        table.extend(b"__IMPORT_DESCRIPTOR_DSOUND\0");
        let mut head = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "/", 0, 0, 0, 0, table.len()).into_bytes();
        head.extend(&table);
        std::fs::write(d.join("sdk/dx.lib"), [&b"!<arch>\n"[..], &head].concat()).unwrap();
        let sdk = d.join("sdk").to_string_lossy().replace('\\', "/");
        let cfg = |order: &str| format!("[target]\nname = \"t\"\npath = \"t.exe\"\narchives = [\"{sdk}/dx.lib\"]\nreason.archives = \"x\"\n{order}\
                                         [toolchain]\nlib_dirs = [\"{sdk}\"]\n");
        let dlls: Vec<String> = ["KERNEL32.dll", "DSOUND.dll", "mss32.dll"].iter().map(|s| s.to_string()).collect();
        std::fs::write(d.join(crate::project::CONFIG_NAME), cfg("")).unwrap();
        let p = Project::open(&d, None, "core").unwrap();
        let tools = crate::vc6::Tools::of(&p);
        let dirs = library_dirs(&p, &tools);
        let libs = declared_libraries(&p, &tools);
        assert_eq!(libs.len(), 1, "{libs:?}");
        let missing = undeclared_dlls(&dlls, &libs, &|n| find_library(&dirs, n));
        // (file names compared in lower case: a case-insensitive file system finds the name as asked)
        assert_eq!(missing.iter().map(|m| (m.0.as_str(), m.1.as_deref().map(|f| name_of(f).to_lowercase()))).collect::<Vec<_>>(),
                   [("KERNEL32.dll", Some("kernel32.lib".to_string())), ("mss32.dll", None)]);
        // declared: kernel32.lib from the library directories provides KERNEL32.dll
        std::fs::write(d.join(crate::project::CONFIG_NAME), cfg("library_order = [\"kernel32.lib\", \"dx.lib\"]\nreason.library_order = \"x\"\n")).unwrap();
        let p = Project::open(&d, None, "core").unwrap();
        let libs = declared_libraries(&p, &tools);
        assert_eq!(libs.iter().map(|l| name_of(l).to_lowercase()).collect::<Vec<_>>(), ["kernel32.lib", "dx.lib"]);
        let missing = undeclared_dlls(&dlls, &libs, &|n| find_library(&dirs, n));
        assert_eq!(missing, [("mss32.dll".to_string(), None)]);
    }

    /// A project of one target (no image needed) declaring lib/mss32.def.
    fn project(d: &Path) -> Project {
        std::fs::write(d.join(crate::project::CONFIG_NAME),
                       "[target]\nname = \"t\"\npath = \"t.exe\"\nimport_defs = [\"lib/mss32.def\"]\nreason.import_defs = \"x\"\n").unwrap();
        Project::open(d, None, "core").unwrap()
    }

    #[test]
    fn the_key_of_a_definition() {
        let d = crate::testkit::scratch("implib-key");
        let p = project(&d);
        assert_eq!(p.import_defs_decl(), (vec!["lib/mss32.def".to_string()], "x".to_string()));
        assert!(def_key(&p, None, "lib/mss32.def").unwrap_err().contains("import_defs: lib/mss32.def"));
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::write(d.join("lib/mss32.def"), "LIBRARY mss32\nEXPORTS\n    AIL_startup@0\n").unwrap();
        let (lib, k0) = def_key(&p, None, "lib/mss32.def").unwrap();
        assert!(lib.replace('\\', "/").ends_with("build/implib/t/mss32.lib"), "{lib}");
        assert_ne!(def_key(&p, Some("C:/vc6"), "lib/mss32.def").unwrap().1, k0);
        std::fs::write(d.join("lib/mss32.def"), "LIBRARY mss32\nEXPORTS\n    AIL_shutdown@0\n").unwrap();
        assert_ne!(def_key(&p, None, "lib/mss32.def").unwrap().1, k0);
    }

    /// LIB of VC6 (DCP_VC6) on a definition: the members' symbols, name types and hints as the module doc states.
    #[test]
    #[ignore]
    fn lib_def_hints() {
        let Some(vc6) = crate::testkit::vc6_root() else { return };
        let d = crate::testkit::scratch("implib-e2e");
        std::fs::write(d.join(crate::project::CONFIG_NAME),
                       format!("[target]\nname = \"t\"\npath = \"t.exe\"\nimport_defs = [\"lib/x.def\"]\n[toolchain]\nroot = \"{vc6}\"\n")).unwrap();
        let p = Project::open(&d, None, "core").unwrap();
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::write(d.join("lib/x.def"), "; a comment\nLIBRARY x\nEXPORTS\n    abc ; one\n    _f@4\n    Zed\n    B @5\n    PrivFn PRIVATE\n    Hidden @7 NONAME\n").unwrap();
        let made = compile_defs(&p, &crate::vc6::Tools::of(&p)).unwrap();
        let data = std::fs::read(&made[0].lib).unwrap();
        let mut got: Vec<(Option<String>, u16)> = crate::importfix::library_imports(&data).into_iter().map(|e| (e.name, e.hint)).collect();
        got.sort();
        // the names sorted: B, PrivFn, Zed, _f@4, abc (Hidden is NONAME)
        assert_eq!(got, [(None, 5), (None, 7), (Some("Zed".into()), 2), (Some("_f@4".into()), 3), (Some("abc".into()), 4)]);
        let key = std::fs::read_to_string(format!("{}.key", made[0].lib)).unwrap();
        assert_eq!(key, made[0].key);
    }
}
