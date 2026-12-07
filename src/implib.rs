//! Import libraries: the one the full link takes for each DLL the image imports, the module definitions a target
//! declares (`import_defs = ["lib/NAME.def"]`) made into import libraries by the toolchain's LIB.EXE, the draft of
//! one from the image's imports (`dcp libs def DLL`), and `dcp libs hints`: which import libraries carry the image's
//! hints. No import library is written from the image or changed after the toolchain wrote it.
//!
//! The import library of a DLL (KERNEL32.dll: kernel32.lib, Toolchain.import_library_name) is, in this order: the
//! one LIB makes of a declared module definition of that stem (lib/kernel32.def), a declared archive of that name,
//! the first of that name in the library directories (the project's libs/, [toolchain] lib_dirs, VC98/Lib). A DLL
//! with none is a link error and the open obligation libs.imports.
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
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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

/// The import library names (lower case) the full link can take: the target's archives, the *.lib of the library
/// directories and the import libraries of the declared module definitions.
pub fn available_names(p: &Project) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for d in library_dirs(p, &crate::vc6::Tools::of(p)) {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if n.ends_with(".lib") {
                out.insert(n);
            }
        }
    }
    out.extend(p.archives_decl().0.unwrap_or_default().iter().map(|a| name_of(&p.expand(a)).to_lowercase()));
    out.extend(p.import_defs_decl().0.iter().map(|d| format!("{}.lib", stem_of(d).to_lowercase())));
    out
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

/// The DLLs of the image no import library is available for (available_names).
pub fn dlls_without_library(p: &Project, img: &crate::pe::Image) -> Vec<String> {
    let have = available_names(p);
    let tc = crate::toolchain::Vc6;
    dlls_of(&img.imports()).into_iter().filter(|d| !have.contains(&tc.import_library_name(d))).collect()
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

/// A declared definition's library (build/implib/<target>/<stem>.lib) and the key of its inputs: the toolchain root,
/// the path as declared and the file's content. A file that is not there is an error.
pub fn def_key(p: &Project, root: Option<&str>, rel: &str) -> Result<(String, String), String> {
    let def = p.expand(rel);
    let text = std::fs::read(&def).map_err(|e| format!("import_defs: {rel}: {e}"))?;
    let lib = native_path(&format!("{}/{}.lib", implib_dir(p).to_string_lossy(), stem_of(&def)));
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
        assert!(available_names(&p).contains("mss32.lib"));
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
