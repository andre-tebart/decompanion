//! The source scan's orchestration: every project file as each target's compile
//! sees it, read by the front end (libclang, clang.rs) and scanned per file (srcscan.rs scan_file).
//!
//! - The front end: the project's libclang (`[lint] libclang = "<path>"`, else the libclang.dll beside `clang` on
//!   PATH, else the LLVM default install path), the toolchain's headers as system headers, include/ for the
//!   quoted includes, the target's `DCP_TARGET_<name>` and its declared `defines` defined.
//! - models: each unit file src/<unit>.c is one translation unit; a header takes the model of the first unit (by
//!   name) that includes it; a file no unit holds is parsed alone. Each parse is kept by its text, arguments and
//!   libclang (in memory and in build/cache/cparse/<key>.json) as long as every file it read is unchanged. The
//!   parses a scan needs run on threads, each with its own index; a lone one (the unit an edit changed) stays live
//!   for its next reparse (LIVE units at most).
//! - scan: every file's piece, kept while its text and its models are the same (an edit scans only the files it
//!   changed), joined; the L16 guards over the whole tree; memoised per tree hash and configuration. A source file is
//!   read through the views of the targets that compile it: a target that declares `units` compiles the files it
//!   lists, one without the declaration every unit file (its address comments choose: plan.rs). A definition belongs
//!   to the targets whose view holds it, so one name may be defined once per target, in different files.

use crate::error::Result;
use crate::clang::{self, FileModel, ModelOut, Unit};
use crate::fsmemo;
use crate::project::{native_path, sha256_parts, Project};
use crate::srcscan::{self, FilePart};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

pub const ARGS: [&str; 9] = ["--target=i386-pc-windows-msvc", "-fms-compatibility", "-fms-extensions", "-fms-compatibility-version=12",
                             "-std=gnu89", "-ferror-limit=0", "-Wno-everything", "-Wdeprecated-non-prototype",
                             "-Wimplicit-function-declaration"];
const DEFAULT_LIBCLANG: &str = "C:/Program Files/LLVM/bin/libclang.dll";
pub const NOT_FOUND: &str = "libclang not found ([lint] libclang = ... in decompanion.toml, or an LLVM installation: clang on PATH or C:/Program Files/LLVM)";
const MODEL_VERSION: &str = "23"; // bump when the scan's translation units change (21: no model of a preamble reparse; 22: a level tag's reason over lines; 23: a variable's type size)
const CPARSE_VERSION: &str = "4";
const LIVE: usize = 4;

/// clang on PATH.
fn which_clang() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join("clang.exe")).find(|p| p.is_file())
}

/// The libclang to load for a configuration (None: the defaults only); None when there is none.
pub fn library(cfg: Option<&toml::Table>) -> Option<String> {
    let want = cfg.and_then(|c| c.get("lint")).and_then(|l| l.get("libclang")).and_then(|v| v.as_str());
    let cands: Vec<PathBuf> = match want {
        Some(w) => vec![PathBuf::from(w)],
        None => which_clang().map(|c| c.with_file_name("libclang.dll")).into_iter().chain([PathBuf::from(DEFAULT_LIBCLANG)]).collect(),
    };
    cands.into_iter().find(|c| c.exists()).map(|c| c.to_string_lossy().into_owned())
}

/// The default libclang (no configuration), None when there is none.
#[cfg(test)]
pub fn clang_library() -> Option<String> {
    library(None)
}

/// The macro every compile of a target defines (a function of some targets only stands under `#if` on it).
pub fn target_macro(name: &str) -> String {
    format!("DCP_TARGET_{}", name.chars().map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' }).collect::<String>())
}

/// The macros every compile of the target defines: DCP_TARGET_<name>, then its declared `defines`; with the client's
/// build, the /D its compiles name (ninja.rs).
pub fn target_defines(t: &crate::project::Target) -> Vec<String> {
    if t.build.is_some() {
        return t.defines.clone();
    }
    std::iter::once(target_macro(&t.name)).chain(t.defines.iter().cloned()).collect()
}

/// What a parse of the project needs: its root, the system include directories, the include directories, the
/// targets with the macros their compiles define (the default first; one unnamed target without a configuration),
/// and, per target, the units it declares (None: every unit file, its address comments choose).
pub struct Front {
    pub root: String,
    pub sysdirs: Vec<String>,
    pub incdirs: Vec<String>,
    pub targets: Vec<(Option<String>, Vec<String>)>,
    pub units: Vec<Option<std::collections::HashSet<String>>>,
}

impl Front {
    /// The project at root's front end, its libclang loaded.
    pub fn of(root: &str) -> Result<Front, String> {
        let r = Path::new(root);
        let incdirs = vec![native_path(&r.join("include").to_string_lossy())];
        if !r.join(crate::project::CONFIG_NAME).exists() {
            clang::load(&library(None).ok_or(NOT_FOUND)?)?;
            return Ok(Front { root: root.into(), sysdirs: vec![], incdirs, targets: vec![(None, vec![])], units: vec![None] });
        }
        let p = Project::open(r, None, "")?;
        clang::load(&library(Some(&p.cfg)).ok_or(NOT_FOUND)?)?;
        Ok(Front { root: root.into(), sysdirs: system_dirs(&p), incdirs, targets: p.targets.iter().map(|t| (Some(t.name.clone()), target_defines(t))).collect(),
                   units: p.targets.iter().map(|t| t.units.as_ref().map(|u| u.iter().cloned().collect())).collect() })
    }

    /// A unit file: src/<unit>.c, or a file a target's `units` names.
    pub fn is_unit(&self, rel: &str) -> bool {
        is_unit_file(rel) || self.units.iter().flatten().any(|u| u.contains(rel))
    }

    /// Whether target k compiles the file: a header always, a source file when the target's `units` list it (every
    /// file src/<unit>.c without the declaration: its address comments choose, plan.rs).
    pub fn compiles(&self, k: usize, rel: &str) -> bool {
        !rel.ends_with(".c") || match self.units.get(k).and_then(|u| u.as_ref()) {
            Some(u) => u.contains(rel),
            None => is_unit_file(rel),
        }
    }

    pub fn args(&self, defines: &[String]) -> Vec<String> {
        let mut a: Vec<String> = ARGS.iter().map(|s| s.to_string()).collect();
        for d in &self.sysdirs {
            a.push("-isystem".into());
            a.push(d.clone());
        }
        a.extend(self.incdirs.iter().map(|d| format!("-I{d}")));
        a.extend(defines.iter().map(|d| format!("-D{d}")));
        a
    }
}

/// The toolchain's header directories that exist (VC6: [toolchain] include_dirs, then VC98/Include of the root).
pub fn system_dirs(p: &Project) -> Vec<String> {
    let root = p.toolchain_root();
    let raw = p.cfg.get("toolchain").and_then(|t| t.get("include_dirs")).and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut out: Vec<String> = raw.iter().filter_map(|v| v.as_str())
        .map(|s| native_path(&s.replace("{toolchain.root}", root.as_deref().unwrap_or("")))).collect();
    if let Some(r) = root {
        out.push(native_path(&format!("{r}/VC98/Include")));
    }
    out.retain(|d| Path::new(d).exists());
    out
}

/// The declared size of each frame local of the function `name` defined in the unit file `rel` (project-relative), as
/// the target `target`'s compile sees it: name -> size (a name two locals of other sizes share is left out; 0: a type
/// clang does not know). None without libclang or when the file does not parse. The parse stays live (an edit's
/// scan or lint reuses it).
pub fn local_sizes(root: &str, target: &str, rel: &str, name: &str) -> Option<HashMap<String, i64>> {
    let front = Front::of(root).ok()?;
    let defines = front.targets.iter().find(|t| t.0.as_deref() == Some(target)).or(front.targets.first()).map(|t| t.1.clone()).unwrap_or_default();
    let path = native_path(&format!("{root}/{rel}"));
    let text = fsmemo::read_text(&path).ok()?;
    let locals = with_parse(&path, &front.args(&defines), &text, true, |u| u.locals(name).map_err(|e| e.to_string())).ok()?;
    let mut out: HashMap<String, i64> = HashMap::new();
    let mut shared = vec![];
    for (n, z) in locals {
        if out.get(&n).is_some_and(|&o| o != z) {
            shared.push(n.clone());
        }
        out.insert(n, z);
    }
    for n in shared {
        out.remove(&n);
    }
    Some(out)
}

// ------------------------------------------------------------------------------------------------ the models

type Files = Arc<Vec<(String, Arc<FileModel>)>>;

#[derive(serde::Serialize, serde::Deserialize)]
struct Kept {
    deps: Vec<(String, String)>,
    files: Vec<(String, FileModel)>,
}

struct LiveUnit {
    key: (String, Vec<String>),
    text: String,
    deps: Vec<(String, String)>,
    unit: Unit,
    over_preamble: bool, // reparsed over its precompiled preamble: its preamble's headers lex to nothing
}

static MODELS: std::sync::LazyLock<Mutex<HashMap<String, (Vec<(String, String)>, Files)>>> = std::sync::LazyLock::new(Default::default);
static LAST_DEPS: std::sync::LazyLock<Mutex<HashMap<String, Vec<String>>>> = std::sync::LazyLock::new(Default::default);
static LIVE_UNITS: std::sync::LazyLock<Mutex<VecDeque<LiveUnit>>> = std::sync::LazyLock::new(Default::default);

fn unchanged(deps: &[(String, String)]) -> bool {
    deps.iter().all(|(d, h)| fsmemo::sha256(d).is_ok_and(|x| x == *h))
}

fn deps_of(paths: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut ps: Vec<&String> = paths.iter().collect();
    ps.sort();
    ps.dedup();
    ps.into_iter().map(|d| fsmemo::sha256(d).map(|h| (d.clone(), h)).map_err(|e| format!("{d}: {e}"))).collect()
}

fn files_of(m: ModelOut) -> Files {
    Arc::new(m.files.into_iter().map(|(r, f)| (r, Arc::new(f))).collect())
}

/// A kept model whose dependencies (every file the parse read) are unchanged, else None.
fn model_hit(root: &str, key: &str) -> Option<Files> {
    let hit = MODELS.lock().unwrap().get(key).cloned();
    let hit = match hit {
        Some(h) => h,
        None => {
            let path = Path::new(root).join("build").join("cache").join("cparse").join(format!("{key}.json"));
            let k: Kept = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
            (k.deps, Arc::new(k.files.into_iter().map(|(r, f)| (r, Arc::new(f))).collect()))
        }
    };
    if !unchanged(&hit.0) {
        return None;
    }
    MODELS.lock().unwrap().insert(key.to_string(), hit.clone());
    Some(hit.1)
}

fn model_keep(root: &str, key: &str, m: &ModelOut, files: &Files) {
    if m.missing {
        return;
    }
    let Ok(deps) = deps_of(&m.deps) else { return };
    MODELS.lock().unwrap().insert(key.to_string(), (deps.clone(), files.clone()));
    let build = Path::new(root).join("build");
    if build.is_dir() {
        let path = build.join("cache").join("cparse").join(format!("{key}.json"));
        let kept = Kept { deps, files: files.iter().map(|(r, f)| (r.clone(), (**f).clone())).collect() };
        if let Ok(data) = serde_json::to_vec(&kept) {
            let _ = std::fs::create_dir_all(path.parent().unwrap());
            let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
            if std::fs::write(&tmp, data).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
}

/// One parse's model; `keep`: the unit stays live (for dcp lint's diagnostics, which may reparse it over its
/// preamble). A model is always taken from a whole parse: in a unit reparsed over its precompiled preamble the
/// headers the preamble holds tokenize to nothing (libclang), so their comments (the address comments the scan reads)
/// and literals would vanish from the model of whichever header that unit is the first includer of.
pub fn parse_model(root: &str, path: &str, args: &[String], text: &str, keep: bool) -> Result<ModelOut, String> {
    with_parse_as(path, args, text, keep, true, |u| u.model_out(root, text).map_err(|e| e.to_string()))
}

/// f of a parse of the text; `keep`: the parse is (or becomes) a live unit (parse_model).
pub fn with_parse<R>(path: &str, args: &[String], text: &str, keep: bool, f: impl FnOnce(&Unit) -> Result<R, String>) -> Result<R, String> {
    with_parse_as(path, args, text, keep, false, f)
}

/// with_parse; `whole`: f needs a unit parsed whole, never one reparsed over its preamble (parse_model).
fn with_parse_as<R>(path: &str, args: &[String], text: &str, keep: bool, whole: bool, f: impl FnOnce(&Unit) -> Result<R, String>) -> Result<R, String> {
    if !keep {
        let u = clang::parse(path, args, text, false)?;
        return f(&u);
    }
    let key = (path.to_lowercase(), args.to_vec());
    let hit = {
        let mut live = LIVE_UNITS.lock().unwrap();
        live.iter().position(|l| l.key == key).and_then(|i| live.remove(i))
    };
    let mut lu = match hit {
        Some(mut l) if unchanged(&l.deps) && !(whole && (l.over_preamble || l.text != text)) => {
            if l.text != text {
                l.unit.reparse_text(text)?;
                l.deps = deps_of(&l.unit.included().map_err(|e| e.to_string())?)?;
                l.text = text.to_string();
                l.over_preamble = true;
            }
            l
        }
        _ => {
            let unit = clang::parse(path, args, text, true)?;
            let deps = deps_of(&unit.included().map_err(|e| e.to_string())?)?;
            LiveUnit { key, text: text.to_string(), deps, unit, over_preamble: false }
        }
    };
    let m = f(&lu.unit);
    let mut live = LIVE_UNITS.lock().unwrap();
    lu.text = text.to_string();
    live.push_back(lu);
    while live.len() > LIVE {
        live.pop_front();
    }
    m
}

/// Run parses on threads (each its own index): their models in order.
fn parse_all(root: &str, jobs: &[(String, String, Vec<String>, String)]) -> Vec<Result<ModelOut, String>> {
    if jobs.len() == 1 {
        let (_, path, args, text) = &jobs[0];
        return vec![parse_model(root, path, args, text, true)];
    }
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(jobs.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: Mutex<Vec<Option<Result<ModelOut, String>>>> = Mutex::new((0..jobs.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..n {
            s.spawn(|| loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if k >= jobs.len() {
                    break;
                }
                let (_, path, args, text) = &jobs[k];
                let r = parse_model(root, path, args, text, false);
                out.lock().unwrap()[k] = Some(r);
            });
        }
    });
    out.into_inner().unwrap().into_iter().map(|r| r.unwrap()).collect()
}

pub(crate) fn is_unit_file(rel: &str) -> bool {
    rel.strip_prefix("src/").is_some_and(|r| r.ends_with(".c") && !r.contains('/'))
}

/// rel -> the front end's model of that file as a compile with `defines` sees it (module docstring).
pub fn models(front: &Front, files: &[(String, String)], defines: &[String]) -> Result<HashMap<String, Arc<FileModel>>, String> {
    let version = clang_version()?;
    let args = front.args(defines);
    let mut args_text = String::new();
    crate::store::canon(&mut args_text, &serde_json::json!(args));
    let key_of = |path: &str, rel: &str| -> Result<String, String> {
        let sha = fsmemo::sha256(path).map_err(|e| format!("{path}: {e}"))?;
        Ok(sha256_parts(&["srcscan.model", MODEL_VERSION, CPARSE_VERSION, &version, &args_text, path, &format!("{rel}={sha}")]))
    };
    let run = |tus: Vec<(String, String)>| -> Result<Vec<Files>, String> {
        let mut got: Vec<Option<Files>> = vec![None; tus.len()];
        let mut misses = vec![];
        for (k, (key, path)) in tus.iter().enumerate() {
            match model_hit(&front.root, key) {
                Some(h) => {
                    let deps = MODELS.lock().unwrap().get(key).map(|x| x.0.iter().map(|d| d.0.clone()).collect()).unwrap_or_default();
                    LAST_DEPS.lock().unwrap().insert(path.clone(), deps);
                    got[k] = Some(h);
                }
                None => {
                    let text = fsmemo::read_text(path).map_err(|e| format!("{path}: {e}"))?;
                    misses.push((k, (key.clone(), path.clone(), args.clone(), text)));
                }
            }
        }
        let jobs: Vec<(String, String, Vec<String>, String)> = misses.iter().map(|m| m.1.clone()).collect();
        for ((k, (key, path, _, _)), m) in misses.iter().zip(parse_all(&front.root, &jobs)) {
            let m = m?;
            let files = files_of(ModelOut { files: m.files.clone(), deps: m.deps.clone(), missing: m.missing });
            model_keep(&front.root, key, &m, &files);
            LAST_DEPS.lock().unwrap().insert(path.clone(), m.deps.clone());
            got[*k] = Some(files);
        }
        Ok(got.into_iter().map(|g| g.unwrap()).collect())
    };
    let mut out: HashMap<String, Arc<FileModel>> = HashMap::new();
    let units: Vec<(String, String)> = files.iter().filter(|(rel, _)| front.is_unit(rel)).map(|(rel, p)| Ok((key_of(p, rel)?, p.clone()))).collect::<Result<_, String>>()?;
    for fs in run(units)? {
        for (rel, m) in fs.iter() {
            out.entry(rel.clone()).or_insert_with(|| m.clone());
        }
    }
    let alone: Vec<&(String, String)> = files.iter().filter(|(rel, _)| !out.contains_key(rel)).collect();
    let tus: Vec<(String, String)> = alone.iter().map(|(rel, p)| Ok((key_of(p, rel)?, p.clone()))).collect::<Result<_, String>>()?;
    for ((rel, _), fs) in alone.iter().zip(run(tus)?) {
        let m = fs.iter().find(|(r, _)| r == rel).map(|(_, m)| m.clone()).unwrap_or_default();
        out.insert(rel.clone(), m);
    }
    Ok(out)
}

fn clang_version() -> Result<String, String> {
    clang::clang_version().map_err(|e| e.to_string())
}

/// (path relative to root, full path) of src/**/*.c, src/**/*.h and include/**/*.h, in the scan's order.
pub fn project_files(root: &str) -> Vec<(String, String)> {
    let mut files = vec![];
    for (d, pats) in [("src", vec!["*.c".to_string(), "*.h".to_string()]), ("include", vec!["*.h".to_string()])] {
        let base = native_path(&Path::new(root).join(d).to_string_lossy());
        if Path::new(&base).exists() {
            let mut fs: Vec<(String, String)> = fsmemo::walk(&base, &pats).into_iter().map(|(r, p)| (format!("{d}/{r}"), p)).collect();
            fs.sort();
            fs.dedup();
            fs.sort_by_key(|t| t.0.to_lowercase());
            files.extend(fs);
        }
    }
    files
}

// ------------------------------------------------------------------------------------------------ the scan

/// A scanned tree: every file's part joined (the files' parts in file order), the scan's own errors (L16), the
/// models it was scanned with.
pub struct Scan {
    pub(crate) parts: Vec<Rc<FilePart>>,
    pub own_errors: Vec<srcscan::ErrRow>,
    #[allow(dead_code)] // the number of files scanned
    pub files: usize,
    pub models: HashMap<String, Arc<FileModel>>,
    #[allow(dead_code)] // each target's models (the default target's are `models`)
    pub target_models: Vec<(Option<String>, HashMap<String, Arc<FileModel>>)>,
}

impl Scan {
    pub fn piece_ids(&self) -> Vec<u64> {
        self.parts.iter().map(|p| p.piece.id()).collect()
    }

    /// The hash of what the native rules read of the scan (its files' pieces, its own errors).
    pub fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for p in &self.parts {
            h.update(p.piece.digest().as_bytes());
        }
        let r = |s: &str| crate::decl::quote_str(s);
        let rows: Vec<String> = self.own_errors.iter().map(|(f, l, c, m)| format!("({}, {}, {l}, {})", r(c), r(f), r(m))).collect();
        h.update(format!("[{}]", rows.join(", ")).as_bytes());
        fsmemo::hex(&h.finalize())
    }

    pub fn functions(&self) -> impl Iterator<Item = &srcscan::FnRow> {
        self.parts.iter().flat_map(|p| p.functions.iter())
    }

    /// The unit files that yield no unit (FilePart::no_unit): their L.src messages, in file order.
    pub fn no_unit_files(&self) -> Vec<&str> {
        self.parts.iter().filter_map(|p| p.no_unit.as_deref()).collect()
    }
}

type FileKey = (String, String, String); // root, rel, sha256 and whether it is a unit file

thread_local! {
    static SCANS: RefCell<Vec<((String, String), Rc<Scan>)>> = const { RefCell::new(Vec::new()) };
    static PARTS: RefCell<HashMap<FileKey, (Vec<Arc<FileModel>>, Rc<FilePart>)>> = RefCell::new(HashMap::new());
}

fn address_for(addrs: &[(Option<String>, u64)], target: &str, default: &str) -> Option<u64> {
    addrs.iter().find(|(t, _)| t.as_deref().unwrap_or(default) == target).map(|x| x.1)
}

/// L16: a definition whose address comment lists a target whose compile does not hold it: its `#if` on the target's
/// macros leaves it out, or the target's `units` do not list its file. The other direction is no error: a definition
/// compiled into a target its comment lists no address for is code or data that target's image does not have (the
/// per-target fact: link.rs unaddressed).
fn guards(front: &Front, functions: &[&srcscan::FnRow], data: &[&srcscan::DataRow], targets: &[String]) -> Vec<srcscan::ErrRow> {
    let mut out = vec![];
    let rows = functions.iter().map(|f| (&f.0 .0, f.0 .1, &f.0 .3, &f.0 .4, f.0 .5, &f.1 .3))
        .chain(data.iter().filter(|d| d.4 == "def").map(|d| (&d.0, d.1, &d.3, &d.5, d.6, &d.10)));
    for (file, line, name, addrs, unlinked, ts) in rows {
        if unlinked || ts.is_empty() || addrs.iter().any(|(t, _)| t.as_ref().is_some_and(|t| !targets.contains(t))) {
            continue;
        }
        let missing: Vec<usize> = (0..targets.len()).filter(|&k| address_for(addrs, &targets[k], &targets[0]).is_some() && !ts.contains(&targets[k])).collect();
        let (unlisted, cut): (Vec<usize>, Vec<usize>) = missing.into_iter().partition(|&k| !front.compiles(k, file));
        let join = |xs: &[usize]| xs.iter().map(|&k| targets[k].as_str()).collect::<Vec<_>>().join(", ");
        if !cut.is_empty() {
            out.push((file.clone(), line, "L16".to_string(), format!("{name}: its address comment lists {}, whose compile does not hold it (its #if)", join(&cut))));
        }
        if !unlisted.is_empty() {
            out.push((file.clone(), line, "L16".to_string(), format!("{name}: its address comment lists {}, whose units do not list {file}", join(&unlisted))));
        }
    }
    out
}

/// The configuration's key for the scan's memo: the hashes of decompanion.toml and decompanion.local.toml.
fn config_key(root: &str) -> String {
    [crate::project::CONFIG_NAME, crate::project::LOCAL_CONFIG_NAME].iter()
        .map(|n| fsmemo::sha256(&native_path(&format!("{root}/{n}"))).unwrap_or_default()).collect::<Vec<_>>().join(":")
}

/// Scan the project at root (memoised per tree hash): every file as each target's compile sees it.
pub fn scan(root: &str, tree_hash: Option<&str>) -> Result<Rc<Scan>, String> {
    let tree_hash = tree_hash.map(|t| format!("{t}:{}", config_key(root)));
    if let Some(t) = &tree_hash {
        if let Some(s) = SCANS.with(|c| c.borrow().iter().find(|(k, _)| k.0 == root && k.1 == *t).map(|x| x.1.clone())) {
            return Ok(s);
        }
    }
    let front = Front::of(root)?;
    let files = project_files(root);
    let mut per_target: Vec<(Option<String>, HashMap<String, Arc<FileModel>>)> = vec![];
    for (t, d) in &front.targets {
        per_target.push((t.clone(), models(&front, &files, d)?));
    }
    let default_named = front.targets[0].0.is_some();
    let empty = Arc::new(FileModel::default());
    let mut parts = vec![];
    let mut used: HashMap<FileKey, (Vec<Arc<FileModel>>, Rc<FilePart>)> = HashMap::new();
    for (rel, p) in &files {
        // the views of the targets that compile the file (a file no target compiles: every target's, as a unit file
        // none declares is read)
        let mut members: Vec<usize> = (0..per_target.len()).filter(|&k| front.compiles(k, rel)).collect();
        if members.is_empty() {
            members = (0..per_target.len()).collect();
        }
        let m = per_target[members[0]].1.get(rel).cloned().unwrap_or_else(|| empty.clone());
        let views: Vec<(Option<String>, Arc<FileModel>)> = if default_named {
            members.iter().map(|&k| (per_target[k].0.clone(), per_target[k].1.get(rel).cloned().unwrap_or_else(|| empty.clone()))).collect()
        } else {
            vec![]
        };
        let is_unit = front.is_unit(rel);
        let held: Vec<Arc<FileModel>> = std::iter::once(m.clone()).chain(views.iter().map(|v| v.1.clone())).collect();
        let key = (root.to_string(), rel.clone(), format!("{}:{is_unit}", fsmemo::sha256(p).map_err(|e| format!("{p}: {e}"))?));
        let hit = PARTS.with(|c| c.borrow().get(&key).filter(|(h, _)| h.len() == held.len() && h.iter().zip(&held).all(|(a, b)| Arc::ptr_eq(a, b)))
            .map(|x| x.1.clone()));
        let part = match hit {
            Some(x) => x,
            None => {
                let text = fsmemo::read_text(p).map_err(|e| format!("{p}: {e}"))?;
                let vs: Vec<(Option<String>, &FileModel)> = views.iter().map(|(t, m)| (t.clone(), &**m)).collect();
                Rc::new(srcscan::scan_file_rs(rel, &text, is_unit, &m, &vs).map_err(|e| e.to_string())?)
            }
        };
        used.insert(key, (held, part.clone()));
        parts.push(part);
    }
    PARTS.with(|c| {
        let mut c = c.borrow_mut();
        c.retain(|k, _| k.0 != root);
        c.extend(used);
    });
    let mut own_errors = vec![];
    if default_named {
        let targets: Vec<String> = front.targets.iter().filter_map(|t| t.0.clone()).collect();
        let fns: Vec<&srcscan::FnRow> = parts.iter().flat_map(|p| p.functions.iter()).collect();
        let data: Vec<&srcscan::DataRow> = parts.iter().flat_map(|p| p.data.iter()).collect();
        own_errors = guards(&front, &fns, &data, &targets);
    }
    let models = per_target[0].1.clone();
    let s = Rc::new(Scan { files: parts.len(), parts, own_errors, models, target_models: per_target });
    if let Some(t) = &tree_hash {
        SCANS.with(|c| {
            let mut c = c.borrow_mut();
            if c.len() > 2 {
                c.clear();
            }
            c.push(((root.to_string(), t.to_string()), s.clone()));
        });
    }
    Ok(s)
}

/// The unit files' last parses' dependencies (what local_refs reads): path -> files read.
pub fn front_last_deps(path: &str) -> Vec<String> {
    LAST_DEPS.lock().unwrap().get(path).cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A source tree in a fresh temporary directory: (path, text) files; its root.
    fn tree(name: &str, files: &[(&str, &str)]) -> String {
        let d = crate::testkit::scratch(&format!("front-{name}"));
        let _ = std::fs::remove_dir_all(&d);
        for (rel, text) in files {
            let p = d.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        native_path(&d.to_string_lossy())
    }

    /// A unit's file from its parts: each part ends its line, a blank line between two parts.
    fn unit_text(parts: &[&str]) -> String {
        parts.iter().filter(|p| !p.is_empty()).map(|p| if p.ends_with('\n') { p.to_string() } else { format!("{p}\n") }).collect::<Vec<_>>().join("\n")
    }

    /// A model is taken from a whole parse only: a live unit reparsed over its preamble (lint's reuse) is parsed
    /// anew for a model (its preamble's headers lex to nothing: their address comments vanished after
    /// a unit's head gained an include); the unit the whole parse made is reused while its text
    /// stays.
    #[test]
    fn a_model_comes_from_a_whole_parse() {
        if library(None).is_none() {
            return;
        }
        let root = tree("whole", &[("src/a.c", "int x;\n"), ("include/a.h", "int f(void);  /* 0x10001000, f */\n")]);
        let path = native_path(&format!("{root}/src/a.c"));
        let args = Front::of(&root).unwrap().args(&[]);
        let (t0, t1) = ("#include \"a.h\"\nint x;\n", "#include \"a.h\"\nint x;\nint y;\n");
        let id = |u: &Unit| Ok(u.tu_id());
        let p0 = with_parse(&path, &args, t0, true, id).unwrap();
        let p1 = with_parse(&path, &args, t1, true, id).unwrap(); // lint: reparsed over the preamble
        assert_eq!(p0, p1);
        let p2 = with_parse_as(&path, &args, t1, true, true, id).unwrap(); // a model: parsed whole
        assert_ne!(p2, p1);
        assert_eq!(with_parse_as(&path, &args, t1, true, true, id).unwrap(), p2); // the same text: reused
        let p3 = with_parse_as(&path, &args, t0, true, true, id).unwrap(); // another text: parsed whole again
        assert_ne!(p3, p2);
        let m = parse_model(&root, &path, &args, t0, true).unwrap();
        assert!(m.files.iter().any(|(r, f)| r == "include/a.h" && f.comments.len() == 1));
    }

    #[test]
    fn scan_of_a_tree() {
        let net = unit_text(&["#include \"net.h\"\n\nstatic int counter = 0;  /* 0x10002000 */\nextern int a, b;  /* 0x10002004, 0x10002008 */\n/* 0x10002010 */\n\
                               static const char *names[] = {\n    \"x\",\n    \"y\",\n};\nint both;  /* tiny:0x1000200c, other:0x1000300c */\n\
                               static int local = 5;  /* 0x10002020 */\n",
                              "/* 0x10001000, opens the socket @deep the jump table differs */\nint NetOpen(int port)\n{\n    return FUN_10001020(port) + local;\n}\n",
                              "static __inline int sq(int x)\n{\n    return x * x;\n}\n",
                              "/* tiny:0x10001020, other:0x10001120, a helper\n   on two lines @rough */\nint __stdcall helper(int x)\n{\n    return sq(x);\n}\n",
                              "/* unlinked, dropped by /OPT:REF */\nvoid unused(void)\n{\n}\n",
                              "/* a description, no address */\nvoid g(void)\n{\n}\n",
                              "void h(void)\n{\n}\n"]);
        // gv.c: text inserted between every character of an addressed function: no function the scan reads
        let gv: String = "/* 0x10001040 */\nvoid gv(void)\n{\n}\n".chars().flat_map(|c| [c, 'x']).collect();
        let root = tree("scan", &[("src/net.c", &net), ("src/net/extra.c", "int x;\n"), ("src/gv.c", &gv),
                                  // a head alone (`dcp unit new`): a unit waiting for its functions, no error and no unit yet
                                  ("src/tail.c", "/* tail: the rest\n   unit 0x10001050..0x10001060, named by guess */\n#include \"tail.h\"\n"),
                                  ("include/net.h", "int NetOpen(int port);  /* 0x10001000 */\nextern int counter2;  /* 0x10002030 */\n")]);
        let sc = scan(&root, None).unwrap();
        let fns: HashMap<&str, &srcscan::FnRow> = sc.functions().map(|f| (f.0 .3.as_str(), f)).collect();
        let mut names: Vec<&str> = fns.keys().copied().collect();
        names.sort();
        assert_eq!(names, ["NetOpen", "helper", "unused"]); // an __inline helper is no function
        let open = fns["NetOpen"];
        assert_eq!((open.0 .4.clone(), open.0 .2.as_str()), (vec![(None, 0x10001000)], "net"));
        assert_eq!((open.1 .0, open.0 .1, open.1 .2), (13, 14, 17));
        // an old @deep tag is no part of the description
        assert_eq!(open.0 .6.as_str(), "opens the socket");
        let helper = fns["helper"];
        assert_eq!(helper.0 .4, vec![(Some("tiny".to_string()), 0x10001020), (Some("other".to_string()), 0x10001120)]);
        assert!(helper.0 .6 == "a helper on two lines" && helper.1 .0 == 24);
        assert!(fns["unused"].0 .5 && fns["unused"].0 .4.is_empty() && !fns["unused"].1 .1 && !open.1 .1);
        let data: HashMap<(&str, &str), &srcscan::DataRow> = sc.parts.iter().flat_map(|p| p.data.iter()).map(|d| ((d.3.as_str(), d.4.as_str()), d)).collect();
        assert_eq!(data[&("counter", "def")].5, vec![(None, 0x10002000)]);
        assert_eq!((data[&("a", "extern")].5.clone(), data[&("b", "extern")].5.clone()), (vec![(None, 0x10002004)], vec![(None, 0x10002008)]));
        assert_eq!(data[&("names", "def")].5, vec![(None, 0x10002010)]);
        assert_eq!(data[&("both", "def")].5, vec![(Some("tiny".to_string()), 0x1000200c), (Some("other".to_string()), 0x1000300c)]);
        assert_eq!(data[&("local", "def")].5, vec![(None, 0x10002020)]);
        assert!(data[&("local", "def")].7 && data[&("counter", "def")].7 && !data[&("both", "def")].7);
        assert_eq!(data[&("counter2", "extern")].2, "net");
        assert_eq!(address_for(&helper.0 .4, "other", "tiny"), Some(0x10001120));
        assert_eq!((address_for(&open.0 .4, "tiny", "tiny"), address_for(&open.0 .4, "other", "tiny")), (Some(0x10001000), None));
        let mut errs: Vec<&srcscan::ErrRow> = sc.parts.iter().flat_map(|p| p.errors.iter()).chain(sc.own_errors.iter()).collect();
        errs.sort();
        assert_eq!(errs.iter().map(|e| (e.0.as_str(), e.1, e.2.as_str())).collect::<Vec<_>>(),
                   [("src/gv.c", 1, "L.src"), ("src/net.c", 37, "L.src"), ("src/net.c", 41, "L.src"), ("src/net/extra.c", 1, "L.src")]);
        assert!(errs[0].3.starts_with("src/gv.c: no addressed function found (scan: no function with an address comment"), "{}", errs[0].3);
        assert!(errs[1].3.contains("g: no address comment") && errs[2].3.contains("h: no address comment"));
        assert!(errs[3].3.contains("unexpected source file src/net/extra.c"));
        assert_eq!(sc.no_unit_files(), [errs[0].3.as_str()]);
        // the plan keeps the file as a unit of every target (its compile shows what is wrong), without functions;
        // NetOpen has an address of tiny only: other's unit lists it without one (not linked into other)
        for t in ["tiny", "other"] {
            let units = crate::plan::units(&root, &sc, t, "tiny", None, &Default::default()).unwrap();
            let got: Vec<(&str, usize)> = units.iter().map(|u| (u.unit.as_str(), u.functions.len())).collect();
            assert_eq!(got, [("gv", 0), ("net", 3)], "{t}");
            let open = units[1].functions.iter().find(|f| f.1 == "NetOpen").unwrap();
            assert_eq!(open.0.is_some(), t == "tiny");
        }
        let ph: Vec<&str> = sc.parts.iter().flat_map(|p| p.placeholders.iter()).map(|p| p.2.as_str()).collect();
        assert_eq!(ph, ["FUN_10001020"]);
    }

    /// Two targets of a client's build (its model seeded, no Ninja run): the server links its own copy of ai.c, a
    /// unit of data only for it and a shared file it compiles with /DSERVER; the exe every src/<unit>.c. A name is
    /// defined once per target; each target reads functions and data from its own view; the per-target fact; the
    /// units the image holds.
    #[test]
    fn units_per_target() {
        if library(None).is_none() {
            return;
        }
        let cfg = "[[target]]\nname = \"exe\"\npath = \"game.exe\"\n\n[[target]]\nname = \"server\"\npath = \"server.dll\"\n\n[build]\ndir = \"out\"\n";
        let ai = "int ai_Count = 1;  /* 0x402000 */\nint ai_Shared = 0;  /* 0x402010, server:0x10005000 */\n\n/* 0x401000, thinks */\nint ai_Think(void)\n{\n    return ai_Count;\n}\n";
        let srv_ai = "int ai_State = 0;  /* server:0x10002f00 */\n\n/* server:0x10001000, thinks */\nint ai_Think(void)\n{\n    return ai_State;\n}\n";
        let gs = "int ai_NextCrimeId = 1;  /* 0x402100, server:0x10003000 */\nint gs_Exe = 2;  /* 0x402104 */\n\n/* 0x401100, steps */\nvoid gs_Step(void)\n{\n}\n";
        let cm = "#ifdef SERVER\nconst int cm_Speed[] = {1, 2};  /* server:0x10004000 */\n#else\nconst int cm_Speed[] = {1, 2, 0};  /* 0x403000 */\n#endif\n\n\
                  /* 0x401200, server:0x10002000, runs */\nint cm_Run(void)\n{\n    return cm_Speed[0];\n}\n\n\
                  #ifndef SERVER\n/* 0x401300, the exe's */\nvoid cm_Exe(void)\n{\n}\n#endif\n";
        let root = tree("targets", &[("decompanion.toml", cfg), ("src/ai.c", ai), ("src/srv/ai.c", srv_ai), ("src/gs.c", gs), ("src/cm.c", cm),
                                     ("src/tab.c", "int tab_X = 3;  /* 0x402200 */\n"),
                                     // the server's file of no address (its code removed by /OPT:REF)
                                     ("src/compress.c", "/* removed by /OPT:REF: nothing calls it */\nint compress(void)\n{\n    return 0;\n}\n"),
                                     ("out/build.ninja", "# seeded\n")]);
        let out = format!("{root}\\out");
        let cc = |file: &str, obj: &str, defs: &str| {
            serde_json::json!({"directory": out, "command": format!("C:\\vc\\VC98\\Bin\\CL.EXE /nologo /c /O2 {defs}/Fo{obj} ..\\{file}"),
                               "file": format!("..\\{file}"), "output": obj})
        };
        let (exe, srv) = (["ai", "cm", "compress", "gs", "tab"], [("srv\\ai", "sai"), ("gs", "sgs"), ("compress", "scompress"), ("cm", "scm")]);
        let mut db: Vec<serde_json::Value> = exe.iter().map(|u| cc(&format!("src\\{u}.c"), &format!("{u}.obj"), "")).collect();
        db.extend(srv.iter().map(|(u, o)| cc(&format!("src\\{u}.c"), &format!("{o}.obj"), "/DSERVER ")));
        // `ninja -t commands OUTPUT`: the compiles, then the link
        let link = |out: &str, objs: Vec<String>| {
            let cl: Vec<&str> = db.iter().filter(|e| objs.iter().any(|o| e["output"] == o.as_str())).map(|e| e["command"].as_str().unwrap()).collect();
            format!("{}\nC:\\vc\\VC98\\Bin\\LINK.EXE /NOLOGO /OUT:{out} {}\n", cl.join("\n"), objs.join(" "))
        };
        let commands = [("game.exe".to_string(), link("game.exe", exe.iter().map(|u| format!("{u}.obj")).collect())),
                        ("server.dll".to_string(), link("server.dll", srv.iter().map(|(_, o)| format!("{o}.obj")).collect()))];
        let b = crate::ninja::ClientBuild { dir: out.clone(), ninja: "ninja".into(), command: vec![] };
        crate::ninja::seed(&root, &b, &serde_json::Value::Array(db).to_string(), &commands).unwrap();
        let sc = scan(&root, None).unwrap();
        // ai_Think: once per target, each from its target's file
        let mut think: Vec<(&str, Vec<String>)> = sc.functions().filter(|f| f.0 .3 == "ai_Think").map(|f| (f.0 .0.as_str(), f.1 .3.clone())).collect();
        think.sort();
        assert_eq!(think, [("src/ai.c", vec!["exe".to_string()]), ("src/srv/ai.c", vec!["server".to_string()])]);
        // cm_Speed: each target's branch, with its own address
        let mut speed: Vec<(Vec<String>, Vec<(Option<String>, u64)>)> = sc.parts.iter().flat_map(|p| p.data.iter())
            .filter(|d| d.3 == "cm_Speed").map(|d| (d.10.clone(), d.5.clone())).collect();
        speed.sort();
        assert_eq!(speed, [(vec!["exe".to_string()], vec![(None, 0x403000)]), (vec!["server".to_string()], vec![(Some("server".to_string()), 0x10004000)])]);
        // only L16: an address of the server in a file its units do not list
        let errs: Vec<String> = sc.parts.iter().flat_map(|p| p.errors.iter()).chain(sc.own_errors.iter()).map(|e| format!("{}:{} {} {}", e.0, e.1, e.2, e.3)).collect();
        assert_eq!(errs, ["src/ai.c:2 L16 ai_Shared: its address comment lists server, whose units do not list src/ai.c"]);
        let plan = |t: &str, declared: Option<&[String]>, claimed: &std::collections::HashSet<&str>| {
            crate::plan::units(&root, &sc, t, "exe", declared, claimed).unwrap()
        };
        let declared: Vec<String> = ["src/srv/ai.c", "src/gs.c", "src/compress.c", "src/cm.c"].iter().map(|s| s.to_string()).collect();
        let srv = plan("server", Some(&declared), &Default::default());
        let rows = |us: &[crate::plan::Tu]| us.iter().map(|u| (u.unit.clone(), u.file.clone(), u.functions.clone(), u.order)).collect::<Vec<_>>();
        let s = |x: &str| x.to_string();
        assert_eq!(rows(&srv), [(s("ai"), s("src/srv/ai.c"), vec![(Some(0x10001000), s("ai_Think"))], Some(0)),
                                (s("gs"), s("src/gs.c"), vec![(None, s("gs_Step"))], Some(1)),
                                (s("compress"), s("src/compress.c"), vec![(None, s("compress"))], Some(2)),
                                (s("cm"), s("src/cm.c"), vec![(Some(0x10002000), s("cm_Run"))], Some(3))]);
        // the exe: its address comments, a unit of data only among them (tab). compress.c, which the server's units
        // name and which holds no address of the exe, is none of its units; unclaimed, a unit file of an unlinked
        // function and no address is one of every target without the declaration
        let claimed: std::collections::HashSet<&str> = declared.iter().map(|f| f.as_str()).collect();
        let exe = plan("exe", None, &claimed);
        assert!(plan("exe", None, &Default::default()).iter().any(|u| u.unit == "compress"));
        assert_eq!(rows(&exe), [(s("ai"), s("src/ai.c"), vec![(Some(0x401000), s("ai_Think"))], None),
                                (s("cm"), s("src/cm.c"), vec![(Some(0x401200), s("cm_Run")), (Some(0x401300), s("cm_Exe"))], None),
                                (s("gs"), s("src/gs.c"), vec![(Some(0x401100), s("gs_Step"))], None), (s("tab"), s("src/tab.c"), vec![], None)]);
        // the per-target fact: what the server's view of its units defines without a server address
        let mapped: std::collections::HashSet<String> = std::collections::HashSet::new();
        let un = crate::link::unaddressed(&sc, &srv, "server", "exe", &mapped);
        assert_eq!(un, [crate::link::Unaddressed { unit: s("gs"), file: s("src/gs.c"), functions: vec![s("gs_Step")], data: vec![s("gs_Exe")] }]);
        assert!(crate::link::unaddressed(&sc, &srv, "server", "exe", &[s("gs_Exe")].into_iter().collect())[0].data.is_empty());
        assert!(crate::link::unaddressed(&sc, &exe, "exe", "exe", &mapped).is_empty());
        // the units the server's image holds, in its order: gs's data lies after ai's, before cm's (.data); ai.c's
        // datum lies in .bss, where no code unit has data: after them all
        let sections = [(s(".data"), 0x10002f00, 0x10004800), (s(".bss"), 0x10004800, 0x10006000), (s(".rdata"), 0x10006000, 0x10007000)];
        let image = crate::link::image_units(&sc, "server", "exe", &sections, &[], &[]);
        let row = |u: &crate::link::ImageUnit| (u.file.clone(), u.kind, u.at, u.note.clone());
        assert_eq!(image.iter().map(row).collect::<Vec<_>>(),
                   [(s("src/srv/ai.c"), "code", 0x10001000, s("")), (s("src/gs.c"), "data", 0x10003000, s(".data 0x10003000 between ai and cm")),
                    (s("src/cm.c"), "code", 0x10002000, s("")), (s("src/ai.c"), "data", 0x10005000, s(".bss 0x10005000 no code unit's data there"))]);
        // the literals: a code unit's by its first user (cm's at 0x10003100 in .data, 0x10006000 in .rdata), one a unit
        // without code holds by its object (compress's in .data, gs's in .rdata): compress lies between ai and cm;
        // gs's .data says between ai and cm, its .rdata after cm: the sections disagree, the first decides
        let lits = [(0x10002f80, 0x10001000), (0x10003100, 0x10002000), (0x10006000, 0x10002004), (0x10006010, 0x10001000)];
        let held = [(0x10002f80, s("src/compress.c")), (0x10006010, s("src/gs.c"))];
        let image = crate::link::image_units(&sc, "server", "exe", &sections, &lits, &held);
        assert_eq!(image.iter().map(row).collect::<Vec<_>>(),
                   [(s("src/srv/ai.c"), "code", 0x10001000, s("")), (s("src/compress.c"), "data", 0x10002f80, s(".data 0x10002f80 between ai and cm")),
                    (s("src/gs.c"), "data", 0x10003000, s(".data 0x10003000 between ai and cm, .rdata 0x10006010 after cm; the sections disagree: placed by .data")),
                    (s("src/cm.c"), "code", 0x10002000, s("")), (s("src/ai.c"), "data", 0x10005000, s(".bss 0x10005000 no code unit's data there"))]);
    }

    /// The scan's time on a tree named by DCP_PERF_ROOT (a copy of a project's src/ and include/ with its
    /// decompanion.toml): cold, warm in the process (the memo), a fresh memo over the kept pieces and models.
    #[test]
    #[ignore]
    fn perf_scan() {
        let Ok(root) = std::env::var("DCP_PERF_ROOT") else { return };
        let t = std::time::Instant::now();
        let a = scan(&root, Some("h")).unwrap();
        let cold = t.elapsed();
        let t = std::time::Instant::now();
        let _ = scan(&root, Some("h")).unwrap();
        let warm = t.elapsed();
        SCANS.with(|c| c.borrow_mut().clear());
        let t = std::time::Instant::now();
        let _ = scan(&root, Some("h2")).unwrap();
        let rescan = t.elapsed();
        eprintln!("files={} functions={} cold={cold:?} warm={warm:?} rescan(kept pieces)={rescan:?}", a.files, a.functions().count());
    }

    #[test]
    fn memo() {
        let views = "#define rec_Count (*(int *)((char *)&records + 0x4))  /* 0x10002004 */\n\
                     #define rec_Names (*(char (*)[2][8])((char *)table + 8))  /* 0x10002008 */\n\
                     #define rec_All (*(int (*)[4])&records)  /* 0x10002000 */\n\
                     #define rec_Alias records  /* 0x10002000 */\n\
                     #define rec_Bad (*(int *)((char *)&records + 0x8))  /* 0x1000200c */\n\
                     #define rec_Elem (*(int *)(table + 1))  /* 0x10002004 */\n\
                     #define LOCAL (*(int *)&p)\n\
                     #define SIZE 0x10  /* 0x10, the record size */\n";
        let root = tree("memo", &[("src/u.c", "/* 0x10001000, x */\nvoid f(void)\n{\n}\n"), ("include/views.h", views)]);
        let a = scan(&root, Some("h1")).unwrap();
        assert_eq!(scan(&root, Some("h1")).unwrap().piece_ids(), a.piece_ids()); // the same pieces: the memo
    }
}
