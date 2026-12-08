//! The compile (`dcp build`): every stale translation unit of a target through the
//! toolchain, one compiler process per unit on threads, the objects content-addressed under build/obj/<sha256>.obj,
//! the outcome in the store's `tu` table.
//!
//! A unit is stale iff one of three hashes differs from its tu row: the source hash (the text of src/<unit>.c), the
//! flags hash (the target's cflags plus the unit's override and the target's define), or the include hash (the
//! contents of every file in the unit's include set). The include set comes from the preprocessor and is kept in the
//! store by (source hash, flags hash, listing hash of every include search directory): it can only change when the
//! unit's text, its flags, a file in the set, or a directory listing changes, and a changed file in the set already
//! makes the unit stale, after which the set is read again. A failed unit keeps a row with ok=0, its log and
//! diagnostics and its input hashes (it is not compiled again until an input changes). Nothing here reads a
//! modification time.

use crate::error::{Error, Result};
use crate::fsmemo;
use crate::plan::{self, Tu};
use crate::project::{native_path, sha256_parts, Project};
use crate::store::canon;
use crate::vc6::{Diag, Tools};
use crate::with_db;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

/// A tu row's keys and outcome.
#[derive(Clone)]
pub struct TuKeys {
    pub amalg: String,
    pub src_hash: String,
    pub flags_hash: String,
    pub include_hash: String,
    pub obj_hash: String,
    pub ok: bool,
}

pub fn tu_keys(db: &str) -> Result<HashMap<String, TuKeys>> {
    with_db(db, |c| {
        let mut st = c.prepare("SELECT unit, amalg, src_hash, flags_hash, include_hash, obj_hash, ok FROM tu")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, TuKeys {
            amalg: r.get(1)?, src_hash: r.get(2)?, flags_hash: r.get(3)?, include_hash: r.get(4)?, obj_hash: r.get(5)?, ok: r.get::<_, i64>(6)? != 0,
        })))?;
        rows.collect()
    })
}

/// A whole tu row: (amalg, src_hash, flags, flags_hash, include_hash, obj_hash, ok, log, diags [[file, line,
/// severity, code, message]]).
pub struct TuRow {
    pub flags: Vec<String>,
    pub src_hash: String,
    pub obj_hash: String,
    pub ok: bool,
    pub log: String,
    pub diags: Vec<(String, i64, String, String, String)>,
}

pub fn tu_rows(db: &str) -> Result<HashMap<String, TuRow>> {
    with_db(db, |c| tu_rows_of(c))
}

/// tu_rows on a connection the caller holds.
pub fn tu_rows_of(c: &rusqlite::Connection) -> rusqlite::Result<HashMap<String, TuRow>> {
    {
        let mut st = c.prepare("SELECT unit, flags, src_hash, obj_hash, ok, log, diags FROM tu")?;
        let rows = st.query_map([], |r| {
            let flags: Value = serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or(Value::Null);
            let diags: Value = serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or(Value::Null);
            let s = |v: &Value| v.as_str().unwrap_or("").to_string();
            Ok((r.get::<_, String>(0)?, TuRow {
                flags: flags.as_array().map(|a| a.iter().map(s).collect()).unwrap_or_default(),
                src_hash: r.get(2)?, obj_hash: r.get(3)?, ok: r.get::<_, i64>(4)? != 0, log: r.get(5)?,
                diags: diags.as_array().map(|a| a.iter().map(|d| (s(&d[0]), d[1].as_i64().unwrap_or(0), s(&d[2]), s(&d[3]), s(&d[4]))).collect()).unwrap_or_default(),
            }))
        })?;
        rows.collect()
    }
}

fn canonical(v: &Value) -> String {
    let mut s = String::new();
    canon(&mut s, v);
    s
}

fn include_set(db: &str, key: &str) -> Result<Option<Vec<String>>> {
    let t: Option<String> = with_db(db, |c| c.query_row("SELECT files FROM include_set WHERE key=?", [key], |r| r.get(0)).optional())?;
    Ok(t.map(|t| serde_json::from_str(&t).unwrap_or_default()))
}

fn put_include_set(db: &str, key: &str, files: &[String]) -> Result<()> {
    let s = canonical(&json!(files));
    with_db(db, |c| c.execute("INSERT OR REPLACE INTO include_set (key, files) VALUES (?, ?)", [key, &s]).map(|_| ()))
}

/// The hash of the names below one directory (os.walk's order, the subdirectories sorted, names lower case).
fn dir_listing_hash(d: &str) -> String {
    fn walk(base: &Path, top: &Path, h: &mut Sha256) {
        let Ok(it) = std::fs::read_dir(base) else { return };
        let (mut files, mut dirs) = (vec![], vec![]);
        for e in it.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            match e.file_type() {
                Ok(t) if t.is_dir() => dirs.push(n),
                Ok(_) => files.push(n),
                Err(_) => {}
            }
        }
        files.sort();
        dirs.sort();
        let rel = base.strip_prefix(top).map(|r| r.to_string_lossy().into_owned()).unwrap_or_default();
        let rel = if rel.is_empty() { ".".to_string() } else { rel }.to_lowercase();
        for f in files {
            h.update(format!("{rel}/{}", f.to_lowercase()).as_bytes());
            h.update(b"\0");
        }
        for d in dirs {
            walk(&base.join(d), top, h);
        }
    }
    let mut h = Sha256::new();
    let p = Path::new(d);
    if p.exists() {
        walk(p, p, &mut h);
    }
    fsmemo::hex(&h.finalize())
}

/// One build's memo of the listing hashes and the include files' hashes.
#[derive(Default)]
struct Memo {
    listing: Mutex<HashMap<String, String>>,
    files: Mutex<HashMap<String, String>>,
}

impl Memo {
    fn listing_hash(&self, dirs: &[String]) -> String {
        let parts: Vec<String> = dirs.iter().map(|d| {
            let hit = self.listing.lock().unwrap().get(d).cloned(); // the guard ends here: the insert below locks again
            let h = hit.unwrap_or_else(|| {
                let h = dir_listing_hash(d);
                self.listing.lock().unwrap().insert(d.clone(), h.clone());
                h
            });
            format!("{d}={h}")
        }).collect();
        sha256_parts(&parts)
    }

    fn file(&self, path: &str) -> String {
        let hit = self.files.lock().unwrap().get(path).cloned();
        if let Some(h) = hit {
            return h;
        }
        let h = if Path::new(path).is_file() { fsmemo::sha256(path).unwrap_or_else(|_| "missing".into()) } else { "missing".into() };
        self.files.lock().unwrap().insert(path.to_string(), h.clone());
        h
    }

    fn set(&self, files: &[String]) -> String {
        let mut fs: Vec<&String> = files.iter().collect();
        fs.sort_by_key(|f| f.to_lowercase());
        let parts: Vec<String> = fs.iter().map(|f| format!("{}={}", f.to_lowercase(), self.file(f))).collect();
        sha256_parts(&parts)
    }
}

/// The content hashes of the compiled units' inputs (their sources, their include sets) read again once the
/// compiles are done, each file once and past every memo.
struct After {
    hashes: HashMap<String, String>,
    root: String,
}

fn direct_hash(path: &str) -> String {
    match std::fs::read(path) {
        Ok(b) => fsmemo::hex(&Sha256::digest(&b)),
        Err(_) => "missing".into(),
    }
}

fn settled<'a>(root: &str, n: usize, units: impl Iterator<Item = (&'a Tu, &'a Option<Vec<String>>)>) -> After {
    let mut paths: Vec<String> = vec![];
    let mut seen = std::collections::HashSet::new();
    for (a, files) in units {
        let src = native_path(&format!("{root}/{}", a.file));
        for f in std::iter::once(&src).chain(files.iter().flatten()) {
            if seen.insert(f.clone()) {
                paths.push(f.clone());
            }
        }
    }
    let hs = run_threads(n, &paths, |p| direct_hash(p));
    After { hashes: paths.into_iter().zip(hs).collect(), root: root.to_string() }
}

impl After {
    /// The inputs of unit `a` (its source, its include set `files`) that read otherwise now than when the build
    /// hashed them before compiling (project-relative where they are the project's).
    fn moved(&self, a: &Tu, files: &[String], memo: &Memo) -> Vec<String> {
        let rel = |f: &str| {
            let r = native_path(&self.root);
            if f.to_lowercase().starts_with(&r.to_lowercase()) { f[r.len()..].replace('\\', "/").trim_start_matches('/').to_string() } else { f.to_string() }
        };
        let mut out = vec![];
        if self.hashes.get(&native_path(&format!("{}/{}", self.root, a.file))).is_some_and(|h| *h != a.src_hash) {
            out.push(a.file.clone());
        }
        out.extend(files.iter().filter(|f| self.hashes.get(*f).is_some_and(|h| *h != memo.file(f))).map(|f| rel(f)));
        out
    }
}

/// What a build did.
#[derive(Default)]
pub struct Report {
    pub target: String,
    pub units: usize,
    pub compiled: Vec<String>,
    pub failed: Vec<String>,
    pub removed: Vec<String>,
    pub preprocessed: usize,
    pub ms: i64,
    pub unavailable: bool,
    pub log: Vec<String>,
}

pub fn obj_path(root: &str, obj_hash: &str) -> String {
    native_path(&format!("{root}/build/obj/{obj_hash}.obj"))
}

/// The compiler's diagnostics in the unit's file at its physical lines.
fn located(root: &str, a: &Tu, diags: Vec<Diag>) -> Vec<Diag> {
    let text = fsmemo::read_text(&native_path(&format!("{root}/{}", a.file))).unwrap_or_default();
    diags.into_iter().map(|mut d| {
        let hits = if d.file.is_empty() { vec![] } else { plan::locate(&text, &a.file, &d.file, d.line) };
        if let Some(&first) = hits.first() {
            if hits.len() > 1 {
                d.message += &format!("; or {}", hits[1..].iter().map(|k| format!("{}({k})", a.file)).collect::<Vec<_>>().join(", "));
            }
            d.file = a.file.clone();
            d.line = first;
        }
        d
    }).collect()
}

fn win(rel: &str) -> String {
    rel.replace('/', "\\")
}

/// Bring the objects of the current target up to date.
pub fn ensure(p: &Project, force: bool, jobs: Option<usize>) -> Result<Report, String> {
    let t0 = std::time::Instant::now();
    let root = p.root.to_string_lossy().into_owned();
    let db = p.store_path();
    crate::storedb::st_open(&db).map_err(|e| e.to_string())?;
    let mut rep = Report { target: p.target_name.clone(), ..Default::default() };
    fsmemo::new_epoch();
    p.forget_input("src");
    p.forget_input("decl");
    if force {
        fsmemo::forget_all();
    }
    if let Some(b) = &p.client {
        return ingest(p, b, rep, t0);
    }
    let units = plan::plan(p)?;
    rep.units = units.len();
    let tools = Tools::of(p);
    if !units.is_empty() && !tools.available() {
        rep.unavailable = true;
        rep.log.push(format!("build: the toolchain is not available (root {}): {} units not compiled",
                             tools.root.as_deref().unwrap_or("none"), units.len()));
        return Ok(rep);
    }
    let rows = tu_keys(&db).map_err(|e| e.to_string())?;
    let memo = Memo::default();
    let dirs = vec!["include".to_string()];
    let mut search = vec![native_path(&format!("{root}/include"))];
    search.extend(tools.system_include().into_iter().map(|d| if Path::new(&d).is_absolute() { d } else { native_path(&format!("{root}/{d}")) }));
    // (unit, flags, key)
    let mut work: Vec<(&Tu, Vec<String>, String)> = vec![];
    let mut todo_pre = vec![];
    for a in units.iter() {
        let flags = plan::compile_flags(p, &a.target, &a.unit)?;
        let key = sha256_parts(&[a.src_hash.clone(), sha256_parts(&[canonical(&json!(flags))]), memo.listing_hash(&search)]);
        let row = rows.get(&a.unit);
        if include_set(&db, &key).map_err(|e| e.to_string())?.is_none() && row.is_some_and(|r| r.src_hash == a.src_hash) && !force {
            todo_pre.push(work.len());
        }
        work.push((a, flags, key));
    }
    let ours = |a: &Tu| -> Vec<String> {
        let mut v = vec![crate::vc6::resolved(&root, &a.file).to_lowercase()];
        if let Some(f) = &a.file_name {
            v.push(crate::vc6::resolved(&root, f).to_lowercase());
        }
        v
    };
    let preprocess = |k: usize| -> Option<Vec<String>> {
        let (a, flags, _) = &work[k];
        let (files, err) = tools.includes(&win(&a.file), flags, &dirs, &root).ok()?;
        if !err.is_empty() {
            return None;
        }
        let own = ours(a);
        Some(files.into_iter().filter(|f| !own.contains(&f.to_lowercase())).collect())
    };
    let n = jobs.unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4));
    let pre = run_threads(n, &todo_pre, |&k| preprocess(k));
    for (k, files) in todo_pre.iter().zip(pre) {
        if let Some(files) = files {
            put_include_set(&db, &work[*k].2, &files).map_err(|e| e.to_string())?;
        }
        rep.preprocessed += 1;
    }
    let mut stale = vec![];
    for (k, (a, flags, key)) in work.iter().enumerate() {
        let files = include_set(&db, key).map_err(|e| e.to_string())?;
        let fh = sha256_parts(&[canonical(&json!(flags))]);
        let fresh = match (&files, rows.get(&a.unit)) {
            (Some(files), Some(row)) => !force && row.src_hash == a.src_hash && row.flags_hash == fh && row.include_hash == memo.set(files)
                && row.amalg == a.file && (!row.ok || Path::new(&obj_path(&root, &row.obj_hash)).exists()),
            _ => false,
        };
        if !fresh {
            stale.push(k);
        }
    }
    if !stale.is_empty() {
        rep.log.push(format!("build: compiling {} of {} units (target {})", stale.len(), units.len(), p.target_name));
        let spare = stale.len() * 2 <= n;
        let results = run_threads(n, &stale, |&k| {
            let (a, flags, _) = &work[k];
            let tmp = format!("build\\obj\\tmp\\{}\\{}.obj", a.target, a.unit);
            let tmp_abs = native_path(&format!("{root}/{tmp}"));
            let _ = std::fs::create_dir_all(Path::new(&tmp_abs).parent().unwrap());
            let _ = std::fs::remove_file(&tmp_abs);
            let compile = || tools.compile(&win(&a.file), &tmp, flags, &dirs, &root);
            // the include set (a preprocessor process of its own) beside the compile while the pool has threads to
            // spare (an edit or a rename compiles one unit: ~0.2 s of 0.7 s on a large unit)
            let (files, res) = if spare {
                std::thread::scope(|s| {
                    let pre = s.spawn(|| preprocess(k));
                    let res = compile();
                    (pre.join().unwrap_or(None), res)
                })
            } else {
                (preprocess(k), compile())
            };
            let res = res.map(|mut r| {
                r.diags = located(&root, a, std::mem::take(&mut r.diags));
                r
            });
            let mut obj_hash = String::new();
            if let Ok(r) = &res {
                if r.ok {
                    if let Ok(data) = std::fs::read(&tmp_abs) {
                        obj_hash = fsmemo::hex(&Sha256::digest(&data));
                        let dest = obj_path(&root, &obj_hash);
                        if Path::new(&dest).exists() {
                            let _ = std::fs::remove_file(&tmp_abs);
                        } else {
                            let _ = std::fs::rename(&tmp_abs, &dest);
                        }
                    }
                }
            }
            (res, files, obj_hash)
        });
        let _ = std::fs::create_dir_all(native_path(&format!("{root}/build/obj")));
        // the inputs as they read after the compiles: a source or a header written while its unit compiled (an edit,
        // a revert, another process's trial) may have been read in either state, so the row must not call the object
        // current for the state hashed before (seen: a header edited and put back around a build left an object of
        // the edited state current until `dcp build --force`)
        let after = settled(&root, n, stale.iter().map(|k| work[*k].0).zip(results.iter().map(|r| &r.1)));
        for (k, (res, files, obj_hash)) in stale.iter().zip(results) {
            let (a, flags, key) = &work[*k];
            let res = res?;
            if let Some(files) = &files {
                put_include_set(&db, key, files).map_err(|e| e.to_string())?;
            }
            let mut diags: Vec<Value> = res.diags.iter().map(|d| json!([d.file, d.line, d.severity, d.code, d.message])).collect();
            diags.extend(res.refused.iter().map(|f| json!(["", 0, "error", "refused", f])));
            let mut include_hash = files.as_ref().map(|f| memo.set(f)).unwrap_or_else(|| "unknown".into());
            let moved = files.as_ref().map(|f| after.moved(a, f, &memo)).unwrap_or_default();
            if !moved.is_empty() {
                include_hash = "changed while compiling".into();
                rep.log.push(format!("  note {}: {} changed while it compiled: the next build compiles it again", a.unit, moved.join(", ")));
            }
            let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
            with_db(&db, |c| c.execute(
                "INSERT OR REPLACE INTO tu (unit, amalg, src_hash, flags, flags_hash, include_hash, obj_hash, ok, log, diags, at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                params![a.unit, a.file, a.src_hash, canonical(&json!(flags)), sha256_parts(&[canonical(&json!(flags))]), include_hash, obj_hash,
                        res.ok as i64, res.log, canonical(&Value::Array(diags)), at]).map(|_| ())).map_err(|e| e.to_string())?;
            rep.compiled.push(a.unit.clone());
            if !res.ok {
                rep.failed.push(a.unit.clone());
            }
            let errs: Vec<&Diag> = res.diags.iter().filter(|d| d.severity == "error").collect();
            let warns = res.diags.iter().filter(|d| d.severity == "warning").count();
            rep.log.push(format!("  {} {}  errors={} warnings={warns}{}", if res.ok { "ok  " } else { "FAIL" }, a.unit, errs.len(),
                                 if obj_hash.is_empty() { String::new() } else { format!("  obj={}", &obj_hash[..12]) }));
            for d in errs.iter().take(10) {
                rep.log.push(format!("       {}", d.text()));
            }
        }
    }
    let planned: std::collections::HashSet<&str> = units.iter().map(|a| a.unit.as_str()).collect();
    let mut gone: Vec<&String> = rows.keys().filter(|u| !planned.contains(u.as_str())).collect();
    gone.sort();
    for u in gone {
        with_db(&db, |c| c.execute("DELETE FROM tu WHERE unit=?", [u]).map(|_| ())).map_err(|e| e.to_string())?;
        rep.removed.push(u.clone());
    }
    p.forget_input("objects");
    rep.ms = t0.elapsed().as_millis() as i64;
    Ok(rep)
}

/// The objects of the client's build (ninja.rs): its build command runs (Ninja compiles what is stale and links),
/// then each unit of the target gets the row of its object as the build left it: the object's bytes go into the
/// object store, a unit Ninja names as failed (`FAILED:`) is failed with its command's output as its log and
/// diagnostics, a unit without its object as well. A unit counts as compiled when its row changed.
fn ingest(p: &Project, b: &crate::ninja::ClientBuild, mut rep: Report, t0: std::time::Instant) -> Result<Report, String> {
    let root = p.root.to_string_lossy().into_owned();
    let db = p.store_path();
    let Some(tb) = p.target.build.clone() else {
        rep.unavailable = true;
        rep.log.push(format!("build: the client's build is not configured ({} has no build.ninja)", b.dir));
        return Ok(rep);
    };
    let (code, out, ms) = crate::ninja::build(&root, b)?;
    rep.log.push(format!("build: {}  exit={code}  ms={ms}", b.command.join(" ")));
    let failed = crate::ninja::failed_outputs(&out);
    if code != 0 && failed.is_empty() {
        rep.log.extend(out.lines().rev().take(20).collect::<Vec<_>>().into_iter().rev().map(|l| format!("  {l}")));
    }
    let units = plan::plan(p)?;
    rep.units = units.len();
    let rows = tu_keys(&db).map_err(|e| e.to_string())?;
    let _ = std::fs::create_dir_all(native_path(&format!("{root}/build/obj")));
    for a in units.iter() {
        let Some(u) = tb.unit(&a.file) else { continue };
        let fail_log = failed.get(&u.output.replace('/', "\\").to_lowercase());
        let mut obj_hash = String::new();
        if fail_log.is_none() {
            if let Ok(mut data) = std::fs::read(&u.object) {
                if data.len() >= 8 {
                    data[4..8].fill(0); // CL's time stamp: a recompile of the same text is the same object
                }
                obj_hash = fsmemo::hex(&Sha256::digest(&data));
                let dest = obj_path(&root, &obj_hash);
                if !Path::new(&dest).exists() {
                    let tmp = format!("{dest}.{}.tmp", std::process::id());
                    std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &dest)).map_err(|e| format!("{dest}: {e}"))?;
                }
            }
        }
        let ok = !obj_hash.is_empty();
        let log = match fail_log {
            Some(l) => l.clone(),
            None if !ok => format!("{}: no object after the build
", u.object),
            None => String::new(),
        };
        let (diags, refused) = crate::vc6::diagnostics(&log);
        let diags = located(&root, a, diags);
        let flags = canonical(&json!(u.flags));
        let fh = sha256_parts(&[flags.clone()]);
        let same = rows.get(&a.unit).is_some_and(|r| r.obj_hash == obj_hash && r.ok == ok && r.src_hash == a.src_hash && r.flags_hash == fh && r.amalg == a.file);
        if !same {
            let mut dj: Vec<Value> = diags.iter().map(|d| json!([d.file, d.line, d.severity, d.code, d.message])).collect();
            dj.extend(refused.iter().map(|f| json!(["", 0, "error", "refused", f])));
            let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
            with_db(&db, |c| c.execute(
                "INSERT OR REPLACE INTO tu (unit, amalg, src_hash, flags, flags_hash, include_hash, obj_hash, ok, log, diags, at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                params![a.unit, a.file, a.src_hash, flags, fh, "client", obj_hash, ok as i64, log, canonical(&Value::Array(dj)), at]).map(|_| ()))
                .map_err(|e| e.to_string())?;
            rep.compiled.push(a.unit.clone());
        }
        if !ok {
            rep.failed.push(a.unit.clone());
            let errs: Vec<&Diag> = diags.iter().filter(|d| d.severity == "error").collect();
            rep.log.push(format!("  FAIL {}  errors={}", a.unit, errs.len()));
            for d in errs.iter().take(10) {
                rep.log.push(format!("       {}", d.text()));
            }
            if errs.is_empty() {
                rep.log.extend(log.lines().take(10).map(|l| format!("       {l}")));
            }
        }
    }
    let planned: std::collections::HashSet<&str> = units.iter().map(|a| a.unit.as_str()).collect();
    let mut gone: Vec<&String> = rows.keys().filter(|u| !planned.contains(u.as_str())).collect();
    gone.sort();
    for u in gone {
        with_db(&db, |c| c.execute("DELETE FROM tu WHERE unit=?", [u]).map(|_| ())).map_err(|e| e.to_string())?;
        rep.removed.push(u.clone());
    }
    p.forget_input("objects");
    rep.ms = t0.elapsed().as_millis() as i64;
    Ok(rep)
}

/// One compile of unit `a` as the build compiles it: the text of `src` (project-relative: the unit's own file, or a
/// trial copy whose `#line 1` names the unit's file) into `obj` (project-relative), with `extra` after the unit's
/// flags (absolute paths). With the client's build its command replayed (ninja.rs: the same command but for the
/// object, the source and the extra flags); else CL with the unit's flags and the include directories `dirs`.
pub fn compile_as_built(p: &Project, tools: &Tools, a: &Tu, src: &str, obj: &str, extra: &[String], dirs: &[String]) -> Result<crate::vc6::CompileResult, String> {
    let root = p.root.to_string_lossy().into_owned();
    if let Some(u) = p.target_named(&a.target)?.build.as_ref().and_then(|tb| tb.unit(&a.file)) {
        let full = |r: &str| native_path(&format!("{root}/{r}"));
        let other = (src.replace('\\', "/") != a.file).then(|| full(src));
        if let Some(d) = Path::new(&full(obj)).parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let cmd = crate::ninja::compile_command(u, other.as_deref(), &full(obj), extra)?;
        let (code, log) = crate::ninja::run_command(&u.dir, &cmd)?;
        let _ = std::fs::remove_file(format!("{}.d", full(obj))); // a launcher's depfile
        let (diags, refused) = crate::vc6::diagnostics(&log);
        let ok = code == 0 && Path::new(&full(obj)).exists() && refused.is_empty();
        return Ok(crate::vc6::CompileResult { ok, log, diags, refused });
    }
    let mut flags = plan::compile_flags(p, &a.target, &a.unit)?;
    flags.extend(extra.iter().cloned());
    tools.compile(src, obj, &flags, dirs, &root)
}

/// f over the items on n threads, results in the items' order.
pub(crate) fn run_threads<T: Sync, R: Send>(n: usize, items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..n.max(1).min(items.len().max(1)) {
            s.spawn(|| loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if k >= items.len() {
                    break;
                }
                let r = f(&items[k]);
                out.lock().unwrap()[k] = Some(r);
            });
        }
    });
    out.into_inner().unwrap().into_iter().map(|r| r.unwrap()).collect()
}

// ------------------------------------------------------------------------------------------------ a variant's objects

/// A variant's row of one unit (build/variant/<target>/<variant>.json).
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct VariantRow {
    amalg: String,
    src_hash: String,
    flags_hash: String,
    include_hash: String,
    obj_hash: String,
    ok: bool,
    log: String,
}

pub fn variant_rows_path(p: &Project, variant: &str) -> String {
    native_path(&format!("{}/build/variant/{}/{variant}.json", p.root.to_string_lossy(), p.target_name))
}

/// The objects of a run::Variant (run.rs) of the current target: the units its flags reach, compiled with the unit's
/// flags plus the variant's, into the shared object store; staleness as `ensure` decides it, the rows in the
/// variant's own file (the store's tu table and the "objects" input stay the main build's). The report and unit ->
/// object path of every unit that compiled. The main build must be current: the other units link its objects.
pub fn ensure_variant(p: &Project, v: &crate::run::Variant, force: bool) -> Result<(Report, HashMap<String, String>), String> {
    let t0 = std::time::Instant::now();
    let root = p.root.to_string_lossy().into_owned();
    let db = p.store_path();
    crate::storedb::st_open(&db).map_err(|e| e.to_string())?;
    let mut rep = Report { target: p.target_name.clone(), ..Default::default() };
    let units = plan::plan(p)?;
    let mine: Vec<(&Tu, Vec<String>)> = units.iter().filter_map(|a| {
        let extra = v.extra(&a.unit);
        (!extra.is_empty()).then_some((a, extra))
    }).collect();
    rep.units = mine.len();
    let tools = Tools::of(p);
    if !mine.is_empty() && !tools.available() {
        rep.unavailable = true;
        rep.log.push(format!("build: the toolchain is not available (root {}): {} units not compiled", tools.root.as_deref().unwrap_or("none"), mine.len()));
        return Ok((rep, HashMap::new()));
    }
    let path = variant_rows_path(p, &v.name);
    let old: HashMap<String, VariantRow> = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let memo = Memo::default();
    let dirs = vec!["include".to_string()];
    let mut search = vec![native_path(&format!("{root}/include"))];
    search.extend(tools.system_include().into_iter().map(|d| if Path::new(&d).is_absolute() { d } else { native_path(&format!("{root}/{d}")) }));
    let mut work: Vec<(&Tu, Vec<String>, String, Vec<String>)> = vec![];
    for (a, extra) in mine {
        let mut flags = plan::compile_flags(p, &a.target, &a.unit)?;
        flags.extend(extra.iter().cloned());
        let fh = sha256_parts(&[canonical(&json!(flags))]);
        work.push((a, flags, fh, extra));
    }
    let mut rows: HashMap<String, VariantRow> = HashMap::new();
    let mut stale = vec![];
    for (k, (a, _, fh, _)) in work.iter().enumerate() {
        let key = sha256_parts(&[a.src_hash.clone(), fh.clone(), memo.listing_hash(&search)]);
        let files = include_set(&db, &key).map_err(|e| e.to_string())?;
        let fresh = match (&files, old.get(&a.unit)) {
            (Some(files), Some(r)) => !force && r.src_hash == a.src_hash && &r.flags_hash == fh && r.include_hash == memo.set(files) && r.amalg == a.file
                && (!r.ok || Path::new(&obj_path(&root, &r.obj_hash)).exists()),
            _ => false,
        };
        if fresh {
            rows.insert(a.unit.clone(), old[&a.unit].clone());
        } else {
            stale.push(k);
        }
    }
    if !stale.is_empty() {
        rep.log.push(format!("build: compiling {} of {} units of variant {} (target {})", stale.len(), work.len(), v.name, p.target_name));
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let results = run_threads(n, &stale, |&k| {
            let (a, flags, _, extra) = &work[k];
            let tmp = format!("build\\obj\\tmp\\{}@{}\\{}.obj", a.target, v.name, a.unit);
            let tmp_abs = native_path(&format!("{root}/{tmp}"));
            let _ = std::fs::create_dir_all(Path::new(&tmp_abs).parent().unwrap());
            let _ = std::fs::remove_file(&tmp_abs);
            let files = tools.includes(&win(&a.file), flags, &dirs, &root).ok().filter(|(_, e)| e.is_empty()).map(|(f, _)| f);
            let res = compile_as_built(p, &tools, a, &a.file, &tmp, extra, &dirs).map(|mut r| {
                r.diags = located(&root, a, std::mem::take(&mut r.diags));
                r
            });
            let mut obj_hash = String::new();
            if let Ok(r) = &res {
                if r.ok {
                    if let Ok(data) = std::fs::read(&tmp_abs) {
                        obj_hash = fsmemo::hex(&Sha256::digest(&data));
                        let dest = obj_path(&root, &obj_hash);
                        if Path::new(&dest).exists() {
                            let _ = std::fs::remove_file(&tmp_abs);
                        } else {
                            let _ = std::fs::rename(&tmp_abs, &dest);
                        }
                    }
                }
            }
            (res, files, obj_hash)
        });
        for (k, (res, files, obj_hash)) in stale.iter().zip(results) {
            let (a, _, fh, _) = &work[*k];
            let res = res?;
            let key = sha256_parts(&[a.src_hash.clone(), fh.clone(), memo.listing_hash(&search)]);
            if let Some(files) = &files {
                put_include_set(&db, &key, files).map_err(|e| e.to_string())?;
            }
            let include_hash = files.as_ref().map(|f| memo.set(f)).unwrap_or_else(|| "unknown".into());
            rows.insert(a.unit.clone(), VariantRow { amalg: a.file.clone(), src_hash: a.src_hash.clone(), flags_hash: fh.clone(), include_hash,
                                                     obj_hash: obj_hash.clone(), ok: res.ok, log: res.log.clone() });
            rep.compiled.push(a.unit.clone());
            let errs: Vec<&Diag> = res.diags.iter().filter(|d| d.severity == "error").collect();
            rep.log.push(format!("  {} {}  errors={}{}", if res.ok { "ok  " } else { "FAIL" }, a.unit, errs.len(),
                                 if obj_hash.is_empty() { String::new() } else { format!("  obj={}", &obj_hash[..12]) }));
            for d in errs.iter().take(10) {
                rep.log.push(format!("       {}", d.text()));
            }
        }
    }
    let mut failed: Vec<String> = rows.iter().filter(|(_, r)| !r.ok).map(|(u, _)| u.clone()).collect();
    failed.sort();
    rep.failed = failed;
    if !stale.is_empty() || rows.len() != old.len() {
        std::fs::create_dir_all(Path::new(&path).parent().unwrap()).map_err(|e| e.to_string())?;
        let sorted: std::collections::BTreeMap<&String, &VariantRow> = rows.iter().collect();
        std::fs::write(&path, serde_json::to_string_pretty(&sorted).unwrap_or_default()).map_err(|e| format!("{path}: {e}"))?;
    }
    let objs = rows.iter().filter(|(_, r)| r.ok).map(|(u, r)| (u.clone(), obj_path(&root, &r.obj_hash))).collect();
    rep.ms = t0.elapsed().as_millis() as i64;
    Ok((rep, objs))
}

// ------------------------------------------------------------------------------------------------ a rename's objects

/// A unit a rename touches (its file or a file of its include set), compiled and current before the write: its tu
/// row and its preprocessed text then.
pub struct Before {
    unit: String,
    flags: Vec<String>,
    obj_hash: String,
    log: String,
    diags: String,
    text: String,
}

/// The units of the current target that read one of `touched` (project-relative paths a rename is about to write)
/// and are compiled and current, each preprocessed (CL /E) as it stands. A unit without a known include set, a failed
/// or stale one is left to the build.
pub fn rename_before(p: &Project, touched: &[String]) -> Result<Vec<Before>, String> {
    let root = p.root.to_string_lossy().into_owned();
    let db = p.store_path();
    let tools = Tools::of(p);
    if touched.is_empty() || !tools.available() {
        return Ok(vec![]);
    }
    let touched: std::collections::HashSet<String> = touched.iter().map(|r| crate::vc6::resolved(&root, r).to_lowercase()).collect();
    fsmemo::new_epoch();
    p.forget_input("src");
    let units = plan::plan(p)?;
    let rows = tu_rows(&db).map_err(|e| e.to_string())?;
    let keys = tu_keys(&db).map_err(|e| e.to_string())?;
    let memo = Memo::default();
    let mut search = vec![native_path(&format!("{root}/include"))];
    search.extend(tools.system_include().into_iter().map(|d| if Path::new(&d).is_absolute() { d } else { native_path(&format!("{root}/{d}")) }));
    let mut todo: Vec<(&Tu, Vec<String>)> = vec![];
    for a in units.iter() {
        let (Some(row), Some(k)) = (rows.get(&a.unit), keys.get(&a.unit)) else { continue };
        let flags = plan::compile_flags(p, &a.target, &a.unit)?;
        let fh = sha256_parts(&[canonical(&json!(flags))]);
        let key = sha256_parts(&[a.src_hash.clone(), fh.clone(), memo.listing_hash(&search)]);
        let Some(files) = include_set(&db, &key).map_err(|e| e.to_string())? else { continue };
        let current = row.ok && k.src_hash == a.src_hash && k.flags_hash == fh && k.include_hash == memo.set(&files) && k.amalg == a.file
            && Path::new(&obj_path(&root, &k.obj_hash)).exists();
        let reads = touched.contains(&crate::vc6::resolved(&root, &a.file).to_lowercase()) || files.iter().any(|f| touched.contains(&f.to_lowercase()));
        if current && reads {
            todo.push((a, flags));
        }
    }
    let dirs = vec!["include".to_string()];
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let texts = run_threads(n, &todo, |(a, flags)| tools.preprocess(&win(&a.file), flags, &dirs, &root));
    let mut out = vec![];
    for ((a, flags), text) in todo.into_iter().zip(texts) {
        let (Ok(text), Some(row)) = (text?, rows.get(&a.unit)) else { continue };
        let diags = json!(row.diags.iter().map(|d| json!([d.0, d.1, d.2, d.3, d.4])).collect::<Vec<_>>());
        out.push(Before { unit: a.unit.clone(), flags, obj_hash: row.obj_hash.clone(), log: row.log.clone(), diags: canonical(&diags), text });
    }
    Ok(out)
}

/// The text with every identifier that is a key of mapping replaced by its value; string and character literals and
/// numbers stay.
fn renamed_tokens(text: &str, mapping: &std::collections::BTreeMap<String, String>) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut last) = (0, 0);
    while i < b.len() {
        let c = b[i];
        if c == b'"' || c == b'\'' {
            i += 1;
            while i < b.len() && b[i] != c && b[i] != b'\n' {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i += 1;
        } else if c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                i += 1;
            }
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            if let Some(new) = mapping.get(&text[s..i]) {
                out.push_str(&text[last..s]);
                out.push_str(new);
                last = i;
            }
        } else {
            i += 1;
        }
    }
    out.push_str(&text[last.min(text.len())..]);
    out
}

/// The tu rows as they are (every column), for `tu_restore`: a rename refused after its write puts the sources
/// back and with them the rows, so the build finds the objects from before current instead of compiling again.
pub fn tu_snapshot(p: &Project) -> Result<Vec<Vec<rusqlite::types::Value>>, String> {
    let db = p.store_path();
    with_db(&db, |c| {
        let mut st = c.prepare("SELECT unit, amalg, src_hash, flags, flags_hash, include_hash, obj_hash, ok, log, diags, at FROM tu")?;
        let rows = st.query_map([], |r| (0..11).map(|i| r.get::<_, rusqlite::types::Value>(i)).collect::<Result<Vec<_>, _>>())?;
        rows.collect()
    }).map_err(|e| e.to_string())
}

/// Put back the tu rows of a `tu_snapshot`.
pub fn tu_restore(p: &Project, rows: &[Vec<rusqlite::types::Value>]) -> Result<(), String> {
    let db = p.store_path();
    with_db(&db, |c| {
        let tx = c.unchecked_transaction()?;
        tx.execute("DELETE FROM tu", [])?;
        {
            let mut st = tx.prepare("INSERT INTO tu (unit, amalg, src_hash, flags, flags_hash, include_hash, obj_hash, ok, log, diags, at) \
                                     VALUES (?,?,?,?,?,?,?,?,?,?,?)")?;
            for r in rows {
                st.execute(rusqlite::params_from_iter(r.iter()))?;
            }
        }
        tx.commit()
    }).map_err(|e| e.to_string())?;
    p.forget_input("objects");
    Ok(())
}

/// Whether `s` is a renamed symbol defined in uninitialized data: cl lays a unit's .bss out in an order that
/// follows its names (static int a, b, c of one unit land at other offsets under other names, measured on VC6 6.0
/// /O2), so an object with the symbol renamed would keep offsets a compile under the new names may not give.
/// Renaming any other symbol (a function, an extern, initialized data) leaves the .bss order as it is.
fn renamed_bss(o: &crate::coff::Obj, s: &crate::coff::Symbol, mapping: &std::collections::BTreeMap<String, String>) -> bool {
    s.defined() && o.sections.get(s.secnum as usize).is_some_and(|sec| sec.uninitialized())
        && mapping.contains_key(&crate::coff::undecorate(&s.name))
}

/// After a rename's write: each unit of `before` whose preprocessed text is now its text then with the old
/// identifiers replaced by the new ones (and none of the new names occurred then) compiles to the same object but
/// for the names of the renamed symbols: its object is the one from before with those symbols renamed, its tu row
/// the one from before with the new hashes (the messages name the new names). A unit whose text changed otherwise
/// (a name stringified or pasted, a macro tested by #ifdef) is left stale for the build to compile. The units reused.
pub fn rename_after(p: &Project, before: Vec<Before>, mapping: &std::collections::BTreeMap<String, String>) -> Result<Vec<String>, String> {
    if before.is_empty() {
        return Ok(vec![]);
    }
    let root = p.root.to_string_lossy().into_owned();
    let db = p.store_path();
    let tools = Tools::of(p);
    fsmemo::new_epoch();
    p.forget_input("src");
    let units = plan::plan(p)?;
    let by_unit: HashMap<&str, &Tu> = units.iter().map(|a| (a.unit.as_str(), a)).collect();
    let news: Vec<regex::Regex> = mapping.values().map(|n| regex::Regex::new(&format!(r"\b{}\b", regex::escape(n))).unwrap()).collect();
    let todo: Vec<(&Before, &Tu)> = before.iter()
        .filter(|b| !news.iter().any(|r| r.is_match(&b.text)))
        .filter_map(|b| by_unit.get(b.unit.as_str()).map(|a| (b, *a))).collect();
    let dirs = vec!["include".to_string()];
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let done = run_threads(n, &todo, |(b, a)| -> Result<Option<(Vec<String>, String)>, String> {
        let Ok(text) = tools.preprocess(&win(&a.file), &b.flags, &dirs, &root)? else { return Ok(None) };
        if text != renamed_tokens(&b.text, mapping) {
            return Ok(None);
        }
        let Ok(old) = std::fs::read(obj_path(&root, &b.obj_hash)) else { return Ok(None) };
        // an object with commons compiles again: cl's COFF size of a common depends on where its name falls in
        // the symbol table (0x14030 for a 0x14020-byte array under one name, 0x14020 under another), so a patched
        // object would keep a size the new names may not give
        if crate::coff::Obj::parse(&old).map_or(true, |o| o.symbols.iter().any(|s| s.common() || renamed_bss(&o, s, mapping))) {
            return Ok(None);
        }
        let Some(obj) = crate::coff::rename_symbols(&old, mapping) else { return Ok(None) };
        let obj_hash = fsmemo::hex(&Sha256::digest(&obj));
        let dest = obj_path(&root, &obj_hash);
        if !Path::new(&dest).exists() {
            let tmp = format!("{dest}.{}.tmp", std::process::id());
            std::fs::write(&tmp, &obj).map_err(|e| format!("{tmp}: {e}"))?;
            std::fs::rename(&tmp, &dest).map_err(|e| format!("{dest}: {e}"))?;
        }
        Ok(Some((crate::vc6::include_files(&text, &win(&a.file), &root), obj_hash)))
    });
    let memo = Memo::default();
    let mut search = vec![native_path(&format!("{root}/include"))];
    search.extend(tools.system_include().into_iter().map(|d| if Path::new(&d).is_absolute() { d } else { native_path(&format!("{root}/{d}")) }));
    let olds: Vec<(regex::Regex, &String)> = mapping.iter().map(|(o, n)| (regex::Regex::new(&format!(r"\b{}\b", regex::escape(o))).unwrap(), n)).collect();
    let words = |t: &str| olds.iter().fold(t.to_string(), |t, (r, n)| r.replace_all(&t, regex::NoExpand(n)).into_owned());
    let mut reused = vec![];
    for ((b, a), r) in todo.iter().zip(done) {
        let Some((files, obj_hash)) = r? else { continue };
        let fh = sha256_parts(&[canonical(&json!(b.flags))]);
        let key = sha256_parts(&[a.src_hash.clone(), fh.clone(), memo.listing_hash(&search)]);
        put_include_set(&db, &key, &files).map_err(|e| e.to_string())?;
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
        with_db(&db, |c| c.execute(
            "INSERT OR REPLACE INTO tu (unit, amalg, src_hash, flags, flags_hash, include_hash, obj_hash, ok, log, diags, at) VALUES (?,?,?,?,?,?,?,1,?,?,?)",
            params![a.unit, a.file, a.src_hash, canonical(&json!(b.flags)), fh, memo.set(&files), obj_hash, words(&b.log), words(&b.diags), at])
            .map(|_| ())).map_err(|e| e.to_string())?;
        reused.push(a.unit.clone());
    }
    p.forget_input("objects");
    Ok(reused)
}

// ------------------------------------------------------------------------------------------------ entry points

/// compile.ensure: (target, units, compiled, failed, removed, preprocessed, ms, unavailable, log lines).
#[allow(clippy::type_complexity)]
pub fn compile_ensure(p: &crate::project::Project, force: bool, jobs: Option<usize>)
    -> Result<(String, usize, Vec<String>, Vec<String>, Vec<String>, usize, i64, bool, Vec<String>)> {
    let r = ensure(p, force, jobs).map_err(Error::runtime)?;
    Ok((r.target, r.units, r.compiled, r.failed, r.removed, r.preprocessed, r.ms, r.unavailable, r.log))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_renamed() {
        let m: std::collections::BTreeMap<String, String> = [("get".to_string(), "read".to_string())].into();
        let t = "#line 1 \"get.h\"\nint get(void); int getter = 0x1get; char *s = \"get\", c = 'g'; x = get;\n";
        assert_eq!(renamed_tokens(t, &m), "#line 1 \"get.h\"\nint read(void); int getter = 0x1get; char *s = \"get\", c = 'g'; x = read;\n");
    }

    /// cl orders a unit's .bss by the names (bug report stale-object-after-header-change: can VC6 code depend on a
    /// name?): a renamed datum there compiles again, a renamed function or initialized datum keeps the object.
    #[test]
    fn a_renamed_bss_datum_compiles_again() {
        use crate::coff::{Obj, Section, Symbol};
        let sec = |name: &str, chars: u32| Section { name: name.into(), chars, data: None, size: 8, relocs: vec![], syms: vec![] };
        let sym = |index: usize, name: &str, secnum: i16| Symbol { index, name: name.into(), value: 0, secnum, typ: 0, cls: 3 };
        let o = Obj { name: String::new(), sections: vec![sec("", 0), sec(".text", 0x6000_0020), sec(".data", 0xc000_0040), sec(".bss", 0xc000_0080)],
                      symbols: vec![sym(0, "_get", 1), sym(1, "_inited", 2), sym(2, "_zeroed", 3), sym(3, "_ext", 0)], by_index: Default::default() };
        let m = |old: &str| -> std::collections::BTreeMap<String, String> { [(old.to_string(), "renamed".to_string())].into() };
        let any = |old: &str| o.symbols.iter().any(|s| renamed_bss(&o, s, &m(old)));
        assert!(any("zeroed"));
        assert!(!any("get") && !any("inited") && !any("ext"));
    }

    /// A header written while its unit compiles (bug report stale-object-after-header-change: an edit put back around
    /// a build left the edited state's object current): the inputs read again after the compiles name it, and the
    /// build's row then never calls the object current.
    #[test]
    fn inputs_changed_while_compiling() {
        let _shared = fsmemo::EXCLUSIVE.read().unwrap_or_else(|e| e.into_inner());
        let d = crate::testkit::scratch("compile-settled");
        let _ = std::fs::remove_dir_all(&d);
        crate::testkit::write(&d, "src/he.c", "#include \"main.h\"\nint f(void) { return 1; }\n");
        crate::testkit::write(&d, "include/main.h", "extern int a;\n");
        crate::testkit::write(&d, "include/cm.h", "extern int b;\n");
        let root = d.to_string_lossy().into_owned();
        fsmemo::new_epoch();
        let src_hash = fsmemo::sha256(&native_path(&format!("{root}/src/he.c"))).unwrap();
        let a = Tu { target: "exe".into(), unit: "he".into(), file: "src/he.c".into(), functions: vec![], file_name: None, src_hash, order: None };
        let files = Some(vec![native_path(&format!("{root}/include/main.h")), native_path(&format!("{root}/include/cm.h"))]);
        let memo = Memo::default();
        let before = memo.set(files.as_ref().unwrap());
        // nothing written meanwhile: nothing moved
        let after = settled(&root, 2, [(&a, &files)].into_iter());
        assert!(after.moved(&a, files.as_ref().unwrap(), &memo).is_empty());
        // main.h written during the compile (the row keeps the hash from before: `before`)
        crate::testkit::write(&d, "include/main.h", "extern int a;\nextern int c;\n");
        crate::testkit::write(&d, "src/he.c", "#include \"main.h\"\nint f(void) { return 2; }\n");
        let after = settled(&root, 2, [(&a, &files)].into_iter());
        assert_eq!(after.moved(&a, files.as_ref().unwrap(), &memo), ["src/he.c", "include/main.h"]);
        assert_eq!(memo.set(files.as_ref().unwrap()), before);
        let _ = std::fs::remove_dir_all(&d);
    }
}
