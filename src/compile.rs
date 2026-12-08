//! The objects of a target (`dcp build`): the client's build runs (ninja.rs: Ninja compiles what is stale and links),
//! then every unit of the target gets the row of its object as the build left it in the store's `tu` table, the
//! object content-addressed under build/obj/<sha256>.obj. A trial compile (dcp try, listings, data trials, a
//! variant) replays the unit's command (compile_as_built).

use crate::error::{Error, Result};
use crate::fsmemo;
use crate::plan::{self, Tu};
use crate::project::{native_path, sha256_parts, Project};
use crate::store::canon;
use crate::vc6::Diag;
use crate::with_db;
use rusqlite::params;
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

/// What a build did.
#[derive(Default)]
pub struct Report {
    pub target: String,
    pub units: usize,
    pub compiled: Vec<String>,
    pub failed: Vec<String>,
    pub removed: Vec<String>,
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

/// The object's bytes into the object store (CL's time stamp zeroed: a recompile of the same text is the same
/// object): its hash.
fn store_object(root: &str, path: &str) -> Result<Option<String>, String> {
    let Ok(mut data) = std::fs::read(path) else { return Ok(None) };
    if data.len() >= 8 {
        data[4..8].fill(0);
    }
    let h = fsmemo::hex(&Sha256::digest(&data));
    let dest = obj_path(root, &h);
    if !Path::new(&dest).exists() {
        let _ = std::fs::create_dir_all(native_path(&format!("{root}/build/obj")));
        let tmp = format!("{dest}.{}.tmp", std::process::id());
        std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &dest)).map_err(|e| format!("{dest}: {e}"))?;
    }
    Ok(Some(h))
}

/// The objects of the current target: the client's build command runs (Ninja compiles what is stale and links), then
/// each unit of the target gets the row of its object as the build left it: the object's bytes go into the object
/// store, a unit Ninja names as failed (`FAILED:`) is failed with its command's output as its log and diagnostics, a
/// unit without its object as well. A unit counts as compiled when its row changed.
pub fn ensure(p: &Project, force: bool) -> Result<Report, String> {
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
    let b = &p.client;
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
    for a in units.iter() {
        let Some(u) = tb.unit(&a.file) else { continue };
        let fail_log = failed.get(&u.output.replace('/', "\\").to_lowercase());
        let obj_hash = if fail_log.is_none() { store_object(&root, &u.object)?.unwrap_or_default() } else { String::new() };
        let ok = !obj_hash.is_empty();
        let log = match fail_log {
            Some(l) => l.clone(),
            None if !ok => format!("{}: no object after the build\n", u.object),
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

/// One compile of unit `a` as the client's build compiles it: its command replayed (ninja.rs compile_command: the
/// same command but for the object, the extra flags before the source and, for `src` other than the unit's own file,
/// that text, a trial copy whose `#line 1` names the unit's file) with the object written to `obj`; `src` and `obj`
/// project-relative.
pub fn compile_as_built(p: &Project, a: &Tu, src: &str, obj: &str, extra: &[String]) -> Result<crate::vc6::CompileResult, String> {
    let root = p.root.to_string_lossy().into_owned();
    let tb = p.target_named(&a.target)?.build.clone();
    let Some(u) = tb.as_ref().and_then(|tb| tb.unit(&a.file)) else {
        let msg = format!("{}: no compile of the client's build names it (dcp build configures nothing: the build's own definition does)", a.file);
        return Ok(crate::vc6::CompileResult { ok: false, log: format!("{msg}\n"), refused: vec![],
                                              diags: vec![Diag { file: "".into(), line: 0, severity: "error".into(), code: "build".into(), message: msg }] });
    };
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
    Ok(crate::vc6::CompileResult { ok, log, diags, refused })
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

/// A variant's row of one unit (build/variant/<target>/<variant>.json): the key of its inputs (the sources' and
/// headers' tree hash, the replayed command), its object, outcome and log.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct VariantRow {
    key: String,
    obj_hash: String,
    ok: bool,
    log: String,
}

pub fn variant_rows_path(p: &Project, variant: &str) -> String {
    native_path(&format!("{}/build/variant/{}/{variant}.json", p.root.to_string_lossy(), p.target_name))
}

/// The objects of a run::Variant (run.rs) of the current target: the units its flags reach, each its command
/// replayed with the variant's flags, into the shared object store. A unit compiles again when the sources or
/// headers of the project (the `src` tree hash) or its command changed; the rows go to the variant's own file (the
/// store's tu table stays the main build's). The report and unit -> object path of every unit that compiled.
pub fn ensure_variant(p: &Project, v: &crate::run::Variant, force: bool) -> Result<(Report, HashMap<String, String>), String> {
    let t0 = std::time::Instant::now();
    let root = p.root.to_string_lossy().into_owned();
    let mut rep = Report { target: p.target_name.clone(), ..Default::default() };
    let units = plan::plan(p)?;
    let mine: Vec<(&Tu, Vec<String>)> = units.iter().filter_map(|a| {
        let extra = v.extra(&a.unit);
        (!extra.is_empty()).then_some((a, extra))
    }).collect();
    rep.units = mine.len();
    let tb = p.target.build.clone();
    if !mine.is_empty() && !p.toolchain_available() {
        rep.unavailable = true;
        rep.log.push(format!("build: the client's build is not configured or names no VC6: {} units not compiled", mine.len()));
        return Ok((rep, HashMap::new()));
    }
    let path = variant_rows_path(p, &v.name);
    let old: HashMap<String, VariantRow> = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let tree = p.input_hash("src")?.unwrap_or_default();
    let mut rows: HashMap<String, VariantRow> = HashMap::new();
    let mut stale: Vec<(&Tu, Vec<String>, String, String)> = vec![];
    for (a, extra) in mine {
        let tmp = format!("build\\obj\\tmp\\{}@{}\\{}.obj", a.target, v.name, a.unit);
        let Some(u) = tb.as_ref().and_then(|tb| tb.unit(&a.file)) else { continue };
        let cmd = crate::ninja::compile_command(u, None, &native_path(&format!("{root}/{tmp}")), &extra)?;
        let key = sha256_parts(&[tree.as_str(), cmd.as_str()]);
        match old.get(&a.unit) {
            Some(r) if !force && r.key == key && (!r.ok || Path::new(&obj_path(&root, &r.obj_hash)).exists()) => {
                rows.insert(a.unit.clone(), r.clone());
            }
            _ => stale.push((a, extra, tmp, key)),
        }
    }
    if !stale.is_empty() {
        rep.log.push(format!("build: compiling {} of {} units of variant {} (target {})", stale.len(), rep.units, v.name, p.target_name));
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let results = run_threads(n, &stale, |(a, extra, tmp, _)| -> Result<(crate::vc6::CompileResult, String), String> {
            let tmp_abs = native_path(&format!("{root}/{tmp}"));
            let _ = std::fs::remove_file(&tmp_abs);
            let mut r = compile_as_built(p, a, &a.file, tmp, extra)?;
            r.diags = located(&root, a, std::mem::take(&mut r.diags));
            let h = if r.ok { store_object(&root, &tmp_abs)?.unwrap_or_default() } else { String::new() };
            let _ = std::fs::remove_file(&tmp_abs);
            Ok((r, h))
        });
        for ((a, _, _, key), res) in stale.iter().zip(results) {
            let (res, obj_hash) = res?;
            let ok = res.ok && !obj_hash.is_empty();
            rows.insert(a.unit.clone(), VariantRow { key: key.clone(), obj_hash: obj_hash.clone(), ok, log: res.log.clone() });
            rep.compiled.push(a.unit.clone());
            let errs: Vec<&Diag> = res.diags.iter().filter(|d| d.severity == "error").collect();
            rep.log.push(format!("  {} {}  errors={}{}", if ok { "ok  " } else { "FAIL" }, a.unit, errs.len(),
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

// ------------------------------------------------------------------------------------------------ entry points

/// compile.ensure: (target, units, compiled, failed, removed, ms, unavailable, log lines).
#[allow(clippy::type_complexity)]
pub fn compile_ensure(p: &crate::project::Project, force: bool) -> Result<(String, usize, Vec<String>, Vec<String>, Vec<String>, i64, bool, Vec<String>)> {
    let r = ensure(p, force).map_err(Error::runtime)?;
    Ok((r.target, r.units, r.compiled, r.failed, r.removed, r.ms, r.unavailable, r.log))
}
