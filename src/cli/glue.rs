//! What the commands share: the project of the command line, the rule refresh, the compile, the build of a target.

use super::Io;
use crate::cliread::{record, Tok};
use crate::error::{Error, Result};
use crate::project::Project;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Instant, SystemTime};

/// The global options of the command line: the project root and the selected target.
#[derive(Clone, Default)]
pub struct Sel {
    pub root: Option<String>,
    pub target: Option<String>,
}

/// The store files this process has open, by path: (size-independent identity) — a store deleted and made again
/// is closed and opened afresh (a daemon keeps its connections across requests).
static OPEN: Mutex<Option<HashMap<String, Option<SystemTime>>>> = Mutex::new(None);

fn identity(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.created().ok())
}

/// The project (`target`: else the selected one, else the default), its file memo attached and its store open.
pub fn open(sel: &Sel, target: Option<&str>) -> Result<Project> {
    crate::timing::phase("open", || {
        let p = Project::find(sel.root.as_deref(), target.or(sel.target.as_deref()))?;
        crate::fsmemo::attach(&p.root.to_string_lossy());
        let db = p.store_path();
        let id = identity(&db);
        // the lock only around the map: a store's open (its schema checked, a new one made) runs outside it, so
        // the opens of other stores (the daemon's requests, the tests' threads) do not wait on each other
        let known = OPEN.lock().unwrap().as_ref().and_then(|m| m.get(&db).cloned());
        if known.is_none() || known != Some(id) || id.is_none() {
            crate::storedb::st_close(&db);
        }
        crate::storedb::st_open(&db)?;
        let now = identity(&db);
        OPEN.lock().unwrap().get_or_insert_with(HashMap::new).insert(db, now);
        Ok(p)
    })
}

/// The project without a store (the configuration only): root and targets.
pub fn config(sel: &Sel, target: Option<&str>) -> Result<Project> {
    let p = Project::find(sel.root.as_deref(), target.or(sel.target.as_deref()))?;
    crate::fsmemo::attach(&p.root.to_string_lossy());
    Ok(p)
}

/// Refresh the rules of the project's target (nothing changed: nothing runs); `rules: N ran of M, X ms (target T)`
/// on stderr when one ran or `verbose` (with a line per rule).
pub fn refresh(io: &mut Io, p: &Project, verbose: bool, force: bool) -> Result<Vec<crate::engine::Result_>> {
    let t0 = Instant::now();
    crate::fsmemo::new_epoch();
    if force {
        crate::fsmemo::forget_all(); // a forced refresh trusts no persisted hash
    }
    for name in ["src", "decl"] {
        p.forget_input(name); // a command may have written either since its last refresh; the file memo keeps the rehash cheap
    }
    let res = crate::timing::phase("refresh", || crate::engine::engine_run(p, None, force))?;
    for r in &res {
        if r.ran && r.waiting.is_empty() {
            crate::timing::add("refresh.rules", r.ms as f64);
            crate::timing::add(&format!("rule.{}", r.rule), r.ms as f64);
            crate::timing::add(&format!("rule.{}.run", r.rule), r.ms_run);
            crate::timing::add(&format!("rule.{}.record", r.rule), r.ms_rec);
        }
        if verbose && r.ran {
            if r.waiting.is_empty() {
                io.warn(&format!("ran {}: {} claims, {} findings, {} ms", r.rule, r.facts, r.conflicts, r.ms));
            } else {
                io.warn(&format!("waiting {}: {}", r.rule, r.waiting.join(", ")));
            }
        }
    }
    // a unit dcp rewrote, compiled now: a function of it that fell is said loudly (written.rs)
    for l in crate::written::falls(&p.root, &p.target_name, &p.store_path()) {
        io.warn(&l);
    }
    let ran = res.iter().filter(|r| r.ran).count();
    if verbose || ran > 0 {
        io.warn(&format!("rules: {ran} ran of {}, {} ms (target {})", res.len(), t0.elapsed().as_millis(), p.target_name));
    }
    Ok(res)
}

/// The project, refreshed.
pub fn refreshed(io: &mut Io, sel: &Sel, target: Option<&str>) -> Result<Project> {
    let p = open(sel, target)?;
    refresh(io, &p, false, false)?;
    Ok(p)
}

/// What a compile did: (units, compiled, removed, ms).
#[derive(Clone, Default)]
pub struct Compiled {
    pub names: Vec<String>, // the units compiled
    pub units: i64,
    pub compiled: i64,
    pub removed: i64,
    pub ms: i64,
    pub changes: Vec<String>, // the grade changes the compile made (grades::grade_changes), falls first
}

/// Bring the objects of the target up to date (compile.rs); the inputs the compile changed are forgotten. `log`:
/// print the compile's lines.
pub fn ensure(io: &mut Io, p: &Project, log: bool, force: bool) -> Result<Compiled> {
    let (_, units, compiled, _failed, removed, _pre, ms, _unavailable, lines) = crate::compile::compile_ensure(p, force, None)?;
    for name in ["objects", "src", "decl"] {
        p.forget_input(name);
    }
    if log {
        for l in &lines {
            io.say(l);
        }
    }
    Ok(Compiled { names: compiled.clone(), units: units as i64, compiled: compiled.len() as i64, removed: removed.len() as i64, ms, changes: vec![] })
}

/// A project that lints (a `dcp lint` ran before, libclang is there): lint the units that changed since, before the
/// refresh, so the one refresh of a build sees the objects and the lint together.
pub fn lint_built(p: &Project) -> Result<()> {
    if crate::matchcmd::lint_plan(p)?.0 == "lint" {
        crate::timing::phase("lint", || crate::matchcmd::lint_command(p))?;
    }
    Ok(())
}

/// The raises a build names one by one (the falls are named every one).
pub const RAISED_SHOWN: usize = 20;

/// Compile the stale units of one target and refresh its rules: (project, compile report with the grade changes
/// against the store's grades before it).
pub fn build_target(io: &mut Io, sel: &Sel, target: Option<&str>, quiet: bool, force: bool) -> Result<(Project, Compiled)> {
    let p = open(sel, target)?;
    let before = crate::grades::grade_snapshot(&p.store_path());
    let mut rep = ensure(io, &p, !quiet, force)?;
    lint_built(&p)?;
    refresh(io, &p, false, false)?;
    rep.changes = crate::grades::grade_changes(&before, &crate::grades::grade_snapshot(&p.store_path()), RAISED_SHOWN);
    Ok((p, rep))
}

/// Whether the target was built before (a `build` fact in its store).
pub fn has_build(p: &Project) -> Result<bool> {
    Ok(!crate::storedb::st_facts(&p.store_path(), Some("build"), None, None, None)?.is_empty())
}

/// The project after an edit of the sources: the stale units compiled (when the toolchain is installed and the
/// target was built: the objects must define the new names) and the rules refreshed. `p`: a project the command
/// opened already (its inputs are hashed afresh: refresh forgets src and decl).
pub fn rebuilt(io: &mut Io, sel: &Sel, p: Option<&Project>) -> Result<()> {
    if let Some(p) = p {
        if p.toolchain_available() && has_build(p)? {
            ensure(io, p, false, false)?;
            lint_built(p)?;
        }
        refresh(io, p, false, false)?;
        return Ok(());
    }
    let p = open(sel, None)?;
    if p.toolchain_available() && has_build(&p)? {
        build_target(io, sel, None, true, false)?;
    } else {
        refresh(io, &p, false, false)?;
    }
    Ok(())
}

/// The targets a command runs on: --all-targets: every target in config order; else the selected one (None: the
/// default).
pub fn target_names(sel: &Sel, all_targets: bool) -> Result<Vec<Option<String>>> {
    if all_targets {
        if sel.target.is_some() {
            return Err(Error::config("--all-targets and --target exclude each other"));
        }
        let p = Project::find(sel.root.as_deref(), None)?;
        return Ok(p.targets.iter().map(|t| Some(t.name.clone())).collect());
    }
    Ok(vec![sel.target.clone()])
}

/// --target NAME, else every target in config order.
pub fn every_target(sel: &Sel) -> Result<Vec<String>> {
    if let Some(t) = &sel.target {
        return Ok(vec![t.clone()]);
    }
    Ok(Project::find(sel.root.as_deref(), None)?.targets.iter().map(|t| t.name.clone()).collect())
}

pub fn s(x: impl Into<String>) -> Tok {
    Tok::S(x.into())
}

/// A record line (key=value tokens).
pub fn rec(kv: &[(&str, Tok)]) -> String {
    record(kv)
}
