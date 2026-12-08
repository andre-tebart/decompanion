//! M.compile: the match rule of the build.

use crate::error::{Error, Result};
use crate::compile::{obj_path, tu_rows_of};
use crate::plan;
use crate::project::Project;
use crate::rules::Ctx;
use crate::store::{Out, OBSERVED};
use rusqlite::Connection;
use serde_json::json;
use std::collections::BTreeMap;

fn project_of(ctx: &Ctx) -> Result<Project> {
    Project::open(std::path::Path::new(&ctx.root), Some(&ctx.inputs.target), "").map_err(Error::runtime)
}

/// M.compile: one `build` fact per translation unit of the current target (its compile's outcome), the gate errors
/// of a failed, uncompiled or stale unit, an override without a reason, and M.gen (the object against the
/// address comments).
pub fn m_compile(ctx: &Ctx, db: &Connection, out: &mut Out) -> Result<()> {
    let p = project_of(ctx)?;
    let img = crate::image(&ctx.image)?;
    let (base, end) = (img.base as i64, img.end() as i64);
    let in_image = |a: i64| base <= a && a < end;
    let err = |e: String| Error::runtime(e);
    let available = p.toolchain_available();
    let rows = tu_rows_of(db).map_err(|e| Error::runtime(e.to_string()))?;
    let root = p.root.to_string_lossy().into_owned();
    for a in plan::plan(&p).map_err(err)?.iter() {
        let at = a.first_addr().filter(|&x| in_image(x)).unwrap_or(base);
        let flags = plan::unit_flags(&p, &a.target, &a.unit).unwrap_or_default();
        let Some(row) = rows.get(&a.unit) else {
            let mut v = json!({"tu": a.unit, "ok": false, "stale": true, "errors": ["not compiled"], "warnings": 0, "functions": a.functions.len()});
            if let Some(k) = a.order {
                v["order"] = json!(k);
            }
            out.claim(at, at + 1, "build", v, OBSERVED);
            if available {
                out.finding("error", "M.compile.stale", at, at + 1, format!("unit {} is not compiled (dcp build)", a.unit), "");
            } else {
                out.finding("warn", "M.compile.stale", at, at + 1, format!("unit {} is not compiled: the client's build is not configured or its toolchain is not \
                                                                      installed (root {})", a.unit, p.toolchain_root().as_deref().unwrap_or("none")), "");
            }
            continue;
        };
        let errors: Vec<String> = row.diags.iter().filter(|d| d.2 == "error")
            .map(|(f, l, sev, code, msg)| if f.is_empty() { format!("{sev} {code}: {msg}") } else { format!("{f}({l}): {sev} {code}: {msg}") }).collect();
        let warnings = row.diags.iter().filter(|d| d.2 == "warning").count();
        let stale = row.src_hash != a.src_hash || row.flags != flags;
        let mut v = json!({"tu": a.unit, "ok": row.ok, "stale": stale, "flags": row.flags.join(" "), "warnings": warnings,
                           "functions": a.functions.len(), "file": a.file});
        if let Some(k) = a.order {
            v["order"] = json!(k); // the build's link order
        }
        if row.ok {
            v["obj"] = json!(row.obj_hash.chars().take(16).collect::<String>());
        }
        if !errors.is_empty() {
            v["errors"] = json!(errors.iter().take(20).collect::<Vec<_>>());
        }
        out.claim(at, at + 1, "build", v, OBSERVED);
        if !row.ok {
            let trimmed = row.log.trim();
            let last = trimmed.lines().last().filter(|_| !trimmed.is_empty()).unwrap_or("no diagnostics");
            let why = if errors.is_empty() { last.to_string() } else { errors.iter().take(3).cloned().collect::<Vec<_>>().join("; ") };
            out.finding("error", "M.compile", at, at + 1, format!("unit {} does not compile: {why}", a.unit), "");
            continue;
        } else if stale {
            out.finding("warn", "M.compile.stale", at, at + 1, format!("unit {} changed since its compile (dcp build)", a.unit), "");
        }
        let Ok(data) = std::fs::read(obj_path(&root, &row.obj_hash)) else { continue };
        let Ok(obj) = crate::coff::Obj::parse(&data) else { continue };
        let mut defined: BTreeMap<String, String> = BTreeMap::new();
        for k in obj.functions() {
            let name = &obj.symbols[k].name;
            defined.entry(crate::coff::undecorate(name)).or_insert_with(|| name.clone());
        }
        let mut ours: BTreeMap<&str, Option<i64>> = BTreeMap::new();
        for (addr, name) in &a.functions {
            ours.entry(name.as_str()).or_insert(*addr);
        }
        for (name, raw) in &defined {
            if !ours.contains_key(name.as_str()) {
                out.finding("error", "M.gen", at, at + 1,
                             format!("unit {}: the object defines {name} ({raw}), no address comment of the target in {} does", a.unit, a.file), "");
            }
        }
        for (name, addr) in &ours {
            let where_ = addr.filter(|&x| in_image(x)).unwrap_or(at);
            if !defined.contains_key(*name) {
                out.finding("error", "M.gen", where_, where_ + 1,
                             format!("{}: the object of unit {} defines no function {name} (dropped by the compiler as an unreferenced static, or not parsed as a definition)",
                                     a.file, a.unit), "");
            }
        }
    }
    Ok(())
}
