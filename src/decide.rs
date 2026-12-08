//! The decisions: a human decision of a decompilation setup that dcp cannot read from the client's build is an
//! **obligation** the tool names when it becomes due, with the evidence it has and the command that declares it.
//! `dcp init` declares nothing; the obligations are computed here from the configuration and the store on every
//! call (never stored, never written by hand), and `dcp findings` lists them as findings of the category
//! `obligation` (check id `O.<id>`). A declaration always carries a reason.
//!
//! The toolchain, the flags, the libraries and the link are the client's build's (ninja.rs): dcp reads them from it
//! and checks them (C.toolchain against the Rich header, S.crt.code places the archives' members, M.flags.probe
//! proves flags); none of them is an obligation. The one obligation:
//!   analyzer             the third-party analyzer for the drafts        dcp analyzer declare ghidra|none
//! It is open while [analyzer] has no reason, a warning: it is due before the first draft is wanted.

use crate::error::{Error, Result};
use crate::cliread::{record, Tok};
use crate::project::{native_path, Project};
use crate::store;
use crate::tomledit::{self, TV};
use crate::toolchain::Install;
use crate::with_db;
use serde_json::Value;

fn err(e: impl std::fmt::Display) -> Error {
    Error::runtime(e.to_string())
}

fn s(x: impl Into<String>) -> Tok {
    Tok::S(x.into())
}

fn os(x: Option<impl Into<String>>) -> Tok {
    x.map(|v| Tok::S(v.into())).unwrap_or(Tok::No)
}

fn name_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

// ------------------------------------------------------------------------------------------------ the obligations

pub struct Obligation {
    pub id: String,
    pub target: Option<String>, // None: the project's (one declaration for every target)
    pub missing: String,        // what a human has to decide
    pub evidence: String,       // what the tool knows so far
    pub resolve: String,        // the command that resolves it
}

impl Obligation {
    /// As a finding: (severity, check id, message); a warning.
    pub fn finding(&self) -> (String, String, String) {
        let mut msg = self.missing.clone();
        if let Some(t) = &self.target {
            msg = format!("target {t}: {msg}");
        }
        if !self.evidence.is_empty() {
            msg.push_str(&format!("; seen: {}", self.evidence));
        }
        msg.push_str(&format!("; declared by: {}", self.resolve));
        ("warn".into(), format!("O.{}", self.id), msg)
    }
}

/// What a project needs for its obligations and the toolchain view: the store, the image, the toolchain the
/// client's build names.
struct Ctx<'a> {
    p: &'a Project,
    db: String,
    img: std::rc::Rc<crate::pe::Image>,
    tc: crate::toolchain::Vc6,
    decl: Value,
}

impl<'a> Ctx<'a> {
    fn new(p: &'a Project) -> Result<Ctx<'a>> {
        let db = p.store_path();
        crate::storedb::st_open(&db)?;
        let img = crate::image(&p.target.path)?;
        Ok(Ctx { p, db, img, tc: crate::toolchain::Vc6, decl: p.toolchain() })
    }

    fn facts(&self, kind: &str, rule: &str) -> Result<store::Claims> {
        let rules = [rule.to_string()];
        with_db(&self.db, |c| store::claims_of(c, &self.db, kind, Some(&rules), |_| true))
    }

    fn rich(&self) -> Result<Option<std::rc::Rc<store::Claim>>> {
        Ok(self.facts("toolchain", "S.rich")?.into_iter().next())
    }

    fn decl_str(&self, k: &str) -> String {
        match &self.decl[k] {
            Value::String(x) => x.clone(),
            Value::Array(a) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "),
            _ => String::new(),
        }
    }

    fn crt_strings(&self) -> Vec<(u32, &'static str)> {
        self.tc.crt_strings(&self.img)
    }

    fn c_toolchain_errors(&self) -> Result<Vec<String>> {
        Ok(crate::storedb::st_findings(&self.db, None, None)?.into_iter().filter(|c| c.1 == "C.toolchain").map(|c| c.4).collect())
    }
}

/// The date (UTC) of a time stamp.
fn utc_date(ts: i64) -> String {
    // the civil date of a day count (Howard Hinnant's days_from_civil, inverted)
    let z = ts.div_euclid(86400) + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn built_at(img: &crate::pe::Image) -> String {
    utc_date(img.timestamp as i64)
}

fn entry_s<'v>(e: &'v Value, k: &str) -> &'v str {
    e.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn entry_i(e: &Value, k: &str) -> i64 {
    e.get(k).and_then(|v| v.as_i64()).unwrap_or(0)
}

fn declare_of(tc: &crate::toolchain::Vc6, e: &Value) -> String {
    tc.declare(entry_s(e, "tool"), entry_s(e, "family"), entry_i(e, "build") as u32)
}

/// One Rich candidate as `dcp toolchain` prints it.
fn candidate_entry(tc: &crate::toolchain::Vc6, e: &Value) -> String {
    let extra = match entry_i(e, "archive_objects") {
        0 => String::new(),
        n => format!(", {n} archive objects"),
    };
    let lang = match entry_s(e, "language") {
        "" => "-",
        l => l,
    };
    format!("{} ({} {lang} x{}{extra})", declare_of(tc, e), entry_s(e, "tool"), entry_i(e, "count"))
}

/// The build a version names ('cl 12.00.9044' -> 9044), None when it names none.
fn named_build(text: &str) -> Option<u32> {
    text.split_whitespace().last()?.rsplit('.').next()?.parse().ok()
}

/// One installation as evidence: its tool versions and which builds of the client's build (or, before the build is
/// configured, which Rich builds) it makes.
fn install_text(inst: &Install, c: &Ctx, rich: Option<&store::Claim>) -> String {
    let vers: Vec<String> = ["cl", "c2", "link"].iter()
        .filter_map(|k| inst.versions.iter().find(|(x, _)| x == k).map(|(_, v)| format!("{k} {v}"))).collect();
    let mut makes = vec![];
    for (key, build) in [("compiler", inst.compiler_build), ("linker", inst.linker_build)] {
        if let Some(want) = named_build(&c.decl_str(key)) {
            if build == Some(want) {
                makes.push(format!("the build's {key}"));
            }
        } else if let (Some(r), Some(b)) = (rich, build) {
            let rich_builds = r.value.get(format!("{key}s")).and_then(|v| v.as_array()).cloned().unwrap_or_default();
            if rich_builds.iter().any(|e| entry_i(e, "build") == b as i64) {
                makes.push(format!("a Rich {key} ({b})"));
            }
        }
    }
    let m = if makes.is_empty() { String::new() } else { format!("; makes {}", makes.join(" and ")) };
    format!("{} ({}{m})", inst.root, vers.join(" "))
}

fn analyzer_obligation(c: &Ctx) -> Result<Option<Obligation>> {
    let p = c.p;
    if !crate::project::reason_of(p.table("analyzer"), "root").is_empty() {
        return Ok(None);
    }
    let az = crate::analyzers::Analyzer::of(p).map_err(crate::project::cfg_err)?;
    let inst = az.available();
    let found = match &inst.reason {
        None => format!("found at {}", inst.at),
        Some(r) => format!("not available: {r}"),
    };
    let n = with_db(&c.db, |db| crate::names::draft_values(db))?.len();
    let written = p.table("analyzer").and_then(|t| t.get("root")).is_some_and(|v| v.as_str() != Some(""));
    let origin = if written { "as dcp init found it" } else { "no [analyzer] root written" };
    Ok(Some(Obligation { id: "analyzer".into(), target: None,
                         missing: "the Ghidra installation whose pseudocode the drafts start from (computed, not confirmed)".into(),
                         evidence: format!("[analyzer] {origin} ({found}); drafts={n}"),
                         resolve: "dcp analyzer declare [root=DIR] [java_home=DIR] --why \"...\"".into() }))
}

/// The open obligations of the current target (the project-wide ones included) as findings: (severity, check id,
/// message).
pub fn obligation_findings(p: &Project) -> Result<Vec<(String, String, String)>> {
    let c = Ctx::new(p)?;
    Ok(analyzer_obligation(&c)?.iter().map(Obligation::finding).collect())
}

// ------------------------------------------------------------------------------------------------ the evidence view

/// `dcp toolchain` of one target: the toolchain of the client's build (root, the compiler and linker builds it
/// makes, the flags of its compiles), the installs found on this machine with the versions they report, the Rich
/// candidates with the build names, the PE linker version and time stamp, the CRT strings, the C.toolchain verdict,
/// the archives of the link line and the members placed, the probe.
pub fn decide_toolchain_view(p: &crate::project::Project) -> Result<Vec<String>> {
    let c = Ctx::new(p)?;
    let tc = &c.tc;
    let img = &c.img;
    let mut out = vec![];
    let probed = c.facts("toolchain", "M.flags.probe")?;
    let mut proven: Vec<String> = probed.iter().filter(|f| f.support == store::REPRODUCED).filter_map(|f| f.s("flag").map(|x| x.to_string())).collect();
    proven.sort();
    out.push(record(&[("target", s(p.target_name.clone())), ("available", Tok::B(p.toolchain_available()))]));
    for k in ["compiler", "linker", "root", "cflags"] {
        let v = c.decl_str(k);
        let reproduced = (k == "cflags" && !proven.is_empty()).then(|| proven.join(","));
        out.push(format!("  {}", record(&[("key", s(k)), ("value", os(Some(v).filter(|v| !v.is_empty()))), ("source", s("build")),
                                          ("reproduced", os(reproduced))])));
    }
    let installs = tc.installs();
    out.push(format!("  installs found={}  (VC6's usual places)", installs.len()));
    let rich = c.rich()?;
    for inst in &installs {
        out.push(format!("    {}", install_text(inst, &c, rich.as_deref())));
    }
    out.push(format!("  {}", record(&[("pe_linker", s(format!("{}.{:02}", img.linker_version.0, img.linker_version.1))), ("built", s(built_at(img))),
                                      ("timestamp", s(format!("{:#010x}", img.timestamp)))])));
    let crt = c.crt_strings();
    out.push(format!("  crt strings={}", crt.len()));
    for (a, t) in &crt {
        out.push(format!("    {a:#010x} {}", crate::decl::quote_str(t)));
    }
    match &rich {
        None => out.push("  rich: no Rich header".into()),
        Some(r) => {
            let level = r.support.name();
            for key in ["compilers", "linkers"] {
                let cands = r.value.get(key).and_then(|v| v.as_array()).cloned().unwrap_or_default();
                out.push(format!("  {} candidates={}  ({level}, {})", &key[..key.len() - 1], cands.len(), r.by));
                for e in &cands {
                    let bn = tc.build_name(entry_s(e, "family"), entry_i(e, "build") as u32);
                    out.push(format!("    {}{}", candidate_entry(tc, e), if bn.is_empty() { String::new() } else { format!("  [{bn}]") }));
                }
            }
            let entries = r.value.get("entries").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            out.push(format!("  rich entries={}", entries.len()));
            for e in &entries {
                out.push(format!("    prodid={:#04x} {:<16} family={:<9} build={:<5} count={:<4} archive_objects={}", entry_i(e, "prodid"), entry_s(e, "tool"),
                                 entry_s(e, "family"), entry_i(e, "build"), entry_i(e, "count"), entry_i(e, "archive_objects")));
            }
        }
    }
    let bad = c.c_toolchain_errors()?;
    out.push(format!("  C.toolchain: {}", if bad.is_empty() { "ok".to_string() } else { format!("{} error(s)", bad.len()) }));
    out.extend(bad.iter().map(|m| format!("    {m}")));
    let names = p.lib_archives().iter().map(|x| name_of(x).to_string()).collect::<Vec<_>>().join(",");
    out.push(format!("  {}", record(&[("archives", s(if names.is_empty() { "none".into() } else { names })), ("source", s("build"))])));
    let mut members: Vec<(String, usize)> = vec![];
    for f in c.facts("unit", "S.crt.code")? {
        let lib = f.s("lib").unwrap_or("").to_string();
        match members.iter_mut().find(|(l, _)| *l == lib) {
            Some(m) => m.1 += 1,
            None => members.push((lib, 1)),
        }
    }
    let placed: Vec<String> = members.iter().map(|(k, v)| format!("{k}={v}")).collect();
    out.push(format!("  libraries placed: {}", if placed.is_empty() { "none".into() } else { placed.join("  ") }));
    if probed.is_empty() {
        out.push("  probe: not run (dcp toolchain probe)".into());
    }
    for f in &probed {
        let level = f.support.name();
        let g = |k: &str| json_tok(f.value.get(k).unwrap_or(&Value::Null));
        out.push(format!("  probe  {}", record(&[("flag", g("flag")), ("group", g("group")), ("anchors", g("anchors")), ("units", g("units")), ("level", s(level))])));
    }
    Ok(out)
}

/// A JSON value as a key=value token (lists joined with commas).
fn json_tok(v: &Value) -> Tok {
    match v {
        Value::Null => Tok::No,
        Value::Bool(b) => Tok::B(*b),
        Value::Number(n) => n.as_i64().map(Tok::I).unwrap_or_else(|| s(n.to_string())),
        Value::String(x) => s(x.clone()),
        Value::Array(a) => {
            let j: Vec<String> = a.iter().map(|x| crate::cliread::tok(&json_tok(x))).collect();
            Tok::S(if j.is_empty() { "-".into() } else { j.join(",") })
        }
        v => s(v.to_string()),
    }
}

// ------------------------------------------------------------------------------------------------ declarations

/// (lines, error, exit code) of a command: the error goes to stderr as `dcp CMD: error`.
type Out = (Vec<String>, Option<String>, i32);

fn refused(msg: impl Into<String>) -> Result<Out> {
    Ok((vec![], Some(msg.into()), 2))
}

fn no_why(why: &Option<String>) -> bool {
    why.as_deref().is_none_or(|w| w.trim().is_empty())
}

const NO_WHY: &str = "a declaration needs its reason: --why \"...\" (the evidence it rests on); nothing written";

/// KEY=VALUE pairs of known keys, in order (a repeated key keeps its first place).
fn parse_pairs(pairs: &[String], known: &[&str]) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = vec![];
    for x in pairs {
        let Some((k, v)) = x.split_once('=') else {
            return Err(format!("{} is not KEY=VALUE (keys: {})", crate::decl::quote_str(x), known.join(", ")));
        };
        let k = k.trim();
        if !known.contains(&k) {
            return Err(format!("unknown key {} (keys: {})", crate::decl::quote_str(k), known.join(", ")));
        }
        match out.iter_mut().find(|(o, _)| o == k) {
            Some(o) => o.1 = v.trim().to_string(),
            None => out.push((k.to_string(), v.trim().to_string())),
        }
    }
    Ok(out)
}


fn config_path(p: &Project) -> String {
    native_path(&p.root.join(crate::project::CONFIG_NAME).to_string_lossy())
}

/// `dcp analyzer declare`: confirm or change Ghidra's installation ([analyzer] root, java_home, timeout) with the reason.
pub fn decide_analyzer_declare(p: &crate::project::Project, pairs: Vec<String>, why: Option<String>) -> Result<Out> {
    if no_why(&why) {
        return refused(NO_WHY);
    }
    let kv = match parse_pairs(&pairs, &["root", "java_home", "timeout"]) {
        Ok(kv) => kv,
        Err(e) => return refused(e),
    };
    let mut vals: Vec<(String, TV)> = vec![];
    for (k, v) in kv {
        vals.push(match k.as_str() {
            "timeout" => match v.parse::<i64>() {
                Ok(n) => (k, TV::I(n)),
                Err(_) => return refused(format!("timeout={v}: not a number of seconds; nothing written")),
            },
            _ => (k, TV::S(v.replace('\\', "/"))),
        });
    }
    let why = why.unwrap_or_default().trim().to_string();
    vals.push(("reason".into(), TV::S(why.clone())));
    tomledit::set_keys(&config_path(p), "analyzer", &vals, None, &[]).map_err(err)?;
    let p = Project::open(&p.root, Some(&p.target_name), &p.core_hash).map_err(crate::project::cfg_err)?;
    let inst = crate::analyzers::Analyzer::of(&p).map_err(crate::project::cfg_err)?.available();
    let mut out = vec![record(&[("declared", s("analyzer")), ("value", s(crate::analyzers::NAME)), ("level", s("declared")), ("where", s("[analyzer]")), ("why", s(why)),
                                ("available", Tok::B(inst.ok())), ("at", if inst.ok() { s(inst.at.clone()) } else { Tok::No })])];
    if let Some(r) = &inst.reason {
        out.push(format!("  {}", record(&[("unavailable", s(r.clone()))])));
    }
    Ok((out, None, 0))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces() {
        assert_eq!(utc_date(0x3f7a8411), "2003-10-01");
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951782400), "2000-02-29");
        assert_eq!(named_build("cl 12.00.9044"), Some(9044));
        assert_eq!(named_build(""), None);
        assert_eq!(parse_pairs(&["a=1".into(), "b = 2".into(), "a=3".into()], &["a", "b"]).unwrap(), [("a".to_string(), "3".to_string()), ("b".into(), "2".into())]);
        assert_eq!(parse_pairs(&["x".into()], &["a"]).unwrap_err(), "'x' is not KEY=VALUE (keys: a)");
        assert_eq!(parse_pairs(&["c=1".into()], &["a", "b"]).unwrap_err(), "unknown key 'c' (keys: a, b)");
    }
}
