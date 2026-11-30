//! The queries: `dcp functions` (one row per function of the target, filtered and ordered as the client asks) and
//! `dcp progress` (how far the target is). dcp ranks nothing on its own: which function is worked on next is the
//! client's choice, made from these rows.
//!
//! A function is every function start of the game code (the layout view's functions and declared starts) and every
//! graded function of the sources. Its columns:
//!   addr, name, unit, file, line      where it is (a function without a source has no file)
//!   source                            none (no source yet) or written
//!   analyzed                          the analyzer has a draft of it
//!   code                              byte, shape, draft, open (not run: its unit has no object), none (no source);
//!                                     a tie-break sensitive function's source-proven grade (tiebreak.rs), `built`
//!                                     the grade its build reached
//!   readable                          readability readable
//!   failing                           the failing rules with their evidence (grade.rs)
//!   dist ins / bytes / size / orig    the instruction and byte distance, our size, the original's size
//!   risk                              the difference class (grades::risk): concrete, draft, shape, proved, byte
//!   attempts, entries, last, note     the journal (journal.rs)

use crate::cliread::{record, Tok};
use crate::error::Result;
use crate::project::Project;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

/// The grades in rank order; `none` (no source) below `open` (not run).
pub const CODES: [&str; 5] = ["none", "open", "draft", "shape", "byte"];

fn code_rank(code: &str) -> usize {
    CODES.iter().position(|c| *c == code).unwrap_or(0)
}

/// One function of the target.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Function {
    pub addr: i64,
    pub name: String,
    pub unit: String,
    pub file: String,
    pub line: i64,
    pub source: bool,
    pub analyzed: bool,
    pub code: String,
    pub built: Option<String>,
    pub readable: bool,
    pub failing: Vec<String>,
    pub ins: Option<i64>,
    pub bytes: Option<i64>,
    pub size: Option<i64>,
    pub orig: Option<i64>,
    pub risk: Option<&'static str>,
    pub attempts: i64,
    pub entries: i64,
    pub last: String,
    pub note: String,
}

impl Function {
    /// The rule ids among the failing lines (the first word, up to a space or a colon), once each.
    pub fn rules(&self) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        for l in &self.failing {
            let k = l.split([' ', ':']).next().unwrap_or("").to_string();
            if !k.is_empty() && !out.contains(&k) {
                out.push(k);
            }
        }
        out
    }

    fn json(&self) -> String {
        let v = json!({"addr": self.addr, "name": self.name, "unit": self.unit, "file": self.file, "line": self.line,
                       "source": if self.source { "written" } else { "none" }, "analyzed": self.analyzed, "code": self.code, "built": self.built,
                       "readable": self.readable, "failing": self.failing, "rules": self.rules(),
                       "dist": {"ins": self.ins, "bytes": self.bytes, "size": self.size, "orig": self.orig},
                       "risk": self.risk, "attempts": self.attempts, "entries": self.entries, "last": self.last, "note": self.note});
        let mut o = String::new();
        crate::store::canon(&mut o, &v);
        o
    }

    fn line_text(&self) -> String {
        let o = |x: Option<i64>| x.map(Tok::I).unwrap_or(Tok::No);
        let rules = self.rules().join(",");
        record(&[("fn", Tok::I(self.addr)), ("name", if self.name.is_empty() { Tok::No } else { Tok::S(self.name.clone()) }),
                 ("unit", if self.unit.is_empty() { Tok::No } else { Tok::S(self.unit.clone()) }), ("code", Tok::S(self.code.clone())),
                 ("readable", Tok::B(self.readable)), ("risk", self.risk.map(|r| Tok::S(r.into())).unwrap_or(Tok::No)),
                 ("ins", o(self.ins)), ("bytes", o(self.bytes)), ("size", o(self.orig.or(self.size))),
                 ("failing", if rules.is_empty() { Tok::No } else { Tok::S(rules) }), ("attempts", Tok::I(self.attempts)),
                 ("file", if self.file.is_empty() { Tok::No } else { Tok::S(format!("{}:{}", self.file, self.line)) })])
    }
}

/// The selection and order of `dcp functions` (the CLI's options, parsed).
#[derive(Clone, Debug, Default)]
pub struct Select {
    pub unit: Option<String>,
    pub range: Option<(i64, i64)>,
    pub code: Vec<String>,
    pub below: Option<String>,
    pub readable: Option<bool>,
    pub failing: Option<String>,
    pub source: Option<bool>,
    pub risk: Option<String>,
    pub attempts: Option<(i64, i64)>,
    pub noted: bool,
    pub shard: Option<(i64, i64)>,
    pub sort: String,
    pub desc: bool,
    pub n: Option<usize>,
    pub count: bool,
    pub json: bool,
}

/// `N`, `N..`, `..M`, `N..M` (inclusive) -> (lo, hi).
pub fn parse_count_range(text: &str) -> Result<(i64, i64), String> {
    let bad = || format!("a count is N, N.., ..M or N..M, not {}", crate::decl::quote_str(text));
    let num = |x: &str, or: i64| -> Result<i64, String> { if x.is_empty() { Ok(or) } else { x.trim().parse().map_err(|_| bad()) } };
    match text.split_once("..") {
        None => {
            let n = num(text, -1)?;
            if n < 0 { Err(bad()) } else { Ok((n, n)) }
        }
        Some((a, b)) => Ok((num(a, 0)?, num(b, i64::MAX)?)),
    }
}

/// The shard of an address among n: a multiplicative hash of the address, stable across versions and projects.
pub fn shard_of(addr: i64, n: i64) -> i64 {
    (((addr as u64 as u32 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) % n.max(1) as u64) as i64
}

impl Select {
    pub fn keeps(&self, f: &Function) -> bool {
        self.unit.as_ref().is_none_or(|u| *u == f.unit)
            && self.range.is_none_or(|(lo, hi)| lo <= f.addr && f.addr < hi)
            && (self.code.is_empty() || self.code.contains(&f.code))
            && self.below.as_ref().is_none_or(|b| code_rank(&f.code) < code_rank(b))
            && self.readable.is_none_or(|r| r == f.readable)
            && self.failing.as_ref().is_none_or(|r| f.failing.iter().any(|l| l.starts_with(r.as_str())))
            && self.source.is_none_or(|s| s == f.source)
            && self.risk.as_ref().is_none_or(|r| f.risk == Some(r.as_str()))
            && self.attempts.is_none_or(|(lo, hi)| lo <= f.attempts && f.attempts <= hi)
            && (!self.noted || f.entries > 0)
            && self.shard.is_none_or(|(k, n)| shard_of(f.addr, n) == k)
    }

    /// The rows kept, in the asked order (ties by address; a row without the sorted value last).
    pub fn apply(&self, rows: &[Function]) -> Vec<Function> {
        let mut out: Vec<Function> = rows.iter().filter(|f| self.keeps(f)).cloned().collect();
        let key = |f: &Function| -> (bool, i64, String) {
            let n = |x: Option<i64>| (x.is_none(), x.unwrap_or(0), String::new());
            match self.sort.as_str() {
                "dist" => n(f.ins),
                "bytes" => n(f.bytes),
                "size" => n(f.orig.or(f.size)),
                "attempts" => n(Some(f.attempts)),
                "unit" => (f.unit.is_empty(), 0, f.unit.clone()),
                "risk" => n(f.risk.map(|r| crate::grades::RISKS.iter().position(|x| *x == r).unwrap_or(0) as i64)),
                _ => (false, 0, String::new()),
            }
        };
        out.sort_by(|a, b| {
            let (ka, kb) = (key(a), key(b));
            // a row without the value stays last either way
            ka.0.cmp(&kb.0).then_with(|| if self.desc { (&kb.1, &kb.2).cmp(&(&ka.1, &ka.2)) } else { (&ka.1, &ka.2).cmp(&(&kb.1, &kb.2)) })
                .then_with(|| if self.desc && self.sort == "addr" { b.addr.cmp(&a.addr) } else { a.addr.cmp(&b.addr) })
        });
        if let Some(n) = self.n {
            out.truncate(n);
        }
        out
    }
}

fn st<'a>(r: &'a Map<String, Value>, k: &str) -> &'a str {
    r.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

/// Every function of the target (module docs), by address.
pub fn functions(p: &Project) -> Result<Vec<Function>> {
    let db = p.store_path();
    crate::storedb::st_open(&db)?;
    let v = crate::layoutview::view_of(p)?;
    let journal = crate::journal::summary(&p.root.to_string_lossy(), &p.target_name);
    let mut out: BTreeMap<i64, Function> = BTreeMap::new();
    // the layout's functions: every start of the game code, its size up to the next start
    let items = v.items_of();
    let mut starts: Vec<i64> = items.iter().filter(|t| t.2 == "func" || t.2 == "start").map(|t| t.0).collect();
    starts.push(v.game.1);
    starts.sort();
    starts.dedup();
    for (lo, ..) in items.iter().filter(|t| t.2 == "func" || t.2 == "start") {
        let k = starts.partition_point(|x| x <= lo);
        let size = starts.get(k).copied().unwrap_or(v.game.1) - lo;
        let unit = v.unit_index(*lo).map(|i| v.units[i].tu.clone()).unwrap_or_default();
        let src = v.sources.get(lo);
        out.insert(*lo, Function { addr: *lo, unit, source: src.is_some(), analyzed: v.drafted.contains(lo), code: "none".into(), size: Some(size),
                                   name: src.and_then(|f| f.s("symbol")).unwrap_or("").to_string(),
                                   file: src.and_then(|f| f.s("file")).unwrap_or("").to_string(),
                                   line: src.and_then(|f| f.value.get("comment").and_then(|x| x.as_i64())).unwrap_or(0), ..Function::default() });
    }
    // the grades of the sourced functions
    for r in crate::grades::function_grades(&db)?.iter() {
        let a = r.get("addr").and_then(|x| x.as_i64()).unwrap_or(0);
        let f = out.entry(a).or_insert_with(|| Function { addr: a, analyzed: v.drafted.contains(&a), ..Function::default() });
        let d = r.get("dist");
        let di = |k: &str| d.and_then(|d| d.get(k)).and_then(|x| x.as_i64());
        f.name = st(r, "name").to_string();
        f.unit = st(r, "unit").to_string();
        f.file = st(r, "file").to_string();
        f.line = r.get("comment").and_then(|x| x.as_i64()).unwrap_or(f.line);
        f.source = true;
        f.code = st(r, "code").to_string();
        if let Some(pv) = r.get("proven").and_then(|x| x.as_str()) {
            f.built = Some(std::mem::replace(&mut f.code, pv.to_string()));
        }
        f.readable = st(r, "readability") == "readable";
        f.failing = r.get("failing").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
        (f.ins, f.bytes, f.orig) = (di("ins"), di("bytes"), di("orig"));
        f.size = di("size").or(f.size);
        f.risk = (f.code != crate::grade::NOT_RUN).then(|| crate::grades::risk(r));
    }
    for f in out.values_mut() {
        if let Some(j) = journal.get(&f.addr) {
            (f.attempts, f.entries, f.last, f.note) = (j.attempts, j.entries, j.last.clone(), j.text.clone());
        }
    }
    Ok(out.into_values().collect())
}

/// `dcp functions`: (the lines, the error, the exit status).
pub fn functions_command(p: &Project, sel: &Select) -> Result<(Vec<String>, Option<String>, i32)> {
    let all = functions(p)?;
    let rows = sel.apply(&all);
    if sel.count {
        return Ok((vec![record(&[("functions", Tok::I(rows.len() as i64))])], None, 0));
    }
    if sel.json {
        return Ok((rows.iter().map(Function::json).collect(), None, 0));
    }
    let mut out = vec![record(&[("target", Tok::S(p.target_name.clone())), ("functions", Tok::I(all.len() as i64)), ("rows", Tok::I(rows.len() as i64))])];
    out.extend(rows.iter().map(|f| format!("  {}", f.line_text())));
    Ok((out, None, 0))
}

// ------------------------------------------------------------------------------------------------ progress

/// The counts of a set of functions: total, per code x readability, the original's bytes.
#[derive(Default)]
struct Counts {
    functions: i64,
    sourced: i64,
    analyzed: i64,
    by_code: BTreeMap<usize, (i64, i64)>, // code rank -> (not readable, readable)
    bytes: i64,
    bytes_byte: i64,
    bytes_readable: i64,
    attempted: i64,
    attempts: i64,
}

impl Counts {
    fn add(&mut self, f: &Function) {
        let b = f.orig.or(f.size).unwrap_or(0);
        self.functions += 1;
        self.sourced += f.source as i64;
        self.analyzed += f.analyzed as i64;
        let e = self.by_code.entry(code_rank(&f.code)).or_default();
        if f.readable { e.1 += 1 } else { e.0 += 1 }
        self.bytes += b;
        self.bytes_byte += if f.code == "byte" { b } else { 0 };
        self.bytes_readable += if f.code == "byte" && f.readable { b } else { 0 };
        self.attempted += (f.attempts > 0) as i64;
        self.attempts += f.attempts;
    }

    fn n(&self, code: &str) -> (i64, i64) {
        self.by_code.get(&code_rank(code)).copied().unwrap_or_default()
    }

    fn done(&self) -> i64 {
        self.n("byte").1
    }

    fn json(&self) -> Value {
        let codes: Map<String, Value> = CODES.iter().map(|c| {
            let (d, r) = self.n(c);
            (c.to_string(), json!({"draft": d, "readable": r}))
        }).collect();
        json!({"functions": self.functions, "sourced": self.sourced, "analyzed": self.analyzed, "code": codes,
               "byte_readable": self.done(), "bytes": self.bytes, "bytes_byte": self.bytes_byte, "bytes_byte_readable": self.bytes_readable,
               "attempted": self.attempted, "attempts": self.attempts})
    }
}

fn pct(a: i64, b: i64) -> String {
    if b <= 0 { "-".into() } else { format!("{:.1}%", a as f64 * 100.0 / b as f64) }
}

/// `dcp progress [--units] [--json]`: one target's state (module docs).
pub fn progress_command(p: &Project, units: bool, as_json: bool) -> Result<Vec<String>> {
    let db = p.store_path();
    let fs = functions(p)?;
    let mut all = Counts::default();
    let mut per: BTreeMap<String, Counts> = BTreeMap::new();
    for f in &fs {
        all.add(f);
        per.entry(f.unit.clone()).or_default().add(f);
    }
    let v = crate::layoutview::view_of(p)?;
    let rows = crate::layoutview::unit_rows(&v);
    let (glo, ghi, _) = v.game;
    let covered: i64 = rows.iter().map(|r| r.hi - r.lo).sum();
    let separated = rows.iter().filter(|r| r.status == "separated").count() as i64;
    let open_units = rows.iter().filter(|r| r.status == "open").count() as i64;
    // the image: bytes per owner class at its support (answers.rs)
    let mut owners: BTreeMap<(String, &'static str), i64> = BTreeMap::new();
    for a in crate::answers::rows(&db, None, None)? {
        *owners.entry((a.owner.clone(), a.support.name())).or_default() += a.hi - a.lo;
    }
    let image: i64 = owners.values().sum();
    let reproduced: i64 = owners.iter().filter(|((_, s), _)| *s == "reproduced").map(|(_, n)| n).sum();
    let findings = crate::storedb::st_findings(&db, None, None)?;
    let mut by_cat: BTreeMap<crate::registry::Category, i64> = BTreeMap::new();
    let mut by_sev: BTreeMap<String, i64> = BTreeMap::new();
    for f in &findings {
        *by_cat.entry(crate::registry::category(&f.1)).or_default() += 1;
        *by_sev.entry(f.0.clone()).or_default() += 1;
    }
    let obligations = crate::decide::obligation_findings(p)?.len() as i64;
    let root = p.root.to_string_lossy().into_owned();
    let debt = crate::grades::debts(&crate::fsmemo::read_text(&crate::project::native_path(&format!("{root}/ledger/grades.tsv"))).unwrap_or_default())
        .into_iter().filter(|d| d.target == p.target_name).count() as i64;
    let unit_info: HashMap<&str, &crate::layoutview::UnitRow> = rows.iter().map(|r| (r.unit.as_str(), r)).collect();
    if as_json {
        let mut v = json!({"target": p.target_name, "functions": all.json(),
                           "layout": {"game": [glo, ghi], "units": rows.len(), "separated": separated, "open": open_units, "unassigned": (ghi - glo) - covered},
                           "image": {"bytes": image, "reproduced": reproduced,
                                     "owners": owners.iter().map(|((o, s), n)| json!({"owner": o, "support": s, "bytes": n})).collect::<Vec<_>>()},
                           "findings": {"category": by_cat.iter().map(|(k, n)| (k.name().to_string(), json!(n))).collect::<Map<_, _>>(),
                                        "severity": by_sev, "obligations": obligations},
                           "debt": debt});
        if units {
            v["units"] = Value::Array(per.iter().map(|(u, c)| {
                let mut x = c.json();
                x["unit"] = json!(u);
                if let Some(r) = unit_info.get(u.as_str()) {
                    x["range"] = json!([r.lo, r.hi]);
                    x["status"] = json!(r.status);
                }
                x
            }).collect());
        }
        let mut o = String::new();
        crate::store::canon(&mut o, &v);
        return Ok(vec![o]);
    }
    let mut out = vec![record(&[("progress", Tok::S(p.target_name.clone())), ("functions", Tok::I(all.functions)),
                                ("byte_readable", Tok::S(format!("{} ({})", all.done(), pct(all.done(), all.functions)))),
                                ("bytes_byte_readable", Tok::S(pct(all.bytes_readable, all.bytes)))])];
    out.push(format!("  {:<10} {:>9} {:>9} {:>9}", "code", "draft", "readable", "total"));
    for c in CODES.iter().rev() {
        let (d, r) = all.n(c);
        if d + r > 0 {
            out.push(format!("  {c:<10} {d:>9} {r:>9} {:>9}", d + r));
        }
    }
    out.push(format!("  {}", record(&[("sourced", Tok::I(all.sourced)), ("without_source", Tok::I(all.functions - all.sourced)),
                                         ("analyzed", Tok::I(all.analyzed)), ("bytes_byte", Tok::S(pct(all.bytes_byte, all.bytes)))])));
    out.push(format!("  {}", record(&[("units", Tok::I(rows.len() as i64)), ("separated", Tok::I(separated)), ("open", Tok::I(open_units)),
                                         ("game", Tok::R(glo, ghi)), ("unassigned", Tok::I((ghi - glo) - covered))])));
    out.push(format!("  {}", record(&[("image_bytes", Tok::S(image.to_string())), ("reproduced", Tok::S(format!("{reproduced} ({})", pct(reproduced, image))))])));
    let cats: Vec<String> = by_cat.iter().map(|(k, n)| format!("{k}={n}")).collect();
    let sevs: Vec<String> = by_sev.iter().map(|(k, n)| format!("{k}={n}")).collect();
    out.push(format!("  findings={}  {}  ({})  obligations={obligations}  debt={debt}", findings.len(), cats.join("  "), sevs.join("  ")));
    out.push(format!("  {}", record(&[("attempted", Tok::I(all.attempted)), ("attempts", Tok::I(all.attempts))])));
    if units {
        for (u, c) in &per {
            let r = unit_info.get(u.as_str());
            out.push(format!("  {}", record(&[("unit", if u.is_empty() { Tok::No } else { Tok::S(u.clone()) }),
                                                 ("range", r.map(|r| Tok::R(r.lo, r.hi)).unwrap_or(Tok::No)),
                                                 ("status", r.map(|r| Tok::S(r.status.clone())).unwrap_or(Tok::No)),
                                                 ("functions", Tok::I(c.functions)), ("sourced", Tok::I(c.sourced)), ("byte", Tok::I(c.n("byte").0 + c.n("byte").1)),
                                                 ("shape", Tok::I(c.n("shape").0 + c.n("shape").1)), ("draft", Tok::I(c.n("draft").0 + c.n("draft").1)),
                                                 ("byte_readable", Tok::I(c.done())), ("attempts", Tok::I(c.attempts))])));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(addr: i64, unit: &str, code: &str, readable: bool, ins: Option<i64>, attempts: i64) -> Function {
        Function { addr, unit: unit.into(), code: code.into(), readable, ins, source: code != "none", attempts, entries: attempts,
                   failing: if code == "draft" { vec!["B1 at +0x10: mov".into(), "Q6 no description".into()] } else { vec![] },
                   risk: (code != "none").then_some(if code == "byte" { "byte" } else { "draft" }), ..Function::default() }
    }

    fn rows() -> Vec<Function> {
        vec![f(0x1000, "a", "byte", true, Some(0), 0), f(0x1010, "a", "draft", false, Some(30), 2), f(0x1020, "a", "shape", true, Some(4), 1),
             f(0x2000, "b", "none", false, None, 0), f(0x2010, "b", "draft", true, Some(9), 0)]
    }

    fn addrs(v: &[Function]) -> Vec<i64> {
        v.iter().map(|f| f.addr).collect()
    }

    #[test]
    fn filters() {
        let r = rows();
        let sel = |f: &dyn Fn(&mut Select)| {
            let mut s = Select { sort: "addr".into(), ..Select::default() };
            f(&mut s);
            addrs(&s.apply(&r))
        };
        assert_eq!(sel(&|s| s.unit = Some("b".into())), [0x2000, 0x2010]);
        assert_eq!(sel(&|s| s.range = Some((0x1010, 0x2000))), [0x1010, 0x1020]);
        assert_eq!(sel(&|s| s.code = vec!["draft".into(), "none".into()]), [0x1010, 0x2000, 0x2010]);
        assert_eq!(sel(&|s| s.below = Some("byte".into())), [0x1010, 0x1020, 0x2000, 0x2010]);
        assert_eq!(sel(&|s| s.below = Some("draft".into())), [0x2000]);
        assert_eq!(sel(&|s| s.readable = Some(false)), [0x1010, 0x2000]);
        assert_eq!(sel(&|s| s.failing = Some("Q6".into())), [0x1010, 0x2010]);
        assert_eq!(sel(&|s| s.source = Some(false)), [0x2000]);
        assert_eq!(sel(&|s| s.risk = Some("byte".into())), [0x1000]);
        assert_eq!(sel(&|s| s.attempts = Some((1, i64::MAX))), [0x1010, 0x1020]);
        assert_eq!(sel(&|s| s.noted = true), [0x1010, 0x1020]);
        assert_eq!(sel(&|s| s.n = Some(2)), [0x1000, 0x1010]);
        // the shards cover every row once
        let mut all: Vec<i64> = (0..3).flat_map(|k| sel(&|s| s.shard = Some((k, 3)))).collect();
        all.sort();
        assert_eq!(all, addrs(&r));
    }

    #[test]
    fn orders() {
        let r = rows();
        let sort = |by: &str, desc: bool| addrs(&Select { sort: by.into(), desc, ..Select::default() }.apply(&r));
        // a row without a distance last, either way
        assert_eq!(sort("dist", false), [0x1000, 0x1020, 0x2010, 0x1010, 0x2000]);
        assert_eq!(sort("dist", true), [0x1010, 0x2010, 0x1020, 0x1000, 0x2000]);
        assert_eq!(sort("attempts", true), [0x1010, 0x1020, 0x1000, 0x2000, 0x2010]);
        assert_eq!(sort("addr", true), [0x2010, 0x2000, 0x1020, 0x1010, 0x1000]);
        assert_eq!(sort("risk", false), [0x1010, 0x1020, 0x2010, 0x1000, 0x2000]);
    }

    #[test]
    fn counts_and_shards() {
        assert_eq!(parse_count_range("3").unwrap(), (3, 3));
        assert_eq!(parse_count_range("2..").unwrap(), (2, i64::MAX));
        assert_eq!(parse_count_range("..4").unwrap(), (0, 4));
        assert_eq!(parse_count_range("1..2").unwrap(), (1, 2));
        assert!(parse_count_range("x").is_err() && parse_count_range("-1").is_err());
        let owners: Vec<i64> = (0..64).map(|i| shard_of(0x401000 + i * 0x10, 4)).collect();
        assert!(owners.iter().all(|&k| (0..4).contains(&k)));
        assert!((0..4).all(|k| owners.contains(&k)));
        assert_eq!(rows()[1].rules(), ["B1", "Q6"]);
    }
}
