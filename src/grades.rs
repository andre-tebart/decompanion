//! The grades as the commands read them (the `grade` facts of G.grade): the function and unit grade rows, the
//! grade changes of a build, the difference class of a function (`risk`), and the baseline.
//!
//! The baseline ledger/grades.tsv: target, address, name, unit, code, accepted (a header line; sorted by target in
//! config order, then address). Older files are read and written in this form on the next promote: a `readability`
//! column after `code` (a second grade that is gone; an accepted note's `code+readability` grades read as their
//! code), a `level` column before `accepted` (a file written before the journal), a code `shape` (a grade between
//! draft and byte that is gone) as draft.

use crate::error::Result;
use crate::store;
use crate::with_db;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::rc::Rc;

pub const HEADER: &str = "target\taddress\tname\tunit\tcode\taccepted";

fn rank(code: &str) -> Option<usize> {
    let code = crate::grade::code_of(code);
    crate::grade::CODE.iter().position(|c| *c == code)
}

type Row = Map<String, Value>;

fn s<'a>(r: &'a Row, k: &str) -> &'a str {
    r.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

/// The function grade rows (the value with addr and by), by address.
pub fn function_grades(db: &str) -> Result<Rc<Vec<Row>>> {
    store::derived(db, "grades.function", || function_rows(db))
}

/// One grade row of an object: its experiment (`code`: the outcome, `failing`), the experiment's claim at (lo, hi)
/// by producer.
fn grade_rows(db: &str, of: &str) -> Result<Vec<(i64, i64, String, Row)>> {
    let exps = with_db(db, |c| store::claims_of(c, db, "experiment", None, |f| f.s("of") == Some(of)))?;
    Ok(exps.iter().map(|f| {
        let mut m = f.value.as_object().cloned().unwrap_or_default();
        if let Some(o) = m.remove("outcome") {
            m.insert("code".into(), o);
        }
        (f.lo, f.hi, f.by.clone(), m)
    }).collect())
}

fn function_rows(db: &str) -> Result<Vec<Row>> {
    let mut out: Vec<Row> = grade_rows(db, "function")?.into_iter().map(|(lo, _, by, mut m)| {
        m.insert("addr".into(), Value::from(lo));
        m.insert("by".into(), Value::String(by));
        m
    }).collect();
    out.sort_by_key(|r| r["addr"].as_i64());
    Ok(out)
}

/// The function grades of a store as they stand (no refresh): address -> (name, unit, code); empty for a store
/// without grades (a first build).
pub fn grade_snapshot(db: &str) -> std::collections::BTreeMap<i64, [String; 3]> {
    if !std::path::Path::new(db).is_file() {
        return Default::default();
    }
    let rows = function_grades(db).map(|r| r.to_vec()).unwrap_or_default();
    rows.iter().filter_map(|r| Some((r.get("addr")?.as_i64()?, [s(r, "name"), s(r, "unit"), s(r, "code")].map(String::from))))
        .collect()
}

/// The grade changes between two snapshots (grade_snapshot), falls first: `fell: 0x00401000 NAME byte -> draft
/// (unit U)`, then `raised: ..` (a byte fall that a raise elsewhere hides in the totals is still named). A function
/// new in `after` is no change; one gone from it fell to none. Raises beyond `max_raised` are counted, never a fall.
pub fn grade_changes(before: &std::collections::BTreeMap<i64, [String; 3]>, after: &std::collections::BTreeMap<i64, [String; 3]>,
                     max_raised: usize) -> Vec<String> {
    if before.is_empty() {
        return vec![];
    }
    let (mut fell, mut raised) = (vec![], vec![]);
    for (a, [name, unit, was]) in before {
        match after.get(a) {
            None => fell.push(format!("fell: {a:#010x} {name} {was} -> none (unit {unit}): no grade any more")),
            Some([_, nunit, now]) if now != was => {
                if at_least(now, was) {
                    raised.push(format!("raised: {a:#010x} {name} {was} -> {now} (unit {nunit})"));
                } else {
                    fell.push(format!("fell: {a:#010x} {name} {was} -> {now} (unit {nunit})"));
                }
            }
            Some(_) => {}
        }
    }
    let more = raised.len().saturating_sub(max_raised);
    raised.truncate(max_raised);
    fell.extend(raised);
    if more > 0 {
        fell.push(format!("raised: {more} more"));
    }
    fell
}

pub fn unit_grades(db: &str) -> Result<Rc<Vec<Row>>> {
    store::derived(db, "grades.unit", || unit_rows(db))
}

fn unit_rows(db: &str) -> Result<Vec<Row>> {
    let mut out: Vec<Row> = grade_rows(db, "unit")?.into_iter().map(|(lo, hi, _, mut m)| {
        m.insert("lo".into(), Value::from(lo));
        m.insert("hi".into(), Value::from(hi));
        m
    }).collect();
    out.sort_by_key(|r| r["lo"].as_i64());
    Ok(out)
}

/// The difference classes of a function (`risk`), the riskiest first.
pub const RISKS: [&str; 3] = ["concrete", "draft", "byte"];

/// A function's difference class from its grade row: `concrete` a function whose grade names a meaning difference (a
/// reference that differs and does not only cross (an address where the original has a number among them), a census or an
/// addrnum line), `draft` any other draft, `byte`
/// one whose code matches.
pub fn risk(r: &Row) -> &'static str {
    let failing: Vec<&str> = r.get("failing").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    let meaning = failing.iter().any(|l| {
        let reference = ["M8 at", "M9 at", "M10 at", "M.addrconst at"].iter().any(|m| l.contains(m)) && !l.contains(crate::refcheck::CROSSED.trim_start()) && !l.contains("open:");
        reference || l.starts_with("census:") || l.starts_with("addrnum:")
    });
    match s(r, "code") {
        "byte" if !meaning => "byte",
        _ if meaning => "concrete",
        _ => "draft",
    }
}

/// 'k/N' -> (k, N); 'off' -> None.
pub fn parse_shard(text: &str) -> Result<Option<(i64, i64)>, String> {
    let t = text.trim();
    if t == "off" {
        return Ok(None);
    }
    let bad = || format!("a shard is k/N with 0 <= k < N (or off), not {}", crate::decl::quote_str(t));
    let (k, n) = t.split_once('/').ok_or_else(bad)?;
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    if !digits(k) || !digits(n) {
        return Err(bad());
    }
    let (k, n): (i64, i64) = (k.parse().map_err(|_| bad())?, n.parse().map_err(|_| bad())?);
    if !(0 <= k && k < n) {
        return Err(bad());
    }
    Ok(Some((k, n)))
}

// ------------------------------------------------------------------------------------------------ the baseline

/// One baseline entry: name, unit, code, accepted.
#[derive(Clone, Default)]
pub struct Entry {
    pub name: String,
    pub unit: String,
    pub code: String,
    pub accepted: String,
}

/// (target, address) -> entry of a ledger/grades.tsv text, in file order (a later line of one key replaces the
/// earlier one in its place).
pub fn parse_baseline(text: &str) -> Vec<((String, i64), Entry)> {
    let mut out: Vec<((String, i64), Entry)> = vec![];
    // the columns an older file has after `code` that are gone: a `readability` column, a `level` column (a file
    // written before the journal) before `accepted`; its header names them, without a header a line of 7 columns
    // has the first, one of 8 both
    let mut gone: Option<usize> = None;
    for line in text.lines() {
        if line.starts_with("target\t") {
            gone = Some(line.split('\t').filter(|c| matches!(*c, "readability" | "level")).count());
            continue;
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut f: Vec<&str> = line.split('\t').collect();
        let n = gone.unwrap_or(f.len().saturating_sub(6).min(2)).min(f.len().saturating_sub(5));
        f.drain(5..5 + n);
        while f.len() < 6 {
            f.push("");
        }
        let Some(a) = crate::layout::int16(f[1]) else { continue };
        let e = Entry { name: f[2].into(), unit: f[3].into(), code: crate::grade::code_of(f[4]).into(), accepted: note_read(f[5]) };
        let key = (f[0].to_string(), a);
        match out.iter_mut().find(|x| x.0 == key) {
            Some(x) => x.1 = e,
            None => out.push((key, e)),
        }
    }
    out
}

/// What fell from a baseline entry to the current code grade (None: the function has no grade any more).
pub fn falls(base: &Entry, now: Option<&str>) -> Vec<String> {
    let Some(code) = now else {
        return vec![format!("graded {} in the baseline, no grade now (its source is gone?)", base.code)];
    };
    match (rank(&base.code), rank(code)) {
        (Some(b), Some(n)) if n < b => vec![format!("code {} -> {code}", base.code)],
        _ => vec![],
    }
}

/// A note's grade as it reads now: the code of an older `code+readability` (the second grade is gone), a `shape`
/// as draft (grade::code_of).
fn grade_read(g: &str) -> String {
    crate::grade::code_of(g.split_once('+').map(|x| x.0).unwrap_or(g)).to_string()
}

/// A code grade at or above `grade` (a note's grade, grade_read).
pub fn at_least(code: &str, grade: &str) -> bool {
    rank(code).map(|x| x as i64).unwrap_or(-1) >= rank(&grade_read(grade)).map(|x| x as i64).unwrap_or(-1)
}

/// The accepted column, a debt item: `byte -> draft at 897b411: why`,
/// with ` [waits for: what]` when it names what it waits for (whitespace runs as one space). The commit is the last
/// witness: the source that reproduced the higher grade.
pub fn accept_note(before: &str, after: &str, commit: &str, why: &str) -> String {
    format!("{before} -> {after} at {commit}: {}", why.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// A debt item's note with what it waits for.
pub fn debt_note(before: &str, after: &str, commit: &str, why: &str, waits_for: &str) -> String {
    let w = waits_for.split_whitespace().collect::<Vec<_>>().join(" ");
    let note = accept_note(before, after, commit, why);
    if w.is_empty() { note } else { format!("{note} [waits for: {w}]") }
}

static ACCEPTED: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^(\w+(?:\+\w+)?) -> (\w+(?:\+\w+)?) at (\S+): (.*?)(?: \[waits for: (.*)\])?$").unwrap());

/// An accepted column as it reads now: a note's grades as grade_read reads them (an older note's `code+readability`
/// as its code), any other text as it is.
fn note_read(note: &str) -> String {
    match ACCEPTED.captures(note) {
        Some(c) => debt_note(&grade_read(&c[1]), &grade_read(&c[2]), &c[3], &c[4], c.get(5).map(|m| m.as_str()).unwrap_or("")),
        None => note.to_string(),
    }
}

/// The grade an accepted fall came from (None for an empty or unreadable column).
pub fn note_from(note: &str) -> Option<String> {
    ACCEPTED.captures(note).map(|c| grade_read(&c[1]))
}

/// One debt item of the baseline: a declared regression with its last witness.
#[derive(Clone, Debug, PartialEq)]
pub struct Debt {
    pub target: String,
    pub addr: i64,
    pub name: String,
    pub was: String,
    pub now: String,
    /// the commit whose source reproduced `was`
    pub witness: String,
    pub why: String,
    pub waits_for: String,
}

/// The debt items of a baseline text, in file order (an accepted column that does not parse is listed with its text
/// as the reason).
pub fn debts(text: &str) -> Vec<Debt> {
    parse_baseline(text).into_iter().filter(|x| !x.1.accepted.is_empty()).map(|((t, a), e)| match ACCEPTED.captures(&e.accepted) {
        Some(c) => Debt { target: t, addr: a, name: e.name.clone(), was: grade_read(&c[1]), now: grade_read(&c[2]), witness: c[3].into(), why: c[4].into(),
                          waits_for: c.get(5).map(|m| m.as_str().to_string()).unwrap_or_default() },
        None => Debt { target: t, addr: a, name: e.name.clone(), was: String::new(), now: e.code.clone(), witness: String::new(),
                       why: e.accepted.clone(), waits_for: String::new() },
    }).collect()
}

fn render(rows: &[(String, i64, Entry)]) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    for (t, a, r) in rows {
        out.push_str(&[t.as_str(), &format!("{a:#010x}"), &r.name, &r.unit, &r.code, &r.accepted].join("\t"));
        out.push('\n');
    }
    out
}

fn entry_of(r: &Row) -> Entry {
    Entry { name: s(r, "name").into(), unit: s(r, "unit").into(), code: s(r, "code").into(), accepted: String::new() }
}

/// ledger/grades.tsv from the current grades of every target ((name, store) in config order). An accepted column
/// of the old text is kept while the function stays below the grade it fell from; with accept_falls every fall
/// against the old text is written with a note `.. at COMMIT: promote --accept-falls`.
pub fn baseline_text(targets: &[(String, String)], old: &str, accept_falls: bool, commit: &str) -> Result<String> {
    let base = parse_baseline(old);
    let mut rows = vec![];
    for (t, db) in targets {
        for r in function_grades(db)?.iter() {
            let a = r["addr"].as_i64().unwrap_or(0);
            let mut e = entry_of(&r);
            if let Some((_, o)) = base.iter().find(|x| x.0 .0 == *t && x.0 .1 == a) {
                let src = note_from(&o.accepted);
                if let Some(g) = &src {
                    if !at_least(&e.code, g) {
                        e.accepted = o.accepted.clone();
                    }
                }
                if accept_falls && !falls(o, Some(&e.code)).is_empty() {
                    e.accepted = accept_note(&src.unwrap_or_else(|| o.code.clone()), &e.code, commit, "promote --accept-falls");
                }
            }
            rows.push((t.clone(), a, e));
        }
    }
    Ok(render(&rows))
}

/// The functions of a target's grades whose experiment did not run (their unit has no object): (unit, count).
pub fn not_run(db: &str) -> Result<Vec<(String, usize)>> {
    let mut out: Vec<(String, usize)> = vec![];
    for r in function_grades(db)?.iter().filter(|r| s(r, "code") == crate::grade::NOT_RUN) {
        match out.iter_mut().find(|x| x.0 == s(r, "unit")) {
            Some(x) => x.1 += 1,
            None => out.push((s(r, "unit").to_string(), 1)),
        }
    }
    Ok(out)
}

/// The falls of a target's function grades against a baseline text. A code fall the declaration set made (a
/// function whose own text is the same since the baseline's commit and still reaches its grade under a swept
/// declaration set: tiebreak::declaration_move) is none when
/// `root` is given (the baseline is the checkout's ledger/grades.tsv).
pub fn regressions(root: Option<&str>, target: &str, db: &str, text: &str) -> Result<Vec<String>> {
    let mut base: Vec<(i64, Entry)> = parse_baseline(text).into_iter().filter(|x| x.0 .0 == target).map(|x| (x.0 .1, x.1)).collect();
    base.sort_by_key(|x| x.0);
    let now: std::collections::HashMap<i64, Row> = function_grades(db)?.iter().cloned().map(|r| (r["addr"].as_i64().unwrap_or(0), r)).collect();
    let mut out = vec![];
    let mut changes: Option<Option<crate::cause::Changes>> = None;
    let mut files: Option<HashMap<String, crate::compile::TuKeys>> = None;
    for (a, r) in base {
        let row = now.get(&a);
        let n = row.map(|x| s(x, "code"));
        for what in falls(&r, n) {
            let tb = row.and_then(|x| x.get("tiebreak")).filter(|t| t.is_object());
            if let (Some(tb), true, Some(root)) = (tb, what.starts_with("code "), root) {
                let ch = changes.get_or_insert_with(|| crate::cause::Changes::since_baseline(root));
                let fs = files.get_or_insert_with(|| crate::compile::tu_keys(db).unwrap_or_default());
                let unit = row.map(|x| s(x, "unit")).unwrap_or("");
                if let (Some(ch), Some(k)) = (ch.as_ref(), fs.get(unit)) {
                    let now = crate::tiebreak::inputs_of(&k.src_hash, &k.flags_hash, &k.include_hash);
                    if crate::tiebreak::declaration_move(root, ch, tb, &k.amalg, &r.code, &now).is_some() {
                        continue;
                    }
                }
            }
            out.push(format!("{a:#010x} {}: {what}", r.name));
        }
    }
    Ok(out)
}

/// git's answer in a checkout, '' when git fails.
fn git(root: &str, args: &[&str]) -> String {
    match std::process::Command::new("git").args(args).current_dir(root).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => String::new(),
    }
}

// ------------------------------------------------------------------------------------------------ the baseline ledger

/// The baseline text with one function's entry lowered to `code` and its accepted column set.
pub fn grades_accept(text: &str, target: &str, addr: i64, code: &str, note: &str) -> String {
    let rows: Vec<(String, i64, Entry)> = parse_baseline(text).into_iter().map(|((t, a), mut e)| {
        if t == target && a == addr {
            e.code = code.into();
            e.accepted = note.into();
        }
        (t, a, e)
    }).collect();
    render(&rows)
}

pub fn grades_regressions(target: &str, db: &str, text: &str) -> Result<Vec<String>> {
    regressions(None, target, db, text)
}

/// The short hash of HEAD ('-' outside a git checkout).
pub fn grades_commit_of(root: &str) -> String {
    let h = git(root, &["rev-parse", "--short", "HEAD"]).trim().to_string();
    if h.is_empty() { "-".into() } else { h }
}

/// ledger/grades.tsv at a git revision ('' when it has none).
pub fn grades_baseline_at(root: &str, rev: &str) -> String {
    git(root, &["show", &format!("{rev}:ledger/grades.tsv")])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A build names every grade change since the grades it found: a byte fall hidden in the totals by a raise
    /// elsewhere is named, the raises are capped.
    #[test]
    fn grade_changes_name_the_falls() {
        let g = |rows: &[(i64, &str, &str)]| -> std::collections::BTreeMap<i64, [String; 3]> {
            rows.iter().map(|&(a, n, c)| (a, [n.to_string(), "u".to_string(), c.to_string()])).collect()
        };
        let before = g(&[(0x1000, "a", "byte"), (0x2000, "b", "draft"), (0x3000, "c", "draft"), (0x4000, "d", "draft"), (0x5000, "e", "draft")]);
        let after = g(&[(0x1000, "a", "draft"), (0x2000, "b", "byte"), (0x3000, "c", "draft"), (0x4000, "d", "byte"), (0x6000, "new", "draft")]);
        let ch = grade_changes(&before, &after, 1);
        assert_eq!(ch, vec![
            "fell: 0x00001000 a byte -> draft (unit u)".to_string(),
            "fell: 0x00005000 e draft -> none (unit u): no grade any more".to_string(),
            "raised: 0x00002000 b draft -> byte (unit u)".to_string(),
            "raised: 1 more".to_string(),
        ]);
        assert!(grade_changes(&Default::default(), &after, 9).is_empty(), "a first build names nothing");
    }

    #[test]
    fn debt_items() {
        // a debt item names the grade before, the witness, why and (when given) what it waits for
        let a = debt_note("byte", "draft", "abc1234", "a tie\tbreak", " the net\nheader ");
        assert_eq!(a, "byte -> draft at abc1234: a tie break [waits for: the net header]");
        assert_eq!(note_from(&a).as_deref(), Some("byte"));
        // an older note's code+readability reads as its code, the gone shape grade as draft
        let b = "shape+readable -> draft+draft at def5678: older";
        assert_eq!(note_from(b).as_deref(), Some("draft"));
        let c = "byte+readable -> draft+readable at 1234567: a tie-break";
        let text = format!("{HEADER}\nt\t0x10001000\tf\tu\tdraft\t{a}\nt\t0x10001010\tg\tu\tdraft\t{b}\nt\t0x10001020\th\tu\tbyte\t\nt\t0x10001030\tk\tu\tdraft\t{c}\n");
        let d = debts(&text);
        assert_eq!(d.len(), 3);
        assert_eq!((d[0].name.as_str(), d[0].was.as_str(), d[0].now.as_str(), d[0].witness.as_str(), d[0].why.as_str(), d[0].waits_for.as_str()),
                   ("f", "byte", "draft", "abc1234", "a tie break", "the net header"));
        assert_eq!((d[1].was.as_str(), d[1].why.as_str(), d[1].waits_for.as_str()), ("draft", "older", ""));
        assert_eq!((d[2].was.as_str(), d[2].now.as_str(), d[2].witness.as_str()), ("byte", "draft", "1234567"));
    }

    #[test]
    fn m1_lists_debt_and_bounds_it() {
        use crate::rules::testkit::Kit;
        use serde_json::json;
        let k = Kit::new(&crate::pe::testpe::build(None));
        let a = debt_note("byte", "draft", "abc1234", "tie-break", "the header");
        std::fs::create_dir_all(k.dir.join("ledger")).unwrap();
        std::fs::write(k.dir.join("ledger").join("grades.tsv"), format!("{HEADER}\nt\t0x10001000\tf\tu\tdraft\t{a}\n")).unwrap();
        k.put("G.grade", &[(0x10001000, 0x10001001, "experiment", json!({"of": "function", "name": "f", "outcome": "draft"}), crate::store::DECLARED)]);
        let run = |max: i64| k.run("M1.baseline", &["G.grade"], &format!(r#"{{"target": "t", "max_debt": {max}, "code_rank": {{"draft": 0, "byte": 1}}}}"#)).1;
        let f = run(20);
        assert_eq!(f.iter().map(|x| (x.severity.as_str(), x.check.as_str())).collect::<Vec<_>>(), [("warn", "M1.debt")]);
        assert!(f[0].message.contains("debt byte -> draft, witness abc1234: tie-break; waits for the header"), "{}", f[0].message);
        assert!(run(0).iter().any(|x| x.severity == "error" && x.check == "M1.debt"));
    }

    #[test]
    fn m1_counts_functions_not_run_per_unit() {
        // a unit without an object: its baseline functions are not run (open), one M1 line for the unit, no falls
        use crate::rules::testkit::Kit;
        use serde_json::json;
        let k = Kit::new(&crate::pe::testpe::build(None));
        std::fs::create_dir_all(k.dir.join("ledger")).unwrap();
        std::fs::write(k.dir.join("ledger").join("grades.tsv"),
                       format!("{HEADER}
t	0x10001000	f	u	byte	
t	0x10001010	g	u	draft	
")).unwrap();
        let open = |a: i64, n: &str| (a, a + 1, "experiment", json!({"of": "function", "name": n, "unit": "u", "outcome": "open"}), crate::store::DECLARED);
        k.put("G.grade", &[open(0x10001000, "f"), open(0x10001010, "g")]);
        let f = k.run("M1.baseline", &["G.grade"], r#"{"target": "t", "max_debt": -1, "code_rank": {"draft": 0, "byte": 1}}"#).1;
        assert_eq!(f.len(), 1, "{:?}", f.iter().map(|x| &x.message).collect::<Vec<_>>());
        assert!(f[0].check == "M1" && f[0].lo == 0x10001000 && f[0].message.starts_with("unit u has no object (M.compile): 2 baseline function(s)"),
                "{}", f[0].message);
    }

    #[test]
    fn accepted_column() {
        // an old file with a readability and a level column parses (empty accepted column), its shape code as
        // draft; accept lowers one entry and notes it, every other line stays, written in today's columns
        let old = "target\taddress\tname\tunit\tcode\treadability\tlevel\nt\t0x10001000\tf\tu\tbyte\treadable\t\nt\t0x10001010\tg\tu\tshape\tdraft\tdeep\n";
        assert_eq!(parse_baseline(old)[0].1.accepted, "");
        assert_eq!(parse_baseline(old)[1].1.code, "draft");
        let note = accept_note("byte", "draft", "abc1234", "a VC6\tdeclaration-set\ntie-break");
        assert_eq!(note, "byte -> draft at abc1234: a VC6 declaration-set tie-break");
        let new = grades_accept(old, "t", 0x10001000, "draft", &note);
        assert_eq!(new, format!("{HEADER}\nt\t0x10001000\tf\tu\tdraft\t{note}\nt\t0x10001010\tg\tu\tdraft\t\n"));
        let b = &parse_baseline(&new)[0].1;
        assert_eq!((b.code.as_str(), b.accepted.as_str()), ("draft", note.as_str()));
        assert!(falls(b, Some("draft")).is_empty()); // M1 holds it at draft
        assert!(falls(&parse_baseline(old)[1].1, Some("byte")).is_empty());
        assert!(at_least("byte", "byte") && !at_least("draft", "byte") && at_least("byte", "draft"));
        assert!(at_least("draft", "shape+readable") && !at_least("draft", "byte+readable"), "an older note reads as its code");
    }

    /// A file of the readability era (gildegold's ledger/grades.tsv: a readability column after code) reads as its
    /// codes and accepted notes; without a header the column count says which columns it has.
    #[test]
    fn a_readability_column_is_read_and_dropped() {
        let old = "target\taddress\tname\tunit\tcode\treadability\taccepted\n\
                   exe\t0x00401000\tf\tbio\tbyte\treadable\t\n\
                   exe\t0x00401040\tg\tbio\tdraft\tdraft\tbyte+readable -> draft+readable at 897b411: a tie-break\n";
        let b = parse_baseline(old);
        assert_eq!(b.iter().map(|x| (x.1.name.as_str(), x.1.code.as_str(), x.1.accepted.as_str())).collect::<Vec<_>>(),
                   [("f", "byte", ""), ("g", "draft", "byte -> draft at 897b411: a tie-break")]);
        assert_eq!(note_from(&b[1].1.accepted).as_deref(), Some("byte"));
        assert_eq!(note_read("shape+readable -> draft+draft at 1: x [waits for: y]"), "draft -> draft at 1: x [waits for: y]");
        assert_eq!(note_read("hand-written"), "hand-written");
        let headless: Vec<(String, String)> = parse_baseline("t\t0x1\tf\tu\tbyte\treadable\tx\nt\t0x2\tg\tu\tdraft\ty\nt\t0x3\th\tu\tbyte\tdraft\tdeep\tz\n")
            .into_iter().map(|x| (x.1.code, x.1.accepted)).collect();
        assert_eq!(headless, [("byte".into(), "x".into()), ("draft".into(), "y".into()), ("byte".into(), "z".into())]);
        assert_eq!(grades_accept(old, "t", 0, "draft", ""), format!("{HEADER}\nexe\t0x00401000\tf\tbio\tbyte\t\n\
                   exe\t0x00401040\tg\tbio\tdraft\tbyte -> draft at 897b411: a tie-break\n"));
    }

    #[test]
    fn shards_baseline_and_reasons() {
        assert_eq!(parse_shard("1/3").unwrap(), Some((1, 3)));
        assert_eq!(parse_shard("off").unwrap(), None);
        assert!(parse_shard("3/3").is_err() && parse_shard("x").is_err());
        let text = format!("{HEADER}\nexe\t0x00401000\tf\tbio\tbyte\t\nexe\t0x00401040\tg\tbio\tdraft\t\n");
        let b = parse_baseline(&text);
        assert_eq!(b.len(), 2);
        assert_eq!(b[1].1.code, "draft");
        assert_eq!(falls(&b[0].1, Some("draft")), ["code byte -> draft"]);
        assert!(falls(&b[0].1, None)[0].contains("no grade now"));
        let n = accept_note("byte", "draft", "897b411", "a\tb\n c");
        assert_eq!(n, "byte -> draft at 897b411: a b c");
        assert_eq!(note_from(&n).as_deref(), Some("byte"));
    }
}
