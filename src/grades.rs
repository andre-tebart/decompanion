//! The grades as the commands read them (the `grade` facts of G.grade): the function and unit grade rows, the
//! grade changes of a build, the difference class of a function (`risk`), and the baseline.
//!
//! The baseline ledger/grades.tsv: target, address, name, unit, code, readability, accepted (a header line; sorted
//! by target in config order, then address). A file written before the journal has a `level` column before
//! `accepted`; it is read and dropped on the next promote. A code `shape` (a grade between draft and byte that is
//! gone) reads as draft and is written so on the next promote.

use crate::error::Result;
use crate::store;
use crate::with_db;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::rc::Rc;

pub const HEADER: &str = "target\taddress\tname\tunit\tcode\treadability\taccepted";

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

/// One grade row of an object: its experiment (`code`: the outcome, `failing`)
/// joined with its readability (`readability`, its failing rules appended to `failing`), the experiment's claim at
/// (lo, hi) by producer.
fn grade_rows(db: &str, of: &str) -> Result<Vec<(i64, i64, String, Row)>> {
    let (exps, reads) = with_db(db, |c| Ok((store::claims_of(c, db, "experiment", None, |f| f.s("of") == Some(of))?,
                                            store::claims_of(c, db, "readability", None, |f| f.s("of") == Some(of))?)))?;
    let read: HashMap<(i64, i64), &Rc<store::Claim>> = reads.iter().map(|f| ((f.lo, f.hi), f)).collect();
    Ok(exps.iter().map(|f| {
        let mut m = f.value.as_object().cloned().unwrap_or_default();
        if let Some(o) = m.remove("outcome") {
            m.insert("code".into(), o);
        }
        let r = read.get(&(f.lo, f.hi));
        m.insert("readability".into(), r.and_then(|r| r.value.get("grade").cloned()).unwrap_or(Value::from("draft")));
        if let Some(Value::Array(qf)) = r.and_then(|r| r.value.get("failing")) {
            if let Some(Value::Array(fl)) = m.get_mut("failing") {
                fl.extend(qf.iter().cloned());
            }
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

/// The function grades of a store as they stand (no refresh): address -> (name, unit, code, readability); empty
/// for a store without grades (a first build).
pub fn grade_snapshot(db: &str) -> std::collections::BTreeMap<i64, [String; 4]> {
    if !std::path::Path::new(db).is_file() {
        return Default::default();
    }
    let rows = function_grades(db).map(|r| r.to_vec()).unwrap_or_default();
    rows.iter().filter_map(|r| Some((r.get("addr")?.as_i64()?, [s(r, "name"), s(r, "unit"), s(r, "code"), s(r, "readability")].map(String::from))))
        .collect()
}

/// The grade changes between two snapshots (grade_snapshot), falls first: `fell: 0x00401000 NAME byte+readable ->
/// draft+readable (unit U)`, then `raised: ..`. A fall is a drop in either dimension, also when the other one rose
/// (a byte fall that a raise elsewhere hides in the totals is still named). A function new in `after` is no change;
/// one gone from it fell to none. Raises beyond `max_raised` are counted, never a fall.
pub fn grade_changes(before: &std::collections::BTreeMap<i64, [String; 4]>, after: &std::collections::BTreeMap<i64, [String; 4]>,
                     max_raised: usize) -> Vec<String> {
    if before.is_empty() {
        return vec![];
    }
    let (mut fell, mut raised) = (vec![], vec![]);
    for (a, [name, unit, code, rd]) in before {
        let was = format!("{code}+{rd}");
        match after.get(a) {
            None => fell.push(format!("fell: {a:#010x} {name} {was} -> none (unit {unit}): no grade any more")),
            Some([_, nunit, ncode, nrd]) if ncode != code || nrd != rd => {
                let now = format!("{ncode}+{nrd}");
                if at_least(ncode, nrd, &was) {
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
/// one whose code matches (its readability is left).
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

/// One baseline entry: name, unit, code, readability, accepted.
#[derive(Clone, Default)]
pub struct Entry {
    pub name: String,
    pub unit: String,
    pub code: String,
    pub readability: String,
    pub accepted: String,
}

/// (target, address) -> entry of a ledger/grades.tsv text, in file order (a later line of one key replaces the
/// earlier one in its place).
pub fn parse_baseline(text: &str) -> Vec<((String, i64), Entry)> {
    let mut out: Vec<((String, i64), Entry)> = vec![];
    // a file written before the journal: a `level` column before `accepted` (its header says so; without a header
    // a line of 8 columns)
    let mut level: Option<bool> = None;
    for line in text.lines() {
        if line.starts_with("target\t") {
            level = Some(line.split('\t').any(|c| c == "level"));
            continue;
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut f: Vec<&str> = line.split('\t').collect();
        if level.unwrap_or(f.len() >= 8) && f.len() > 6 {
            f.remove(6);
        }
        while f.len() < 7 {
            f.push("");
        }
        let Some(a) = crate::layout::int16(f[1]) else { continue };
        let e = Entry { name: f[2].into(), unit: f[3].into(), code: crate::grade::code_of(f[4]).into(), readability: f[5].into(), accepted: f[6].into() };
        let key = (f[0].to_string(), a);
        match out.iter_mut().find(|x| x.0 == key) {
            Some(x) => x.1 = e,
            None => out.push((key, e)),
        }
    }
    out
}

/// What fell from a baseline entry to the current grade (None: the function has no grade any more).
pub fn falls(base: &Entry, now: Option<(&str, &str)>) -> Vec<String> {
    let Some((code, readability)) = now else {
        return vec![format!("graded {} + {} in the baseline, no grade now (its source is gone?)", base.code, base.readability)];
    };
    let mut out = vec![];
    if let (Some(b), Some(n)) = (rank(&base.code), rank(code)) {
        if n < b {
            out.push(format!("code {} -> {code}", base.code));
        }
    }
    if base.readability == "readable" && readability != "readable" {
        out.push("readability readable -> draft".into());
    }
    out
}

fn grade_of(code: &str, readability: &str) -> String {
    format!("{code}+{readability}")
}

/// A note's `code+readability` with the code as it reads now (grade::code_of).
fn grade_read(g: &str) -> String {
    match g.split_once('+') {
        Some((c, r)) => grade_of(crate::grade::code_of(c), r),
        None => g.to_string(),
    }
}

/// A grade row at or above `code+readability` in both dimensions.
pub fn at_least(code: &str, readability: &str, grade: &str) -> bool {
    let (gc, gr) = grade.split_once('+').unwrap_or((grade, ""));
    rank(code).map(|x| x as i64).unwrap_or(-1) >= rank(gc).map(|x| x as i64).unwrap_or(-1) && (gr != "readable" || readability == "readable")
}

/// The accepted column, a debt item: `byte+readable -> draft+readable at 897b411: why`,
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
    std::sync::LazyLock::new(|| regex::Regex::new(r"^(\w+\+\w+) -> (\w+\+\w+) at (\S+): (.*?)(?: \[waits for: (.*)\])?$").unwrap());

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
        None => Debt { target: t, addr: a, name: e.name.clone(), was: String::new(), now: grade_of(&e.code, &e.readability), witness: String::new(),
                       why: e.accepted.clone(), waits_for: String::new() },
    }).collect()
}

fn render(rows: &[(String, i64, Entry)]) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    for (t, a, r) in rows {
        out.push_str(&[t.as_str(), &format!("{a:#010x}"), &r.name, &r.unit, &r.code, &r.readability, &r.accepted].join("\t"));
        out.push('\n');
    }
    out
}

fn entry_of(r: &Row) -> Entry {
    Entry { name: s(r, "name").into(), unit: s(r, "unit").into(), code: s(r, "code").into(), readability: s(r, "readability").into(),
            accepted: String::new() }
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
                    if !at_least(&e.code, &e.readability, g) {
                        e.accepted = o.accepted.clone();
                    }
                }
                if accept_falls && !falls(o, Some((&e.code, &e.readability))).is_empty() {
                    e.accepted = accept_note(&src.unwrap_or_else(|| grade_of(&o.code, &o.readability)), &grade_of(&e.code, &e.readability), commit,
                                             "promote --accept-falls");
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
        let n = row.map(|x| (s(x, "code"), s(x, "readability")));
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

/// The baseline text with one function's entry lowered to code + readability and its accepted column set.
pub fn grades_accept(text: &str, target: &str, addr: i64, code: &str, readability: &str, note: &str) -> String {
    let rows: Vec<(String, i64, Entry)> = parse_baseline(text).into_iter().map(|((t, a), mut e)| {
        if t == target && a == addr {
            e.code = code.into();
            e.readability = readability.into();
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
    /// elsewhere is named, a drop of readability under a code raise is a fall, the raises are capped.
    #[test]
    fn grade_changes_name_the_falls() {
        let g = |rows: &[(i64, &str, &str, &str)]| -> std::collections::BTreeMap<i64, [String; 4]> {
            rows.iter().map(|&(a, n, c, r)| (a, [n.to_string(), "u".to_string(), c.to_string(), r.to_string()])).collect()
        };
        let before = g(&[(0x1000, "a", "byte", "readable"), (0x2000, "b", "draft", "readable"), (0x3000, "c", "draft", "readable"),
                         (0x4000, "d", "draft", "draft"), (0x5000, "e", "draft", "readable")]);
        let after = g(&[(0x1000, "a", "draft", "readable"), (0x2000, "b", "byte", "readable"), (0x3000, "c", "draft", "readable"),
                        (0x4000, "d", "byte", "draft"), (0x6000, "new", "draft", "draft")]);
        let ch = grade_changes(&before, &after, 1);
        assert_eq!(ch, vec![
            "fell: 0x00001000 a byte+readable -> draft+readable (unit u)".to_string(),
            "fell: 0x00005000 e draft+readable -> none (unit u): no grade any more".to_string(),
            "raised: 0x00002000 b draft+readable -> byte+readable (unit u)".to_string(),
            "raised: 1 more".to_string(),
        ]);
        let mixed = grade_changes(&g(&[(1, "m", "draft", "readable")]), &g(&[(1, "m", "byte", "draft")]), 9);
        assert_eq!(mixed, vec!["fell: 0x00000001 m draft+readable -> byte+draft (unit u)".to_string()]);
        assert!(grade_changes(&Default::default(), &after, 9).is_empty(), "a first build names nothing");
    }

    #[test]
    fn debt_items() {
        // a debt item names the grade before, the witness, why and (when given) what it waits for
        let a = debt_note("byte+readable", "draft+readable", "abc1234", "a tie\tbreak", " the net\nheader ");
        assert_eq!(a, "byte+readable -> draft+readable at abc1234: a tie break [waits for: the net header]");
        assert_eq!(note_from(&a).as_deref(), Some("byte+readable"));
        // a note of the gone shape grade reads it as draft
        let b = "shape+readable -> draft+draft at def5678: older";
        assert_eq!(note_from(b).as_deref(), Some("draft+readable"));
        let text = format!("{HEADER}\nt\t0x10001000\tf\tu\tdraft\treadable\t{a}\nt\t0x10001010\tg\tu\tdraft\tdraft\t{b}\nt\t0x10001020\th\tu\tbyte\treadable\t\n");
        let d = debts(&text);
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].name.as_str(), d[0].was.as_str(), d[0].now.as_str(), d[0].witness.as_str(), d[0].why.as_str(), d[0].waits_for.as_str()),
                   ("f", "byte+readable", "draft+readable", "abc1234", "a tie break", "the net header"));
        assert_eq!((d[1].was.as_str(), d[1].why.as_str(), d[1].waits_for.as_str()), ("draft+readable", "older", ""));
    }

    #[test]
    fn m1_lists_debt_and_bounds_it() {
        use crate::rules::testkit::Kit;
        use serde_json::json;
        let k = Kit::new(&crate::pe::testpe::build(None));
        let a = debt_note("byte+readable", "draft+readable", "abc1234", "tie-break", "the header");
        std::fs::create_dir_all(k.dir.join("ledger")).unwrap();
        std::fs::write(k.dir.join("ledger").join("grades.tsv"), format!("{HEADER}\nt\t0x10001000\tf\tu\tdraft\treadable\t{a}\n")).unwrap();
        k.put("G.grade", &[(0x10001000, 0x10001001, "experiment", json!({"of": "function", "name": "f", "outcome": "draft"}), crate::store::DECLARED),
                           (0x10001000, 0x10001001, "readability", json!({"of": "function", "name": "f", "grade": "readable"}), crate::store::DECLARED)]);
        let run = |max: i64| k.run("M1.baseline", &["G.grade"], &format!(r#"{{"target": "t", "max_debt": {max}, "code_rank": {{"draft": 0, "byte": 1}}}}"#)).1;
        let f = run(20);
        assert_eq!(f.iter().map(|x| (x.severity.as_str(), x.check.as_str())).collect::<Vec<_>>(), [("warn", "M1.debt")]);
        assert!(f[0].message.contains("debt byte+readable -> draft+readable, witness abc1234: tie-break; waits for the header"), "{}", f[0].message);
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
t	0x10001000	f	u	byte	readable		
t	0x10001010	g	u	draft	readable		
")).unwrap();
        let open = |a: i64, n: &str| (a, a + 1, "experiment", json!({"of": "function", "name": n, "unit": "u", "outcome": "open"}), crate::store::DECLARED);
        k.put("G.grade", &[open(0x10001000, "f"), open(0x10001010, "g"),
                           (0x10001000, 0x10001001, "readability", json!({"of": "function", "name": "f", "grade": "draft"}), crate::store::DECLARED)]);
        let f = k.run("M1.baseline", &["G.grade"], r#"{"target": "t", "max_debt": -1, "code_rank": {"draft": 0, "byte": 1}}"#).1;
        assert_eq!(f.len(), 1, "{:?}", f.iter().map(|x| &x.message).collect::<Vec<_>>());
        assert!(f[0].check == "M1" && f[0].lo == 0x10001000 && f[0].message.starts_with("unit u has no object (M.compile): 2 baseline function(s)"),
                "{}", f[0].message);
    }

    #[test]
    fn accepted_column() {
        // an old file with a level column parses (empty accepted column), its shape code as draft; accept lowers one
        // entry and notes it, every other line stays
        let old = "target\taddress\tname\tunit\tcode\treadability\tlevel\nt\t0x10001000\tf\tu\tbyte\treadable\t\nt\t0x10001010\tg\tu\tshape\tdraft\tdeep\n";
        assert_eq!(parse_baseline(old)[0].1.accepted, "");
        assert_eq!(parse_baseline(old)[1].1.code, "draft");
        let note = accept_note("byte+readable", "draft+readable", "abc1234", "a VC6\tdeclaration-set\ntie-break");
        assert_eq!(note, "byte+readable -> draft+readable at abc1234: a VC6 declaration-set tie-break");
        let new = grades_accept(old, "t", 0x10001000, "draft", "readable", &note);
        assert_eq!(new, format!("{HEADER}\nt\t0x10001000\tf\tu\tdraft\treadable\t{note}\nt\t0x10001010\tg\tu\tdraft\tdraft\t\n"));
        let b = &parse_baseline(&new)[0].1;
        assert_eq!((b.code.as_str(), b.accepted.as_str()), ("draft", note.as_str()));
        assert!(falls(b, Some(("draft", "readable"))).is_empty()); // M1 holds it at draft
        assert_eq!(falls(b, Some(("draft", "draft"))), ["readability readable -> draft"]);
        assert!(falls(&parse_baseline(old)[1].1, Some(("byte", "draft"))).is_empty());
        assert!(at_least("byte", "readable", "byte+readable") && !at_least("draft", "readable", "byte+readable") && !at_least("byte", "draft", "draft+readable"));
        assert!(at_least("draft", "readable", "shape+readable"), "a note's shape reads as draft");
    }

    #[test]
    fn shards_baseline_and_reasons() {
        assert_eq!(parse_shard("1/3").unwrap(), Some((1, 3)));
        assert_eq!(parse_shard("off").unwrap(), None);
        assert!(parse_shard("3/3").is_err() && parse_shard("x").is_err());
        let text = format!("{HEADER}\nexe\t0x00401000\tf\tbio\tbyte\treadable\t\nexe\t0x00401040\tg\tbio\tdraft\tdraft\t\n");
        let b = parse_baseline(&text);
        assert_eq!(b.len(), 2);
        assert_eq!(b[1].1.code, "draft");
        assert_eq!(falls(&b[0].1, Some(("draft", "readable"))), ["code byte -> draft"]);
        assert!(falls(&b[0].1, None)[0].contains("no grade now"));
        assert!(at_least("byte", "readable", "draft+readable") && !at_least("draft", "draft", "draft+readable"));
        let n = accept_note("byte+readable", "draft+readable", "897b411", "a\tb\n c");
        assert_eq!(n, "byte+readable -> draft+readable at 897b411: a b c");
        assert_eq!(note_from(&n).as_deref(), Some("byte+readable"));
    }
}
