//! The journal: per function what was tried, what was found and what is left, and how many attempts were made at it.
//! dcp prescribes no order of work; the journal is a record clients write (`dcp journal add NAME TEXT [--attempt]`)
//! and query (`dcp journal list`, `dcp functions --attempts N.. --sort attempts`).
//!
//! The ledger ledger/journal.tsv: target, address, name, date, commit, kind, text (a header line; one entry per
//! line, appended in the order written). An entry of kind `attempt` counts one attempt at the function, a `note`
//! counts none. The address is the key (the name is the one the function had when the entry was written: a rename
//! keeps its entries); appending keeps a merge of two branches' entries a plain union of lines (`dcp init` writes
//! `ledger/journal.tsv merge=union` into .gitattributes).
//!
//! `dcp migrate journal` moves what earlier versions kept elsewhere into it: every `@deep` / `@hard` / `@stuck`
//! reason of an address comment becomes a note (the tag and its reason leave the comment, the notes after the reason
//! stay), every count of ledger/attempts.tsv becomes that many attempts, and the old ledger is removed. Run again it
//! finds nothing to move.

use crate::cliread::{record, Tok};
use crate::error::{Error, Result};
use crate::project::{native_path, Project};
use std::collections::HashMap;
use std::sync::LazyLock;

pub const LEDGER: &str = "ledger/journal.tsv";
pub const HEADER: &str = "target\taddress\tname\tdate\tcommit\tkind\ttext";
/// The ledger of unfinished attempts before the journal (`dcp migrate journal` reads and removes it).
const OLD_ATTEMPTS: &str = "ledger/attempts.tsv";

fn err(e: impl std::fmt::Display) -> Error {
    Error::runtime(e.to_string())
}

/// One entry of the journal.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub target: String,
    pub addr: i64,
    pub name: String,
    pub date: String,
    pub commit: String,
    pub attempt: bool,
    pub text: String,
}

impl Entry {
    fn kind(&self) -> &'static str {
        if self.attempt { "attempt" } else { "note" }
    }

    fn line(&self) -> String {
        format!("{}\t{:#010x}\t{}\t{}\t{}\t{}\t{}\n", self.target, self.addr, self.name, self.date, self.commit, self.kind(), one_line(&self.text))
    }

    fn json(&self) -> String {
        let v = serde_json::json!({"target": self.target, "addr": self.addr, "name": self.name, "date": self.date, "commit": self.commit,
                                   "kind": self.kind(), "text": self.text});
        let mut o = String::new();
        crate::store::canon(&mut o, &v);
        o
    }
}

/// A text as one line of the ledger: its white space runs as one space.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The entries of a ledger text, in file order (a line that does not parse is skipped).
pub fn parse(text: &str) -> Vec<Entry> {
    text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#') && !l.starts_with("target\t")).filter_map(|l| {
        let f: Vec<&str> = l.splitn(7, '\t').collect();
        if f.len() < 7 {
            return None;
        }
        Some(Entry { target: f[0].into(), addr: crate::layout::int16(f[1])?, name: f[2].into(), date: f[3].into(), commit: f[4].into(),
                     attempt: f[5] == "attempt", text: f[6].into() })
    }).collect()
}

fn path(root: &str) -> String {
    native_path(&format!("{root}/{LEDGER}"))
}

/// Every entry of the project's journal.
pub fn read(root: &str) -> Vec<Entry> {
    parse(&crate::fsmemo::read_text(&path(root)).unwrap_or_default())
}

/// Append entries to the journal (the file made with its header when there is none).
pub fn append(root: &str, entries: &[Entry]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let p = path(root);
    let mut text = crate::fsmemo::read_text(&p).unwrap_or_default();
    if text.is_empty() {
        text = format!("{HEADER}\n");
    } else if !text.ends_with('\n') {
        text.push('\n');
    }
    for e in entries {
        text.push_str(&e.line());
    }
    if let Some(d) = std::path::Path::new(&p).parent() {
        std::fs::create_dir_all(d).map_err(err)?;
    }
    crate::edit::write(&p, &text).map_err(err)
}

/// What the journal holds about one function.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub attempts: i64,
    pub entries: i64,
    /// the date of the newest entry
    pub last: String,
    /// the text of the newest entry
    pub text: String,
}

/// The journal of a target's functions, by address.
pub fn summary(root: &str, target: &str) -> HashMap<i64, Summary> {
    summarize(&read(root), target)
}

fn summarize(entries: &[Entry], target: &str) -> HashMap<i64, Summary> {
    let mut out: HashMap<i64, Summary> = HashMap::new();
    for e in entries.iter().filter(|e| e.target == target) {
        let s = out.entry(e.addr).or_default();
        s.attempts += e.attempt as i64;
        s.entries += 1;
        s.last = e.date.clone();
        s.text = e.text.clone();
    }
    out
}

fn now() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%MZ").to_string()
}

fn head(root: &str) -> String {
    let h = std::process::Command::new("git").args(["rev-parse", "--short", "HEAD"]).current_dir(root).output().ok()
        .filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if h.is_empty() { "-".into() } else { h }
}

/// A function of the target by a graded name or an address: (address, name).
fn function_of(p: &Project, key: &str) -> Result<Option<(i64, String)>> {
    if let Some(r) = crate::asmcmd::find_function(&p.store_path(), key)? {
        return Ok(Some((r["addr"].as_i64().unwrap_or(0), r["name"].as_str().unwrap_or("").to_string())));
    }
    Ok(key.to_lowercase().starts_with("0x").then(|| crate::layout::int16(key)).flatten().map(|a| (a, String::new())))
}

/// `dcp journal add NAME|ADDR TEXT [--attempt]`: (the lines, the error, the exit status).
pub fn add_command(p: &Project, key: &str, text: &str, attempt: bool) -> Result<(Vec<String>, Option<String>, i32)> {
    if text.trim().is_empty() {
        return Ok((vec![], Some("the entry's text is empty".into()), 1));
    }
    let Some((addr, name)) = function_of(p, key)? else {
        return Ok((vec![], Some(format!("no function {key} (a graded function's name, or an address)")), 1));
    };
    let root = p.root.to_string_lossy().into_owned();
    let e = Entry { target: p.target_name.clone(), addr, name: name.clone(), date: now(), commit: head(&root), attempt, text: one_line(text) };
    append(&root, std::slice::from_ref(&e))?;
    let s = summary(&root, &p.target_name).remove(&addr).unwrap_or_default();
    Ok((vec![record(&[("journal", Tok::S(e.kind().into())), ("fn", Tok::I(addr)), ("name", Tok::S(name)), ("attempts", Tok::I(s.attempts)),
                      ("entries", Tok::I(s.entries))])], None, 0))
}

/// `dcp journal list [NAME|ADDR] [--json]`: the entries of the target (of one function), oldest first.
pub fn list_command(p: &Project, key: Option<&str>, json: bool) -> Result<(Vec<String>, Option<String>, i32)> {
    let root = p.root.to_string_lossy().into_owned();
    let only = match key {
        None => None,
        Some(k) => match function_of(p, k)? {
            Some((a, _)) => Some(a),
            None => return Ok((vec![], Some(format!("no function {k} (a graded function's name, or an address)")), 1)),
        },
    };
    let entries: Vec<Entry> = read(&root).into_iter().filter(|e| e.target == p.target_name && only.is_none_or(|a| e.addr == a)).collect();
    if json {
        return Ok((entries.iter().map(Entry::json).collect(), None, 0));
    }
    let functions = entries.iter().map(|e| e.addr).collect::<std::collections::BTreeSet<_>>().len();
    let mut out = vec![record(&[("journal", Tok::S(p.target_name.clone())), ("functions", Tok::I(functions as i64)),
                                ("entries", Tok::I(entries.len() as i64)), ("attempts", Tok::I(entries.iter().filter(|e| e.attempt).count() as i64))])];
    out.extend(entries.iter().map(|e| format!("  {:#010x}  {}  {}  {}  {}  {}", e.addr, if e.name.is_empty() { "-" } else { &e.name }, e.date, e.commit,
                                              e.kind(), e.text)));
    Ok((out, None, 0))
}

// ------------------------------------------------------------------------------------------------ the migration

static COMMENT: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?s)/\*(.*?)\*/").unwrap());
static TAG: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?:\A|\s)\s*@(deep|hard|stuck)\b").unwrap());

/// The `@deep` / `@hard` / `@stuck` tags of the address comments of a C text taken out: (the new text, [(target
/// prefix, address, tag, reason)]). A tag's reason runs to the next tag or to where srcscan::reason_end ends it; the
/// notes after it stay in the comment. A unit that numbers by line (`#line`, `__LINE__`) keeps its line count. The
/// same text again changes nothing.
#[allow(clippy::type_complexity)]
pub fn strip_tags(text: &str) -> (String, Vec<(Option<String>, i64, String, String)>) {
    let by_line = text.contains("__LINE__") || text.contains("#line");
    let mut found = vec![];
    let out = COMMENT.replace_all(text, |c: &regex::Captures| {
        let raw = &c[0];
        let mut body = c[1].to_string();
        let addrs = crate::srcscan::lead_addrs(&body).0;
        if addrs.is_empty() || !TAG.is_match(&body) {
            return raw.to_string();
        }
        let mut tags = vec![];
        while let Some(m) = TAG.captures(&body) {
            let (all, kind) = (m.get(0).unwrap(), m[1].to_string());
            let next = TAG.find_at(&body, all.end()).map(|n| n.start()).unwrap_or(body.len());
            let rend = crate::srcscan::reason_end(&body, all.end()).min(next);
            tags.push((kind, one_line(&body[all.end()..rend])));
            let head = body[..all.start()].trim_end_matches(crate::srcscan::is_space).to_string();
            let tail = body[rend..].trim_end_matches(crate::srcscan::is_space);
            body = if tail.trim().is_empty() { head } else { head + tail };
        }
        for (t, a) in &addrs {
            for (kind, reason) in &tags {
                found.push((t.clone(), *a as i64, kind.clone(), reason.clone()));
            }
        }
        let new = format!("/*{body} */");
        if by_line { same_lines(&new, raw.matches('\n').count()) } else { new }
    }).into_owned();
    (out, found)
}

/// A `/* */` comment with exactly `breaks` line breaks: the lines past the last one allowed joined onto it, or empty
/// lines put before the closing `*/`.
fn same_lines(c: &str, breaks: usize) -> String {
    let lines: Vec<&str> = c.split('\n').collect();
    if lines.len() > breaks + 1 {
        let mut head: Vec<String> = lines[..breaks].iter().map(|l| l.to_string()).collect();
        head.push(lines[breaks..].iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" "));
        return head.join("\n");
    }
    match c.strip_suffix("*/") {
        Some(body) if lines.len() < breaks + 1 => format!("{}{}*/", body.trim_end(), "\n".repeat(breaks + 1 - lines.len()) + "   "),
        _ => c.to_string(),
    }
}

/// The counts of the old ledger/attempts.tsv (target, address, name, attempts).
fn old_attempts(text: &str) -> Vec<(String, i64, String, i64)> {
    text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#') && !l.starts_with("target\t")).filter_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        (f.len() >= 4).then(|| Some((f[0].to_string(), crate::layout::int16(f[1])?, f[2].to_string(), f[3].trim().parse().ok()?)))?
    }).collect()
}

/// `dcp migrate journal` (module docs): the lines.
pub fn migrate_command(p: &Project) -> Result<Vec<String>> {
    let root = p.root.to_string_lossy().into_owned();
    let default = p.targets.first().map(|t| t.name.clone()).unwrap_or_else(|| p.target_name.clone());
    let (date, commit) = (now(), head(&root));
    let mut names: HashMap<(String, i64), String> = HashMap::new();
    for t in &p.targets {
        let db = crate::project::Project::find(Some(&root), Some(&t.name)).map(|q| q.store_path()).unwrap_or_default();
        if std::path::Path::new(&db).is_file() {
            for r in crate::grades::function_grades(&db)?.iter() {
                names.insert((t.name.clone(), r["addr"].as_i64().unwrap_or(0)), r["name"].as_str().unwrap_or("").to_string());
            }
        }
    }
    let name_of = |t: &str, a: i64| names.get(&(t.to_string(), a)).cloned().unwrap_or_default();
    let (mut entries, mut out) = (vec![], vec![]);
    let mut files = vec![];
    for dir in ["src", "include"] {
        collect_c(&std::path::Path::new(&root).join(dir), &mut files);
    }
    files.sort();
    for f in &files {
        let Ok(text) = crate::edit::read_src(&f.to_string_lossy()) else { continue };
        if !TAG.is_match(&text) {
            continue;
        }
        let (new, found) = strip_tags(&text);
        if found.is_empty() {
            continue;
        }
        crate::edit::write(&f.to_string_lossy(), &new).map_err(err)?;
        let rel = f.strip_prefix(&root).unwrap_or(f).to_string_lossy().replace('\\', "/");
        out.push(format!("{}: {} tag(s) moved into the journal", rel.trim_start_matches('/'), found.len()));
        for (t, a, kind, reason) in found {
            let target = t.unwrap_or_else(|| default.clone());
            let name = name_of(&target, a);
            let text = if reason.is_empty() { format!("@{kind}") } else { format!("@{kind}: {reason}") };
            entries.push(Entry { target, addr: a, name, date: date.clone(), commit: commit.clone(), attempt: false, text });
        }
    }
    let old = native_path(&format!("{root}/{OLD_ATTEMPTS}"));
    let counts = old_attempts(&std::fs::read_to_string(&old).unwrap_or_default());
    let attempts: i64 = counts.iter().map(|c| c.3.max(0)).sum();
    for (target, a, name, k) in &counts {
        for _ in 0..*k {
            entries.push(Entry { target: target.clone(), addr: *a, name: name.clone(), date: date.clone(), commit: commit.clone(), attempt: true,
                                 text: format!("(from {OLD_ATTEMPTS})") });
        }
    }
    append(&root, &entries)?;
    if std::path::Path::new(&old).is_file() {
        std::fs::remove_file(&old).map_err(err)?;
        out.push(format!("{OLD_ATTEMPTS}: {attempts} attempt(s) of {} function(s) moved into the journal; removed", counts.len()));
    }
    out.push(format!("migrated {} entr{} into {LEDGER}", entries.len(), if entries.len() == 1 { "y" } else { "ies" }));
    Ok(out)
}

fn collect_c(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_c(&p, out);
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("c") || x.eq_ignore_ascii_case("h")) {
            out.push(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(addr: i64, attempt: bool, text: &str) -> Entry {
        Entry { target: "exe".into(), addr, name: "f".into(), date: "2026-01-02T03:04Z".into(), commit: "abc1234".into(), attempt, text: text.into() }
    }

    #[test]
    fn ledger_round_trip_and_summary() {
        let es = vec![entry(0x401000, true, "slot order"), entry(0x401000, false, "the\tframe\n is 0x3bc"), entry(0x402000, true, "x")];
        let text = format!("{HEADER}\n{}", es.iter().map(Entry::line).collect::<String>());
        let back = parse(&text);
        assert_eq!(back.len(), 3);
        assert_eq!(back[1].text, "the frame is 0x3bc");
        assert!(back[0].attempt && !back[1].attempt);
        let s = summarize(&back, "exe");
        assert_eq!(s[&0x401000], Summary { attempts: 1, entries: 2, last: "2026-01-02T03:04Z".into(), text: "the frame is 0x3bc".into() });
        assert_eq!(s[&0x402000].attempts, 1);
        assert!(summarize(&back, "server").is_empty());
    }

    #[test]
    fn append_makes_the_file() {
        let dir = crate::testkit::scratch("journal-append");
        let root = dir.to_string_lossy().into_owned();
        append(&root, &[entry(0x401000, true, "one")]).unwrap();
        append(&root, &[entry(0x401000, false, "two")]).unwrap();
        let text = std::fs::read_to_string(path(&root)).unwrap();
        assert!(text.starts_with(&format!("{HEADER}\n")) && text.lines().count() == 3, "{text}");
        assert_eq!(summary(&root, "exe")[&0x401000].entries, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tags_leave_the_comments() {
        let orig = "/* 0x10001000, does it\n   @deep B: 50 hunks left,\n   the field stores in another order\n\n   Q1/Q2 also open\n   \
                    @original the second store is dead there too */\nvoid f(void)\n{\n}\n\n/* 0x10001010, server:0x20001000, g @hard the switch */\n\
                    void g(void)\n{\n}\n/* 0x10001020, plain */\nint h;\n";
        let (new, found) = strip_tags(orig);
        assert_eq!(new, "/* 0x10001000, does it\n\n   Q1/Q2 also open\n   @original the second store is dead there too */\nvoid f(void)\n{\n}\n\n\
                         /* 0x10001010, server:0x20001000, g */\nvoid g(void)\n{\n}\n/* 0x10001020, plain */\nint h;\n");
        assert_eq!(found, vec![(None, 0x10001000, "deep".into(), "B: 50 hunks left, the field stores in another order".into()),
                               (None, 0x10001010, "hard".into(), "the switch".into()),
                               (Some("server".into()), 0x20001000, "hard".into(), "the switch".into())]);
        // run again: nothing left
        assert_eq!(strip_tags(&new), (new.clone(), vec![]));
        // two tags in one comment; a unit numbering by line keeps the comment's line count
        let (two, found) = strip_tags("#line 1\n/* 0x1000, f @stuck tried a\n   @deep tried b\n   */\nvoid f(void) {}\n");
        assert_eq!(found.iter().map(|x| (x.2.as_str(), x.3.as_str())).collect::<Vec<_>>(), [("stuck", "tried a"), ("deep", "tried b")]);
        assert_eq!(two, "#line 1\n/* 0x1000, f\n\n   */\nvoid f(void) {}\n");
    }

    #[test]
    fn old_attempts_parse() {
        let c = old_attempts("target\taddress\tname\tattempts\nexe\t0x00401000\tf\t2\nbad\n");
        assert_eq!(c, vec![("exe".to_string(), 0x401000, "f".to_string(), 2)]);
    }
}
