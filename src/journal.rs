//! The journal: per function what was tried, what was found and what is left, and how many attempts were made at it.
//! dcp prescribes no order of work; the journal is a record clients write (`dcp journal add NAME TEXT [--attempt]`)
//! and query (`dcp journal list`, `dcp functions --attempts N.. --sort attempts`).
//!
//! The ledger ledger/journal.tsv: target, address, name, date, commit, kind, text (a header line; one entry per
//! line, appended in the order written). An entry of kind `attempt` counts one attempt at the function, a `note`
//! counts none. The address is the key (the name is the one the function had when the entry was written: a rename
//! keeps its entries); appending keeps a merge of two branches' entries a plain union of lines (`dcp init` writes
//! `ledger/journal.tsv merge=union` into .gitattributes).

use crate::cliread::{record, Tok};
use crate::error::{Error, Result};
use crate::project::{native_path, Project};
use std::collections::HashMap;

pub const LEDGER: &str = "ledger/journal.tsv";
pub const HEADER: &str = "target\taddress\tname\tdate\tcommit\tkind\ttext";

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
}
