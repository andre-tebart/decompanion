//! The layout tooling on the synthetic dll: the reading commands (disasm, dump, refs, layout literals / starts),
//! drafting (unit new, draft, rename, unit rename, unit join, names.log), L9, L10, declared dead bytes owned by their
//! unit, the analyzer lines of the report, the queries (functions, progress) and the journal.

use super::*;
use crate::store::DECLARED;
use serde_json::json;
use std::collections::BTreeMap;


fn errors(root: &Path) -> Vec<FindingRow> {
    findings(root, None).into_iter().filter(|c| c.0 == "bug" || c.0 == "error").collect()
}

/// Drafts from a Ghidra export (a stand-in installation writes the batch_decompile file in dcp setup) with these
/// items: (address, name, pseudocode, body ranges).
fn analyze(root: &Path, items: &[(i64, &str, &str, &[(i64, i64)])]) {
    let sha = sha256_of(&root.join("tiny.dll"));
    let h = |a: i64| format!("{a:#010x}");
    let its: Vec<serde_json::Value> = items.iter().map(|(a, n, text, rs)| json!({
        "address": h(*a), "status": "ok", "procedure": {"address": h(*a), "name": n}, "pseudocode": text,
        "body": {"start": h(rs[0].0), "end": h(rs[rs.len() - 1].1), "size": rs.iter().map(|(x, b)| b - x).sum::<i64>(),
                 "ranges": rs.iter().map(|(x, b)| json!([h(*x), h(*b)])).collect::<Vec<_>>()}})).collect();
    let js = json!({"subject": {"digest": {"sha256": sha}}, "normalized_result": {"items": its}});
    let f = root.parent().unwrap().join("export.json");
    std::fs::write(&f, js.to_string()).unwrap();
    use_fake_ghidra(root, &f);
    let (code, out) = dcp(root, &["setup"]);
    assert!(code == 0 && out.contains(&format!("exported={}", items.len())), "{out}");
}

/// Ghidra drafts with an empty body for these starts (through the fake Ghidra): what `dcp draft` needs.
fn stub_drafts(root: &Path, starts: &[i64]) {
    let texts: Vec<(i64, String, String)> = starts.iter().map(|a| (*a, format!("FUN_{a:08x}"), format!("\nvoid FUN_{a:08x}(void)\n\n{{\n  return;\n}}\n"))).collect();
    let ranges: Vec<[(i64, i64); 1]> = starts.iter().map(|a| [(*a, *a + 1)]).collect();
    let items: Vec<(i64, &str, &str, &[(i64, i64)])> = texts.iter().zip(&ranges).map(|((a, n, t), r)| (*a, n.as_str(), t.as_str(), &r[..])).collect();
    analyze(root, &items);
}

const F1: &str = "\nvoid FUN_10001000(void)\n\n{\n  FUN_10001020();\n  FUN_10001030();\n  DAT_10002000 = 0;\n  return;\n}\n";
const F2: &str = "\nundefined4\nFUN_10001020(void)\n\n{\n  return DAT_10002000;\n}\n";

#[test]
fn disasm_dump_refs() {
    let t = tiny();
    assert_eq!(dcp(&t, &["decl", "add", "0x10001020 name GetCounter -- reads the counter (test)"]).0, 0);
    let (code, out) = dcp(&t, &["disasm", "0x10001000"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("function=0x10001000..0x1000100f") && out.contains("-- 0x10001000") && out.contains("call 0x10001020 <GetCounter>"), "{out}");
    let (_, out) = dcp(&t, &["disasm", "GetCounter"]);
    assert!(out.contains("instructions=2") && out.contains("mov eax, dword ptr [0x10002000]"), "{out}");
    let (code, out) = dcp(&t, &["why", "GetCounter"]); // why takes a name too
    assert!(code == 0 && out.starts_with("addr=0x10001020") && out.contains("owner=func"), "{out}");
    // grouped by question: the answer first, the claims stacked under it after; φ names the object of ours there
    let line = |q: &str| out.lines().find(|l| l.trim_start().starts_with(q)).unwrap_or("").to_string();
    assert!(line("owner").contains("answer") && line("start").contains("answer") && line("section").contains("answer"), "{out}");
    assert!(out.lines().any(|l| l.trim_start().starts_with("phi") && l.contains("GetCounter") && l.contains("origin=decl")), "{out}");
    let (code, out) = dcp(&t, &["phi", "GetCounter"]);
    assert!(code == 0 && out.contains("addresses=0x10001020") && out.contains("origin=decl") && out.contains("support=declared"), "{out}");
    let (code, out) = dcp(&t, &["phi", "0x10001020"]);
    assert!(code == 0 && out.contains("objects=1") && out.contains("shown=GetCounter"), "{out}");
    let (code, out) = dcp(&t, &["phi"]);
    assert!(code == 0 && out.contains("decl=1"), "{out}");
    assert_eq!(dcp(&t, &["phi", "NoSuchName"]).0, 1);
    let (code, out) = dcp(&t, &["why", "NoSuchName"]);
    assert!(code == 1 && out.contains("name=NoSuchName") && out.contains("unknown"), "{out}");
    let (code, out) = dcp(&t, &["why", "0x10002000"]); // a datum shows its value
    assert!(code == 0 && out.contains("  value='34 12 00 00") && out.contains("u32=0x00001234  f32="), "{out}");
    let (code, out) = dcp(&t, &["dump", "0x10002000", "0x48", "--str", "--dword"]);
    assert!(code == 0 && out.contains("section=.data"), "{out}");
    for w in ["text=hello", "text=world", "text=c:\\src\\net\\net.c", "at=0x10002040  u32=0x10001050", "string@0x10002030"] {
        assert!(out.contains(w), "{w}: {out}");
    }
    let (code, out) = dcp(&t, &["dump", "0x10002000", "8", "--float"]);
    assert!(code == 0 && out.contains("at=0x10002000  f32=") && out.contains("f64="), "{out}");
    let (code, out) = dcp(&t, &["refs", "GetCounter"]);
    assert_eq!(code, 0, "{out}");
    for w in ["address=0x10001020", "named=GetCounter  origin=decl", "ref_to=call  site=0x10001003", "fn=0x10001000", "decl/text.dcl:"] {
        assert!(out.contains(w), "{w}: {out}");
    }
    // a pushed data address: the reloc ref once, no second row read from the code for the same instruction
    let (code, out) = dcp(&t, &["refs", "0x10002010"]);
    assert!(code == 0 && out.contains("ref_to=reloc  site=0x10001031") && !out.contains("read from the code"), "{out}");
}

#[test]
fn layout_starts_and_literals() {
    let t = tiny();
    let (code, out) = dcp(&t, &["layout", "starts"]);
    assert!(code == 0 && out.contains("starts=4"), "{out}");
    let line = line_with(&out, "start=0x10001050");
    assert!(line.contains("how=fptr") && line.contains("callers=1") && line.contains("drafted=no"), "{line}");
    assert!(line_with(&out, "start=0x10001020").contains("fill=nop"));
    let (code, out2) = dcp(&t, &["layout", "starts", "0x10001000", "0x10001060"]); // LO HI as two words
    let out3 = dcp(&t, &["layout", "starts", "0x10001000..0x10001060"]).1;
    assert!(code == 0 && out2.lines().skip(1).eq(out3.lines().skip(1)));
    // the table of pointers in .data: one function pointer, to f4
    let (code, out) = dcp(&t, &["layout", "fptrs"]);
    assert!(code == 0 && out.contains("fptrs=1"), "{out}");
    let row = line_with(&out, "  site=");
    assert!(row.contains("section=.data") && row.contains("to=0x10001050") && row.contains("delta=-"), "{row}");
    assert!(dcp(&t, &["layout", "fptrs", "0x10001000..0x10001040"]).1.contains("fptrs=0"));
    let (code, out) = dcp(&t, &["layout", "literals", "0x10001000..0x10001060"]);
    assert_eq!(code, 0, "{out}");
    let lit = line_with(&out, "  lit=0x10002030");
    assert!(lit.contains("kind=string") && lit.contains("first=0x10001030") && lit.contains("text=hello"), "{lit}");
    assert!(out.contains("fn=0x10001030") && out.contains("fn=0x10001050"), "{out}");
}

/// The file and its head region.
fn unit_text(t: &Path) -> (String, String) {
    let text = read(t, "src/net.c");
    let head = text[..text.find("\n/* 0x1000").unwrap()].to_string();
    (text, head)
}

#[test]
fn unit_new_draft_rename() {
    let t = tiny();
    assert_eq!(dcp(&t, &["setup"]).0, 0);
    analyze(&t, &[(0x10001000, "FUN_10001000", F1, &[(0x10001000, 0x1000100f)]), (0x10001020, "FUN_10001020", F2, &[(0x10001020, 0x10001026)])]);
    let (code, out) = dcp(&t, &["unit", "new", "net", "--range", "0x10001000..0x10001060", "--by", "guess", "--why", "the whole test code"]);
    assert_eq!(code, 0, "{out}");
    assert!(t.join("src/net.c").exists() && t.join("include/net.h").exists() && !t.join("notes").exists());
    assert!(read(&t, "src/net.c").contains("boundaries in decl/text.dcl */"));
    assert!(read(&t, "include/net.h").contains("NET_H"));
    let n_err = errors(&t).len();
    // f1 from the analyzer (Ghidra's dialect): the callees spelled as placeholders of their unit, the data label kept, declarations added
    let (code, out) = dcp(&t, &["draft", "0x10001000"]);
    assert!(code == 0 && out.contains("drafted=0x10001000") && out.contains("body=ghidra") && out.contains("file=src/net.c"), "{out}");
    let (text, head) = unit_text(&t);
    let f1 = &text[text.find("/* 0x10001000").unwrap()..];
    assert!(f1.starts_with("/* 0x10001000, net_10001000 */\nvoid net_10001000(void)\n{"), "{f1}");
    assert!(f1.contains("net_10001020();") && f1.contains("net_10001030();") && f1.contains("DAT_10002000 = 0;"));
    assert!(head.find("#include \"dcp_ghidra.h\"").unwrap() < head.find("#include \"net.h\"").unwrap());
    assert!(head.contains("undefined4 net_10001020();") && head.contains("int net_10001030();") && head.contains("extern undefined4 DAT_10002000;"), "{head}");
    assert!(read(&t, "include/net.h").contains("void net_10001000(void);"));
    assert!(t.join("include/dcp_ghidra.h").exists());
    // f2: its K&R line leaves the head, its prototype (one line) goes into the header, its text after f1's
    let (_, out) = dcp(&t, &["draft", "0x10001020"]);
    assert!(out.contains("drafted=0x10001020"), "{out}");
    let (text, head) = unit_text(&t);
    assert!(text.contains("\n/* 0x10001020, net_10001020 */\nundefined4 net_10001020(void)\n"));
    assert!(text.find("/* 0x10001000").unwrap() < text.find("/* 0x10001020").unwrap());
    assert!(!head.contains("net_10001020"));
    assert!(read(&t, "include/net.h").contains("undefined4 net_10001020(void);"));
    // f3 without a draft: refused, nothing written
    let (code, _, err) = dcp3(&t, &["draft", "0x10001030"]);
    assert!(code == 1 && err.contains("no Ghidra draft at 0x10001030"), "{err}");
    assert!(!unit_text(&t).0.contains("/* 0x10001030"));
    assert_eq!(errors(&t).len(), n_err, "{:?}", errors(&t));
    assert!(!findings(&t, None).iter().any(|c| ["L5", "L.src", "L1", "L7"].contains(&c.1.as_str())));
    // rename: whole words, names.log, collision refused, the check count unchanged
    let (code, out) = dcp(&t, &["rename", "net_10001020", "GetCounter", "--why", "returns the counter"]);
    assert_eq!(code, 0, "{out}");
    assert!(read(&t, "src/net.c").contains("GetCounter();"));
    let log = read(&t, "names.log");
    assert!(log.lines().last().unwrap().split_once(' ').unwrap().1.starts_with("0x10001020 func net_10001020 -> GetCounter by:main why:returns the counter"), "{log}");
    assert_eq!(dcp(&t, &["rename", "net_10001030", "GetCounter", "--why", "x"]).0, 1);
    assert_eq!(errors(&t).len(), n_err);
    // unit rename: its file, header, guard, includes, boundary lines, placeholders
    let (code, out) = dcp(&t, &["unit", "rename", "net", "netcode", "--by", "tag", "--why", "the tag string 'net:'"]);
    assert_eq!(code, 0, "{out}");
    assert!(!t.join("src/net.c").exists() && t.join("src/netcode.c").exists());
    let hdr = read(&t, "include/netcode.h");
    assert!(hdr.contains("NETCODE_H") && !hdr.contains("NET_H") && !t.join("include/net.h").exists());
    let text = read(&t, "src/netcode.c");
    assert!(text.starts_with("/* netcode:") && text.contains("#include \"netcode.h\"") && text.contains("netcode_10001000"), "{text}");
    let text = read(&t, "decl/text.dcl");
    assert!(text.contains("boundary start by=tag tu=netcode") && !text.contains("tu=net "), "{text}");
    let log = read(&t, "names.log");
    assert!(log.contains("- unit net -> netcode") && log.contains("0x10001000 func net_10001000 -> netcode_10001000"), "{log}");
    assert_eq!(errors(&t).len(), n_err);
    let (_, out) = dcp(&t, &["layout", "units"]);
    assert!(out.contains("unit=netcode") && out.contains("named_by=tag"), "{out}");
}

#[test]
fn unit_join() {
    let t = tiny();
    stub_drafts(&t, &[0x10001000, 0x10001020, 0x10001030, 0x10001050]);
    assert_eq!(dcp(&t, &["unit", "new", "a", "--range", "0x10001000..0x10001030", "--by", "guess", "--why", "first half"]).0, 0);
    assert_eq!(dcp(&t, &["unit", "new", "b", "--range", "0x10001030..0x10001060", "--by", "guess", "--why", "second half"]).0, 0);
    for a in ["0x10001000", "0x10001020", "0x10001030", "0x10001050"] {
        assert_eq!(dcp(&t, &["draft", a]).0, 0);
    }
    assert!(read(&t, "src/b.c").contains("/* 0x10001050, b_10001050"));
    let before = errors(&t).len();
    assert_eq!(dcp(&t, &["unit", "join", "b", "a", "--why", "x"]).0, 1); // the earlier unit first
    let (code, out) = dcp(&t, &["unit", "join", "a", "b", "--why", "one literal block"]);
    assert_eq!(code, 0, "{out}");
    assert!(!t.join("src/b.c").exists() && !t.join("include/b.h").exists());
    let text = read(&t, "src/a.c");
    let at: Vec<usize> = [0x10001000, 0x10001020, 0x10001030, 0x10001050].iter().map(|a: &i64| text.find(&format!("/* {a:#010x}")).unwrap()).collect();
    let mut sorted = at.clone();
    sorted.sort();
    assert!(at == sorted && text.matches("#include \"a.h\"").count() == 1 && !text.contains("/* b:"), "{text}");
    assert!(text.contains("a_10001030") && read(&t, "include/a.h").contains("a_10001050(void);"));
    let decl: Vec<String> = read(&t, "decl/text.dcl").lines().filter(|l| l.contains("boundary")).map(|l| l.to_string()).collect();
    // b ran to the end of the game code without an end line: a's end at b's start goes, a runs on
    assert!(decl.len() == 1 && decl[0].starts_with("0x10001000 boundary start by=guess tu=a"), "{decl:?}");
    assert!(read(&t, "names.log").contains("- unit b -> a by:main why:join: one literal block"));
    assert!(errors(&t).len() == before && out.contains("grades_changed=0"), "{out}");
    let (_, out) = dcp(&t, &["layout", "units"]);
    assert!(out.contains("units=1") && out.contains("unit=a  range=0x10001000..0x10001060"), "{out}");
}

/// A unit file with a head (a data definition), two functions, the declarations and data between them, two
/// functions to move (a macro and a data definition between them) and a tail that uses a moved function.
const SPLIT_A: &str = "/* a: the whole test code\n   unit 0x10001000.., named by guess; boundaries in decl/text.dcl */\n#include \"a.h\"\nint counter = 1;\n\n\
/* 0x10001000, first */\nvoid a_10001000(void)\n{\n    counter = 0;\n}\n\n\
/* 0x10001020, second */\nint Second(void)\n{\n    return counter;\n}\n\n\
#define TWICE(x) ((x) * 2)\n#define UNUSED_HERE 7\nint table[2] = { 1, 2 };\nstatic int hidden;\n\n\
/* 0x10001030, third: TWICE */\nvoid Third(void)\n{\n    table[0] = TWICE(Second());\n}\n\n\
#define HALF(x) ((x) / 2)\nint mid_data[2] = { 3, HALF(8) };\n\n\
/* 0x10001050, fourth */\nvoid a_10001050(void)\n{\n    mid_data[0] = HALF(table[1]);\n}\n\n\
void (*hook)(void) = Third;\n";

#[test]
fn unit_split() {
    let t = tiny();
    assert_eq!(dcp(&t, &["unit", "new", "a", "--range", "0x10001000..0x10001060", "--by", "guess", "--why", "the whole test code"]).0, 0);
    write(&t, "src/a.c", SPLIT_A);
    let n_err = errors(&t).len();
    // refusals: nothing written
    assert_eq!(dcp(&t, &["unit", "split", "nosuch", "0x10001030", "b"]).0, 1);
    assert_eq!(dcp(&t, &["unit", "split", "a", "0x10001000", "b"]).0, 1); // at the unit's start: nothing would stay
    assert_eq!(dcp(&t, &["unit", "split", "a", "0x10001030", "a"]).0, 1); // the unit exists
    // the dry run: what moves, nothing written
    let (code, out) = dcp(&t, &["unit", "split", "a", "0x10001030", "b", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("split=a  at=0x10001030  new=b  moved=2  kept=2  data_moved=2  data_kept=0"), "{out}");
    assert!(out.contains("fn=0x10001030  name=Third") && out.contains("fn=0x10001050  name=a_10001050") && out.contains("data=mid_data"), "{out}");
    assert!(out.contains("data=table  lines=20..20  (moves to b: only the moved functions use it)"), "{out}");
    // a ran to the end of the game code without an end line: b starts at 0x10001030, a ends there
    assert!(out.contains("rename a_10001050 -> b_10001050") && !out.contains("boundary end")
            && out.contains("decl  + 0x10001030 boundary start by=guess tu=b") && out.contains("dry run: nothing written"), "{out}");
    assert!(read(&t, "src/a.c") == SPLIT_A && !t.join("src/b.c").exists() && !read(&t, "decl/text.dcl").contains("tu=b"));
    // the split
    let (code, out) = dcp(&t, &["unit", "split", "a", "0x10001030", "b", "--why", "the second half"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("errors_before=") && out.contains("undo: git checkout -- ."), "{out}");
    let (a, b) = (read(&t, "src/a.c"), read(&t, "src/b.c"));
    // the moved functions byte for byte, the placeholder renamed; the data only they use moves along (the
    // definitions between them in place, the others before them)
    assert!(b.contains("int table[2] = { 1, 2 };\n\n/* 0x10001030, third: TWICE */\nvoid Third(void)\n{\n    table[0] = TWICE(Second());\n}\n\n\
                        #define HALF(x) ((x) / 2)\nint mid_data[2] = { 3, HALF(8) };\n\n/* 0x10001050, fourth */\nvoid b_10001050(void)\n{"), "{b}");
    // the --why text is the boundary's reason, no comment of the sources
    assert!(b.starts_with("/* b: the functions 0x10001030..0x10001060 of the original, split from a\n") && !b.contains("second half") && !b.contains("/* a: the whole") && b.contains("#include \"a.h\"\n#include \"b.h\"\n"), "{b}");
    // the head's data extern, the macros it uses (not the others), the old file's definitions it uses declared
    assert!(b.contains("extern int counter;") && !b.contains("int counter = 1") && b.contains("#define TWICE(x)") && !b.contains("UNUSED_HERE"), "{b}");
    assert!(b.contains("int Second(void);") && !b.contains("extern int table") && !b.contains("hidden;") && !b.contains("a_10001000"), "{b}");
    assert!(t.join("include/b.h").exists() && read(&t, "include/b.h").contains("B_H"));
    // the old file: the rest as it was, a prototype of the moved function its tail uses, its data and macro kept
    assert!(!a.contains("Third(void)\n{") && !a.contains("0x10001050") && a.contains("void Third(void);") && !a.contains("mid_data") && !a.contains("table"), "{a}");
    assert!(!read(&t, "include/b.h").contains("second half"));
    assert!(a.contains("void (*hook)(void) = Third;") && a.contains("int counter = 1;"), "{a}");
    assert!(a.contains("/* 0x10001020, second */\nint Second(void)\n{\n    return counter;\n}\n"), "{a}");
    let decl: Vec<String> = read(&t, "decl/text.dcl").lines().filter(|l| l.contains("boundary")).map(|l| l.to_string()).collect();
    assert!(decl.len() == 2 && decl[1].starts_with("0x10001030 boundary start by=guess tu=b -- the second half"), "{decl:?}");
    assert!(read(&t, "names.log").contains("0x10001050 func a_10001050 -> b_10001050"));
    // the units as the split made them, no new error (L7 among them)
    let (_, out) = dcp(&t, &["layout", "units"]);
    assert!(out.contains("unit=a  range=0x10001000..0x10001030") && out.contains("unit=b  range=0x10001030..0x10001060"), "{out}");
    assert_eq!(errors(&t).len(), n_err, "{:?}", errors(&t));
    assert!(!findings(&t, None).iter().any(|c| ["L7", "L.src"].contains(&c.1.as_str())), "{:?}", findings(&t, None));
    // a join merges them again (not back to the text): the functions in address order
    let (code, out) = dcp(&t, &["unit", "join", "a", "b", "--why", "undo the split"]);
    assert_eq!(code, 0, "{out}");
    assert!(!t.join("src/b.c").exists() && !t.join("include/b.h").exists());
    let a = read(&t, "src/a.c");
    let at: Vec<usize> = ["0x10001000", "0x10001020", "0x10001030", "0x10001050"].iter().map(|x| a.find(&format!("/* {x}")).unwrap()).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]) && a.contains("a_10001050"), "{a}");
    let (_, out) = dcp(&t, &["layout", "units"]);
    assert!(out.contains("units=1") && out.contains("unit=a  range=0x10001000..0x10001060"), "{out}");
    assert_eq!(errors(&t).len(), n_err, "{:?}", errors(&t));
}

/// dcp unit split, dcp rename, dcp unit join over a unit with a Latin-1 byte (0xfc) in a string of a function that
/// stays and one that moves: every write keeps the byte (a lossy read made it U+FFFD, or read the file as empty).
#[test]
fn unit_edits_keep_latin1_bytes() {
    let t = tiny();
    assert_eq!(dcp(&t, &["unit", "new", "a", "--range", "0x10001000..0x10001060", "--by", "guess", "--why", "the whole test code"]).0, 0);
    let src = SPLIT_A.replace("    return counter;\n", "    puts(\"Pr\u{fc}fung\");\n    return counter;\n")
        .replace("    table[0] = TWICE(Second());\n", "    puts(\"gr\u{fc}n\");\n    table[0] = TWICE(Second());\n");
    let latin1: Vec<u8> = src.chars().map(|c| c as u32 as u8).collect();
    std::fs::write(t.join("src/a.c"), &latin1).unwrap();
    let bytes = |rel: &str| std::fs::read(t.join(rel)).unwrap();
    let has = |b: &[u8], w: &[u8]| b.windows(w.len()).any(|x| x == w);
    let clean = |b: &[u8]| !has(b, b"\xef\xbf\xbd") && !has(b, "\u{fc}".as_bytes());
    let (code, out) = dcp(&t, &["unit", "split", "a", "0x10001030", "b", "--why", "the second half"]);
    assert_eq!(code, 0, "{out}");
    let (a, b) = (bytes("src/a.c"), bytes("src/b.c"));
    assert!(has(&a, b"puts(\"Pr\xfcfung\");") && clean(&a), "{}", String::from_utf8_lossy(&a));
    assert!(has(&b, b"puts(\"gr\xfcn\");") && clean(&b) && has(&b, b"void Third(void)"), "{}", String::from_utf8_lossy(&b));
    let (code, out) = dcp(&t, &["rename", "Second", "SecondOne", "--why", "a name"]);
    assert_eq!(code, 0, "{out}");
    let (a, b) = (bytes("src/a.c"), bytes("src/b.c"));
    assert!(has(&a, b"int SecondOne(void)") && has(&a, b"puts(\"Pr\xfcfung\");") && clean(&a), "{}", String::from_utf8_lossy(&a));
    assert!(has(&b, b"TWICE(SecondOne())") && has(&b, b"puts(\"gr\xfcn\");") && clean(&b), "{}", String::from_utf8_lossy(&b));
    let (code, out) = dcp(&t, &["unit", "join", "a", "b", "--why", "undo the split"]);
    assert_eq!(code, 0, "{out}");
    let a = bytes("src/a.c");
    assert!(has(&a, b"puts(\"Pr\xfcfung\");") && has(&a, b"puts(\"gr\xfcn\");") && clean(&a), "{}", String::from_utf8_lossy(&a));
}

/// A unit file whose head defines addressed data (the original's .data: one datum the kept function uses, then the
/// moved functions' data and one both use), comments that run over several lines after code (a data definition's,
/// macros'), a comment leading into a data definition, and a data definition between the kept and the moved functions
/// nobody uses.
const SPLIT_C: &str = "/* c: the whole test code */\n#include \"c.h\"\n\
int kept_a = 1;  /* 0x10002000 */\n\
/* the moved block's first datum:\n   two lines of comment */\n\
int low_m = 4;  /* 0x10002004 */\n\
int moved_x = 2;  /* 0x10002008, a comment\n   that runs on */\n\
int both_y = 3;  /* 0x1000200c */\n\n\
/* 0x10001000, first */\nint c_10001000(void)\n{\n    return kept_a + both_y;\n}\n\n\
/* 0x10001020, second */\nint Second(void)\n{\n    return 0;\n}\n\n\
#define LIMIT 3  /* a macro whose comment\n   runs on */\n\
#define UNUSED 4  /* another one,\n   unused */\n\
int nobody = 5;  /* nobody uses it,\n   its comment runs on */\n\n\
/* 0x10001030, third */\nint Third(void)\n{\n    return low_m + moved_x + both_y + LIMIT;\n}\n\n\
/* 0x10001050, fourth */\nvoid c_10001050(void)\n{\n}\n";

/// dcp unit split: comment lines go with what opens them, the data the moved functions own move along (by their uses
/// and the original's data layout), a moved datum the rest uses leaves an extern.
#[test]
fn unit_split_comments_and_data() {
    let t = tiny();
    assert_eq!(dcp(&t, &["unit", "new", "c", "--range", "0x10001000..0x10001060", "--by", "guess", "--why", "the whole test code"]).0, 0);
    write(&t, "src/c.c", SPLIT_C);
    let (code, out) = dcp(&t, &["unit", "split", "c", "0x10001030", "d", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("moved=2  kept=2  data_moved=3  data_kept=0"), "{out}");
    assert!(out.contains("data=low_m  lines=4..6  (moves to d: in the new object's data block (from 0x10002004"), "{out}");
    assert!(out.contains("data=moved_x") && out.contains("data=both_y") && !out.contains("data=kept_a") && !out.contains("data=nobody"), "{out}");
    let (code, out) = dcp(&t, &["unit", "split", "c", "0x10001030", "d", "--why", "a */ reason"]);
    assert!(out.contains("errors_before="), "{code} {out}");
    let (c, d) = (read(&t, "src/c.c"), read(&t, "src/d.c"));
    // no comment line without the line that opens it
    for text in [&c, &d] {
        assert_eq!(text.matches("/*").count(), text.matches("*/").count(), "{text}");
    }
    assert!(d.contains("#define LIMIT 3  /* a macro whose comment\n   runs on */") && !d.contains("UNUSED") && !d.contains("unused */"), "{d}");
    assert!(!d.contains("nobody") && !d.contains("its comment runs on"), "{d}");
    // the data moved with their comments, in their order; the rest's datum stays, extern in the new file
    assert!(d.contains("/* the moved block's first datum:\n   two lines of comment */\nint low_m = 4;  /* 0x10002004 */\n\
                        int moved_x = 2;  /* 0x10002008, a comment\n   that runs on */\nint both_y = 3;  /* 0x1000200c */"), "{d}");
    assert!(d.contains("extern int kept_a;") && !d.contains("int kept_a = 1"), "{d}");
    assert!(c.contains("int kept_a = 1;  /* 0x10002000 */\nextern int both_y;\n") && !c.contains("low_m") && !c.contains("moved_x"), "{c}");
    assert!(c.contains("int nobody = 5;  /* nobody uses it,\n   its comment runs on */"), "{c}");
    // the reason only on the boundary line
    assert!(!d.contains("reason") && !read(&t, "include/d.h").contains("reason"), "{d}");
    assert!(read(&t, "decl/text.dcl").contains("tu=d -- a */ reason"));
}

/// A unit file that declares its zero and common data extern at its head and defines them after its functions (the
/// gildegold form: .bss and commons at the end): the forward externs are no uses of the rest, so the data only the
/// moved functions use moves along, a common array among them (its bound is no initialiser).
const SPLIT_E: &str = "/* e: the whole test code */\n#include \"e.h\"\n\
extern int cache[4];\nextern int tail_n;\nextern int zero_k;\nextern int shared_s;\n\
int head_v = 1;  /* 0x10002000 */\n\n\
/* 0x10001000, first */\nint e_10001000(void)\n{\n    return head_v + shared_s;\n}\n\n\
/* 0x10001020, second */\nint Second(void)\n{\n    return 0;\n}\n\n\
/* 0x10001030, third */\nint Third(void)\n{\n    return cache[1] + tail_n + zero_k + shared_s;\n}\n\n\
/* 0x10001050, fourth */\nvoid e_10001050(void)\n{\n}\n\n\
int cache[4];  /* 0x10002024, a common */\n\
int tail_n;\n\
int zero_k = 0;\n\
int shared_s;\n";

/// dcp unit split: .bss and commons move with the functions that own them, like .data (data_moved lines).
#[test]
fn unit_split_bss_and_commons() {
    let t = tiny();
    assert_eq!(dcp(&t, &["unit", "new", "e", "--range", "0x10001000..0x10001060", "--by", "guess", "--why", "the whole test code"]).0, 0);
    write(&t, "src/e.c", SPLIT_E);
    let (code, out) = dcp(&t, &["unit", "split", "e", "0x10001030", "f", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("moved=2  kept=2  data_moved=3  data_kept=0"), "{out}");
    assert!(out.contains("data=cache  lines=32..32  (moves to f: only the moved functions use it (a common))"), "{out}");
    assert!(out.contains("data=tail_n  lines=33..33  (moves to f: only the moved functions use it (a common))"), "{out}");
    assert!(out.contains("data=zero_k  lines=34..34  (moves to f: only the moved functions use it)") && !out.contains("data=shared_s"), "{out}");
    let (_, out) = dcp(&t, &["unit", "split", "e", "0x10001030", "f"]);
    assert!(out.contains("errors_before="), "{out}");
    let (e, f) = (read(&t, "src/e.c"), read(&t, "src/f.c"));
    assert!(f.contains("int cache[4];  /* 0x10002024, a common */\nint tail_n;\nint zero_k = 0;") && !f.contains("\nint shared_s;"), "{f}");
    // the old file keeps its forward externs (no definition) and the datum the rest uses
    assert!(!e.contains("\nint cache[4];") && !e.contains("\nint tail_n;") && !e.contains("\nint zero_k = 0;") && e.contains("\nint shared_s;"), "{e}");
}

const MOVE_A: &str = "/* a: the first half */\n#include \"a.h\"\nextern int a_data;\nint counter = 1;  /* 0x10002000 */\n\n\
/* 0x10001000, first */\nint a_10001000(void)\n{\n    return counter;\n}\n\n\
/* 0x10001020, second */\nint a_10001020(void)\n{\n    return a_data;\n}\n\n\
int a_data;\n";

const MOVE_B: &str = "/* b: the second half */\n#include \"b.h\"\n\n\
/* 0x10001030, third */\nint Third(void)\n{\n    return b_10001050();\n}\n\n\
/* 0x10001050, fourth */\nint b_10001050(void)\n{\n    return 0;\n}\n";

/// dcp unit move: the tail of a unit into the front of the next one (its common along), and back as the front of
/// that unit into the end of the one before; the boundary lines follow, placeholders take the new unit's prefix.
#[test]
fn unit_move_boundary() {
    let t = tiny();
    assert_eq!(dcp(&t, &["unit", "new", "a", "--range", "0x10001000..0x10001030", "--by", "guess", "--why", "the first half"]).0, 0);
    assert_eq!(dcp(&t, &["unit", "new", "b", "--range", "0x10001030..0x10001060", "--by", "guess", "--why", "the second half"]).0, 0);
    write(&t, "src/a.c", MOVE_A);
    write(&t, "src/b.c", MOVE_B);
    let n_err = errors(&t).len();
    // refusals: an address outside FROM, a unit that is no neighbour, no unit
    assert_eq!(dcp(&t, &["unit", "move", "a", "0x10001040", "b", "--why", "x"]).0, 1);
    assert_eq!(dcp(&t, &["unit", "move", "a", "0x10001020", "a", "--why", "x"]).0, 1);
    assert_eq!(dcp(&t, &["unit", "move", "a", "0x10001020", "nosuch", "--why", "x"]).0, 1);
    // the dry run
    let (code, out) = dcp(&t, &["unit", "move", "a", "0x10001020", "b", "--why", "second is b's", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("move=a  at=0x10001020  to=b  side=tail  moved=1  kept=1  data_moved=1  data_kept=0"), "{out}");
    assert!(out.contains("fn=0x10001020  name=a_10001020") && out.contains("data=a_data") && out.contains("(a common)"), "{out}");
    assert!(out.contains("rename a_10001020 -> b_10001020") && out.contains("0x10001020 boundary start") && out.contains("dry run: nothing written"), "{out}");
    assert!(read(&t, "src/a.c") == MOVE_A && read(&t, "src/b.c") == MOVE_B);
    // the move: the function and its common at b's front, b's head keeps its own lines and takes a's it lacks
    let (_, out) = dcp(&t, &["unit", "move", "a", "0x10001020", "b", "--why", "second is b's"]);
    assert!(out.contains("errors_before="), "{out}");
    let (a, b) = (read(&t, "src/a.c"), read(&t, "src/b.c"));
    assert!(!a.contains("0x10001020") && !a.contains("\nint a_data;") && a.contains("int a_10001000(void)"), "{a}");
    assert!(b.starts_with("/* b: the second half */\n#include \"b.h\"\n") && b.contains("extern int counter;") && b.contains("extern int a_data;"), "{b}");
    let (s2, t3) = (b.find("/* 0x10001020, second */\nint b_10001020(void)").unwrap(), b.find("/* 0x10001030, third */").unwrap());
    assert!(b.find("\nint a_data;").unwrap() < s2 && s2 < t3, "{b}");
    let (_, out) = dcp(&t, &["layout", "units"]);
    assert!(out.contains("unit=a  range=0x10001000..0x10001020") && out.contains("unit=b  range=0x10001020..0x10001060"), "{out}");
    assert!(read(&t, "decl/text.dcl").contains("0x10001020 boundary start by=guess tu=b -- second is b's"), "{}", read(&t, "decl/text.dcl"));
    assert_eq!(errors(&t).len(), n_err, "{:?}", errors(&t));
    // and back: the front of b (below 0x10001030) to the end of a; b's rest calls nothing of it
    let (code, out) = dcp(&t, &["unit", "move", "b", "0x10001030", "a", "--why", "second is a's after all", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("move=b  at=0x10001030  to=a  side=front  moved=1  kept=2"), "{out}");
    let (_, out) = dcp(&t, &["unit", "move", "b", "0x10001030", "a", "--why", "second is a's after all"]);
    assert!(out.contains("errors_before="), "{out}");
    let (a, b) = (read(&t, "src/a.c"), read(&t, "src/b.c"));
    let (f1, f2) = (a.find("int a_10001000(void)").unwrap(), a.find("/* 0x10001020, second */\nint a_10001020(void)").unwrap());
    assert!(f1 < f2 && !b.contains("0x10001020"), "{a}\n----\n{b}");
    let (_, out) = dcp(&t, &["layout", "units"]);
    assert!(out.contains("unit=a  range=0x10001000..0x10001030") && out.contains("unit=b  range=0x10001030..0x10001060"), "{out}");
    assert_eq!(errors(&t).len(), n_err, "{:?}", errors(&t));
}

#[test]
fn l9_and_analyzer_report() {
    let t = tiny();
    assert_eq!(dcp(&t, &["setup"]).0, 0);
    analyze(&t, &[(0x10001000, "FUN_10001000", F1, &[(0x10001000, 0x10001040)]), (0x10001058, "FUN_10001058", F2, &[(0x10001058, 0x1000105b)])]);
    let l9 = findings_of(&t, None, "L9");
    assert!(l9.len() == 1 && l9[0].0 == "warn" && l9[0].4.contains("0x10001020") && l9[0].4.contains("0x10001030"), "{l9:?}");
    let (code, out) = dcp(&t, &["report"]);
    assert!(code == 0 && out.contains("analyzer=ghidra  drafts=2  export=up-to-date"), "{out}");
    assert!(out.contains("l9=1") && out.contains("analyzer_only=1") && out.contains("ours_only=3") && out.contains("analyzer_only=0x10001058"), "{out}");
    let (code, out) = dcp(&t, &["check", "--strict"]);
    assert!(code == 1 && out.contains("L9"), "{out}");
}

/// The synthetic dll with `xor eax, eax; ret` at 0x10001058 in the fill after f4: 0x10001057..0x10001060 is unknown
/// code (no fill run any more).
fn patched() -> PathBuf {
    let root = make_project(&tmp("dead").join("dead"), false);
    let dll = root.join("tiny.dll");
    let mut data = std::fs::read(&dll).unwrap();
    data[0x400 + 0x58..0x400 + 0x5b].copy_from_slice(&[0x33, 0xc0, 0xc3]);
    std::fs::write(&dll, data).unwrap();
    root
}

#[test]
fn bytes_dead_owned_by_the_unit() {
    let root = patched();
    assert_eq!(dcp(&root, &["unit", "new", "tail", "--range", "0x10001050..0x10001060", "--by", "guess", "--why", "f4"]).0, 0);
    let (_, out) = dcp(&root, &["layout", "units", "-v"]);
    let line = line_with(&out, "unit=tail");
    assert!(line.contains("status=open") && line.contains("open_bytes=9"), "{line}"); // the patch breaks the fill run: 0x10001057..0x10001060
    assert_eq!(dcp(&root, &["decl", "add", "0x10001057..0x10001060 bytes dead -- unreachable return after f4"]).0, 0);
    let (_, out) = dcp(&root, &["layout", "units", "-v"]);
    let line = line_with(&out, "unit=tail");
    // explained now; the unit stays open only because f4, the last function of the game code, has no source
    assert!(line.contains("open_bytes=0") && out.contains("dead_bytes=9") && line.contains("end=open"), "{out}");
    let p = project(&root, None);
    let db = p.store_path();
    crate::storedb::st_open(&db).unwrap();
    crate::answers::ensure_at(&db).unwrap();
    let crate::answers::Answer { owner, unit, source: src, .. } = crate::answers::at(&db, 0x10001059).unwrap().unwrap();
    assert_eq!(owner, "dead");
    let u = crate::storedb::st_fact(&db, unit.unwrap()).unwrap().unwrap().1;
    assert_eq!(u.value["tu"], "tail");
    let s = crate::storedb::st_fact(&db, src.unwrap()).unwrap().unwrap().1;
    assert_eq!(s.value, json!({"what": "dead", "unit": "tail", "decl": "decl:decl/text.dcl:3"}));
    assert!(errors(&root).is_empty());
}

#[test]
fn declared_start_is_walked() {
    let root = patched();
    assert_eq!(dcp(&root, &["decl", "add", "0x10001058 start -- a function only a table reaches (test)"]).0, 0);
    assert_eq!(dcp(&root, &["unit", "new", "tail", "--range", "0x10001050..0x10001060", "--by", "guess", "--why", "f4"]).0, 0);
    stub_drafts(&root, &[0x10001058]);
    let (code, out) = dcp(&root, &["draft", "0x10001058"]);
    assert_eq!(code, 0, "{out}");
    let w = facts(&root, "symbol", None).into_iter().find(|f| &*f.rule == "S.codewalk" && f.lo == 0x10001058).unwrap();
    assert!(w.support == DECLARED && w.hi == 0x1000105b); // xor eax,eax; ret
    assert!(findings_of(&root, None, "L10").is_empty());
    // the only errors: the Ghidra types header's system includes, which the test machine's lint has no headers for
    let (_, out) = dcp(&root, &["check"]);
    assert!(!out.lines().any(|l| l.starts_with("error") && !l.contains("include/dcp_ghidra.h")), "{out}");
}

/// A fragment whose start only the source names owns its code up to the next stop by the contiguity convention
/// (L.src.extent), its trailing fill too; no L10.
#[test]
fn source_only_start_owns_its_code() {
    let root = patched();
    assert_eq!(dcp(&root, &["unit", "new", "tail", "--range", "0x10001050..0x10001060", "--by", "guess", "--why", "f4"]).0, 0);
    let f = read(&root, "src/tail.c");
    write(&root, "src/tail.c", &(f + "\n/* 0x10001058, only the source names this start */\nint f5(void)\n{\n    return 0;\n}\n"));
    dcp(&root, &["layout", "units", "-v"]);
    let own: Vec<_> = facts(&root, "symbol", None).into_iter().filter(|f| &*f.rule == "L.src.extent").collect();
    let funcs: Vec<(i64, i64)> = own.iter().filter(|f| f.value["skind"] == "func").map(|f| (f.lo, f.hi)).collect();
    assert_eq!(funcs, [(0x10001058, 0x1000105b)]); // xor eax,eax; ret
    assert!(own.iter().all(|f| f.support == DECLARED));
    assert!(findings_of(&root, None, "L10").is_empty());
    assert_eq!(dcp(&root, &["check"]).0, 0);
}

#[test]
#[ignore = "e2e: VC6"]
fn unlinked_helper_builds_without_a_grade() {
    let Some(vc6) = vc6_root() else {
        return;
    };
    let t = tiny();
    set_config(&t, "root = \"C:/nowhere/vc6\"\n", &format!("root = \"{vc6}\"\n"));
    write(&t, "decl/text.dcl", "# code\n0x10001020 boundary start by=guess tu=net -- test\n0x10001030 boundary end tu=net -- test\n");
    unit(&t, "net", &["int counter = 0x1234;  /* 0x10002000 */\nint twice(int x);\n", "/* 0x10001020, reads the counter */\nint get(void)\n{\n    return counter;\n}\n",
                      "/* unlinked, inlined everywhere by /Ob1 */\nint twice(int x)\n{\n    return x + x;\n}\n"]);
    let (code, out) = dcp(&t, &["build"]);
    assert!(code == 0 && out.contains("failed=0") && !out.contains("tu=net"), "{out}"); // only failed units get a row
    // the build links after the compile: what reads build/link/ never reads a link older than the objects
    assert!(out.contains("link=tiny  ok=yes"), "{out}");
    let (code, out) = dcp(&t, &["build", "--units"]);
    assert!(code == 0 && out.contains("tu=net") && out.contains("ok=yes"), "{out}");
    let rows = crate::grades::function_grades(&project(&t, None).store_path()).unwrap();
    let names: Vec<&str> = rows.iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert!(names == ["get"] && rows[0]["code"] == "byte", "{names:?}");
    assert!(!findings(&t, None).iter().any(|c| c.1 == "M.gen" || c.1 == "M.compile"));
    let (_, out) = dcp(&t, &["layout", "units", "-v"]);
    assert!(out.contains("unlinked=twice  file=src/net.c"), "{out}");
    let (code, out) = dcp(&t, &["disasm", "--ours", "get"]);
    assert!(code == 0 && out.contains("ours=get") && out.contains("relocations=1") && out.contains("dword ptr [counter]"), "{out}");
    // an address after the name lists from there (it was ignored: the listing always began at the start)
    let (code, out) = dcp(&t, &["disasm", "--ours", "get", "+0x5"]);
    assert!(code == 0 && !out.contains("dword ptr [counter]") && out.contains("ret"), "{out}");
}

/// `dcp layout shared` over a second target whose image is the first one's link: scale and scale2 are identical,
/// /OPT:ICF folds them onto one address, so the bytes alone cannot tell whose it is; the placed caller's calls name
/// both there. spare and spare2, folded too, are called by nothing (a table holds them) and lie between the same
/// placed neighbours: they stay ambiguous and `-v` names the place, the candidates, the tie and the facts. `--write`
/// writes the placed and the decided.
#[test]
#[ignore = "e2e: VC6"]
fn layout_shared_decides_and_lists_the_ambiguous() {
    let Some(vc6) = vc6_root() else {
        return;
    };
    let t = tiny2();
    set_config(&t, "root = \"C:/nowhere/vc6\"\n", &format!("root = \"{vc6}\"\n"));
    let same = |name: &str, k: &str| format!("int {name}(int x)\n{{\n    return x * {k} + 12345;\n}}\n");
    unit(&t, "net", &[&format!("/* 0x10001000 */\n{}", same("scale", "1000")), &format!("/* 0x10001010 */\n{}", same("scale2", "1000")),
                      "/* 0x10001020 */\nint use(int x)\n{\n    return scale(x) + scale2(x + 1) + 777777;\n}\n",
                      &format!("/* 0x10001040 */\n{}", same("spare", "3000")), &format!("/* 0x10001050 */\n{}", same("spare2", "3000")),
                      // what keeps them in the link (/OPT:REF): the DLL's entry calls use, a table holds the spares (no call)
                      "int (*hooks[2])(int) = {spare, spare2};\n",
                      "/* 0x10001060 */\nint __stdcall DllMain(void *h, unsigned long reason, void *reserved)\n{\n    return use((int)reason) + hooks[reason & 1]((int)reason);\n}\n"]);
    let (_, out) = dcp(&t, &["build"]);
    assert!(out.contains("link=tiny  ok=yes"), "{out}");
    std::fs::copy(t.join("build/link/tiny/tiny.dll"), t.join("tiny2.dll")).unwrap();
    let (code, out) = dcp(&t, &["--target", "other", "layout", "shared", "-v"]);
    assert!(code == 0 && out.contains("searched=6  placed=2  decided=2  ambiguous=2  absent=0"), "{out}");
    let at = |name: &str| out.lines().find(|l| l.contains(&format!("  {name}  size="))).unwrap_or_else(|| panic!("{out}")).split_whitespace().next().unwrap().to_string();
    let use_at = at("use");
    assert!(at("scale") == at("scale2") && out.contains("  scale  size=32  by=caller use calls it at "), "{out}");
    assert!(out.contains("  ambiguous  other:0x") && out.contains(" spare (net, size=32) | tiny:0x10001050 spare2 (net, size=32)  tie: candidates' bytes identical outside relocations"), "{out}");
    assert!(out.contains(&format!("    spare  order: between use@{use_at} and DllMain@")) && out.contains("other callers: none"), "{out}");
    let (code, out) = dcp(&t, &["--target", "other", "layout", "shared", "--write"]);
    assert!(code == 0 && out.contains("wrote 4 address comments in 1 files"), "{out}");
    assert!(read(&t, "src/net.c").contains(&format!("/* 0x10001020, other:{use_at} */")), "{}", read(&t, "src/net.c"));
}

/// The queries and the journal: `dcp functions` lists the functions with and without a source, filters and counts
/// them; `dcp journal add` counts an attempt that `dcp functions --attempts` and `dcp progress` read.
#[test]
fn functions_progress_and_journal() {
    let t = tiny();
    stub_drafts(&t, &[0x10001000, 0x10001020]);
    assert_eq!(dcp(&t, &["unit", "new", "net", "--range", "0x10001000..0x10001060", "--by", "guess", "--why", "all"]).0, 0);
    assert_eq!(dcp(&t, &["draft", "0x10001000"]).0, 0);
    let (code, out) = dcp(&t, &["functions", "--source", "none"]);
    assert!(code == 0 && out.contains("fn=0x10001020") && !out.contains("fn=0x10001000"), "{out}");
    let (_, out) = dcp(&t, &["functions", "--source", "written", "--json"]);
    let rows: Vec<serde_json::Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(rows.len() == 1 && rows[0]["addr"] == 0x10001000 && rows[0]["source"] == "written" && rows[0]["unit"] == "net", "{out}");
    let (code, _, err) = dcp3(&t, &["functions", "--attempts", "x"]);
    assert!(code == 2 && err.contains("a count is N"), "{err}");
    let (code, out) = dcp(&t, &["journal", "add", "0x10001020", "tried the loop as a for", "--attempt"]);
    assert!(code == 0 && out.contains("attempts=1"), "{out}");
    assert_eq!(dcp(&t, &["journal", "add", "0x10001020", "the frame is 0x3bc"]).0, 0);
    assert!(dcp(&t, &["functions", "--attempts", "1..", "--count"]).1.contains("functions=1"));
    let (_, out) = dcp(&t, &["journal", "list", "0x10001020"]);
    assert!(out.contains("entries=2  attempts=1") && out.contains("attempt  tried the loop as a for") && out.contains("note  the frame is 0x3bc"), "{out}");
    let (code, out) = dcp(&t, &["progress", "--json"]);
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert!(code == 0 && v["functions"]["attempts"] == 1 && v["functions"]["sourced"] == 1 && v["layout"]["units"] == 1, "{out}");
    assert!(dcp(&t, &["progress", "--units"]).1.contains("unit=net"));
}

/// The configured analyzer is missing: one warning line, setup still exits 0, nothing else breaks.
#[test]
fn setup_without_ghidra() {
    let t = tiny();
    let (code, out, err) = dcp3(&t, &["setup"]);
    assert!(code == 0 && out.contains("analyzer=ghidra  drafts=0  export=none"), "{out}");
    let lines: Vec<&str> = err.lines().filter(|l| l.starts_with("analyzer=")).collect();
    assert!(lines.len() == 1 && lines[0].starts_with("analyzer=ghidra unavailable: Ghidra not found ([analyzer] root = C:/nowhere/ghidra)"), "{err}");
    assert_eq!(dcp(&t, &["functions"]).0, 0); // nothing else breaks
    let (code, _, err) = dcp3(&t, &["setup", "--no-analyzer"]);
    assert!(code == 0 && !err.contains("unavailable"));
}

/// A symbol with an address is renamed where it is used, not where a parameter, a local or a struct field of the
/// same name stands; a new name that is only a local elsewhere is no collision.
#[test]
fn rename_is_symbol_exact() {
    let t = tiny();
    unit(&t, "a", &["struct S { int a_10001000; };\nint count;\n",
                    "/* 0x10001000, a_10001000 */\nint a_10001000(int count)\n{\n    struct S s;\n    s.a_10001000 = count;\n    return s.a_10001000;\n}\n",
                    "/* 0x10001020, a_10001020 */\nint a_10001020(void)\n{\n    int a_10001000 = 1;\n    int checksum = 2;\n    return a_10001000 + checksum + a_10001000;\n}\n"]);
    let (code, out) = dcp(&t, &["rename", "a_10001000", "checksum", "--why", "what it computes"]);
    assert_eq!(code, 0, "{out}");
    let text = read(&t, "src/a.c");
    for w in ["/* 0x10001000, checksum */\nint checksum(int count)", "s.a_10001000 = count;", "return s.a_10001000;", "int a_10001000 = 1;",
              "return a_10001000 + checksum + a_10001000;", "struct S { int a_10001000; };"] {
        assert!(text.contains(w), "{w}: {text}");
    }
    assert!(out.contains("  comments: 1 line(s) where a_10001000 stood inside a comment now read checksum"), "{out}");
    assert!(out.contains("    src/a.c:4: /* 0x10001000, checksum */"), "{out}");
}

#[test]
fn rename_collides_only_with_code() {
    let t = tiny();
    unit(&t, "a", &["/* adler32: the checksum */\n#include \"adler32.h\"\n", "/* 0x10001000, a_10001000 */\nint a_10001000(void)\n{\n    return 0;\n}\n"]);
    let (code, out) = dcp(&t, &["rename", "a_10001000", "adler32", "--why", "zlib's name"]);
    assert_eq!(code, 0, "{out}");
    assert!(read(&t, "src/a.c").contains("int adler32(void)"));
    // renamed by hand already: recorded only
    let (code, out) = dcp(&t, &["rename", "a_10001000", "adler32", "--why", "written by hand"]);
    assert!(code == 0 && out.contains("recorded=a_10001000"), "{out}");
    let last = |t: &Path| read(t, "names.log").lines().last().unwrap().split_once(' ').unwrap().1.to_string();
    assert!(last(&t).starts_with("0x10001000 func a_10001000 -> adler32 by:main why:written by hand"));
    assert_eq!(dcp(&t, &["rename", "a_10001040", "crc32", "--why", "x"]).0, 1); // nowhere, and not the ledger's name
    let f = read(&t, "src/a.c");
    write(&t, "src/a.c", &(f + "\n/* 0x10001020, a_10001020 */\nint a_10001020(void)\n{\n    return 1;\n}\n"));
    assert_eq!(dcp(&t, &["rename", "a_10001020", "adler32", "--why", "x"]).0, 1);
    // the new name written by hand in part while the placeholder is still in the code: the rename completes it
    write(&t, "include/a.h", "int crc32(void);  /* 0x10001020 */\n");
    let (code, out) = dcp(&t, &["rename", "a_10001020", "crc32", "--why", "the crc table"]);
    assert!(code == 0 && out.contains("completes it"), "{out}");
    assert!(read(&t, "src/a.c").contains("int crc32(void)"));
    assert!(last(&t).starts_with("0x10001020 func a_10001020 -> crc32"));
}

/// Every file of the kinds a rename may touch, by path: its bytes.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(d: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| ["c", "h", "dcl", "log"].contains(&&*x.to_string_lossy())) {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

/// Every refused rename prints an error record (stdout) and exits 1 without writing; every rename prints what it
/// changed: the record, then one line per file with its replacements and its changed lines as they read now.
#[test]
fn rename_reports_every_outcome() {
    let t = tiny();
    write(&t, "include/a.h", "int a_HdrOnly(void);  /* 0x10001050 */\nextern int a_Unk10002000;  /* 0x10002000 */\n\
                              #define a_Unk10002000B (*(short *)&a_Unk10002000)  /* 0x10002000 */\n");
    unit(&t, "a", &["#include \"a.h\"\n", "/* 0x10001000, a_10001000 */\nint a_10001000(void)\n{\n    return a_Unk10002000 + a_Unk10002000B;\n}\n",
                    "/* 0x10001020, a_10001020 */\nint a_10001020(void)\n{\n    return (int)\"a_InString\";\n}\n"]);
    unit(&t, "d", &["int a_Unk10002000 = 0x1234;  /* 0x10002000 */\n"]);
    let refused = |old: &str, new: &str, says: &str| {
        let before = snapshot(&t);
        let (code, out, err) = dcp3(&t, &["rename", old, new, "--why", "x"]);
        assert!(code == 1 && out.contains("error=") && out.contains(says) && err.contains(says), "{says}: {out}{err}");
        assert!(snapshot(&t) == before);
    };
    // a name only in a header: renamed there, the file listed
    let (code, out) = dcp(&t, &["rename", "a_HdrOnly", "a_Probe", "--why", "x"]);
    assert!(code == 0 && out.contains("files=1  replacements=1") && out.contains("  file=include/a.h  replacements=1"), "{out}");
    // a data name: every file listed; its view keeps its own name, a note says so
    let (code, out) = dcp(&t, &["rename", "a_Unk10002000", "a_Counter", "--why", "the counter"]);
    assert!(code == 0 && out.contains("kind=data  at=0x10002000  files=3  replacements=4"), "{out}");
    assert!(out.contains("file=src/d.c  replacements=1\n    1: int a_Counter = 0x1234;  /* 0x10002000 */\n"), "{out}");
    assert!(out.contains("file=include/a.h  replacements=2\n    2: extern int a_Counter;  /* 0x10002000 */\n"), "{out}");
    assert!(out.contains("the views of a_Unk10002000 keep their names: a_Unk10002000B"), "{out}");
    // the view by its own name
    let (code, out) = dcp(&t, &["rename", "a_Unk10002000B", "a_CounterLo", "--why", "the low half"]);
    assert!(code == 0 && out.contains("kind=data  at=0x10002000  files=2"), "{out}");
    assert!(read(&t, "include/a.h").contains("#define a_CounterLo (*(short *)&a_Counter)"));
    // an address, plain and target-prefixed: the ledger's name of it
    let (code, out) = dcp(&t, &["rename", "tiny:0x10001000", "a_Main", "--why", "the entry"]);
    assert!(code == 0 && out.contains("is a_10001000") && out.contains("renamed=a_10001000  to=a_Main  kind=func  at=0x10001000"), "{out}");
    let (code, out) = dcp(&t, &["rename", "0x10001000", "a_Entry", "--why", "the entry"]);
    assert!(code == 0 && out.contains("renamed=a_Main  to=a_Entry"), "{out}");
    assert!(read(&t, "names.log").lines().last().unwrap().split_once(' ').unwrap().1.starts_with("0x10001000 func a_Main -> a_Entry"));
    // refusals: an error record each, nothing written
    refused("a_InString", "a_Other", "only inside string literals");
    refused("a_10001020", "a_Counter", "a_Counter exists already");
    refused("a_Nowhere", "a_Other", "occurs nowhere");
    refused("nosuch:0x10001000", "a_Other", "no target 'nosuch'");
    refused("0x10001040", "a_Other", "knows no name of 0x10001040");
    refused("a_10001020", "9bad", "no C identifier");
    refused("a-b", "a_Other", "neither a C identifier nor an address");
    refused("a_Counter", "a_Counter", "the same name");
    // a name declared only in decl/*.dcl: the declaration line is renamed
    write(&t, "decl/data.dcl", "# data\n0x10002040 name a_Table -- the pointer table\n");
    let (code, out) = dcp(&t, &["rename", "a_Table", "a_Handlers", "--why", "x"]);
    assert!(code == 0 && out.contains("decl=1") && out.contains("file=decl/data.dcl  replacements=1\n    2: 0x10002040 name a_Handlers -- the pointer table"), "{out}");
    assert!(read(&t, "decl/data.dcl").contains("0x10002040 name a_Handlers -- the pointer table"));
}

/// Several OLD NEW pairs (and --from FILE) in one call: all are checked before anything is written, then written in
/// one pass, each with its record and its names.log event.
#[test]
fn rename_several_pairs() {
    let t = tiny();
    write(&t, "include/a.h", "int a_10001000(void);  /* 0x10001000 */\nextern int a_Unk10002000;  /* 0x10002000 */\n");
    unit(&t, "a", &["#include \"a.h\"\n", "/* 0x10001000, a_10001000 */\nint a_10001000(void)\n{\n    return a_Unk10002000;\n}\n",
                    "/* 0x10001020, a_10001020 */\nint a_10001020(void)\n{\n    return a_10001000() + a_Unk10002000;\n}\n"]);
    unit(&t, "d", &["int a_Unk10002000 = 0x1234;  /* 0x10002000 */\n"]);
    let before = snapshot(&t);
    let (code, out) = dcp(&t, &["rename", "a_10001000", "a_Main", "a_Nowhere", "a_Other", "--why", "x"]);
    assert!(code == 1 && out.contains("rename=a_Nowhere  to=a_Other  error=") && out.contains("nothing written"), "{out}");
    assert!(snapshot(&t) == before);
    let (code, out) = dcp(&t, &["rename", "a_10001000", "a_Main", "a_Main", "a_Entry", "--why", "x"]);
    assert!(code == 1 && out.contains("a chain") && snapshot(&t) == before, "{out}");
    let (code, out) = dcp(&t, &["rename", "a_10001000", "--why", "x"]);
    assert!(code == 1 && out.contains("pairs expected"), "{out}");
    // two pairs on the command line and one from a file (its own why); a why keeps its backslashes as written
    let why_file = r#"the sum of both ("Menu\SUM", \\server\x)"#;
    let why_arg = r#"the entry "Menu\CHOOSEPLAYER" \\server\ end\"#;
    write(&t, "pairs.txt", &format!("# the table\n0x10001020 a_Sum {why_file}\n"));
    let pairs = t.join("pairs.txt").to_string_lossy().into_owned();
    let (code, out) = dcp(&t, &["rename", "a_10001000", "a_Main", "a_Unk10002000", "a_Counter", "--from", &pairs, "--why", why_arg]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("renamed=a_10001000  to=a_Main  kind=func  at=0x10001000  files=2  replacements=4"), "{out}");
    assert!(out.contains("renamed=a_Unk10002000  to=a_Counter  kind=data  at=0x10002000  files=3"), "{out}");
    assert!(out.contains("renamed=a_10001020  to=a_Sum  kind=func  at=0x10001020  files=1"), "{out}");
    let a = read(&t, "src/a.c");
    assert!(a.contains("return a_Main() + a_Counter;") && a.contains("int a_Sum(void)") && !a.contains("a_10001000"));
    let log = read(&t, "names.log");
    let events: Vec<&str> = log.lines().rev().take(3).collect::<Vec<_>>().into_iter().rev().map(|l| l.split_once(' ').unwrap().1).collect();
    assert!(events[0].starts_with("0x10001000 func a_10001000 -> a_Main") && events[0].ends_with(&format!("why:{why_arg}")), "{events:?}");
    assert!(events[2].starts_with("0x10001020 func a_10001020 -> a_Sum") && events[2].ends_with(&format!("why:{why_file}")), "{events:?}");
}

/// A read-only mapping of a file held open (as `git diff` maps the files it reads): Windows refuses to truncate it.
#[cfg(windows)]
struct Mapped(*mut std::ffi::c_void, *mut std::ffi::c_void, std::fs::File);

#[cfg(windows)]
impl Mapped {
    fn new(p: &Path) -> Mapped {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileMappingW(h: *mut std::ffi::c_void, sa: *mut std::ffi::c_void, prot: u32, hi: u32, lo: u32, name: *const u16) -> *mut std::ffi::c_void;
            fn MapViewOfFile(m: *mut std::ffi::c_void, access: u32, hi: u32, lo: u32, n: usize) -> *mut std::ffi::c_void;
        }
        let f = std::fs::File::open(p).unwrap();
        let m = unsafe { CreateFileMappingW(f.as_raw_handle(), std::ptr::null_mut(), 0x02, 0, 0, std::ptr::null()) };
        assert!(!m.is_null());
        let v = unsafe { MapViewOfFile(m, 0x0004, 0, 0, 0) };
        assert!(!v.is_null());
        Mapped(m, v, f)
    }
}

#[cfg(windows)]
impl Drop for Mapped {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn UnmapViewOfFile(v: *mut std::ffi::c_void) -> i32;
            fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
        }
        unsafe {
            UnmapViewOfFile(self.1);
            CloseHandle(self.0);
        }
    }
}

/// names.log is appended, never rewritten: a rename succeeds while another process maps the log. A write that fails
/// puts every file back: the sources, decl/ and names.log read as before, and the error says so.
#[test]
#[cfg(windows)]
fn rename_writes_all_or_nothing() {
    let t = tiny();
    write(&t, "include/a.h", "int a_10001000(void);  /* 0x10001000 */\nextern int a_Unk10002000;  /* 0x10002000 */\n");
    unit(&t, "a", &["#include \"a.h\"\n", "/* 0x10001000, a_10001000 */\nint a_10001000(void)\n{\n    return a_Unk10002000;\n}\n"]);
    unit(&t, "d", &["int a_Unk10002000 = 0x1234;  /* 0x10002000 */\n"]);
    let log = t.join("names.log");
    if std::fs::read(&log).map(|b| b.is_empty()).unwrap_or(true) {
        std::fs::write(&log, "2026-01-01T00:00:00 - unit x -> y by:main why:seed\n").unwrap();
    }
    // a source that cannot be written: nothing renamed, every file as before
    let before = snapshot(&t);
    let d = t.join("src/d.c");
    let mut perm = std::fs::metadata(&d).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&d, perm.clone()).unwrap();
    let (code, _, err) = dcp3(&t, &["rename", "a_10001000", "a_Main", "a_Unk10002000", "a_Counter", "--why", "x"]);
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    std::fs::set_permissions(&d, perm).unwrap();
    assert!(code == 1 && err.contains("d.c: ") && err.contains("every file put back as it was, nothing renamed"), "{err}");
    assert!(snapshot(&t) == before);
    // the log mapped by another reader: the rename goes through, one event per pair appended
    let lines = read(&t, "names.log").lines().count();
    let code = {
        let _m = Mapped::new(&log);
        dcp(&t, &["rename", "a_10001000", "a_Main", "a_Unk10002000", "a_Counter", "--why", "x"]).0
    };
    assert_eq!(code, 0);
    let events: Vec<String> = read(&t, "names.log").lines().map(|l| l.to_string()).collect();
    assert!(events.len() == lines + 2 && events[events.len() - 2].contains("a_10001000 -> a_Main") && events[events.len() - 1].contains("a_Unk10002000 -> a_Counter"), "{events:?}");
    assert!(read(&t, "src/a.c").contains("return a_Counter;"));
}

/// An address inside an instruction of a function lists from the next instruction boundary, with a note.
#[test]
fn disasm_inside_an_instruction() {
    let t = tiny();
    let (_, out) = dcp(&t, &["disasm", "0x10001000"]);
    let at: Vec<i64> = out.lines().filter(|l| l.starts_with("   0x")).map(|l| i64::from_str_radix(l.split_whitespace().next().unwrap().trim_start_matches("0x"), 16).unwrap()).collect();
    let (first, second) = at.windows(2).find(|w| w[1] - w[0] > 1).map(|w| (w[0], w[1])).unwrap();
    let (code, out) = dcp(&t, &["disasm", &format!("{:#x}", first + 1)]);
    assert!(code == 0 && out.contains("is inside an instruction") && out.contains(&format!("disasm=0x{second:08x}..")) && !out.contains("do not decode"), "{out}");
    assert_eq!(out.lines().find(|l| l.starts_with("   0x")).unwrap().split_whitespace().next().unwrap(), format!("0x{second:08x}"));
}
