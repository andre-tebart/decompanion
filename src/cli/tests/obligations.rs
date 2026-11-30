//! The decisions (decide.rs): `dcp init` declares nothing, `dcp setup` and `dcp findings --category obligation` name
//! the open obligations in order, the declarations refuse a missing reason, the rules waiting on a declaration run
//! once it is made, and an open toolchain or libs obligation fails `dcp check`.

use super::*;
use serde_json::{json, Value};

/// The ids of the obligation findings an output lists, in order.
fn obligations(out: &str) -> Vec<String> {
    let re = regex::Regex::new(r"\bobligation\s+O\.(\S+)").unwrap();
    out.lines().filter_map(|l| re.captures(l).map(|c| c[1].to_string())).collect()
}

/// The output with every run of whitespace (wrapped lines included) collapsed to one space.
fn flat(out: &str) -> String {
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A project of the synthetic dll made by `dcp init` (nothing declared), without an analyzer.
fn fresh() -> PathBuf {
    let d = tmp("fresh");
    let pe = build_pe(&d.join("t.dll"), 0, Some(RICH_TINY));
    let root = d.join("proj");
    let (code, out, err) = dcp_bare(&["init", &root.to_string_lossy(), &pe.to_string_lossy()]);
    assert_eq!(code, 0, "{out}{err}");
    let t = read(&root, "decompanion.toml");
    let t = &t[..t.find("[analyzer]").unwrap()];
    write(&root, "decompanion.toml", &format!("{t}[analyzer]\nroot = \"C:/nowhere/ghidra\"\n")); // no Ghidra run in tests
    root
}

#[test]
fn init_writes_no_decision() {
    let f = fresh();
    let cfg: toml::Table = toml::from_str(&read(&f, "decompanion.toml")).unwrap();
    let keys: std::collections::BTreeSet<&str> = cfg.keys().map(|k| k.as_str()).collect();
    assert_eq!(keys, ["analyzer", "sources", "target"].into()); // no [toolchain], no [libs]
    let t = cfg["target"].as_table().unwrap();
    let tk: std::collections::BTreeSet<&str> = t.keys().map(|k| k.as_str()).collect();
    assert_eq!(tk, ["path", "sha256"].into()); // computed from the file
    assert!(!cfg["analyzer"].as_table().unwrap().contains_key("reason")); // the analyzer is computed, to be confirmed
}

#[test]
fn setup_lists_the_toolchain_obligations() {
    let f = fresh();
    let (code, out) = dcp(&f, &["setup", "--no-analyzer"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(obligations(&out), ["toolchain.compiler", "toolchain.linker", "toolchain.root", "toolchain.cflags", "libs.archives", "analyzer"]);
    assert!(flat(&out).contains("Rich compilers cl 12.00.8047 x5, cl 12.00.9044 x3; built"), "{out}");
    assert!(out.contains("warn  obligation  O.libs.archives  -  target t: the static libraries linked into the image (missing); waits on toolchain.root"), "{out}");
    assert!(out.contains("declared by: dcp toolchain declare compiler="), "{out}");
    let (code, again) = dcp(&f, &["findings", "--category", "obligation"]);
    assert!(code == 0 && obligations(&again) == obligations(&out), "{again}");
    let (_, rules) = dcp(&f, &["rules", "-v"]);
    for r in ["S.crt.code", "S.crt.refs", "S.crt.data", "S4.import.libs"] {
        assert!(rules.lines().any(|l| l.starts_with(&format!("{r} ")) && l.contains(" waiting ")), "{r}");
    }
    assert!(rules.contains("    waiting: libs.archives  (dcp findings --category obligation)")
            && rules.contains("    waiting: toolchain.compiler, toolchain.linker  (dcp findings --category obligation)"), "{rules}");
}

/// --json gives the obligations as findings records, for scripts.
#[test]
fn obligation_findings_as_json() {
    let f = fresh();
    assert_eq!(dcp(&f, &["setup", "--no-analyzer"]).0, 0);
    let (code, out) = dcp(&f, &["findings", "--category", "obligation", "--json"]);
    assert_eq!(code, 0);
    let rows: Vec<Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let ids: Vec<String> = rows.iter().map(|r| r["check"].as_str().unwrap().trim_start_matches("O.").to_string()).collect();
    assert_eq!(ids, obligations(&dcp(&f, &["findings", "--category", "obligation"]).1));
    assert!(rows.iter().all(|r| r["category"] == "obligation"));
    assert_eq!((rows[0]["severity"].as_str(), rows[4]["severity"].as_str()), (Some("error"), Some("warn")));
    assert!(rows[0]["message"].as_str().unwrap().ends_with("declared by: dcp toolchain declare compiler=\"<one of the Rich compilers>\" --why \"...\""), "{out}");
    let (_, errors) = dcp(&f, &["findings", "--category", "obligation", "--severity", "error"]);
    assert_eq!(obligations(&errors), ["toolchain.compiler", "toolchain.linker", "toolchain.root", "toolchain.cflags"]);
}

#[test]
fn declare_refuses_a_missing_why() {
    let f = fresh();
    let before = read(&f, "decompanion.toml");
    assert_eq!(dcp(&f, &["toolchain", "declare", "compiler=cl 12.00.9044"]).0, 2);
    assert_eq!(dcp(&f, &["toolchain", "declare", "compiler=cl 12.00.9044", "--why", "  "]).0, 2);
    assert_eq!(dcp(&f, &["libs", "declare", "LIBCMT"]).0, 2);
    assert_eq!(dcp(&f, &["analyzer", "declare", "none"]).0, 2);
    assert_eq!(read(&f, "decompanion.toml"), before);
}

#[test]
fn declarations_end_the_waits() {
    let f = fresh();
    assert_eq!(dcp(&f, &["setup", "--no-analyzer"]).0, 0);
    let vc = f.parent().unwrap().join("vc");
    std::fs::create_dir_all(&vc).unwrap();
    let root = format!("root={}", posix(&vc));
    let (code, out) = dcp(&f, &["toolchain", "declare", "compiler=cl 12.00.9044", "linker=link 6.00.8447", &root, "cflags=/O2 /Gy", "--why",
                                "the Rich builds of the user's objects"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("C.toolchain: ok") && obligations(&out) == ["libs.archives", "analyzer"], "{out}");
    assert!(out.contains("flags  '/O2' '/Gy'"), "{out}"); // the flags as stored, one token each
    let d = project(&f, None).toolchain_decl().unwrap();
    let why = "the Rich builds of the user's objects";
    assert_eq!(d["reasons"], json!({"root": why, "compiler": why, "linker": why, "cflags": why}));
    assert_eq!(d["cflags"], json!(["/O2", "/Gy"]));
    let lib = build_lib(&f.parent().unwrap().join("crt.lib"), &[(0x0a, 8047), (0x0a, 8047)]);
    let (code, out) = dcp(&f, &["libs", "declare", &posix(&lib), "--why", "the CRT objects of the Rich header"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(obligations(&out), ["analyzer"]);
    assert!(read(&f, "decompanion.toml").contains(&format!("archives = [\"{}\"]\nreason.archives = \"the CRT objects of the Rich header\"", posix(&lib))));
    let (_, rules) = dcp(&f, &["rules"]);
    assert!(!rules.split_once('\n').unwrap().1.contains("waiting") || rules.contains("waiting=0"), "{rules}");
    assert!(rules.contains("waiting=0"), "{rules}");
    let tc = facts(&f, "toolchain", None)[0].value.clone();
    let rich = tc["compilers"].as_array().unwrap().iter().find(|c| c["build"] == 8047).unwrap().clone();
    assert_eq!(rich["archive_objects"], 2); // S.rich reads the declared archives now
    let (code, out) = dcp(&f, &["analyzer", "declare", "--why", "no drafts in a unit test"]);
    assert!(code == 0 && obligations(&out).is_empty(), "{out}");
    assert_eq!(dcp(&f, &["check"]).0, 0);
}

/// A shell that mangled the value is visible at once: the flags line shows the tokens as they were stored.
#[test]
fn declare_prints_each_cflag_it_stored() {
    let f = fresh();
    assert_eq!(dcp(&f, &["setup", "--no-analyzer"]).0, 0);
    let (code, out) = dcp(&f, &["toolchain", "declare", "cflags=C:/Program Files/Git/O2 /Gy", "--why", "test: a mangled value"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("flags  'C:/Program' 'Files/Git/O2' '/Gy'"), "{out}");
}

#[test]
fn check_fails_on_an_open_obligation() {
    let f = fresh();
    let (code, out) = dcp(&f, &["check"]);
    assert!(code == 1 && out.contains("obligation=toolchain.root") && out.contains("gate=FAIL"), "{out}");
}
