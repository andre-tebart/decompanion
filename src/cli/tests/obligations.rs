//! The decisions (decide.rs): `dcp init` declares nothing and names the client's build, `dcp setup` and `dcp findings
//! --category obligation` name the open obligation (the analyzer), the declaration refuses a missing reason, and a
//! project without a [build] table says what to add.

use super::*;
use serde_json::Value;

/// The ids of the obligation findings an output lists, in order.
fn obligations(out: &str) -> Vec<String> {
    let re = regex::Regex::new(r"\bobligation\s+O\.(\S+)").unwrap();
    out.lines().filter_map(|l| re.captures(l).map(|c| c[1].to_string())).collect()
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
    assert_eq!(keys, ["analyzer", "build", "sources", "target"].into()); // no [toolchain]
    let t = cfg["target"].as_table().unwrap();
    let tk: std::collections::BTreeSet<&str> = t.keys().map(|k| k.as_str()).collect();
    assert_eq!(tk, ["path", "sha256"].into()); // computed from the file
    assert_eq!(cfg["build"]["dir"].as_str(), Some("build-cmake"));
    assert!(!cfg["analyzer"].as_table().unwrap().contains_key("reason")); // the analyzer is computed, to be confirmed
}

/// The one obligation is the analyzer's, a warning; --json gives it as a findings record; its declaration refuses a
/// missing reason and ends it.
#[test]
fn the_analyzer_obligation() {
    let f = fresh();
    let (code, out) = dcp(&f, &["setup", "--no-analyzer"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(obligations(&out), ["analyzer"]);
    let (code, out) = dcp(&f, &["findings", "--category", "obligation", "--json"]);
    assert_eq!(code, 0);
    let rows: Vec<Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(rows.len(), 1, "{out}");
    assert!(rows[0]["category"] == "obligation" && rows[0]["severity"] == "warn" && rows[0]["check"] == "O.analyzer", "{out}");
    let before = read(&f, "decompanion.toml");
    assert_eq!(dcp(&f, &["analyzer", "declare", "root=C:/x"]).0, 2);
    assert_eq!(dcp(&f, &["analyzer", "declare", "root=C:/x", "--why", "  "]).0, 2);
    assert_eq!(read(&f, "decompanion.toml"), before);
    let (code, out) = dcp(&f, &["analyzer", "declare", "--why", "no drafts in a unit test"]);
    assert!(code == 0 && obligations(&out).is_empty(), "{out}");
    let (_, rules) = dcp(&f, &["rules"]);
    assert!(!rules.contains("waiting"), "{rules}");
}

/// The build is the client's: a configuration without [build], or naming a key of the build, says what to do.
#[test]
fn the_build_is_the_clients() {
    let f = fresh();
    let cfg = read(&f, "decompanion.toml");
    let s = cfg.find("[build]").unwrap();
    let e = s + cfg[s..].find("[sources]").unwrap();
    write(&f, "decompanion.toml", &format!("{}{}", &cfg[..s], &cfg[e..]));
    let (code, _, err) = dcp3(&f, &["rules"]);
    assert!(code != 0 && err.contains("no [build] table") && err.contains("[build] dir = \"build-cmake\""), "{err}");
    write(&f, "decompanion.toml", &cfg.replace("[build]\n", "[build]\ncflags = [\"/O2\"]\n"));
    let (code, _, err) = dcp3(&f, &["rules"]);
    assert!(code != 0 && err.contains("unknown key"), "{err}");
    write(&f, "decompanion.toml", &cfg.replace("sha256 = ", "compiler = \"cl 12.00.9044\"\nsha256 = "));
    let (code, _, err) = dcp3(&f, &["rules"]);
    assert!(code != 0 && err.contains("dcp reads it from the build; delete it here"), "{err}");
}
