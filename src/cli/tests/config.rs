//! The configuration: `dcp init` declares nothing and names the client's build, and a project without a [build]
//! table, or naming a key of the build, says what to do.

use super::*;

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
}

/// The build is the client's: a configuration without [build], or naming a key of the build, says what to do.
#[test]
fn the_build_is_the_clients() {
    let f = fresh();
    let cfg = read(&f, "decompanion.toml");
    let s = cfg.find("[build]").unwrap();
    let e = s + cfg[s..].find("[sources]").unwrap();
    write(&f, "decompanion.toml", &format!("{}{}", &cfg[..s], &cfg[e..]));
    let (code, _, err) = dcp3(&f, &["findings"]);
    assert!(code != 0 && err.contains("no [build] table") && err.contains("[build] dir = \"build-cmake\""), "{err}");
    write(&f, "decompanion.toml", &cfg.replace("[build]\n", "[build]\ncflags = [\"/O2\"]\n"));
    let (code, _, err) = dcp3(&f, &["findings"]);
    assert!(code != 0 && err.contains("unknown key"), "{err}");
    write(&f, "decompanion.toml", &cfg.replace("sha256 = ", "compiler = \"cl 12.00.9044\"\nsha256 = "));
    let (code, _, err) = dcp3(&f, &["findings"]);
    assert!(code != 0 && err.contains("has unknown keys compiler"), "{err}");
}
