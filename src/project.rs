//! The project: decompanion.toml and what hangs off it that is plain data: the targets, the client's build they are
//! read from, and the content hashes of the named external inputs.
//!
//! decompanion.toml
//!   [build]        dir (the directory of the client's build.ninja), ninja, command: the build is the client's
//!                  (ninja.rs); dcp reads it and replays single commands of it.
//!   [[target]]     name, path, sha256, output (the build's output that is the target's image; default: the
//!                  binary's file name). One table per binary built from this source tree; the first is the default
//!                  one, `--target NAME` selects another. The name (the store's file name, the ledgers' first
//!                  column, `target=` in the output, the prefix of an address: `NAME:0x...`) defaults to the
//!                  binary's stem. A project of one binary may write the single table `[target]`.
//!   [toolchain]    include_dirs: the system headers dcp's C front end reads (lint, the scan).
//!   [[variant]], [[setup]], [[run]]  build variants and running a build (run.rs).
//!   [paths]        name = "directory": the directories outside the project the configuration reads, each the
//!                  default of a machine; `{name}` in any string of the configuration (reasons excepted) stands for it.
//!
//! decompanion.local.toml (beside it, not committed: one machine's)
//!   [paths]        name = "directory": this machine's directories, over the defaults of decompanion.toml.

use crate::error::{Error, Result};
use crate::fsmemo;
use crate::store::canon;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const CONFIG_NAME: &str = "decompanion.toml";
pub const LOCAL_CONFIG_NAME: &str = "decompanion.local.toml";
/// The placeholders other code expands (run.rs: {root}): no path name may take them.
const RESERVED_NAMES: [&str; 1] = ["root"];
/// A target's keys: the rest (compiler, flags, libraries, link options, units, defines) is the client's build's.
const TARGET_KEYS: [&str; 4] = ["name", "path", "sha256", "output"];
/// The keys of the build's that an older configuration declared: named in the error that says where they went.
const BUILD_KEYS: [&str; 15] = ["compiler", "linker", "cflags", "archives", "resources", "import_defs", "library_order", "link_time", "kind", "base",
                                "exports_def", "units", "defines", "reason", "lib_dirs"];

pub(crate) fn cfg_err(msg: String) -> Error {
    Error::config(msg)
}

/// A TOML value as JSON (a datetime as its text).
pub fn toml_json(v: &toml::Value) -> Value {
    match v {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(i) => json!(i),
        toml::Value::Float(f) => json!(f),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.iter().map(toml_json).collect()),
        toml::Value::Table(t) => Value::Object(t.iter().map(|(k, v)| (k.clone(), toml_json(v))).collect()),
    }
}

/// str(Path(s)) on Windows: separators as backslashes, no doubled separators, no `.` parts, no trailing one.
pub fn native_path(s: &str) -> String {
    if !cfg!(windows) {
        return s.to_string();
    }
    let s = s.replace('/', "\\");
    let b = s.as_bytes();
    let (prefix, rest) = if s.starts_with("\\\\") {
        ("\\\\", &s[2..])
    } else if b.len() >= 2 && b[1] == b':' {
        if s[2..].starts_with('\\') { (&s[..3], &s[3..]) } else { (&s[..2], &s[2..]) }
    } else if s.starts_with('\\') {
        ("\\", &s[1..])
    } else {
        ("", s.as_str())
    };
    let parts: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty() && *p != ".").collect();
    let out = format!("{prefix}{}", parts.join("\\"));
    if out.is_empty() { ".".into() } else { out }
}

fn posix(p: &str) -> String {
    p.replace('\\', "/")
}

fn is_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    if cfg!(windows) {
        (b.len() >= 3 && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\')) || s.starts_with("\\\\") || s.starts_with("//")
    } else {
        s.starts_with('/')
    }
}

fn sha_hex(data: &[u8]) -> String {
    fsmemo::hex(&Sha256::digest(data))
}

/// store.sha256(*parts): each part followed by a NUL.
pub fn sha256_parts<S: AsRef<str>>(parts: &[S]) -> String {
    crate::hash_parts(parts.iter().map(|p| p.as_ref().to_string()))
}

fn canonical(v: &Value) -> String {
    let mut s = String::new();
    canon(&mut s, v);
    s
}

/// The reason a table gives for one of its keys: `reason.<key>`, or the older form `reason = "..."`; '' when none.
pub(crate) fn reason_of(table: Option<&toml::Table>, key: &str) -> String {
    let r = match table.and_then(|t| t.get("reason")) {
        Some(toml::Value::Table(t)) => t.get(key).cloned(),
        Some(v) => Some(v.clone()),
        None => None,
    };
    match r {
        Some(toml::Value::String(s)) => s.trim().to_string(),
        Some(toml::Value::Boolean(false)) | None => String::new(),
        Some(v) => toml_json(&v).to_string().trim_matches('"').trim().to_string(),
    }
}

#[derive(Clone)]
pub struct Target {
    pub name: String,
    pub path: String, // as str(Path) spells it
    pub sha256: String,
    /// the output of the client's build that is this target's image (`output`, as build.ninja names it; default:
    /// the binary's file name)
    pub output: String,
    /// the target's units (project-relative source files, "src/NAME.c") in the build's link order; None before the
    /// client's build is configured (plan.rs: the units its address comments name)
    pub units: Option<Vec<String>>,
    /// the /D every unit of the target compiles with (the build's)
    pub defines: Vec<String>,
    /// what the client's build says of the target (ninja.rs): its units, link line and the facts read from it;
    /// None before the build is configured
    pub build: Option<std::sync::Arc<crate::ninja::TargetBuild>>,
}

/// The name of a target: the binary's stem, lower case, reduced to [a-z0-9_-].
pub fn target_name_of(path: &str) -> String {
    let stem = Path::new(path).file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    let n: String = stem.chars().map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' { c } else { '_' }).collect();
    if n.chars().next().is_some_and(|c| c.is_alphabetic()) { n } else { format!("t{n}") }
}

pub(crate) fn is_identifier(name: &str) -> bool {
    let mut c = name.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic()) && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '-')
}

pub struct Project {
    pub root: PathBuf,
    pub cfg: toml::Table,
    /// Every target, in the configuration's order (the first is the default one).
    pub targets: Vec<Target>,
    /// The selected target, and its name.
    pub target: Target,
    pub target_name: String,
    pub(crate) core_hash: String,
    /// `[build]`: the client's build, which is the build (ninja.rs)
    pub client: crate::ninja::ClientBuild,
    hashes: Mutex<HashMap<String, String>>,
}

/// The directory at or above `start` that holds decompanion.toml.
pub fn find_root(start: &Path) -> Option<PathBuf> {
    start.ancestors().find(|d| d.join(CONFIG_NAME).exists()).map(|d| d.to_path_buf())
}

impl Project {
    /// The project at `root` with `target` selected (None: the first target of the configuration).
    pub fn open(root: &Path, target: Option<&str>, core_hash: &str) -> Result<Project, String> {
        let text = std::fs::read_to_string(root.join(CONFIG_NAME)).map_err(|e| format!("{}: {e}", root.join(CONFIG_NAME).display()))?;
        let (cfg, _) = load_config(root, &text)?;
        let client = client_build(&cfg, root)?;
        let mut targets = parse_targets(&cfg, root)?;
        let outputs: Vec<String> = targets.iter().map(|t| t.output.clone()).collect();
        if let Some(m) = crate::ninja::model(&root.to_string_lossy(), &client, &outputs)? {
            for t in &mut targets {
                let tb = m.targets.iter().find(|x| x.output == t.output).cloned().map(std::sync::Arc::new);
                if let Some(tb) = &tb {
                    t.units = Some(tb.units.iter().map(|u| u.file.clone()).collect());
                    t.defines = tb.defines.clone();
                }
                t.build = tb;
            }
        }
        let target = match target {
            None => targets[0].clone(),
            Some(n) => find_target(&targets, n)?.clone(),
        };
        let p = Project { root: root.to_path_buf(), cfg, targets, target_name: target.name.clone(), target, core_hash: core_hash.into(), client,
                              hashes: Mutex::new(HashMap::new()) };
        if ["variant", "setup", "run"].iter().any(|k| p.cfg.contains_key(*k)) {
            p.run_cfg()?; // a contradiction in the run tables is an error of every command, as one in the targets is
        }
        Ok(p)
    }

    /// The target of that name.
    pub fn target_named(&self, name: &str) -> Result<&Target, String> {
        find_target(&self.targets, name)
    }

    /// The selected target is the default one (the first of the configuration): its addresses take no prefix.
    pub fn is_default_target(&self) -> bool {
        self.targets[0].name == self.target_name
    }

    /// The names of the targets, in the configuration's order.
    pub fn target_names(&self) -> Vec<String> {
        self.targets.iter().map(|t| t.name.clone()).collect()
    }

    /// The prefix a declaration or an address comment of the selected target takes: None for the default target.
    pub fn target_prefix(&self) -> Option<String> {
        (!self.is_default_target()).then(|| self.target_name.clone())
    }

    /// The targets as the `targets` input hashes them.
    pub fn targets_value(&self) -> Value {
        Value::Array(self.targets.iter().map(|t| {
            let mut v = json!({"name": t.name, "path": posix(&t.path), "sha256": t.sha256});
            // what the scan and the plan read of the build
            if let Some(u) = &t.units {
                v["units"] = json!(u);
            }
            if !t.defines.is_empty() {
                v["defines"] = json!(t.defines);
            }
            v
        }).collect())
    }

    pub(crate) fn table(&self, name: &str) -> Option<&toml::Table> {
        self.cfg.get(name).and_then(|v| v.as_table())
    }

    /// The gate's bound on debt items: `[gate] max_debt`; -1 (no bound) when not set.
    pub fn max_debt(&self) -> i64 {
        self.cfg.get("gate").and_then(|g| g.get("max_debt")).and_then(|v| v.as_integer()).unwrap_or(-1)
    }

    /// A path of the configuration, relative to the project root.
    pub fn expand(&self, s: &str) -> String {
        if is_absolute(s) { native_path(s) } else { native_path(&format!("{}/{s}", self.root.to_string_lossy())) }
    }

    /// The toolchain the client's build names: the root its CL.EXE lies under, the builds of the root's C2.DLL and
    /// LINK.EXE, the flags of the target's first unit but /D and /I (empty values before the build is configured).
    pub fn toolchain(&self) -> Value {
        static MEMO: std::sync::LazyLock<Mutex<HashMap<String, crate::toolchain::Install>>> = std::sync::LazyLock::new(Default::default);
        let Some(root) = self.toolchain_root() else { return json!({"root": "", "compiler": "", "linker": "", "cflags": []}) };
        let inst = MEMO.lock().unwrap().entry(root.clone()).or_insert_with(|| crate::toolchain::Vc6.install(&root)).clone();
        let cflags: Vec<String> = self.target.build.as_ref().and_then(|tb| tb.units.first())
            .map(|u| u.flags.iter().filter(|f| !f.starts_with("/D") && !f.starts_with("/I")).cloned().collect()).unwrap_or_default();
        json!({"root": root.replace('\\', "/"), "compiler": inst.compiler_build.map(|b| format!("cl 12.00.{b}")).unwrap_or_default(),
               "linker": inst.linker_build.map(|b| format!("link 6.00.{b}")).unwrap_or_default(), "cflags": cflags})
    }

    /// The libraries of the target's link line that are archives of their own (not import libraries, not made by
    /// the build): the libraries whose members dcp places in the image.
    pub fn lib_archives(&self) -> Vec<String> {
        self.target.build.as_ref().map(|tb| tb.libraries.iter().filter(|l| l.1).map(|l| l.0.clone()).collect()).unwrap_or_default()
    }

    pub fn build_dir(&self) -> PathBuf {
        self.root.join("build")
    }

    pub fn store_path(&self) -> String {
        native_path(&self.build_dir().join(format!("{}.sqlite", self.target_name)).to_string_lossy())
    }

    /// The toolchain's root: the one the client's build's compiles name (None before the build is configured).
    pub fn toolchain_root(&self) -> Option<String> {
        self.targets.iter().filter_map(|t| t.build.as_ref()?.toolchain_root()).next().map(|r| native_path(&r))
    }

    /// The target's units can be compiled: the client's build is configured and its compiles name a VC6 (VC98/Bin/CL.EXE).
    pub fn toolchain_available(&self) -> bool {
        self.target.build.is_some() && self.toolchain_root().is_some_and(|r| Path::new(&r).join("VC98").join("Bin").join("CL.EXE").exists())
    }

    fn file_hash(p: &str) -> Result<String, String> {
        fsmemo::sha256(p).map_err(|e| format!("{p}: {e}"))
    }

    /// The content hash of a named input; None for one another module computes (scan).
    pub fn input_hash(&self, name: &str) -> Result<Option<String>, String> {
        if let Some(h) = self.hashes.lock().unwrap().get(name) {
            return Ok(Some(h.clone()));
        }
        let root = self.root.to_string_lossy().into_owned();
        let h = match name {
            "image" => Self::file_hash(&self.target.path)?,
            "config" => {
                let local = native_path(&format!("{root}/{LOCAL_CONFIG_NAME}"));
                let local = if Path::new(&local).exists() { Self::file_hash(&local)? } else { "none".into() };
                sha256_parts(&[Self::file_hash(&native_path(&format!("{root}/{CONFIG_NAME}")))?, local])
            }
            "libs" | "archives" => {
                let libs = self.lib_archives();
                let mut data = String::new();
                for p in &libs {
                    let n = Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    data.push_str(&format!("{n}:{}\n", Self::file_hash(p)?));
                }
                sha_hex(data.as_bytes())
            }
            "decl" => fsmemo::tree_hash(&[native_path(&format!("{root}/decl"))], &["*.dcl".into()]).map_err(|e| e.to_string())?,
            "src" => fsmemo::tree_hash(&[native_path(&format!("{root}/src")), native_path(&format!("{root}/include"))], &["*.c".into(), "*.h".into()])
                .map_err(|e| e.to_string())?,
            "toolchain" => sha256_parts(&[canonical(&self.toolchain())]),
            "targets" => sha256_parts(&[canonical(&self.targets_value())]),
            "baseline" => {
                let p = native_path(&format!("{root}/ledger/grades.tsv"));
                if Path::new(&p).exists() { Self::file_hash(&p)? } else { "none".into() }
            }
            "tiebreak" => {
                // the ledger and the uncommitted records of its texts under other inputs (tiebreak::NOW)
                let mut hs = vec![];
                for rel in [crate::tiebreak::LEDGER, crate::tiebreak::NOW] {
                    let p = native_path(&format!("{root}/{rel}"));
                    hs.push(if Path::new(&p).exists() { Self::file_hash(&p)? } else { "none".into() });
                }
                sha256_parts(&hs)
            }
            "objects" | "probe" | "lint" | "drafts" => {
                let path = self.store_path();
                crate::storedb::st_open(&path).map_err(|e| e.to_string())?;
                let meta = |k: &str| crate::storedb::st_meta(&path, k).map_err(|e| e.to_string()).map(|v| v.unwrap_or_default());
                match name {
                    "objects" => {
                        let tu = crate::storedb::tu_hash(&path).map_err(|e| e.to_string())?;
                        sha256_parts(&[tu.as_str(), if self.toolchain_available() { "true" } else { "false" }])
                    }
                    k => sha256_parts(&[meta(k)?]),
                }
            }
            "scan" => {
                let src = self.input_hash("src")?.unwrap_or_default();
                crate::frontend::scan(&self.root.to_string_lossy(), Some(&src))?.digest()
            }
            _ => return Err(format!("unknown input {}", crate::decl::quote_str(name))),
        };
        self.hashes.lock().unwrap().insert(name.to_string(), h.clone());
        Ok(Some(h))
    }

    pub fn forget_input(&self, name: &str) {
        let mut h = self.hashes.lock().unwrap();
        h.remove(name);
        if name == "src" {
            h.remove("scan");
        }
    }
}

// ------------------------------------------------------------------------------------------------ the CLI's project

impl Project {
    /// The project at `root` (None: the directory holding decompanion.toml at or above the working directory), with
    /// a target selected (None: the default one). A missing configuration is an Error::Config.
    pub fn find(root: Option<&str>, target: Option<&str>) -> Result<Project> {
        let start = match root {
            Some(r) => PathBuf::from(r),
            None => std::env::current_dir().map_err(|e| cfg_err(e.to_string()))?,
        };
        let start = std::path::absolute(&start).unwrap_or(start);
        let root = if start.join(CONFIG_NAME).exists() {
            start
        } else {
            find_root(&start).ok_or_else(|| cfg_err(format!("no {CONFIG_NAME} in {} or above (run dcp init)", start.display())))?
        };
        let root = PathBuf::from(native_path(&root.to_string_lossy()));
        Project::open(&root, target, crate::CORE_HASH).map_err(cfg_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(toml: &str) -> Result<Project, String> {
        let d = crate::testkit::scratch(&format!("project-{}", sha_hex(toml.as_bytes())));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(CONFIG_NAME), toml).unwrap();
        let p = Project::open(&d, None, "core");
        let _ = std::fs::remove_dir_all(&d);
        p
    }

    /// [paths] names directories: decompanion.toml gives defaults, decompanion.local.toml this machine's; `{name}`
    /// expands in every string but reasons; the placeholders of other code stay; an unnamed `{name}` is an error.
    #[test]
    fn named_paths() {
        let d = crate::testkit::scratch("project-named-paths");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cfg = r#"
[build]
dir = "{dx8}/out"
[[target]]
path = "{game}/Game.exe"
[analyzer]
root = "{msvc6}"
reason = "the {dx8} SDK's order"
[toolchain]
include_dirs = ["{dx6}/include"]
[paths]
msvc6 = "C:/VC6"
dx6 = "C:/SDK/DX61/"
dx8 = "C:/SDK/DX8"
game = "C:/Games/Game"
[[setup]]
name = "s"
  [[setup.stage]]
  from = "{target.dir}"
  link = ["{root}/x"]
"#;
        std::fs::write(d.join(CONFIG_NAME), cfg).unwrap();
        std::fs::write(d.join(LOCAL_CONFIG_NAME), "[paths]\ngame = 'D:\\My Game'\ndx8 = \"E:/sdk8\"\n").unwrap();
        let (c, names) = load_config(&d, cfg).unwrap();
        assert_eq!(names.get("game").map(|s| s.as_str()), Some("D:/My Game"));
        assert_eq!(names.get("dx6").map(|s| s.as_str()), Some("C:/SDK/DX61"));
        let t = &c["target"].as_array().unwrap()[0];
        assert_eq!(t["path"].as_str(), Some("D:/My Game/Game.exe"));
        assert_eq!(c["build"]["dir"].as_str(), Some("E:/sdk8/out"));
        assert_eq!(c["analyzer"]["reason"].as_str(), Some("the {dx8} SDK's order"));
        assert_eq!(c["analyzer"]["root"].as_str(), Some("C:/VC6"));
        assert_eq!(c["toolchain"]["include_dirs"][0].as_str(), Some("C:/SDK/DX61/include"));
        let stage = &c["setup"][0]["stage"][0];
        assert_eq!((stage["from"].as_str(), stage["link"][0].as_str()), (Some("{target.dir}"), Some("{root}/x")));
        // an unnamed directory; a local file with more than [paths]; a reserved name
        std::fs::remove_file(d.join(LOCAL_CONFIG_NAME)).unwrap();
        let e = load_config(&d, &cfg.replace("{game}", "{gamedir}")).unwrap_err();
        assert!(e.contains("{gamedir} names no directory") && e.contains(LOCAL_CONFIG_NAME), "{e}");
        std::fs::write(d.join(LOCAL_CONFIG_NAME), "[paths]\ngame = \"D:/g\"\n[toolchain]\nroot = \"x\"\n").unwrap();
        assert!(load_config(&d, cfg).unwrap_err().contains("[paths] only"));
        std::fs::write(d.join(LOCAL_CONFIG_NAME), "[paths]\nroot = \"D:/g\"\n").unwrap();
        assert!(load_config(&d, cfg).unwrap_err().contains("other than root"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A target names its image and the build's output; the build's own keys are an error naming where they went;
    /// a configuration without [build] says what to add.
    #[test]
    fn targets_and_the_build() {
        let b = "[build]\ndir = \"out\"\n";
        let with = |rest: &str| project(&format!("{b}{rest}")).err().unwrap();
        assert!(project("x = 1").err().unwrap().contains("no [build] table"));
        assert_eq!(project(b).err().unwrap(), "decompanion.toml: no [target] table");
        let cfg2 = format!("{b}[[target]]\npath = \"a.exe\"\n[[target]]\nname = \"srv\"\npath = \"s/server.dll\"\noutput = \"srv.dll\"\n");
        assert!(with("[[target]]\npath = \"a.dll\"\n[[target]]\npath = \"b/a.dll\"\n").contains("target 'a' declared twice"));
        let two = project(&cfg2).unwrap();
        assert_eq!(two.targets.iter().map(|t| (t.name.as_str(), t.output.as_str())).collect::<Vec<_>>(), [("a", "a.exe"), ("srv", "srv.dll")]);
        assert!(two.target_name == "a" && two.is_default_target() && two.store_path().ends_with("a.sqlite"));
        assert!(two.target.build.is_none() && !two.toolchain_available() && two.lib_archives().is_empty());
        let d = crate::testkit::scratch("project-two-targets");
        std::fs::write(d.join(CONFIG_NAME), &cfg2).unwrap();
        let srv = Project::open(&d, Some("srv"), "core").unwrap();
        assert!(!srv.is_default_target() && srv.store_path().ends_with("srv.sqlite"));
        assert!(Project::open(&d, Some("nope"), "core").err().unwrap().contains("no target 'nope' (targets: a, srv)"));
        assert!(with("[target]\npath = \"a.dll\"\nbogus = 1\n").contains("has unknown keys bogus"));
        assert!(with("[target]\npath = \"a.dll\"\ncflags = [\"/O2\"]\nunits = []\n").contains("target 'a': cflags, units are the client's build's"));
        assert!(with("[target]\npath = \"a.dll\"\n[toolchain]\nroot = \"C:/vc\"\n").contains("[toolchain] root: the client's build's"));
        assert!(with("[target]\npath = \"a.dll\"\n[queue]\neasy_max_bytes = 1\n").contains("[queue] table is gone"));
        assert!(with("[target]\nname = \"1x\"\npath = \"a.dll\"\n").contains("is not an identifier"));
        assert!(project("[build]\ndir = \"build\"\n[target]\npath = \"a.dll\"\n").err().unwrap().contains("dcp's own directory build/"));
        assert_eq!(target_name_of("C:/x/123.dll"), "t123");
        assert_eq!(unit_stem("src/srv/ai.c"), "ai");
    }

    #[test]
    fn native_paths() {
        if cfg!(windows) {
            assert_eq!(native_path("C:/a//b/./c/"), r"C:\a\b\c");
            assert_eq!(native_path("C:/"), r"C:\");
        }
    }
}

/// The target of that name among `targets`.
fn find_target<'a>(targets: &'a [Target], name: &str) -> Result<&'a Target, String> {
    targets.iter().find(|t| t.name == name).ok_or_else(|| {
        format!("no target {} (targets: {})", crate::decl::quote_str(name), targets.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", "))
    })
}

/// A time stamp as written: `0x` hex or decimal seconds.
pub fn parse_seconds(s: &str) -> Option<u32> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// The targets of a configuration: its `[[target]]` tables in order, or the one `[target]` table.
fn parse_targets(cfg: &toml::Table, root: &Path) -> Result<Vec<Target>, String> {
    if cfg.contains_key("queue") {
        return Err(format!("{CONFIG_NAME}: the [queue] table is gone (dcp has no work queues: dcp functions selects and orders); delete it"));
    }
    if let Some(tc) = cfg.get("toolchain").and_then(|t| t.as_table()) {
        if let Some(k) = tc.keys().find(|k| *k != "include_dirs") {
            return Err(format!("{CONFIG_NAME}: [toolchain] {k}: the client's build's ([build]): dcp reads its toolchain from the build; [toolchain] holds \
                                include_dirs only (the system headers of dcp's C front end)"));
        }
    }
    let tables: Vec<&toml::Table> = match cfg.get("target") {
        Some(toml::Value::Table(t)) => vec![t],
        Some(toml::Value::Array(a)) if !a.is_empty() && a.iter().all(|v| v.is_table()) => a.iter().filter_map(|v| v.as_table()).collect(),
        _ => return Err(format!("{CONFIG_NAME}: no [target] table")),
    };
    let mut out: Vec<Target> = vec![];
    for (i, tab) in tables.into_iter().enumerate() {
        let Some(path) = tab.get("path").and_then(|v| v.as_str()) else { return Err(format!("{CONFIG_NAME}: target #{} has no path", i + 1)) };
        let path = if is_absolute(path) { native_path(path) } else { native_path(&format!("{}/{path}", root.to_string_lossy())) };
        let name = tab.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| target_name_of(&path));
        let rn = crate::decl::quote_str(&name);
        if !is_identifier(&name) {
            return Err(format!("{CONFIG_NAME}: target name {rn} is not an identifier ([A-Za-z][A-Za-z0-9_-]*)"));
        }
        if out.iter().any(|o| o.name == name) {
            return Err(format!("{CONFIG_NAME}: target {rn} declared twice"));
        }
        let mut unknown: Vec<&str> = tab.keys().map(|k| k.as_str()).filter(|k| !TARGET_KEYS.contains(k)).collect();
        unknown.sort();
        if !unknown.is_empty() && unknown.iter().all(|k| BUILD_KEYS.contains(k)) {
            return Err(format!("{CONFIG_NAME}: target {rn}: {} the client's build's ([build]): dcp reads it from the build; delete it here",
                               if unknown.len() == 1 { format!("{} is", unknown[0]) } else { format!("{} are", unknown.join(", ")) }));
        }
        if !unknown.is_empty() {
            return Err(format!("{CONFIG_NAME}: target {rn} has unknown keys {} (known: {})", unknown.join(", "), TARGET_KEYS.join(", ")));
        }
        let output = match tab.get("output") {
            Some(v) => v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| format!("{CONFIG_NAME}: target {rn}: output is no file name (as build.ninja names it)"))?.to_string(),
            None => Path::new(&path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        };
        out.push(Target { name, sha256: tab.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string(), path, output, units: None, defines: vec![], build: None });
    }
    Ok(out)
}

/// `[build]`: dir (the client's build directory, project-relative or absolute), ninja (default "ninja"), command
/// (default `<ninja> -C <dir> -k 0`: every unit that compiles is compiled, a failed one does not stop the others).
fn client_build(cfg: &toml::Table, root: &Path) -> Result<crate::ninja::ClientBuild, String> {
    let Some(b) = cfg.get("build") else {
        return Err(format!("{CONFIG_NAME}: no [build] table: the build is the project's own (CMake + Ninja, or a build.ninja written by hand) and dcp \
                            reads it; name its directory: [build] dir = \"build-cmake\" (where build.ninja is), ninja = \"PATH/ninja.exe\" (default: ninja \
                            on PATH), and in each [[target]] output = \"NAME.exe\" when the build's image is named otherwise than the original"));
    };
    let b = b.as_table().ok_or_else(|| format!("{CONFIG_NAME}: [build] is not a table"))?;
    if let Some(k) = b.keys().find(|k| !["dir", "ninja", "command"].contains(&k.as_str())) {
        return Err(format!("{CONFIG_NAME}: [build] {k}: unknown key (known: dir, ninja, command)"));
    }
    let dir = b.get("dir").and_then(|v| v.as_str()).ok_or_else(|| format!("{CONFIG_NAME}: [build] names no dir (the client's build directory)"))?;
    let dir = if is_absolute(dir) { native_path(dir) } else { native_path(&format!("{}/{dir}", root.to_string_lossy())) };
    if dir.eq_ignore_ascii_case(&native_path(&root.join("build").to_string_lossy())) {
        return Err(format!("{CONFIG_NAME}: [build] dir is dcp's own directory build/: the client's build needs another"));
    }
    let ninja = b.get("ninja").and_then(|v| v.as_str()).unwrap_or("ninja").to_string();
    let command = match b.get("command") {
        None => vec![ninja.clone(), "-C".into(), dir.clone(), "-k".into(), "0".into()],
        Some(toml::Value::Array(a)) if !a.is_empty() && a.iter().all(|x| x.is_str()) => a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
        Some(_) => return Err(format!("{CONFIG_NAME}: [build] command is not a list of words ([\"ninja\", \"-C\", \"build-cmake\"])")),
    };
    Ok(crate::ninja::ClientBuild { dir, ninja, command })
}

/// A unit's name: its file's stem (the object's name).
pub fn unit_stem(rel: &str) -> &str {
    let f = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    f.strip_suffix(".c").unwrap_or(f)
}

/// The targets (name, path) a configuration's text declares.
pub fn targets_of(root: &str, text: &str) -> Result<Vec<(String, String)>, String> {
    let (cfg, _) = load_config(Path::new(root), text)?;
    Ok(parse_targets(&cfg, Path::new(root))?.into_iter().map(|t| (t.name, t.path)).collect())
}

/// `[paths]` of a configuration table: (name, directory) in name order, the names checked.
fn paths_table(cfg: &toml::Table, file: &str) -> Result<Vec<(String, String)>, String> {
    let Some(v) = cfg.get("paths") else { return Ok(vec![]) };
    let t = v.as_table().ok_or_else(|| format!("{file}: [paths] is not a table of name = \"directory\""))?;
    let mut out = vec![];
    for (k, d) in t {
        if !is_identifier(k) || RESERVED_NAMES.contains(&k.as_str()) {
            return Err(format!("{file}: [paths] {k}: a name is an identifier ([A-Za-z][A-Za-z0-9_-]*) other than {}", RESERVED_NAMES.join(", ")));
        }
        let d = d.as_str().ok_or_else(|| format!("{file}: [paths] {k} is not a directory (a string)"))?;
        if d.contains('{') {
            return Err(format!("{file}: [paths] {k} = {}: a directory names no other path", crate::decl::quote_str(d)));
        }
        out.push((k.clone(), d.replace('\\', "/").trim_end_matches('/').to_string()));
    }
    Ok(out)
}

/// `{name}` replaced by its directory in every string of the value; a reason (key `reason`, `reason.*`) stays as
/// written. A `{name}` no [paths] names is collected in `missing`, except the placeholders other code expands
/// ({root}; the dotted ones such as {toolchain.root} are no names).
fn expand_names(v: &mut toml::Value, key: &str, names: &BTreeMap<String, String>, missing: &mut BTreeSet<String>) {
    if key == "reason" || key.starts_with("reason.") {
        return;
    }
    match v {
        toml::Value::String(s) if s.contains('{') => {
            let mut out = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(i) = rest.find('{') {
                out.push_str(&rest[..i]);
                let after = &rest[i + 1..];
                match after.find('}').map(|j| &after[..j]).filter(|n| is_identifier(n)) {
                    Some(n) if names.contains_key(n) => {
                        out.push_str(&names[n]);
                        rest = &after[n.len() + 1..];
                        continue;
                    }
                    Some(n) if !RESERVED_NAMES.contains(&n) => {
                        missing.insert(n.to_string());
                    }
                    _ => {}
                }
                out.push('{');
                rest = after;
            }
            out.push_str(rest);
            *s = out;
        }
        toml::Value::Array(a) => a.iter_mut().for_each(|x| expand_names(x, key, names, missing)),
        toml::Value::Table(t) => t.iter_mut().for_each(|(k, x)| expand_names(x, k, names, missing)),
        _ => {}
    }
}

/// The configuration of a project: decompanion.toml's text parsed, `{name}` expanded by the named directories
/// ([paths] of decompanion.toml, then of decompanion.local.toml when it exists); (table, the names).
pub fn load_config(root: &Path, text: &str) -> Result<(toml::Table, BTreeMap<String, String>), String> {
    let mut cfg: toml::Table = text.parse().map_err(|e: toml::de::Error| format!("{CONFIG_NAME}: {}", e.message()))?;
    let mut names: BTreeMap<String, String> = paths_table(&cfg, CONFIG_NAME)?.into_iter().collect();
    let local = root.join(LOCAL_CONFIG_NAME);
    if local.exists() {
        let text = std::fs::read_to_string(&local).map_err(|e| format!("{}: {e}", local.display()))?;
        let lcfg: toml::Table = text.parse().map_err(|e: toml::de::Error| {
            let hint = if e.message().contains("escape") { r" (a Windows path: C:/Tools/x or 'C:\Tools\x')" } else { "" };
            format!("{LOCAL_CONFIG_NAME}: {}{hint}", e.message().trim_end())
        })?;
        if let Some(k) = lcfg.keys().find(|k| *k != "paths") {
            return Err(format!("{LOCAL_CONFIG_NAME}: [{k}]: this file holds [paths] only (one machine's directories)"));
        }
        names.extend(paths_table(&lcfg, LOCAL_CONFIG_NAME)?);
    }
    let mut missing = BTreeSet::new();
    for (k, v) in cfg.iter_mut().filter(|(k, _)| *k != "paths") {
        expand_names(v, k, &names, &mut missing);
    }
    if !missing.is_empty() {
        let m: Vec<String> = missing.into_iter().map(|n| format!("{{{n}}}")).collect();
        return Err(format!("{CONFIG_NAME}: {} names no directory: give it in [paths] of {LOCAL_CONFIG_NAME} (name = \"DIR\")", m.join(", ")));
    }
    Ok((cfg, names))
}

