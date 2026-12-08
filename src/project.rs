//! The project: decompanion.toml and what hangs off it that is plain data: the targets, each with its toolchain and
//! library-archive declarations and their reasons, the obligations an input waits on, and the content hashes of
//! the named external inputs.
//!
//! decompanion.toml
//!   [[target]]     name, path, sha256; compiler, linker, cflags, archives, resources, import_defs, library_order, link_time,
//!                  kind, base, exports_def; units (the target's units, source files in its link order; without
//!                  it the units its address comments name, in address order: plan.rs), defines (the macros its
//!                  compiles define besides DCP_TARGET_<name>);
//!                  reason.<key> (or reason = "..." for every
//!                  key of the table). One table per binary built from this source tree; the first is the default
//!                  one, `--target NAME` selects another. The name (the store's file name, the ledgers' first
//!                  column, `target=` in the output, the prefix of an address: `NAME:0x...`) defaults to the
//!                  binary's stem. A project of one binary may write the single table `[target]`.
//!   [toolchain]    root, include_dirs, lib_dirs, [[toolchain.unit]] flag overrides.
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
const TOOLCHAIN_KEYS: [&str; 3] = ["compiler", "linker", "cflags"];
/// A target's keys in a project whose build is the client's (`[build]`): the build's own are read from it.
const CLIENT_TARGET_KEYS: [&str; 5] = ["name", "path", "sha256", "output", "reason"];
const TARGET_KEYS: [&str; 17] = ["name", "path", "sha256", "archives", "resources", "import_defs", "library_order", "link_time", "kind", "base",
                                 "exports_def", "units", "defines", "compiler", "linker", "cflags", "reason"];
/// The target's own declarations that carry a reason (reason.<key>).
const TARGET_REASONS: [&str; 13] = ["compiler", "linker", "cflags", "archives", "resources", "import_defs", "library_order", "link_time", "kind", "base",
                                    "exports_def", "units", "defines"];
const REASON_KEYS: [&str; 14] = ["compiler", "linker", "cflags", "archives", "resources", "import_defs", "library_order", "link_time", "kind", "base",
                                 "exports_def", "units", "defines", "root"];
/// The kinds of binary a target declares (`kind`), each with LINK's options for it.
pub const KINDS: [(&str, &str); 3] = [("gui", "/SUBSYSTEM:WINDOWS"), ("console", "/SUBSYSTEM:CONSOLE"), ("dll", "/DLL")];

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
    pub toolchain: Vec<(String, Value)>, // compiler, linker, cflags as the table declares them
    pub archives: Option<Vec<String>>,
    /// the resource scripts (`resources`, paths as written): RC compiles each for the full link (resources.rs)
    pub resources: Vec<String>,
    /// the module definitions of import libraries (`import_defs`, paths as written): LIB /DEF makes each for the full
    /// link (implib.rs)
    pub import_defs: Vec<String>,
    /// the libraries of the link (`library_order`, file names as written), searched in this order: each a declared
    /// module definition's import library, a declared archive or a library of the library directories
    /// (implib.rs resolve_libraries)
    pub library_order: Vec<String>,
    /// the link's time stamp (`link_time`, seconds since 1970): LINK gets it as LNKCRT_TIME (link.rs)
    pub link_time: Option<u32>,
    /// the kind of binary (`kind`: gui, console, dll; KINDS): LINK's /SUBSYSTEM or /DLL
    pub kind: Option<String>,
    /// the preferred load address (`base`): LINK's /BASE
    pub base: Option<u32>,
    /// the module definition of a DLL's exports (`exports_def`, the path as written): LINK's /DEF
    pub exports_def: Option<String>,
    /// the target's units (`units`, project-relative source files as written, "src/NAME.c"), in its link order: each
    /// is compiled with the target's defines and flags and linked (plan.rs); None: the units its address comments name
    pub units: Option<Vec<String>>,
    /// the macros the target's compiles define besides DCP_TARGET_<name> (`defines`: "NAME" or "NAME=VALUE")
    pub defines: Vec<String>,
    pub reasons: Vec<(String, String)>,
    /// the output of the client's build that is this target's image (`output`, as build.ninja names it)
    pub output: Option<String>,
    /// what the client's build says of the target (ninja.rs): its units, link line and the facts read from it;
    /// None without `[build]` or before the build is configured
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
    /// `[build]`: the client's build, which is the build (ninja.rs); None: the declared build of the targets
    pub client: Option<crate::ninja::ClientBuild>,
    hashes: Mutex<HashMap<String, String>>,
    waits: Mutex<HashMap<String, Vec<String>>>,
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
        let mut targets = parse_targets(&cfg, root, client.is_some())?;
        if let Some(b) = &client {
            let outputs: Vec<String> = targets.iter().filter_map(|t| t.output.clone()).collect();
            if let Some(m) = crate::ninja::model(&root.to_string_lossy(), b, &outputs)? {
                for t in &mut targets {
                    let tb = m.targets.iter().find(|x| Some(&x.output) == t.output.as_ref()).cloned().map(std::sync::Arc::new);
                    if let Some(tb) = &tb {
                        t.units = Some(tb.units.iter().map(|u| u.file.clone()).collect());
                        t.defines = tb.defines.clone();
                    }
                    t.build = tb;
                }
            }
        }
        let target = match target {
            None => targets[0].clone(),
            Some(n) => find_target(&targets, n)?.clone(),
        };
        let p = Project { root: root.to_path_buf(), cfg, targets, target_name: target.name.clone(), target, core_hash: core_hash.into(), client,
                              hashes: Mutex::new(HashMap::new()), waits: Mutex::new(HashMap::new()) };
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
            // the declarations the scan and the plan read (only when given: an older project's hash stays)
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

    fn tc_str(&self, key: &str) -> String {
        self.table("toolchain").and_then(|t| t.get(key)).map(|v| match v {
            toml::Value::String(s) => s.clone(),
            v => toml_json(v).to_string(),
        }).unwrap_or_default()
    }

    /// The gate's bound on debt items: `[gate] max_debt`; -1 (no bound) when not set.
    pub fn max_debt(&self) -> i64 {
        self.cfg.get("gate").and_then(|g| g.get("max_debt")).and_then(|v| v.as_integer()).unwrap_or(-1)
    }

    /// A path of the configuration: `{toolchain.root}` replaced, relative to the project root.
    pub fn expand(&self, s: &str) -> String {
        let s = s.replace("{toolchain.root}", &self.tc_str("root"));
        if is_absolute(&s) { native_path(&s) } else { native_path(&format!("{}/{s}", self.root.to_string_lossy())) }
    }

    /// The toolchain declaration: root from [toolchain]; compiler, linker and cflags from [target]; `from` where each
    /// came from (toolchain / target / missing), `reasons` their reasons.
    pub fn toolchain_decl(&self) -> Result<Value, String> {
        if let Some(tb) = &self.target.build {
            return Ok(self.toolchain_of_build(tb));
        }
        let tc = self.table("toolchain");
        let t = &self.target;
        let own: HashMap<&str, &Value> = t.toolchain.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let own_reasons: HashMap<&str, &str> = t.reasons.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let root = tc.and_then(|t| t.get("root")).map(toml_json).unwrap_or(Value::String(String::new()));
        let has_root = tc.and_then(|t| t.get("root")).is_some_and(|v| v.as_str() != Some(""));
        let mut out = serde_json::Map::new();
        out.insert("root".into(), root);
        let mut src = serde_json::Map::new();
        let mut reasons = serde_json::Map::new();
        src.insert("root".into(), json!(if has_root { "toolchain" } else { "missing" }));
        reasons.insert("root".into(), json!(if has_root { reason_of(tc, "root") } else { String::new() }));
        for k in TOOLCHAIN_KEYS {
            let (v, from, reason) = if let Some(v) = own.get(k) {
                ((*v).clone(), "target", own_reasons.get(k).copied().unwrap_or("").to_string())
            } else {
                (if k == "cflags" { json!([]) } else { json!("") }, "missing", String::new())
            };
            out.insert(k.into(), v);
            src.insert(k.into(), json!(from));
            reasons.insert(k.into(), json!(reason));
        }
        out.insert("from".into(), Value::Object(src));
        out.insert("reasons".into(), Value::Object(reasons));
        Ok(Value::Object(out))
    }

    /// The toolchain the client's build names, as a declaration: the root its CL.EXE lies under, the builds of the
    /// root's C2.DLL and LINK.EXE, the flags of its first unit but /D and /I; each from the build.
    fn toolchain_of_build(&self, tb: &crate::ninja::TargetBuild) -> Value {
        static MEMO: std::sync::LazyLock<Mutex<HashMap<String, crate::toolchain::Install>>> = std::sync::LazyLock::new(Default::default);
        let root = self.toolchain_root().unwrap_or_default();
        let inst = MEMO.lock().unwrap().entry(root.clone()).or_insert_with(|| crate::toolchain::Vc6.install(&root)).clone();
        let cflags: Vec<String> = tb.units.first().map(|u| u.flags.iter().filter(|f| !f.starts_with("/D") && !f.starts_with("/I")).cloned().collect()).unwrap_or_default();
        let why = "the client's build ([build])";
        json!({"root": root.replace('\\', "/"), "compiler": inst.compiler_build.map(|b| format!("cl 12.00.{b}")).unwrap_or_default(),
               "linker": inst.linker_build.map(|b| format!("link 6.00.{b}")).unwrap_or_default(), "cflags": cflags,
               "from": {"root": "build", "compiler": "build", "linker": "build", "cflags": "build"},
               "reasons": {"root": why, "compiler": why, "linker": why, "cflags": why}})
    }

    /// The libraries of the client's link line that are archives of their own (not import libraries, not made by
    /// the build): the libraries whose members dcp places in the image.
    fn build_archives(&self) -> Option<Vec<String>> {
        self.target.build.as_ref().map(|tb| tb.libraries.iter().filter(|l| l.1).map(|l| l.0.clone()).collect())
    }

    /// The library-archive declaration: the archives as written (None when the target declares none), where they
    /// come from (target | missing), the reason.
    pub fn archives_decl(&self) -> (Option<Vec<String>>, &'static str, String) {
        if let Some(a) = self.build_archives() {
            return (Some(a), "build", "the client's build ([build])".into());
        }
        let t = &self.target;
        match &t.archives {
            Some(a) => (Some(a.clone()), "target", t.reasons.iter().find(|(k, _)| k == "archives").map(|(_, r)| r.clone()).unwrap_or_default()),
            None => (None, "missing", String::new()),
        }
    }

    /// The resource-script declaration: the scripts as written (empty when the target declares none), the reason.
    pub fn resources_decl(&self) -> (Vec<String>, String) {
        let t = &self.target;
        (t.resources.clone(), t.reasons.iter().find(|(k, _)| k == "resources").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The import-library declaration: the module definitions as written (empty when the target declares none), the
    /// reason.
    pub fn import_defs_decl(&self) -> (Vec<String>, String) {
        let t = &self.target;
        (t.import_defs.clone(), t.reasons.iter().find(|(k, _)| k == "import_defs").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The library search order declaration: the library file names as written (empty when the target declares
    /// none), the reason.
    pub fn library_order_decl(&self) -> (Vec<String>, String) {
        let t = &self.target;
        (t.library_order.clone(), t.reasons.iter().find(|(k, _)| k == "library_order").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The link time stamp declaration: the seconds (None when the target declares none), the reason.
    pub fn link_time_decl(&self) -> (Option<u32>, String) {
        let t = &self.target;
        (t.link_time, t.reasons.iter().find(|(k, _)| k == "link_time").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The kind declaration (gui, console, dll; None when the target declares none), the reason.
    pub fn kind_decl(&self) -> (Option<String>, String) {
        if let Some(tb) = &self.target.build {
            return (tb.kind.clone(), "the client's build ([build])".into());
        }
        let t = &self.target;
        (t.kind.clone(), t.reasons.iter().find(|(k, _)| k == "kind").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The base address declaration (None when the target declares none), the reason.
    pub fn base_decl(&self) -> (Option<u32>, String) {
        if let Some(tb) = &self.target.build {
            return (tb.base, "the client's build ([build])".into());
        }
        let t = &self.target;
        (t.base, t.reasons.iter().find(|(k, _)| k == "base").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The export module definition declaration: the path as written (None when the target declares none), the reason.
    pub fn exports_def_decl(&self) -> (Option<String>, String) {
        if let Some(tb) = &self.target.build {
            return (tb.def.clone(), "the client's build ([build])".into());
        }
        let t = &self.target;
        (t.exports_def.clone(), t.reasons.iter().find(|(k, _)| k == "exports_def").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The units declaration of the selected target (None when it declares none: the units its address comments name),
    /// the reason.
    pub fn units_decl(&self) -> (Option<Vec<String>>, String) {
        if self.target.build.is_some() {
            return (self.target.units.clone(), "the client's build ([build])".into());
        }
        let t = &self.target;
        (t.units.clone(), t.reasons.iter().find(|(k, _)| k == "units").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The defines declaration of the selected target (empty when it declares none), the reason.
    pub fn defines_decl(&self) -> (Vec<String>, String) {
        if self.target.build.is_some() {
            return (self.target.defines.clone(), "the client's build ([build])".into());
        }
        let t = &self.target;
        (t.defines.clone(), t.reasons.iter().find(|(k, _)| k == "defines").map(|(_, r)| r.clone()).unwrap_or_default())
    }

    /// The target's library archives (expanded; each must exist).
    pub fn lib_archives(&self) -> Result<Vec<String>, String> {
        if let Some(a) = self.build_archives() {
            return Ok(a);
        }
        let mut out = vec![];
        for s in self.archives_decl().0.unwrap_or_default() {
            let p = self.expand(&s);
            if !Path::new(&p).exists() {
                return Err(format!("target {} archives: {p} does not exist", self.target_name));
            }
            out.push(p);
        }
        Ok(out)
    }

    /// The obligations an external input waits on: absent until a human declares it.
    pub fn waiting(&self, name: &str) -> Result<Vec<String>, String> {
        if let Some(w) = self.waits.lock().unwrap().get(name) {
            return Ok(w.clone());
        }
        if self.client.is_some() {
            return Ok(vec![]); // the toolchain and the libraries are the client's build's
        }
        let out = match name {
            "libs" => {
                let (a, _, _) = self.archives_decl();
                match a {
                    None => vec!["libs.archives".to_string()],
                    Some(a) if self.tc_str("root").is_empty() && a.iter().any(|s| s.contains("{toolchain.root}")) => vec!["toolchain.root".to_string()],
                    _ => vec![],
                }
            }
            "toolchain" => {
                let d = self.toolchain_decl()?;
                ["compiler", "linker"].iter().filter(|k| d[**k].as_str().map(|s| s.is_empty()).unwrap_or(d[**k].is_null()))
                    .map(|k| format!("toolchain.{k}")).collect()
            }
            _ => vec![],
        };
        self.waits.lock().unwrap().insert(name.to_string(), out.clone());
        Ok(out)
    }

    /// Every obligation the given inputs wait on, in order, once.
    pub fn waiting_for(&self, inputs: &[String]) -> Result<Vec<String>, String> {
        let mut out: Vec<String> = vec![];
        for i in inputs {
            for w in self.waiting(i)? {
                if !out.contains(&w) {
                    out.push(w);
                }
            }
        }
        Ok(out)
    }

    pub fn build_dir(&self) -> PathBuf {
        self.root.join("build")
    }

    pub fn store_path(&self) -> String {
        native_path(&self.build_dir().join(format!("{}.sqlite", self.target_name)).to_string_lossy())
    }

    /// The toolchain's root, expanded (None when [toolchain] names none).
    pub fn toolchain_root(&self) -> Option<String> {
        let r = self.tc_str("root");
        if r.is_empty() {
            // the client's build: the root its compiles name
            return self.targets.iter().filter_map(|t| t.build.as_ref()?.toolchain_root()).next().map(|r| native_path(&r));
        }
        Some(self.expand(&r))
    }

    /// The toolchain's tools are installed (VC6: VC98/Bin/CL.EXE under the root).
    pub fn toolchain_available(&self) -> bool {
        self.toolchain_root().is_some_and(|r| Path::new(&r).join("VC98").join("Bin").join("CL.EXE").exists())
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
                let libs = if self.waiting("libs")?.is_empty() { self.lib_archives()? } else { vec![] };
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
            "toolchain" => sha256_parts(&[canonical(&self.toolchain_decl()?)]),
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

    /// The target's image, checked: the file exists, its sha256 is the declared one.
    #[cfg(test)]
    pub fn image_checked(&self) -> Result<std::rc::Rc<crate::pe::Image>> {
        let t = &self.target;
        if !Path::new(&t.path).exists() {
            return Err(cfg_err(format!("target {}: {} does not exist", t.name, t.path)));
        }
        let img = crate::image(&t.path)?;
        let sha = crate::fsmemo::sha256(&t.path).map_err(|e| cfg_err(format!("{}: {e}", t.path)))?;
        if !t.sha256.is_empty() && sha != t.sha256 {
            return Err(cfg_err(format!("target {}: {} has sha256 {sha}, the declared one is {}", t.name, t.path, t.sha256)));
        }
        Ok(img)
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
[[target]]
path = "{game}/Game.exe"
archives = ["{toolchain.root}/VC98/Lib/LIBC.LIB", "{dx8}/lib/dxguid.lib"]
reason.archives = "the {dx8} SDK's order"
[toolchain]
root = "{msvc6}"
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
        assert_eq!(t["archives"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect::<Vec<_>>(),
                   ["{toolchain.root}/VC98/Lib/LIBC.LIB", "E:/sdk8/lib/dxguid.lib"]);
        assert_eq!(t["reason"]["archives"].as_str(), Some("the {dx8} SDK's order"));
        assert_eq!(c["toolchain"]["root"].as_str(), Some("C:/VC6"));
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

    #[test]
    fn targets_and_declarations() {
        let p = project(r#"
[target]
path = "C:/g/Some Game.exe"
compiler = "cl 12.00.9044"
reason.compiler = "rich"
archives = ["{toolchain.root}/VC98/Lib/LIBC.LIB"]
reason.archives = "S.rich"
[toolchain]
root = "C:/Tools/VC"
reason = "probe"
"#).unwrap();
        assert_eq!(p.target_name, "some_game");
        let d = p.toolchain_decl().unwrap();
        assert_eq!((d["compiler"].as_str(), d["linker"].as_str()), (Some("cl 12.00.9044"), Some("")));
        assert_eq!(d["from"], json!({"root": "toolchain", "compiler": "target", "linker": "missing", "cflags": "missing"}));
        assert_eq!((d["reasons"]["compiler"].as_str(), d["reasons"]["root"].as_str()), (Some("rich"), Some("probe")));
        let (a, from, r) = p.archives_decl();
        assert_eq!((a.unwrap()[0].as_str(), from, r.as_str()), ("{toolchain.root}/VC98/Lib/LIBC.LIB", "target", "S.rich"));
        assert!(p.waiting("libs").unwrap().is_empty());
        if cfg!(windows) {
            assert_eq!(p.expand("{toolchain.root}/VC98/Lib/LIBC.LIB"), r"C:\Tools\VC\VC98\Lib\LIBC.LIB");
        }
    }

    #[test]
    fn errors_and_waiting() {
        assert_eq!(project("x = 1").err().unwrap(), "decompanion.toml: no [target] table");
        let cfg2 = "[[target]]\npath = \"a.exe\"\n[[target]]\nname = \"srv\"\npath = \"s/server.dll\"\narchives = []\n";
        assert!(project("[[target]]\npath = \"a.dll\"\n[[target]]\npath = \"b/a.dll\"\n").err().unwrap().contains("target 'a' declared twice"));
        let two = project(cfg2).unwrap();
        assert_eq!(two.targets.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["a", "srv"]);
        assert!(two.target_name == "a" && two.is_default_target() && two.store_path().ends_with("a.sqlite"));
        assert_eq!(two.waiting("libs").unwrap(), ["libs.archives"]);
        let d = crate::testkit::scratch("project-two-targets");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(CONFIG_NAME), cfg2).unwrap();
        let srv = Project::open(&d, Some("srv"), "core").unwrap();
        assert!(!srv.is_default_target() && srv.store_path().ends_with("srv.sqlite") && srv.waiting("libs").unwrap().is_empty());
        assert!(Project::open(&d, Some("nope"), "core").err().unwrap().contains("no target 'nope' (targets: a, srv)"));
        let _ = std::fs::remove_dir_all(&d);
        assert!(project("[target]\npath = \"a.dll\"\nbogus = 1\n").err().unwrap().contains("has unknown keys bogus"));
        assert!(project("[target]\npath = \"a.dll\"\n[queue]\neasy_max_bytes = 1\n").err().unwrap().contains("[queue] table is gone"));
        assert!(project("[target]\nname = \"1x\"\npath = \"a.dll\"\n").err().unwrap().contains("is not an identifier"));
        let p = project("[target]\npath = \"a.dll\"\n").unwrap();
        assert_eq!(p.waiting("libs").unwrap(), ["libs.archives"]);
        assert_eq!(p.waiting_for(&["libs".into(), "toolchain".into()]).unwrap(), ["libs.archives", "toolchain.compiler", "toolchain.linker"]);
        assert_eq!(target_name_of("C:/x/123.dll"), "t123");
    }

    /// kind, base and exports_def: LINK's /SUBSYSTEM or /DLL, /BASE and /DEF, declared with their reasons.
    #[test]
    fn link_declarations() {
        let p = project("[target]\npath = \"s.dll\"\nkind = \"dll\"\nbase = \"0x10000000\"\nexports_def = \"src/s.def\"\nreason.kind = \"k\"\n\
                         reason.base = \"b\"\nreason.exports_def = \"e\"\n").unwrap();
        assert_eq!(p.kind_decl(), (Some("dll".to_string()), "k".to_string()));
        assert_eq!(p.base_decl(), (Some(0x1000_0000), "b".to_string()));
        assert_eq!(p.exports_def_decl(), (Some("src/s.def".to_string()), "e".to_string()));
        let q = project("[target]\npath = \"g.exe\"\nbase = 4194304\n").unwrap();
        assert_eq!((q.kind_decl().0, q.base_decl(), q.exports_def_decl().0), (None, (Some(0x40_0000), String::new()), None));
        assert!(project("[target]\npath = \"g.exe\"\nkind = \"windows\"\n").err().unwrap().contains("kind is none of \"gui\", \"console\", \"dll\""));
        assert!(project("[target]\npath = \"g.exe\"\nbase = \"0x401000\"\n").err().unwrap().contains("base is no load address"));
        assert!(project("[target]\npath = \"g.dll\"\nexports_def = \"src/g.txt\"\n").err().unwrap().contains("exports_def is no module definition"));
    }

    /// `units` (source files under src/, distinct names, in order) and `defines` with their reasons; the targets'
    /// hash takes them only when given.
    #[test]
    fn units_and_defines() {
        let p = project("[target]\npath = \"s.dll\"\nunits = [\"src/srv/ai.c\", \"src/gs.c\"]\ndefines = [\"SERVER\", \"LEVEL=2\"]\n\
                         reason.units = \"u\"\nreason.defines = \"d\"\n").unwrap();
        assert_eq!(p.units_decl(), (Some(vec!["src/srv/ai.c".to_string(), "src/gs.c".to_string()]), "u".to_string()));
        assert_eq!(p.defines_decl(), (vec!["SERVER".to_string(), "LEVEL=2".to_string()], "d".to_string()));
        assert_eq!(crate::frontend::target_defines(&p.target), ["DCP_TARGET_s", "SERVER", "LEVEL=2"]);
        assert_eq!(p.targets_value()[0]["units"], json!(["src/srv/ai.c", "src/gs.c"]));
        let q = project("[target]\npath = \"g.exe\"\n").unwrap();
        assert!(q.units_decl().0.is_none() && q.targets_value()[0].get("units").is_none() && q.targets_value()[0].get("defines").is_none());
        assert!(project("[target]\npath = \"g.exe\"\nunits = [\"src/a.c\", \"src/x/a.c\"]\n").err().unwrap().contains("units names src/a.c and src/x/a.c"));
        assert!(project("[target]\npath = \"g.exe\"\nunits = [\"src/a.c\", \"src/a.c\"]\n").err().unwrap().contains("units names src/a.c twice"));
        assert!(project("[target]\npath = \"g.exe\"\nunits = [\"lib/a.c\"]\n").err().unwrap().contains("units is not a list of source files"));
        assert!(project("[target]\npath = \"g.exe\"\ndefines = [\"1X\"]\n").err().unwrap().contains("defines is not a list of macros"));
        assert_eq!(crate::project::unit_stem("src/srv/ai.c"), "ai");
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
fn parse_targets(cfg: &toml::Table, root: &Path, client: bool) -> Result<Vec<Target>, String> {
    if cfg.contains_key("queue") {
        return Err(format!("{CONFIG_NAME}: the [queue] table is gone (dcp has no work queues: dcp functions selects and orders); delete it"));
    }
    let tables: Vec<&toml::Table> = match cfg.get("target") {
        Some(toml::Value::Table(t)) => vec![t],
        Some(toml::Value::Array(a)) if !a.is_empty() && a.iter().all(|v| v.is_table()) => a.iter().filter_map(|v| v.as_table()).collect(),
        _ => return Err(format!("{CONFIG_NAME}: no [target] table")),
    };
    let tc_root = cfg.get("toolchain").and_then(|t| t.get("root")).and_then(|v| v.as_str()).unwrap_or("");
    let mut out: Vec<Target> = vec![];
    for (i, tab) in tables.into_iter().enumerate() {
        let Some(path) = tab.get("path").and_then(|v| v.as_str()) else { return Err(format!("{CONFIG_NAME}: target #{} has no path", i + 1)) };
        let path = path.replace("{toolchain.root}", tc_root);
        let path = if is_absolute(&path) { native_path(&path) } else { native_path(&format!("{}/{path}", root.to_string_lossy())) };
        let name = tab.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| target_name_of(&path));
        let rn = crate::decl::quote_str(&name);
        if !is_identifier(&name) {
            return Err(format!("{CONFIG_NAME}: target name {rn} is not an identifier ([A-Za-z][A-Za-z0-9_-]*)"));
        }
        if out.iter().any(|o| o.name == name) {
            return Err(format!("{CONFIG_NAME}: target {rn} declared twice"));
        }
        let known: &[&str] = if client { &CLIENT_TARGET_KEYS } else { &TARGET_KEYS };
        let mut unknown: Vec<&str> = tab.keys().map(|k| k.as_str()).filter(|k| !known.contains(k)).collect();
        unknown.sort();
        if client && !unknown.is_empty() && unknown.iter().all(|k| TARGET_KEYS.contains(k)) {
            return Err(format!("{CONFIG_NAME}: target {rn}: {} the client's build's ([build]): dcp reads it from the build; delete it here",
                               if unknown.len() == 1 { format!("{} is", unknown[0]) } else { format!("{} are", unknown.join(", ")) }));
        }
        if !unknown.is_empty() {
            return Err(format!("{CONFIG_NAME}: target {rn} has unknown keys {} (known: {})", unknown.join(", "), known.join(", ")));
        }
        let output = tab.get("output").and_then(|v| v.as_str()).map(|s| s.to_string());
        if client && output.is_none() {
            return Err(format!("{CONFIG_NAME}: target {rn} names no output (the client's build's output that is its image, as build.ninja names it)"));
        }
        let archives = match tab.get("archives") {
            None => None,
            Some(toml::Value::Array(a)) if a.iter().all(|x| x.is_str()) => Some(a.iter().map(|x| x.as_str().unwrap().to_string()).collect()),
            Some(_) => return Err(format!("{CONFIG_NAME}: target {rn}: archives is not a list of paths")),
        };
        let resources = match tab.get("resources") {
            None => vec![],
            Some(toml::Value::Array(a)) if a.iter().all(|x| x.as_str().is_some_and(|s| s.to_lowercase().ends_with(".rc"))) =>
                a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
            Some(_) => return Err(format!("{CONFIG_NAME}: target {rn}: resources is not a list of resource scripts (\"res/NAME.rc\")")),
        };
        let import_defs = match tab.get("import_defs") {
            None => vec![],
            Some(toml::Value::Array(a)) if a.iter().all(|x| x.as_str().is_some_and(|s| s.to_lowercase().ends_with(".def"))) =>
                a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
            Some(_) => return Err(format!("{CONFIG_NAME}: target {rn}: import_defs is not a list of module definitions (\"lib/NAME.def\")")),
        };
        let library_order = match tab.get("library_order") {
            None => vec![],
            Some(toml::Value::Array(a)) if a.iter().all(|x| x.as_str().is_some_and(|s| !s.is_empty() && !s.contains(['/', '\\']))) =>
                a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
            Some(_) => return Err(format!("{CONFIG_NAME}: target {rn}: library_order is not a list of library file names (\"kernel32.lib\")")),
        };
        let link_time = match tab.get("link_time") {
            None => None,
            Some(v) => match v.as_str().and_then(parse_seconds).or_else(|| v.as_integer().and_then(|i| u32::try_from(i).ok())) {
                Some(t) => Some(t),
                None => return Err(format!("{CONFIG_NAME}: target {rn}: link_time is no time stamp (seconds since 1970: \"0x3f7a867a\" or 1065977466)")),
            },
        };
        let kind = match tab.get("kind") {
            None => None,
            Some(v) => match v.as_str().filter(|k| KINDS.iter().any(|x| x.0 == *k)) {
                Some(k) => Some(k.to_string()),
                None => return Err(format!("{CONFIG_NAME}: target {rn}: kind is none of {}", KINDS.map(|k| format!("\"{}\"", k.0)).join(", "))),
            },
        };
        let base = match tab.get("base") {
            None => None,
            Some(v) => match v.as_str().and_then(parse_seconds).or_else(|| v.as_integer().and_then(|i| u32::try_from(i).ok())) {
                Some(b) if b % 0x10000 == 0 && b != 0 => Some(b),
                _ => return Err(format!("{CONFIG_NAME}: target {rn}: base is no load address (a multiple of 64K: \"0x400000\")")),
            },
        };
        let exports_def = match tab.get("exports_def") {
            None => None,
            Some(v) => match v.as_str().filter(|s| s.to_lowercase().ends_with(".def")) {
                Some(s) => Some(s.to_string()),
                None => return Err(format!("{CONFIG_NAME}: target {rn}: exports_def is no module definition (\"src/NAME.def\")")),
            },
        };
        let units = match tab.get("units") {
            None => None,
            Some(toml::Value::Array(a)) if a.iter().all(|x| x.as_str().is_some_and(is_unit_path)) => {
                let us: Vec<String> = a.iter().map(|x| x.as_str().unwrap().replace('\\', "/")).collect();
                let mut stems: HashMap<String, &str> = HashMap::new();
                for u in &us {
                    let stem = unit_stem(u).to_lowercase();
                    if let Some(o) = stems.insert(stem, u) {
                        return Err(if o == u { format!("{CONFIG_NAME}: target {rn}: units names {u} twice") } else {
                            format!("{CONFIG_NAME}: target {rn}: units names {o} and {u}: one target's units have distinct names (the object's name is the file's)")
                        });
                    }
                }
                Some(us)
            }
            Some(_) => return Err(format!("{CONFIG_NAME}: target {rn}: units is not a list of source files (\"src/NAME.c\")")),
        };
        let defines = match tab.get("defines") {
            None => vec![],
            Some(toml::Value::Array(a)) if a.iter().all(|x| x.as_str().is_some_and(is_define)) => a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
            Some(_) => return Err(format!("{CONFIG_NAME}: target {rn}: defines is not a list of macros (\"NAME\" or \"NAME=VALUE\")")),
        };
        match tab.get("reason") {
            Some(toml::Value::Table(r)) => {
                let mut bad: Vec<&str> = r.keys().map(|k| k.as_str()).filter(|k| !REASON_KEYS.contains(k)).collect();
                bad.sort();
                if let Some(b) = bad.first() {
                    return Err(format!("{CONFIG_NAME}: target {rn}: reason.{b} names no declaration (known: {})", REASON_KEYS.join(", ")));
                }
            }
            Some(toml::Value::String(_)) | None => {}
            Some(_) => return Err(format!("{CONFIG_NAME}: target {rn}: reason is neither a string nor reason.<key> = ...")),
        }
        let toolchain = TOOLCHAIN_KEYS.iter().filter_map(|k| tab.get(*k).map(|v| (k.to_string(), toml_json(v)))).collect();
        let reasons = TARGET_REASONS.iter()
            .filter_map(|k| Some(reason_of(Some(tab), k)).filter(|r| !r.is_empty()).map(|r| (k.to_string(), r))).collect();
        out.push(Target { name, sha256: tab.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string(), path, toolchain, archives, resources, import_defs,
                         library_order, link_time, kind, base, exports_def, units, defines, reasons, output, build: None });
    }
    Ok(out)
}

/// `[build]`: dir (the client's build directory, project-relative or absolute), ninja (default "ninja"), command
/// (default `<ninja> -C <dir> -k 0`: every unit that compiles is compiled, a failed one does not stop the others).
fn client_build(cfg: &toml::Table, root: &Path) -> Result<Option<crate::ninja::ClientBuild>, String> {
    let Some(b) = cfg.get("build") else { return Ok(None) };
    let b = b.as_table().ok_or_else(|| format!("{CONFIG_NAME}: [build] is not a table"))?;
    if let Some(k) = b.keys().find(|k| !["dir", "ninja", "command", "reason"].contains(&k.as_str())) {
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
    Ok(Some(crate::ninja::ClientBuild { dir, ninja, command }))
}

/// A source file a target's `units` may name: project-relative, under src/, a .c file.
fn is_unit_path(s: &str) -> bool {
    let s = s.replace('\\', "/");
    s.starts_with("src/") && s.ends_with(".c") && s.len() > 6 && !s.split('/').any(|p| p.is_empty() || p == "." || p == "..")
}

/// A unit's name: its file's stem (the object's name).
pub fn unit_stem(rel: &str) -> &str {
    let f = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    f.strip_suffix(".c").unwrap_or(f)
}

/// A macro a target's `defines` may name: NAME or NAME=VALUE, NAME an identifier.
fn is_define(s: &str) -> bool {
    let name = s.split('=').next().unwrap_or("");
    name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The targets (name, path) a configuration's text declares.
pub fn targets_of(root: &str, text: &str) -> Result<Vec<(String, String)>, String> {
    let (cfg, _) = load_config(Path::new(root), text)?;
    Ok(parse_targets(&cfg, Path::new(root), cfg.contains_key("build"))?.into_iter().map(|t| (t.name, t.path)).collect())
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

