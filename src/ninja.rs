//! The client's build (decompanion.toml `[build]`): the project builds itself, with Ninja (a CMake build or a
//! build.ninja written by hand), and dcp defines no build. dcp reads the build and replays single commands of it.
//!
//! Reading: `ninja -t compdb` (every command with its directory, input and output) and `ninja -t commands <output>`
//! (the commands one target's image needs, the link last) give, per target, as facts of the build: the link command,
//! its objects in link order, each object's compile command and source file, the macros (/D) and include directories
//! (/I) of the compiles, the libraries in search order, /DEF, /DLL or /SUBSYSTEM, /BASE, and the variables the
//! command sets (LNKCRT_TIME=...). A command runs the way Ninja runs it: its text through CreateProcess in the
//! build directory; `cmd /C "..."` is read through.
//!
//! The model is cached in build/ninja.json, keyed by the size and modification time of build.ninja and of the files
//! it includes, by the directory and by the outputs the targets name; a process keeps the last one in memory.
//!
//! Replaying: a compile of a unit (dcp try, the trials, a variant) is the unit's command with the object path (every
//! token naming it: /Fo, a launcher's depfile) in dcp's own directory, the extra flags before the source, and for
//! another text the trial file in place of the source plus `/I<the unit's directory>` before the first /I (the
//! quoted includes); the trial's `#line 1 "<the unit's file>"` keeps `__FILE__`. A link is the target's link command
//! with /OUT, /MAP and /IMPLIB in build/link/<target>/ and /VERBOSE (the log of the members LINK loads, the ICF
//! groups, what /OPT:REF discards): none of these changes the image. Anything else stays the client's text.

use crate::project::native_path;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};

/// decompanion.toml `[build]`: the client's build directory (absolute), its Ninja, the command that builds.
#[derive(Clone, Debug)]
pub struct ClientBuild {
    pub dir: String,
    pub ninja: String,
    pub command: Vec<String>,
}

/// A token of a command line: its bytes in the text (lo..hi, quotes included) and its value.
#[derive(Clone, Debug, PartialEq)]
pub struct Tok {
    pub lo: usize,
    pub hi: usize,
    pub v: String,
}

/// The tokens of a command line as CommandLineToArgvW splits it (whitespace outside quotes separates; `"` toggles;
/// 2n backslashes before a quote are n, 2n+1 are n and a literal quote), with their spans offset by `base`.
pub fn tokens(s: &str, base: usize) -> Vec<Tok> {
    let b = s.as_bytes();
    let (mut out, mut i) = (vec![], 0);
    while i < b.len() {
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let lo = i;
        let (mut v, mut q) = (Vec::new(), false);
        while i < b.len() && (q || (b[i] != b' ' && b[i] != b'\t')) {
            if b[i] == b'\\' {
                let n = b[i..].iter().take_while(|&&c| c == b'\\').count();
                if b.get(i + n) == Some(&b'"') {
                    v.extend(std::iter::repeat_n(b'\\', n / 2));
                    if n % 2 == 1 {
                        v.push(b'"');
                        i += n + 1;
                    } else {
                        i += n;
                    }
                } else {
                    v.extend(std::iter::repeat_n(b'\\', n));
                    i += n;
                }
            } else if b[i] == b'"' {
                q = !q;
                i += 1;
            } else {
                v.push(b[i]);
                i += 1;
            }
        }
        out.push(Tok { lo: base + lo, hi: base + i, v: String::from_utf8_lossy(&v).into_owned() });
    }
    out
}

fn base_name(p: &str) -> String {
    p.rsplit(['/', '\\']).next().unwrap_or(p).to_lowercase()
}

/// The words of a command: its tokens, read through `cmd /C <text>` (cmd takes the text after /C as written,
/// without its first and last quote when it starts with one).
pub fn words(cmd: &str) -> Vec<Tok> {
    let t = tokens(cmd, 0);
    if t.len() >= 3 && matches!(base_name(&t[0].v).as_str(), "cmd" | "cmd.exe") && t[1].v.eq_ignore_ascii_case("/c") {
        let rest = &cmd[t[2].lo..];
        if rest.starts_with('"') {
            let end = rest.rfind('"').filter(|&e| e > 0).unwrap_or(rest.len());
            return tokens(&rest[1..end], t[2].lo + 1);
        }
        return tokens(rest, t[2].lo);
    }
    t
}

/// The words of the command segment (between `&&`, `&`, `||`) that runs the tool `names` (file names, lower case),
/// from the tool's last occurrence: (the tool's word, the words after it in its segment, the words before it in it).
fn tool_segment<'a>(w: &'a [Tok], names: &[&str]) -> Option<(&'a Tok, &'a [Tok], &'a [Tok])> {
    let k = w.iter().rposition(|t| names.contains(&base_name(&t.v).as_str()))?;
    let sep = |t: &Tok| matches!(t.v.as_str(), "&&" | "&" | "||" | "|");
    let end = w[k + 1..].iter().position(sep).map(|e| k + 1 + e).unwrap_or(w.len());
    let start = w[..k].iter().rposition(sep).map(|s| s + 1).unwrap_or(0);
    Some((&w[k], &w[k + 1..end], &w[start..k]))
}

const COMPILERS: [&str; 2] = ["cl.exe", "cl"];
const LINKERS: [&str; 2] = ["link.exe", "link"];

/// A path as the build names it, absolute (against `dir`), native, for comparison lower case.
fn abs(dir: &str, p: &str) -> String {
    let p = p.trim_matches('"');
    let full = if Path::new(p).is_absolute() || p.get(1..2) == Some(":") { native_path(p) } else { native_path(&format!("{dir}/{p}")) };
    // `.` and `..` resolved in the text (a hand-written build.ninja names its sources ..\src\x.c)
    let mut parts: Vec<&str> = vec![];
    for c in full.split('\\') {
        match c {
            "." => {}
            ".." if parts.len() > 1 && parts.last() != Some(&"..") => {
                parts.pop();
            }
            _ => parts.push(c),
        }
    }
    parts.join("\\")
}

fn key(p: &str) -> String {
    p.to_lowercase()
}

/// An option's value: `/X<value>` or `-X<value>` for the prefix `x` (case-insensitive), else None.
fn opt<'a>(t: &'a str, x: &str) -> Option<&'a str> {
    let b = t.as_bytes();
    (t.len() > x.len() && (b[0] == b'/' || b[0] == b'-') && t[1..1 + x.len()].eq_ignore_ascii_case(x)).then(|| &t[1 + x.len()..])
}

// ------------------------------------------------------------------------------------------------ the model

/// A compile of the build: one unit of a target.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Unit {
    /// the source file, project-relative posix ("src/net.c"), and absolute as the compile names it
    pub file: String,
    pub source: String,
    /// the object, absolute
    pub object: String,
    /// the compile's directory and command as the build runs them
    pub dir: String,
    pub command: String,
    /// the object as the command names it (compdb "output")
    pub output: String,
    /// CL's options of the command: every word after CL.EXE but /c, /nologo, /Fo, the source and a launcher's `--`
    /// options
    pub flags: Vec<String>,
    /// /D and /I of the command (the include directories absolute)
    pub defines: Vec<String>,
    pub includes: Vec<String>,
    /// CL.EXE as the command names it
    pub compiler: String,
    /// on the link line (else an input of a library the build makes: a library unit)
    pub linked: bool,
}

/// A target of the build: its image and how it is linked.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct TargetBuild {
    /// the output as the target names it, and the image the link writes (absolute)
    pub output: String,
    pub image: String,
    /// the link: its directory and command
    pub dir: String,
    pub command: String,
    pub linker: String,
    /// the units: those on the link line in its order, then the ones the image needs through a library
    pub units: Vec<Unit>,
    /// every input of the link line in its order (absolute): objects, resources, libraries
    pub inputs: Vec<String>,
    /// the libraries of the link line in search order (absolute; a bare name found in the /LIBPATH directories) and
    /// whether each is an archive with members of its own (not only imports) that the build does not make
    pub libraries: Vec<(String, bool)>,
    pub kind: Option<String>,
    pub base: Option<u32>,
    pub def: Option<String>,
    pub map: Option<String>,
    /// NAME=VALUE words before LINK.EXE in its command segment (`cmake -E env ... LNKCRT_TIME=0x3f7a867a`)
    pub env: Vec<(String, String)>,
    /// the /D every unit of the target compiles with, in the first unit's order
    pub defines: Vec<String>,
}

impl TargetBuild {
    /// The unit of a source file (project-relative posix).
    pub fn unit(&self, file: &str) -> Option<&Unit> {
        self.units.iter().find(|u| u.file == file)
    }

    /// The unit of a unit name (its file's stem).
    pub fn unit_named(&self, unit: &str) -> Option<&Unit> {
        self.units.iter().find(|u| crate::project::unit_stem(&u.file) == unit)
    }

    /// The toolchain root the compiles name (…/VC98/Bin/CL.EXE: three directories up).
    pub fn toolchain_root(&self) -> Option<String> {
        let cl = abs(&self.units.first()?.dir, &self.units.first()?.compiler);
        let root = Path::new(&cl).parent()?.parent()?.parent()?;
        root.join("VC98").join("Bin").exists().then(|| root.to_string_lossy().replace('\\', "/"))
    }
}

/// The build's targets by output.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Model {
    pub targets: Vec<TargetBuild>,
}

#[derive(Deserialize)]
struct CompdbEntry {
    directory: String,
    command: String,
    file: String,
    output: String,
}

/// The compile of a compdb entry: None for a command that runs no CL.EXE.
fn compile_of(root: &str, e: &CompdbEntry) -> Result<Option<Unit>, String> {
    let w = words(&e.command);
    let Some((cl, args, _)) = tool_segment(&w, &COMPILERS) else { return Ok(None) };
    let file_abs = key(&abs(&e.directory, &e.file));
    let root_l = key(&native_path(root));
    let Some(rel) = file_abs.strip_prefix(&format!("{root_l}\\")) else {
        return Err(format!("the build compiles {}, which is not under the project ({root})", e.file));
    };
    // the file's own spelling under the root
    let full = abs(&e.directory, &e.file);
    let rel = full[full.len() - rel.len()..].replace('\\', "/");
    let (mut flags, mut defines, mut includes) = (vec![], vec![], vec![]);
    let mut it = args.iter().peekable();
    while let Some(t) = it.next() {
        let v = t.v.as_str();
        if key(&abs(&e.directory, v)) == file_abs || v.starts_with("--") || v.eq_ignore_ascii_case("/c") || v.eq_ignore_ascii_case("-c")
            || v.eq_ignore_ascii_case("/nologo") || v.eq_ignore_ascii_case("-nologo") || opt(v, "Fo").is_some() {
            continue;
        }
        let joined = |x: &str, it: &mut std::iter::Peekable<std::slice::Iter<Tok>>| -> String {
            if x.is_empty() { it.next().map(|n| n.v.clone()).unwrap_or_default() } else { x.to_string() }
        };
        if let Some(d) = opt(v, "D") {
            let d = joined(d, &mut it);
            flags.push(format!("/D{d}"));
            defines.push(d);
        } else if let Some(i) = opt(v, "I") {
            let i = abs(&e.directory, &joined(i, &mut it));
            flags.push(format!("/I{i}"));
            includes.push(i);
        } else {
            flags.push(v.to_string());
        }
    }
    Ok(Some(Unit { file: rel, source: full.clone(), object: abs(&e.directory, &e.output), dir: native_path(&e.directory), command: e.command.clone(), output: e.output.clone(),
                   flags, defines, includes, compiler: cl.v.clone(), linked: false }))
}

/// Whether an archive holds members of its own: an object other than an import member and other than an import
/// library's long-format members (sections .idata$* only).
fn has_own_members(path: &str) -> bool {
    let Ok(b) = crate::fsmemo::read_bytes(path) else { return false };
    let Ok(members) = crate::coff::archive_members(&b) else { return false };
    members.iter().any(|(name, d)| {
        if name.starts_with('/') && !name[1..].starts_with(|c: char| c.is_ascii_digit()) || crate::coff::is_import_member(d) {
            return false;
        }
        crate::coff::Obj::parse(d).is_ok_and(|o| o.sections.iter().any(|s| !s.name.is_empty() && !s.name.starts_with(".idata$") && !s.name.starts_with(".debug$")))
    })
}

/// The link facts of a target from its link command (the last command of `ninja -t commands <output>` that runs
/// LINK.EXE), its compiles from the compdb entries the output needs.
fn target_of(root: &str, build_dir: &str, output: &str, commands: &[String], compdb: &[CompdbEntry]) -> Result<TargetBuild, String> {
    let Some(link) = commands.iter().rev().find(|c| tool_segment(&words(c), &LINKERS).is_some()) else {
        return Err(format!("no command of `ninja -t commands {output}` runs LINK.EXE"));
    };
    let w = words(link);
    let (linker, args, before) = tool_segment(&w, &LINKERS).unwrap();
    // `cmd /C "cd /D DIR && ..."`: the link runs in DIR
    let mut dir = native_path(build_dir);
    if let Some(k) = w.iter().position(|t| t.v.eq_ignore_ascii_case("cd")) {
        let mut ws = w[k + 1..].iter().filter(|t| !t.v.eq_ignore_ascii_case("/d"));
        if let Some(d) = ws.next().filter(|d| d.lo < linker.lo && d.v != "&&") {
            dir = abs(build_dir, &d.v);
        }
    }
    let mut tb = TargetBuild { output: output.to_string(), dir: dir.clone(), command: link.clone(), linker: linker.v.clone(), ..Default::default() };
    tb.env = before.iter().enumerate().filter_map(|(k, t)| {
        if k > 0 && before[k - 1].v.starts_with("--") {
            return None; // an option's value (`--modify PATH=...`)
        }
        let (n, v) = t.v.split_once('=')?;
        (n.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .then(|| (n.to_string(), v.to_string()))
    }).collect();
    let mut libpath = vec![];
    let mut libs: Vec<String> = vec![];
    for t in args {
        let v = t.v.as_str();
        if v.starts_with('@') {
            return Err(format!("the link of {output} reads a response file ({v}): dcp reads the link line only (CMAKE_C_USE_RESPONSE_FILE_FOR_OBJECTS 0)"));
        }
        if v.starts_with('/') || v.starts_with('-') {
            let up = v[1..].to_uppercase();
            if let Some(x) = opt(v, "OUT:") {
                tb.image = abs(&dir, x);
            } else if let Some(x) = opt(v, "LIBPATH:") {
                libpath.push(abs(&dir, x));
            } else if let Some(x) = opt(v, "DEF:") {
                tb.def = Some(abs(&dir, x));
            } else if let Some(x) = opt(v, "MAP:") {
                tb.map = Some(abs(&dir, x));
            } else if let Some(x) = opt(v, "BASE:") {
                tb.base = crate::project::parse_seconds(x);
            } else if up == "DLL" {
                tb.kind = Some("dll".into());
            } else if let Some(x) = opt(v, "SUBSYSTEM:") {
                let s = x.split(',').next().unwrap_or("").to_uppercase();
                tb.kind.get_or_insert(match s.as_str() { "WINDOWS" => "gui".into(), "CONSOLE" => "console".into(), _ => s.to_lowercase() });
            }
            continue;
        }
        let lower = v.to_lowercase();
        if lower.ends_with(".lib") {
            libs.push(v.to_string());
        } else {
            tb.inputs.push(abs(&dir, v));
        }
    }
    for l in libs {
        let direct = abs(&dir, &l);
        let found = if Path::new(&direct).exists() || l.contains(['/', '\\']) {
            direct
        } else {
            libpath.iter().map(|d| native_path(&format!("{d}/{l}"))).find(|p| Path::new(p).exists()).unwrap_or(direct)
        };
        tb.inputs.push(found.clone());
        let in_build = key(&found).starts_with(&format!("{}\\", key(&native_path(build_dir))));
        let own = !in_build && has_own_members(&found);
        tb.libraries.push((found, own));
    }
    if tb.image.is_empty() {
        tb.image = abs(&dir, output);
    }
    let needed: std::collections::HashSet<&str> = commands.iter().map(|c| c.as_str()).collect();
    let mut units = vec![];
    for e in compdb.iter().filter(|e| !e.command.is_empty() && needed.contains(e.command.as_str())) {
        if let Some(u) = compile_of(root, e)? {
            units.push(u);
        }
    }
    let at: HashMap<String, usize> = tb.inputs.iter().enumerate().map(|(i, p)| (key(p), i)).collect();
    for u in &mut units {
        u.linked = at.contains_key(&key(&u.object));
    }
    units.sort_by_key(|u| at.get(&key(&u.object)).copied().unwrap_or(usize::MAX)); // stable: the rest in the commands' order
    let mut stems: HashMap<String, &str> = HashMap::new();
    for u in &units {
        if let Some(o) = stems.insert(crate::project::unit_stem(&u.file).to_lowercase(), &u.file) {
            return Err(format!("{output} compiles {o} and {}: one target's units have distinct names (a unit is its file's stem)", u.file));
        }
    }
    if let Some(first) = units.first() {
        tb.defines = first.defines.iter().filter(|d| units.iter().all(|u| u.defines.contains(d))).cloned().collect();
    }
    tb.units = units;
    Ok(tb)
}

/// Run ninja with these arguments in the build directory: its standard output.
fn ninja_out(b: &ClientBuild, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new(&b.ninja).arg("-C").arg(&b.dir).args(args).output()
        .map_err(|e| format!("{} (decompanion.toml [build] ninja): {e}", b.ninja))?;
    if !out.status.success() {
        return Err(format!("ninja -C {} {}: {}", b.dir, args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The model from the texts ninja gives: the compdb and, per output, its commands.
pub fn model_of(root: &str, build_dir: &str, compdb: &str, commands: &[(String, String)]) -> Result<Model, String> {
    let entries: Vec<CompdbEntry> = serde_json::from_str(compdb).map_err(|e| format!("ninja -t compdb: {e}"))?;
    let mut m = Model::default();
    for (output, text) in commands {
        let cmds: Vec<String> = text.lines().filter(|l| !l.trim().is_empty()).map(|l| l.to_string()).collect();
        m.targets.push(target_of(root, build_dir, output, &cmds, &entries)?);
    }
    Ok(m)
}

/// size and modification time of a file ("missing" when absent)
fn stamp(p: &str) -> String {
    match std::fs::metadata(p) {
        Ok(m) => format!("{}:{:?}", m.len(), m.modified().ok()),
        Err(_) => "missing".into(),
    }
}

/// The files build.ninja includes (`include` / `subninja`, relative to the build directory).
fn included(dir: &str) -> Vec<String> {
    let text = std::fs::read_to_string(native_path(&format!("{dir}/build.ninja"))).unwrap_or_default();
    text.lines().filter_map(|l| l.strip_prefix("include ").or_else(|| l.strip_prefix("subninja "))).map(|f| abs(dir, f.trim())).collect()
}

const MODEL_VERSION: &str = "3";

#[derive(Serialize, Deserialize)]
struct Cached {
    version: String,
    key: String,
    includes: Vec<String>,
    model: Model,
}

static MEMO: LazyLock<Mutex<HashMap<String, (String, Arc<Model>)>>> = LazyLock::new(Default::default);

/// The build's model for these outputs, from the cache when build.ninja and what it includes are as they were;
/// None while the client's build is not configured (no build.ninja).
pub fn model(root: &str, b: &ClientBuild, outputs: &[String]) -> Result<Option<Arc<Model>>, String> {
    let ninja_file = native_path(&format!("{}/build.ninja", b.dir));
    if !Path::new(&ninja_file).exists() {
        return Ok(None);
    }
    let cache = native_path(&format!("{root}/build/ninja.json"));
    let key_of = |includes: &[String]| -> String {
        let mut parts = vec![MODEL_VERSION.to_string(), b.dir.clone(), stamp(&ninja_file)];
        parts.extend(includes.iter().map(|f| format!("{f}={}", stamp(f))));
        parts.extend(outputs.iter().cloned());
        crate::project::sha256_parts(&parts)
    };
    let memo_key = format!("{root}|{}", outputs.join("|"));
    // the cache's include list decides the key; a changed build.ninja changes its own stamp, so a stale list misses
    let cached: Option<Cached> = std::fs::read(&cache).ok().and_then(|t| serde_json::from_slice(&t).ok());
    let includes = cached.as_ref().map(|c| c.includes.clone()).unwrap_or_default();
    let k = key_of(&includes);
    if let Some((mk, m)) = MEMO.lock().unwrap().get(&memo_key) {
        if *mk == k {
            return Ok(Some(m.clone()));
        }
    }
    if let Some(c) = cached.filter(|c| c.version == MODEL_VERSION && c.key == k) {
        let m = Arc::new(c.model);
        MEMO.lock().unwrap().insert(memo_key, (k, m.clone()));
        return Ok(Some(m));
    }
    let compdb = ninja_out(b, &["-t", "compdb"])?;
    let mut commands = vec![];
    for o in outputs {
        commands.push((o.clone(), ninja_out(b, &["-t", "commands", o]).map_err(|e| format!("target output {o}: {e}"))?));
    }
    let model = model_of(root, &b.dir, &compdb, &commands)?;
    let m = store(root, b, outputs, model);
    MEMO.lock().unwrap().insert(memo_key, (key_of(&included(&b.dir)), m.clone()));
    Ok(Some(m))
}

/// A test's build without Ninja: the model of these `ninja -t compdb` and `ninja -t commands` outputs written to the
/// cache under the key of the build.ninja that is there now.
#[cfg(test)]
pub fn seed(root: &str, b: &ClientBuild, compdb: &str, commands: &[(String, String)]) -> Result<(), String> {
    let outputs: Vec<String> = commands.iter().map(|c| c.0.clone()).collect();
    store(root, b, &outputs, model_of(root, &b.dir, compdb, commands)?);
    Ok(())
}

/// The model written to the cache under the build's current key.
fn store(root: &str, b: &ClientBuild, outputs: &[String], model: Model) -> Arc<Model> {
    let ninja_file = native_path(&format!("{}/build.ninja", b.dir));
    let includes = included(&b.dir);
    let mut parts = vec![MODEL_VERSION.to_string(), b.dir.clone(), stamp(&ninja_file)];
    parts.extend(includes.iter().map(|f| format!("{f}={}", stamp(f))));
    parts.extend(outputs.iter().cloned());
    let c = Cached { version: MODEL_VERSION.into(), key: crate::project::sha256_parts(&parts), includes, model };
    let _ = std::fs::create_dir_all(native_path(&format!("{root}/build")));
    let _ = std::fs::write(native_path(&format!("{root}/build/ninja.json")), serde_json::to_vec(&c).unwrap_or_default());
    Arc::new(c.model)
}

// ------------------------------------------------------------------------------------------------ running

/// Run a command as Ninja runs it (its text to CreateProcess, in `dir`), without dcp's own LNKCRT_TIME:
/// (exit code, standard output and error).
pub fn run_command(dir: &str, command: &str) -> Result<(i32, String), String> {
    let t = tokens(command, 0);
    let Some(first) = t.first() else { return Err("an empty command".into()) };
    let mut cmd = std::process::Command::new(&first.v);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.raw_arg(command[first.hi..].trim_start());
    }
    #[cfg(not(windows))]
    cmd.args(t[1..].iter().map(|x| x.v.clone()));
    cmd.current_dir(dir);
    for v in crate::vc6::TOOL_ENV {
        cmd.env_remove(v);
    }
    let out = cmd.output().map_err(|e| format!("{}: {e}", first.v))?;
    let text = format!("{}{}", crate::vc6::cp1252(&out.stdout), crate::vc6::cp1252(&out.stderr)).replace("\r\n", "\n");
    Ok((out.status.code().unwrap_or(-1), text))
}

/// The client's build command, run in the project root: (exit code, output, ms).
pub fn build(root: &str, b: &ClientBuild) -> Result<(i32, String, i64), String> {
    let t0 = std::time::Instant::now();
    let Some((exe, args)) = b.command.split_first() else { return Err("decompanion.toml [build] command is empty".into()) };
    let out = std::process::Command::new(exe).args(args).current_dir(root).env_remove("LNKCRT_TIME").output()
        .map_err(|e| format!("{} (decompanion.toml [build] command): {e}", b.command.join(" ")))?;
    let text = format!("{}{}", crate::vc6::cp1252(&out.stdout), crate::vc6::cp1252(&out.stderr)).replace("\r\n", "\n");
    Ok((out.status.code().unwrap_or(-1), text, t0.elapsed().as_millis() as i64))
}

/// The commands a Ninja run's output names as failed: output (as `FAILED:` names it, lower case, `\`) -> the
/// command's own output (the lines after the command up to the next status line).
pub fn failed_outputs(text: &str) -> HashMap<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = HashMap::new();
    let mut i = 0;
    while i < lines.len() {
        if let Some(outs) = lines[i].strip_prefix("FAILED: ") {
            let mut j = i + 2; // the command line follows
            let mut log = vec![];
            while j < lines.len() && !lines[j].starts_with("FAILED: ") && !lines[j].starts_with("ninja: ")
                && !(lines[j].starts_with('[') && lines[j][1..].split('/').next().is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))) {
                log.push(lines[j]);
                j += 1;
            }
            for o in tokens(outs, 0) {
                out.insert(o.v.replace('/', "\\").to_lowercase(), log.join("\n"));
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// A path as a word of a command line: quoted when it holds a space.
fn word(s: &str) -> String {
    if s.contains([' ', '\t']) { format!("\"{s}\"") } else { s.to_string() }
}

/// The text with the spans replaced (sorted, not overlapping).
fn splice(text: &str, mut edits: Vec<(usize, usize, String)>) -> String {
    edits.sort_by_key(|e| (e.0, e.1));
    let (mut out, mut at) = (String::with_capacity(text.len() + 256), 0);
    for (lo, hi, s) in edits {
        out.push_str(&text[at..lo]);
        out.push_str(&s);
        at = hi;
    }
    out.push_str(&text[at..]);
    out
}

/// The unit's compile command for a replay: its object written to `obj` (every word that names the object: /Fo, a
/// launcher's depfile), `extra` before the source, and with `src` (absolute) another text in place of the unit's
/// file, its directory first among the /I for the quoted includes.
pub fn compile_command(u: &Unit, src: Option<&str>, obj: &str, extra: &[String]) -> Result<String, String> {
    let w = words(&u.command);
    let Some((_, args, _)) = tool_segment(&w, &COMPILERS) else { return Err(format!("{}: no CL.EXE in its command", u.file)) };
    let file_abs = key(&u.source);
    let Some(source) = args.iter().find(|t| key(&abs(&u.dir, &t.v)) == file_abs) else {
        return Err(format!("{}: its command names no source file", u.file));
    };
    let out_fwd = u.output.replace('\\', "/").to_lowercase();
    let mut edits = vec![];
    for t in &w {
        let raw = &u.command[t.lo..t.hi];
        let l = raw.replace('\\', "/").to_lowercase();
        if let Some(i) = l.find(&out_fwd).filter(|_| !out_fwd.is_empty()) {
            let new = format!("{}{obj}{}", &raw[..i], &raw[i + out_fwd.len()..]);
            let quoted = if !raw.contains('"') && obj.contains(' ') { format!("\"{new}\"") } else { new };
            edits.push((t.lo, t.hi, quoted));
        }
    }
    let mut before_src: Vec<String> = extra.iter().map(|e| word(e)).collect();
    if let Some(src) = src {
        let dir = Path::new(&u.source).parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
        let inc = format!("/I{dir}");
        match args.iter().find(|t| opt(&t.v, "I").is_some()) {
            Some(first) => edits.push((first.lo, first.lo, format!("{} ", word(&inc)))),
            None => before_src.insert(0, word(&inc)),
        }
        edits.push((source.lo, source.hi, word(src)));
    }
    if !before_src.is_empty() {
        edits.push((source.lo, source.lo, format!("{} ", before_src.join(" "))));
    }
    Ok(splice(&u.command, edits))
}

/// The target's link command for a replay: /OUT, /MAP and /IMPLIB (and /PDB) in `out_dir`, /VERBOSE after LINK.EXE,
/// and the objects of `objects` (absolute, lower case -> the path to link instead).
pub fn link_command(tb: &TargetBuild, out_dir: &str, objects: &HashMap<String, String>) -> Result<(String, String, String), String> {
    let w = words(&tb.command);
    let Some((linker, args, _)) = tool_segment(&w, &LINKERS) else { return Err(format!("{}: no LINK.EXE in its command", tb.output)) };
    let name = Path::new(&tb.image).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| tb.output.clone());
    let stem = Path::new(&name).file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let out = native_path(&format!("{out_dir}/{name}"));
    let map = native_path(&format!("{out_dir}/{stem}.map"));
    let mut edits = vec![];
    let mut has_map = false;
    let mut has_verbose = false;
    for t in args {
        let v = t.v.as_str();
        let to = |o: &str, path: &str| (t.lo, t.hi, word(&format!("/{o}{path}")));
        if opt(v, "OUT:").is_some() {
            edits.push(to("OUT:", &out));
        } else if opt(v, "MAP").is_some() || v[1..].eq_ignore_ascii_case("MAP") && (v.starts_with('/') || v.starts_with('-')) {
            has_map = true;
            edits.push(to("MAP:", &map));
        } else if let Some(x) = opt(v, "IMPLIB:") {
            let n = Path::new(x).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            edits.push(to("IMPLIB:", &native_path(&format!("{out_dir}/{n}"))));
        } else if let Some(x) = opt(v, "PDB:") {
            let n = Path::new(x).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            edits.push(to("PDB:", &native_path(&format!("{out_dir}/{n}"))));
        } else if v.eq_ignore_ascii_case("/VERBOSE") || v.eq_ignore_ascii_case("-VERBOSE") {
            has_verbose = true;
        } else if !v.starts_with('/') && !v.starts_with('-') {
            if let Some(o) = objects.get(&key(&abs(&tb.dir, v))) {
                edits.push((t.lo, t.hi, word(o)));
            }
        }
    }
    let mut added = vec![];
    if !has_verbose {
        added.push("/VERBOSE".to_string());
    }
    if !has_map {
        added.push(word(&format!("/MAP:{map}")));
    }
    if !added.is_empty() {
        edits.push((linker.hi, linker.hi, format!(" {}", added.join(" "))));
    }
    Ok((splice(&tb.command, edits), out, map))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "C:/p";

    /// A CMake build of two units (the second through a launcher with a depfile) and a library unit, the exe linked
    /// through `cmd /C "cd . && cmake -E env ... LINK.EXE ..."`, its .res and libraries.
    fn canned() -> (String, Vec<(String, String)>) {
        let cl = r"C:\vc6\VC98\Bin\CL.EXE";
        let launcher = r"C:\py\python.exe -I C:/p/tools/vc6cl.py --root C:/p -- ";
        let cc = |unit: &str, tgt: &str| format!(r"{launcher}{cl} /nologo /c /O2 /Gy --vc6-depfile=CMakeFiles\{tgt}.dir\src\{unit}.c.obj.d /DDCP_TARGET_exe /DLEVEL=2 /IC:\p\include /FoCMakeFiles\{tgt}.dir\src\{unit}.c.obj C:\p\src\{unit}.c");
        let entry = |unit: &str, tgt: &str| format!(r#"{{"directory": "C:\\p\\out", "command": "{}", "file": "C:/p/src/{unit}.c", "output": "CMakeFiles/{tgt}.dir/src/{unit}.c.obj"}}"#,
                                                     cc(unit, tgt).replace('\\', r"\\"));
        let compdb = format!("[{}, {}, {}, {{\"directory\": \"C:\\\\p\\\\out\", \"command\": \"\", \"file\": \".\", \"output\": \"phony\"}}]",
                             entry("net", "exe"), entry("bio", "exe"), entry("mlib", "exe_lib"));
        let link = r#"C:\WINDOWS\system32\cmd.exe /C "cd . && C:\cm\cmake.exe -E env --unset=LIB --modify PATH=path_list_prepend:C:\vc6\VC98\Bin LNKCRT_TIME=0x3f7a867a C:\vc6\VC98\Bin\LINK.EXE /NOLOGO /OUT:Game.exe /OPT:REF /LIBPATH:C:\sdk\Lib /SUBSYSTEM:WINDOWS /MAP:Game.map /DEF:C:\p\src\game.def CMakeFiles\exe.dir\src\bio.c.obj CMakeFiles\exe.dir\src\net.c.obj  res\exe.res  C:\sdk\Lib\kernel32.lib  lib\exe\mss32.lib  LIBC.LIB && cd .""#;
        let commands = [cc("bio", "exe"), cc("net", "exe"), cc("mlib", "exe_lib"), r#"C:\WINDOWS\system32\cmd.exe /C "cd /D C:\p\out\lib && LIB.EXE /OUT:mss32.lib""#.into(), link.to_string()].join("\n");
        (compdb, vec![("Game.exe".to_string(), commands)])
    }

    #[test]
    fn command_lines() {
        let t = tokens(r#"a "b c" d\"e "f\\" g"#, 0);
        assert_eq!(t.iter().map(|x| x.v.as_str()).collect::<Vec<_>>(), ["a", "b c", "d\"e", "f\\", "g"]);
        assert_eq!((t[1].lo, t[1].hi), (2, 7));
        let w = words(r#"cmd.exe /C "cd . && x.exe /A "q r" && cd .""#);
        assert_eq!(w.iter().map(|x| x.v.as_str()).collect::<Vec<_>>(), ["cd", ".", "&&", "x.exe", "/A", "q r", "&&", "cd", "."]);
        let out = "[1/3] Building C object a\nFAILED: CMakeFiles/exe.dir/src/net.c.obj \nC:\\py\\python.exe ... CL.EXE ...\nsrc\\net.c(6) : error C2065: 'x' : undeclared identifier\n[2/3] Building C object b\nninja: build stopped: subcommand failed.\n";
        let f = failed_outputs(out);
        assert_eq!(f.len(), 1);
        assert_eq!(f["cmakefiles\\exe.dir\\src\\net.c.obj"], "src\\net.c(6) : error C2065: 'x' : undeclared identifier");
    }

    /// The facts of the link line and the compiles: units in link order (a library's unit after), their flags,
    /// defines and include directories, the kind, /DEF, /MAP, the variables before LINK.EXE, the libraries in order.
    #[test]
    fn model_from_the_build() {
        let (compdb, commands) = canned();
        let m = model_of(ROOT, "C:/p/out", &compdb, &commands).unwrap();
        let t = &m.targets[0];
        assert_eq!(t.units.iter().map(|u| (u.file.as_str(), u.linked)).collect::<Vec<_>>(), [("src/bio.c", true), ("src/net.c", true), ("src/mlib.c", false)]);
        let u = &t.units[0];
        assert_eq!(u.flags, ["/O2", "/Gy", "/DDCP_TARGET_exe", "/DLEVEL=2", r"/IC:\p\include"]);
        assert_eq!((u.defines.clone(), u.includes.clone()), (vec!["DCP_TARGET_exe".to_string(), "LEVEL=2".to_string()], vec![r"C:\p\include".to_string()]));
        assert_eq!(u.object, r"C:\p\out\CMakeFiles\exe.dir\src\bio.c.obj");
        assert_eq!(t.defines, ["DCP_TARGET_exe", "LEVEL=2"]);
        assert_eq!((t.kind.as_deref(), t.def.as_deref(), t.map.as_deref(), t.image.as_str()),
                   (Some("gui"), Some(r"C:\p\src\game.def"), Some(r"C:\p\out\Game.map"), r"C:\p\out\Game.exe"));
        assert_eq!(t.env, [("LNKCRT_TIME".to_string(), "0x3f7a867a".to_string())]);
        assert_eq!(t.libraries.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(), [r"C:\sdk\Lib\kernel32.lib", r"C:\p\out\lib\exe\mss32.lib", r"C:\p\out\LIBC.LIB"]);
        assert_eq!(t.inputs[2], r"C:\p\out\res\exe.res");
        assert_eq!(t.toolchain_root(), None); // C:/vc6 is not there
    }

    /// A replayed compile is the unit's command but for the object (/Fo and the launcher's depfile), the flags added
    /// before the source and, for another text, the source and its directory first among the /I.
    #[test]
    fn replayed_commands() {
        let (compdb, commands) = canned();
        let m = model_of(ROOT, "C:/p/out", &compdb, &commands).unwrap();
        let t = &m.targets[0];
        let u = &t.units[1];
        let same = compile_command(u, None, r"C:\p\build\obj\n.obj", &[]).unwrap();
        assert_eq!(same, u.command.replace(r"CMakeFiles\exe.dir\src\net.c.obj", r"C:\p\build\obj\n.obj"));
        let other = compile_command(u, Some(r"C:\p\build\trial\net-1.c"), r"C:\p\build\obj\n.obj", &["/FAc".into()]).unwrap();
        assert!(other.ends_with(r"/IC:\p\src /IC:\p\include /FoC:\p\build\obj\n.obj /FAc C:\p\build\trial\net-1.c"), "{other}");
        assert!(other.contains(r"--vc6-depfile=C:\p\build\obj\n.obj.d "), "{other}");
        let spaced = compile_command(u, None, r"C:\my p\n.obj", &[]).unwrap();
        assert!(spaced.contains(r#""/FoC:\my p\n.obj""#), "{spaced}");
        let objs: HashMap<String, String> = [(t.units[0].object.to_lowercase(), r"C:\p\build\v\bio.obj".to_string())].into_iter().collect();
        let (cmd, out, map) = link_command(t, r"C:\p\build\link\exe", &objs).unwrap();
        assert_eq!((out.as_str(), map.as_str()), (r"C:\p\build\link\exe\Game.exe", r"C:\p\build\link\exe\Game.map"));
        assert!(cmd.contains(r"LINK.EXE /VERBOSE /NOLOGO /OUT:C:\p\build\link\exe\Game.exe /OPT:REF"), "{cmd}");
        assert!(cmd.contains(r"/MAP:C:\p\build\link\exe\Game.map /DEF:C:\p\src\game.def C:\p\build\v\bio.obj CMakeFiles\exe.dir\src\net.c.obj"), "{cmd}");
        assert!(cmd.starts_with(r#"C:\WINDOWS\system32\cmd.exe /C "cd . && "#) && cmd.ends_with(r#"LIBC.LIB && cd .""#), "{cmd}");
    }
}
