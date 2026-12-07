//! CL.EXE, LINK.EXE, LIB.EXE and RC.EXE of Visual C++ 6: the environment they run in, one process per translation unit, the
//! include set from the preprocessor's `#line` directives (VC6 has no /showIncludes), and the diagnostics.
//!
//! The environment: VC98/Bin and Common/MSDev98/Bin (MSPDB60.DLL, RC.EXE) on PATH, VC98/Include on INCLUDE, VC98/Lib on LIB;
//! `[toolchain] include_dirs` / `lib_dirs` (paths, `{toolchain.root}` expanded) are searched before them.

use crate::project::{native_path, Project};
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

/// The environment variables the declared toolchain reads as hooks (README: the toolchain contract): LNKCRT_TIME,
/// the time stamp the patched LINK's LNKCRT.dll returns for time() (hex `0x...` or decimal seconds).
pub const TOOL_ENV: [&str; 1] = ["LNKCRT_TIME"];

/// One compiler or linker message: the file and line it names ('' / 0 for the command line), its severity (error /
/// warning; a fatal error is an error), the tool's code (C2065, D4002, LNK2001) and the text.
#[derive(Clone, Debug)]
pub struct Diag {
    pub file: String,
    pub line: i64,
    pub severity: String,
    pub code: String,
    pub message: String,
}

impl Diag {
    pub fn text(&self) -> String {
        let at = if self.file.is_empty() { "command line".to_string() } else { format!("{}({})", self.file, self.line) };
        format!("{at}: {} {}: {}", self.severity, self.code, self.message)
    }
}

pub struct CompileResult {
    pub ok: bool,
    pub log: String,
    pub diags: Vec<Diag>,
    pub refused: Vec<String>,
}

/// The VC6 installation under the toolchain root and the extra header / library directories of the configuration.
#[derive(Clone)]
pub struct Tools {
    pub root: Option<String>,
    pub extra_include: Vec<String>,
    pub extra_lib: Vec<String>,
}

fn expand(root: &Option<String>, s: &str) -> String {
    native_path(&s.replace("{toolchain.root}", root.as_deref().unwrap_or("")))
}

impl Tools {
    pub fn of(p: &Project) -> Tools {
        let root = p.toolchain_root();
        let list = |k: &str| -> Vec<String> {
            p.cfg.get("toolchain").and_then(|t| t.get(k)).and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| expand(&root, s)).collect()).unwrap_or_default()
        };
        Tools { extra_include: list("include_dirs"), extra_lib: list("lib_dirs"), root }
    }

    pub fn available(&self) -> bool {
        self.root.as_ref().is_some_and(|r| Path::new(r).join("VC98").join("Bin").join("CL.EXE").exists())
    }

    pub fn bindir(&self) -> String {
        native_path(&format!("{}/VC98/Bin", self.root.as_deref().unwrap_or("")))
    }

    pub fn system_include(&self) -> Vec<String> {
        let mut v = self.extra_include.clone();
        if let Some(r) = &self.root {
            v.push(native_path(&format!("{r}/VC98/Include")));
        }
        v
    }

    pub fn lib_path(&self) -> Vec<String> {
        let mut v = self.extra_lib.clone();
        if let Some(r) = &self.root {
            v.push(native_path(&format!("{r}/VC98/Lib")));
        }
        v
    }

    /// Common/MSDev98/Bin: MSPDB60.DLL, RC.EXE and its RCDLL.DLL.
    pub fn msdev_bindir(&self) -> String {
        native_path(&format!("{}/Common/MSDev98/Bin", self.root.as_deref().unwrap_or("")))
    }

    /// Run a tool of VC98/Bin in cwd: (exit code, stdout, stderr), decoded as cp1252 (Windows' ANSI code page; an
    /// undecodable byte replaced).
    pub fn run(&self, tool: &str, args: &[String], cwd: &str) -> Result<(i32, String, String), String> {
        self.run_exe(&Path::new(&self.bindir()).join(tool).to_string_lossy(), args, cwd, &[])
    }

    /// Run RC.EXE (Common/MSDev98/Bin) in cwd, in the environment of the other tools.
    pub fn run_rc(&self, args: &[String], cwd: &str) -> Result<(i32, String, String), String> {
        self.run_exe(&Path::new(&self.msdev_bindir()).join("RC.EXE").to_string_lossy(), args, cwd, &[])
    }

    /// The tool in the toolchain's environment, with `env` set on top. The toolchain's own variables (TOOL_ENV) are
    /// taken from `env` only, never from dcp's environment: a link stays a function of its declared inputs.
    fn run_exe(&self, exe: &str, args: &[String], cwd: &str, env: &[(String, String)]) -> Result<(i32, String, String), String> {
        let tool = Path::new(exe).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut path = format!("{};{}", self.bindir(), self.msdev_bindir());
        if let Some(old) = std::env::var_os("PATH") {
            path.push(';');
            path.push_str(&old.to_string_lossy());
        }
        let mut cmd = Command::new(exe);
        cmd.args(args).current_dir(cwd).env("PATH", path).env("INCLUDE", self.system_include().join(";")).env("LIB", self.lib_path().join(";"));
        for v in TOOL_ENV {
            cmd.env_remove(v);
        }
        cmd.envs(env.iter().map(|(k, v)| (k, v)));
        let out = cmd.output().map_err(|e| format!("{tool}: {e}"))?;
        Ok((out.status.code().unwrap_or(-1), cp1252(&out.stdout), cp1252(&out.stderr)))
    }

    fn missing(&self) -> CompileResult {
        let msg = format!("VC6 not found under the toolchain root {} (VC98/Bin/CL.EXE)", self.root.as_deref().unwrap_or("none"));
        CompileResult { ok: false, log: format!("{msg}\n"), diags: vec![Diag { file: "".into(), line: 0, severity: "error".into(), code: "toolchain".into(), message: msg }], refused: vec![] }
    }

    /// CL /nologo /c <flags> /I<dirs> /Fo<obj> <src>: one process, one unit.
    pub fn compile(&self, src: &str, obj: &str, flags: &[String], include_dirs: &[String], cwd: &str) -> Result<CompileResult, String> {
        if !self.available() {
            return Ok(self.missing());
        }
        let mut args: Vec<String> = vec!["/nologo".into(), "/c".into()];
        args.extend(flags.iter().cloned());
        args.extend(include_dirs.iter().map(|d| format!("/I{d}")));
        args.push(format!("/Fo{obj}"));
        args.push(src.into());
        let (code, out, err) = self.run("CL.EXE", &args, cwd)?;
        let log = format!("{out}{err}").replace("\r\n", "\n");
        let (diags, refused) = diagnostics(&log);
        let ok = code == 0 && Path::new(cwd).join(obj).exists() && refused.is_empty();
        Ok(CompileResult { ok, log, diags, refused })
    }

    /// CL /nologo /Zs <flags> /I<dirs> <src>: the syntax and type checks of the front end, no object.
    pub fn syntax_check(&self, src: &str, flags: &[String], include_dirs: &[String], cwd: &str) -> Result<CompileResult, String> {
        if !self.available() {
            return Ok(self.missing());
        }
        let mut args: Vec<String> = vec!["/nologo".into(), "/Zs".into()];
        args.extend(flags.iter().filter(|f| {
            let u = f.to_uppercase();
            u != "/C" && u != "/ZS" && !["/FO", "/FA", "/FD", "/FR"].iter().any(|p| u.starts_with(p))
        }).cloned());
        args.extend(include_dirs.iter().map(|d| format!("/I{d}")));
        args.push(src.into());
        let (code, out, err) = self.run("CL.EXE", &args, cwd)?;
        let log = format!("{out}{err}").replace("\r\n", "\n");
        let (diags, refused) = diagnostics(&log);
        Ok(CompileResult { ok: code == 0 && refused.is_empty(), log, diags, refused })
    }

    /// The include set: CL /E and every distinct path its `#line` directives name, resolved against cwd, without
    /// the unit itself; (files, '' or the failure).
    pub fn includes(&self, src: &str, flags: &[String], include_dirs: &[String], cwd: &str) -> Result<(Vec<String>, String), String> {
        Ok(match self.preprocess(src, flags, include_dirs, cwd)? {
            Ok(out) => (include_files(&out, src, cwd), String::new()),
            Err(e) => (vec![], e),
        })
    }

    /// CL /E of a unit: its preprocessed text, or the failure.
    pub fn preprocess(&self, src: &str, flags: &[String], include_dirs: &[String], cwd: &str) -> Result<Result<String, String>, String> {
        if !self.available() {
            return Ok(Err(format!("VC6 not found under the toolchain root {}", self.root.as_deref().unwrap_or("none"))));
        }
        let mut args: Vec<String> = vec!["/nologo".into(), "/E".into()];
        args.extend(flags.iter().filter(|f| {
            let u = f.to_uppercase();
            let two: String = u.chars().take(2).collect();
            ["/D", "/U", "/I"].contains(&two.as_str()) || ["/X", "/J", "/ZA", "/ZE"].contains(&u.as_str())
        }).cloned());
        args.extend(include_dirs.iter().map(|d| format!("/I{d}")));
        args.push(src.into());
        let (code, out, err) = self.run("CL.EXE", &args, cwd)?;
        Ok(if code != 0 { Err(err.replace("\r\n", "\n")) } else { Ok(out) })
    }
}

/// The include set of a unit's preprocessed text: every distinct path its `#line` directives name, resolved against
/// cwd, without the unit itself.
pub fn include_files(out: &str, src: &str, cwd: &str) -> Vec<String> {
    static LINE_DIRECTIVE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?m)^#line\s+\d+\s+"((?:[^"\\]|\\.)*)""#).unwrap());
    static ESC: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"\\(.)").unwrap());
    let me = resolved(cwd, src);
    let mut done = std::collections::HashSet::new();
    let mut seen: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for m in LINE_DIRECTIVE.captures_iter(out) {
        let raw = m.get(1).unwrap().as_str();
        if !done.insert(raw.to_string()) {
            continue;
        }
        let p = resolved(cwd, &ESC.replace_all(raw, "$1"));
        if p != me {
            seen.entry(p.to_lowercase()).or_insert(p);
        }
    }
    seen.into_values().collect()
}

/// Path(raw) against cwd, resolved (Path.resolve: the file's real spelling when it exists).
pub fn resolved(cwd: &str, raw: &str) -> String {
    let p = if Path::new(raw).is_absolute() { raw.to_string() } else { format!("{cwd}/{raw}") };
    match std::fs::canonicalize(&p) {
        Ok(c) => {
            let s = c.to_string_lossy().into_owned();
            s.strip_prefix(r"\\?\").map(|x| x.to_string()).unwrap_or(s)
        }
        Err(_) => native_path(&p),
    }
}

/// Bytes decoded as cp1252 (an undefined byte as its C1 control, U+0081..), line ends normalised.
pub fn cp1252(b: &[u8]) -> String {
    const HIGH: [u16; 32] = [0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD,
                             0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
                             0x0153, 0xFFFD, 0x017E, 0x0178];
    let s: String = b.iter().map(|&c| match c {
        // the five bytes cp1252 leaves undefined read as U+0081.. (as Windows reads them): written back as they were
        0x80..=0x9F => match HIGH[(c - 0x80) as usize] {
            0xFFFD => c as char,
            h => char::from_u32(h as u32).unwrap_or('\u{FFFD}'),
        },
        c => c as char,
    }).collect();
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// (the diagnostics of a CL / LINK run, the flags the compiler refused).
pub fn diagnostics(text: &str) -> (Vec<Diag>, Vec<String>) {
    static SOURCE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(.*?)\((\d+)\)\s*:\s*(fatal error|error|warning)\s+([A-Z]+\d+)\s*:\s*(.*)$").unwrap());
    static COMMAND: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(?:\w+\s*:\s*)?Command line (fatal error|error|warning)\s+([A-Z]+\d+)\s*:\s*(.*)$").unwrap());
    static LINK: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(.*?)\s*:\s*(fatal error|error|warning)\s+(LNK\d+)\s*:\s*(.*)$").unwrap());
    static FLAG: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"'(/[^']+)'").unwrap());
    const REFUSED: [&str; 4] = ["D4002", "D2016", "D4024", "D2021"];
    let sev = |s: &str| if s == "warning" { "warning" } else { "error" }.to_string();
    let (mut out, mut refused) = (vec![], vec![]);
    for line in text.lines() {
        let s = line.trim();
        if let Some(m) = SOURCE.captures(s) {
            out.push(Diag { file: m[1].trim().into(), line: m[2].parse().unwrap_or(0), severity: sev(&m[3]), code: m[4].into(), message: m[5].trim().into() });
        } else if let Some(m) = COMMAND.captures(s) {
            out.push(Diag { file: String::new(), line: 0, severity: sev(&m[1]), code: m[2].into(), message: m[3].trim().into() });
            if REFUSED.contains(&&m[2]) {
                let flags: Vec<String> = FLAG.captures_iter(&m[3]).map(|c| c[1].to_string()).collect();
                if flags.is_empty() {
                    refused.push(m[3].trim().to_string());
                } else {
                    refused.extend(flags);
                }
            }
        } else if let Some(m) = LINK.captures(s) {
            out.push(Diag { file: m[1].trim().into(), line: 0, severity: sev(&m[2]), code: m[3].into(), message: m[4].trim().into() });
        }
    }
    (out, refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test dll's bytes with `from` replaced by `to` (padded with NULs to its length).
    fn patched(mut d: Vec<u8>, edits: &[(&[u8], &[u8])]) -> crate::pe::Image {
        for (from, to) in edits {
            let at = memchr::memmem::find(&d, from).unwrap();
            let mut v = to.to_vec();
            v.resize(from.len(), 0);
            d[at..at + from.len()].copy_from_slice(&v);
        }
        crate::pe::Image::parse(d).unwrap()
    }

    #[test]
    fn link_time_hook_of_the_toolchain() {
        use crate::pe::testpe::build;
        // "LINK.EXE": the test dll imports GetTickCount from KERNEL32.dll; as time from LNKCRT.dll
        let stock = patched(build(None), &[(b"GetTickCount", b"time")]);
        let link = patched(build(None), &[(b"KERNEL32.dll", b"LNKCRT.dll"), (b"GetTickCount", b"time")]);
        // "LNKCRT.dll": exports Start (its own code) and Fwd (a forwarder to K32.Sleep)
        let own = patched(build(None), &[(b"Start", b"time")]);
        let fwd = patched(build(None), &[(b"Fwd\0", b"time"), (b"K32.Sleep", b"msvcrt.ti")]);
        assert_eq!(link_time_hook(&link, Some(&own)), Ok(()));
        assert_eq!(link_time_hook(&link, Some(&fwd)).unwrap_err(),
                   "LNKCRT.dll forwards time to msvcrt.ti: it has no time export of its own that reads LNKCRT_TIME");
        assert_eq!(link_time_hook(&link, Some(&stock)).unwrap_err(), "LNKCRT.dll exports no time");
        assert_eq!(link_time_hook(&link, None).unwrap_err(), "LINK.EXE imports time() from LNKCRT.dll, which VC98/Bin lacks");
        assert_eq!(link_time_hook(&stock, Some(&own)).unwrap_err(), "LINK.EXE imports time() from KERNEL32.dll, not from a LNKCRT.dll of the toolchain");
        assert_eq!(link_time_hook(&own, Some(&own)).unwrap_err(), "LINK.EXE imports no time()");
    }

    /// The installed patched toolchain (read only; run by hand: cargo test --release -- --ignored installed_lnkcrt).
    #[test]
    #[ignore]
    fn installed_lnkcrt() {
        let t = Tools { root: Some("C:/Tools/MSVC600-SP5PP-qsort".into()), extra_include: vec![], extra_lib: vec![] };
        eprintln!("{:?}", t.link_time_hook());
        let stock = Tools { root: Some("C:/Tools/MSVC600-SP5PP".into()), extra_include: vec![], extra_lib: vec![] };
        eprintln!("{:?}", stock.link_time_hook());
    }

    #[test]
    fn diagnostics_of_cl_and_link() {
        let (d, r) = diagnostics("net.c\nsrc\\net.c(12) : error C2065: 'x' : undeclared identifier\n\
                                  Command line warning D4002 : ignoring unknown option '/G7'\n\
                                  foo.obj : error LNK2001: unresolved external symbol _x\n");
        assert_eq!(d.len(), 3);
        assert_eq!((d[0].file.as_str(), d[0].line, d[0].code.as_str()), ("src\\net.c", 12, "C2065"));
        assert_eq!(d[0].text(), "src\\net.c(12): error C2065: 'x' : undeclared identifier");
        assert_eq!(r, ["/G7"]);
        assert_eq!((d[2].file.as_str(), d[2].code.as_str()), ("foo.obj", "LNK2001"));
        assert_eq!(cp1252(&[0x80, b'a', 0xe4]), "\u{20ac}a\u{e4}");
    }
}

// ------------------------------------------------------------------------------------------------ the linker

/// What one link reads and writes: paths as the link names them (relative to cwd where they lie below it).
pub struct LinkJob {
    /// the variables of the toolchain's hooks for this link (TOOL_ENV: LNKCRT_TIME)
    pub env: Vec<(String, String)>,
    pub cwd: String,
    pub out: String,
    pub objects: Vec<String>,
    pub libraries: Vec<String>,
    pub dll: bool,
    pub base: u32,
    pub map_file: String,
    pub def_file: Option<String>,
    pub includes: Vec<String>,
    pub subsystem: String,
    pub rsp: String,
}

pub struct LinkResult {
    pub ok: bool,
    pub log: String,
    pub unresolved: Vec<String>,
    pub errors: Vec<String>,
}

/// A path as the link names it: relative to cwd in posix spelling when it lies below cwd, else as given.
pub fn rel_to(cwd: &str, p: &str) -> String {
    let (c, x) = (native_path(cwd), native_path(p));
    if !Path::new(&x).is_absolute() {
        return x.replace('\\', "/");
    }
    match Path::new(&x).strip_prefix(&c) {
        Ok(r) => r.to_string_lossy().replace('\\', "/"),
        Err(_) => x,
    }
}

/// LINK.EXE's arguments: /NOLOGO /OUT /OPT:REF /OPT:ICF /MAP /VERBOSE (the log names every member LINK loads and
/// every ICF group: dcp layout icf), /DLL /BASE /DEF for a dll, the subsystem, the objects in link order, one
/// /INCLUDE per function symbol, the libraries.
pub fn link_args(job: &LinkJob) -> Vec<String> {
    let rel = |p: &str| rel_to(&job.cwd, p);
    let mut args = vec!["/NOLOGO".to_string(), format!("/OUT:{}", rel(&job.out)), "/OPT:REF".into(), "/OPT:ICF".into(),
                        format!("/MAP:{}", rel(&job.map_file)), "/MACHINE:IX86".into(), "/VERBOSE".into()];
    if job.dll {
        args.push("/DLL".into());
        args.push(format!("/BASE:{:#x}", job.base));
        if let Some(d) = &job.def_file {
            args.push(format!("/DEF:{}", rel(d)));
        }
    }
    if !job.subsystem.is_empty() {
        args.push(format!("/SUBSYSTEM:{}", match job.subsystem.as_str() { "gui" => "WINDOWS", "console" => "CONSOLE", s => s }));
    }
    args.extend(job.objects.iter().map(|o| rel(o)));
    args.extend(job.includes.iter().map(|s| format!("/INCLUDE:{s}")));
    args.extend(job.libraries.iter().map(|l| rel(l)));
    args
}

impl Tools {
    /// LINK.EXE @<response file>; the unresolved externals from the LNK2001 / LNK2019 lines.
    pub fn link(&self, job: &LinkJob) -> Result<LinkResult, String> {
        let args = link_args(job);
        let rsp_abs = if Path::new(&job.rsp).is_absolute() { job.rsp.clone() } else { native_path(&format!("{}/{}", job.cwd, job.rsp)) };
        if let Some(d) = Path::new(&rsp_abs).parent() {
            let _ = std::fs::create_dir_all(d);
        }
        std::fs::write(&rsp_abs, args.join("\n") + "\n").map_err(|e| format!("{rsp_abs}: {e}"))?;
        let exe = Path::new(&self.bindir()).join("LINK.EXE").to_string_lossy().into_owned();
        let (code, out, err) = self.run_exe(&exe, &[format!("@{}", rel_to(&job.cwd, &rsp_abs))], &job.cwd, &job.env)?;
        let log = format!("{out}{err}").replace("\r\n", "\n");
        static UNRESOLVED: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"unresolved external symbol\s+(\S+)").unwrap());
        let unresolved: std::collections::BTreeSet<String> = UNRESOLVED.captures_iter(&log).map(|m| m[1].to_string()).collect();
        let (diags, _) = diagnostics(&log);
        let errors = diags.iter().filter(|d| d.severity == "error" && !["LNK2001", "LNK2019", "LNK1120"].contains(&d.code.as_str())).map(|d| d.text()).collect();
        Ok(LinkResult { ok: code == 0, log, unresolved: unresolved.into_iter().collect(), errors })
    }

    /// LIB.EXE /OUT:lib lib obj...: the archive with the objects added (a member of the same name replaced); the
    /// failure, else None. LIB stamps the member headers with the clock and the archive stays as LIB wrote it: LINK
    /// copies no stamp of an archive into the image, and the caller runs LIB again only when its inputs changed.
    pub fn add_library_members(&self, lib: &str, objects: &[String]) -> Result<Option<String>, String> {
        let p = Path::new(lib);
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut args = vec!["/NOLOGO".to_string(), format!("/OUT:{name}"), name.clone()];
        args.extend(objects.iter().map(|o| resolved("", o)));
        let (code, out, err) = self.run("LIB.EXE", &args, &p.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default())?;
        if code != 0 {
            return Ok(Some(format!("LIB.EXE failed: {}", format!("{out}{err}").trim().chars().take(300).collect::<String>())));
        }
        Ok(None)
    }

    /// The CRT start-up calls DllMain / WinMain / main: when the function at the user entry has another name in the
    /// sources, a stub calling it is written to out_dir/entry.c and compiled; None when no stub is needed.
    pub fn entry_object(&self, kind: &str, out_dir: &str, user: Option<&str>) -> Result<Option<String>, String> {
        let expected = match kind { "dll" => "DllMain", "gui" => "WinMain", "console" => "main", _ => return Ok(None) };
        let Some(user) = user.filter(|u| *u != expected) else { return Ok(None) };
        let text = match kind {
            "dll" => format!("#include <windows.h>\nBOOL WINAPI {user}(HINSTANCE h, DWORD reason, LPVOID reserved);\nBOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)\n{{\n    return {user}(h, reason, reserved);\n}}\n"),
            "gui" => format!("#include <windows.h>\nint WINAPI {user}(HINSTANCE h, HINSTANCE prev, LPSTR cmd, int show);\nint WINAPI WinMain(HINSTANCE h, HINSTANCE prev, LPSTR cmd, int show)\n{{\n    return {user}(h, prev, cmd, show);\n}}\n"),
            _ => format!("int {user}(int argc, char **argv);\nint main(int argc, char **argv)\n{{\n    return {user}(argc, argv);\n}}\n"),
        };
        std::fs::write(Path::new(out_dir).join("entry.c"), text).map_err(|e| e.to_string())?;
        let r = self.compile("entry.c", "entry.obj", &["/O2".into(), "/Gy".into()], &[], out_dir)?;
        if !r.ok {
            return Err(format!("the entry stub does not compile:\n{}", r.log));
        }
        Ok(Some(native_path(&format!("{out_dir}/entry.obj"))))
    }

    /// Whether this toolchain's LINK.EXE honours LNKCRT_TIME (link_time_hook on VC98/Bin's LINK.EXE and
    /// LNKCRT.dll); Err names what the toolchain lacks. Memoised by the files' content hashes.
    pub fn link_time_hook(&self) -> Result<(), String> {
        static MEMO: LazyLock<std::sync::Mutex<std::collections::HashMap<(String, String), Result<(), String>>>> = LazyLock::new(Default::default);
        let bin = self.bindir();
        let (link, crt) = (native_path(&format!("{bin}/LINK.EXE")), native_path(&format!("{bin}/LNKCRT.dll")));
        let lh = crate::fsmemo::sha256(&link).map_err(|e| format!("{link}: {e}"))?;
        let ch = crate::fsmemo::sha256(&crt).unwrap_or_else(|_| "missing".into());
        if let Some(r) = MEMO.lock().unwrap().get(&(lh.clone(), ch.clone())) {
            return r.clone();
        }
        let r = (|| {
            let l = crate::pe::Image::parse(crate::fsmemo::read_bytes(&link).map_err(|e| format!("{link}: {e}"))?.to_vec())?;
            let c = match crate::fsmemo::read_bytes(&crt) {
                Ok(b) => Some(crate::pe::Image::parse(b.to_vec()).map_err(|e| format!("{crt}: {e}"))?),
                Err(_) => None,
            };
            link_time_hook(&l, c.as_ref())
        })();
        MEMO.lock().unwrap().insert((lh, ch), r.clone());
        r
    }
}

/// The toolchain contract of LNKCRT_TIME: LINK.EXE imports `time` from LNKCRT.dll (the patched LINK's CRT beside
/// it), and LNKCRT.dll exports `time` from its own code (an RVA, not the forwarder `msvcrt.time`), which returns
/// LNKCRT_TIME when it is set. Err: what the toolchain lacks.
pub fn link_time_hook(link: &crate::pe::Image, lnkcrt: Option<&crate::pe::Image>) -> Result<(), String> {
    let imports = link.imports();
    let Some(i) = imports.iter().find(|i| i.name.as_deref() == Some("time")) else {
        return Err("LINK.EXE imports no time()".into());
    };
    if !i.dll.eq_ignore_ascii_case("LNKCRT.dll") {
        return Err(format!("LINK.EXE imports time() from {}, not from a LNKCRT.dll of the toolchain", i.dll));
    }
    let Some(c) = lnkcrt else { return Err("LINK.EXE imports time() from LNKCRT.dll, which VC98/Bin lacks".into()) };
    match c.exports().into_iter().find(|e| e.name.as_deref() == Some("time")) {
        None => Err("LNKCRT.dll exports no time".into()),
        Some(e) => match e.forwarder {
            Some(f) => Err(format!("LNKCRT.dll forwards time to {f}: it has no time export of its own that reads LNKCRT_TIME")),
            None => Ok(()),
        },
    }
}

/// LIBRARY <name> / EXPORTS <name> @<ordinal> (NONAME for an export without a name).
pub fn module_definition(name: &str, exports: &[&crate::pe::Export]) -> String {
    let mut es: Vec<&&crate::pe::Export> = exports.iter().collect();
    es.sort_by_key(|e| e.ordinal);
    let mut lines = vec![format!("LIBRARY {name}"), "EXPORTS".to_string()];
    for e in es {
        lines.push(match &e.name {
            Some(n) => format!("    {n} @{}", e.ordinal),
            None => format!("    Ord{} @{} NONAME", e.ordinal, e.ordinal),
        });
    }
    lines.join("\n") + "\n"
}
