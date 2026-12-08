//! CL.EXE of Visual C++ 6 outside the client's build (the flag probe, the head-region checks, a unit preprocessed for
//! the declaration-set samples): the environment it runs in, and the diagnostics of CL and LINK.
//!
//! The environment: VC98/Bin and Common/MSDev98/Bin (MSPDB60.DLL) on PATH, `[toolchain] include_dirs` then
//! VC98/Include on INCLUDE. The toolchain's root is the one the client's build's compiles name.

use crate::project::{native_path, Project};
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

/// The environment variables the toolchain reads as hooks (README: the toolchain contract): LNKCRT_TIME, the time
/// stamp the patched LINK's LNKCRT.dll returns for time(). dcp never passes its own environment's to a tool: the
/// client's build sets it where its link wants it.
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

/// The VC6 installation under the toolchain root and the system header directories of the configuration.
#[derive(Clone)]
pub struct Tools {
    pub root: Option<String>,
    pub extra_include: Vec<String>,
}

impl Tools {
    pub fn of(p: &Project) -> Tools {
        let root = p.toolchain_root();
        let extra_include = p.cfg.get("toolchain").and_then(|t| t.get("include_dirs")).and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| native_path(&s.replace("{toolchain.root}", root.as_deref().unwrap_or("")))).collect())
            .unwrap_or_default();
        Tools { extra_include, root }
    }

    pub fn available(&self) -> bool {
        self.root.as_ref().is_some_and(|r| Path::new(r).join("VC98").join("Bin").join("CL.EXE").exists())
    }

    fn bindir(&self) -> String {
        native_path(&format!("{}/VC98/Bin", self.root.as_deref().unwrap_or("")))
    }

    pub fn system_include(&self) -> Vec<String> {
        let mut v = self.extra_include.clone();
        if let Some(r) = &self.root {
            v.push(native_path(&format!("{r}/VC98/Include")));
        }
        v
    }

    /// Run CL.EXE in cwd in the toolchain's environment (never with dcp's own TOOL_ENV): (exit code, stdout,
    /// stderr), decoded as cp1252.
    fn run(&self, args: &[String], cwd: &str) -> Result<(i32, String, String), String> {
        let mut path = format!("{};{}", self.bindir(), native_path(&format!("{}/Common/MSDev98/Bin", self.root.as_deref().unwrap_or(""))));
        if let Some(old) = std::env::var_os("PATH") {
            path.push(';');
            path.push_str(&old.to_string_lossy());
        }
        let mut cmd = Command::new(Path::new(&self.bindir()).join("CL.EXE"));
        cmd.args(args).current_dir(cwd).env("PATH", path).env("INCLUDE", self.system_include().join(";"));
        for v in TOOL_ENV {
            cmd.env_remove(v);
        }
        let out = cmd.output().map_err(|e| format!("CL.EXE: {e}"))?;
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
        let (code, out, err) = self.run(&args, cwd)?;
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
        let (code, out, err) = self.run(&args, cwd)?;
        let log = format!("{out}{err}").replace("\r\n", "\n");
        let (diags, refused) = diagnostics(&log);
        Ok(CompileResult { ok: code == 0 && refused.is_empty(), log, diags, refused })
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
        let (code, out, err) = self.run(&args, cwd)?;
        Ok(if code != 0 { Err(err.replace("\r\n", "\n")) } else { Ok(out) })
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

    #[test]
    fn module_definition_lines() {
        let e = |name: Option<&str>, ordinal: u32, internal: Option<&str>, data: bool, forwarder: Option<&str>, comment: &str| DefExport {
            name: name.map(String::from), ordinal, internal: internal.map(String::from), data, forwarder: forwarder.map(String::from), comment: comment.into(),
        };
        let text = module_definition("server", &["drafted".into()], &[e(Some("Init"), 2, None, false, None, "0x10001000"),
            e(Some("Run"), 1, Some("server_Run"), false, None, ""), e(None, 3, Some("hidden"), false, None, ""), e(None, 4, None, false, None, "no source"),
            e(Some("Table"), 5, None, true, None, ""), e(Some("Fwd"), 6, None, false, Some("KERNEL32.Sleep"), "")]);
        assert_eq!(text, "; drafted\nLIBRARY server\nEXPORTS\n    Run=server_Run @1\n    Init @2 ; 0x10001000\n    hidden @3 NONAME\n    ord4 @4 NONAME ; no source\n    \
                          Table @5 DATA\n    Fwd = KERNEL32.Sleep @6\n");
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

/// LINK's outcome from its exit code and output: the unresolved externals from the LNK2001 / LNK2019 lines, the
/// other errors.
pub fn link_result(code: i32, log: String) -> LinkResult {
    static UNRESOLVED: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"unresolved external symbol\s+(\S+)").unwrap());
    let unresolved: std::collections::BTreeSet<String> = UNRESOLVED.captures_iter(&log).map(|m| m[1].to_string()).collect();
    let (diags, _) = diagnostics(&log);
    let errors = diags.iter().filter(|d| d.severity == "error" && !["LNK2001", "LNK2019", "LNK1120"].contains(&d.code.as_str())).map(|d| d.text()).collect();
    LinkResult { ok: code == 0, log, unresolved: unresolved.into_iter().collect(), errors }
}

/// One entry of a module definition's EXPORTS: the export's name (None: by ordinal only, NONAME), its ordinal, the
/// symbol of the sources when another than the name (or the name of a NONAME export), DATA, a forwarder
/// (`DLL.name`), a comment.
pub struct DefExport {
    pub name: Option<String>,
    pub ordinal: u32,
    pub internal: Option<String>,
    pub data: bool,
    pub forwarder: Option<String>,
    pub comment: String,
}

/// A module definition: the comment lines, LIBRARY <name>, EXPORTS with one line per export by ordinal: `name @N`,
/// `name=symbol @N`, `name = DLL.f @N` (a forwarder), `symbol @N NONAME`, DATA for a datum.
pub fn module_definition(library: &str, head: &[String], exports: &[DefExport]) -> String {
    let mut es: Vec<&DefExport> = exports.iter().collect();
    es.sort_by_key(|e| e.ordinal);
    let mut lines: Vec<String> = head.iter().map(|h| format!("; {h}")).collect();
    lines.push(format!("LIBRARY {library}"));
    lines.push("EXPORTS".into());
    for e in es {
        let mut l = match (&e.name, &e.forwarder, &e.internal) {
            (Some(n), Some(f), _) => format!("    {n} = {f} @{}", e.ordinal),
            (Some(n), None, Some(i)) => format!("    {n}={i} @{}", e.ordinal),
            (Some(n), None, None) => format!("    {n} @{}", e.ordinal),
            (None, _, Some(i)) => format!("    {i} @{} NONAME", e.ordinal),
            (None, _, None) => format!("    ord{0} @{0} NONAME", e.ordinal),
        };
        if e.data {
            l += " DATA";
        }
        if !e.comment.is_empty() {
            l += &format!(" ; {}", e.comment);
        }
        lines.push(l);
    }
    lines.join("\n") + "\n"
}
