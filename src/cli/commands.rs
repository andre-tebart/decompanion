//! The commands: each opens the project, refreshes or builds the target, then prints what the core returns (the
//! modules named per command). The order of their output and their exit codes are the output contract.

use super::args::*;
use super::glue::{self, build_target, every_target, open, rec, refresh, refreshed, s, target_names, Sel};
use super::Io;
use crate::cliread::Tok;
use crate::error::{Error, Result};
use crate::project::Project;
use std::collections::HashMap;

pub fn dispatch(io: &mut Io, cli: Cli) -> Result<i32> {
    let sel = Sel { root: cli.root.clone(), target: cli.target.clone() };
    let sel = &sel;
    match cli.cmd {
        Cmd::Setup(SetupArgs { verbose, force, all_targets, no_analyzer, analyzer_force }) => setup(io, sel, verbose, force, all_targets, no_analyzer, analyzer_force),
        Cmd::Report(ReportArgs { all_targets, verbose }) => {
            for (i, name) in target_names(sel, all_targets)?.iter().enumerate() {
                if i > 0 {
                    io.say("");
                }
                let p = refreshed(io, sel, name.as_deref())?;
                let lines = crate::clicmd::report_command(&p, verbose)?;
                io.report("report", &lines, None, 0);
            }
            Ok(0)
        }
        Cmd::Why(WhyArgs { addr, refs }) => {
            let p = refreshed(io, sel, None)?;
            let (l, e, c) = crate::clicmd::why_command(&p, addr, refs)?;
            Ok(io.report("why", &l, e.as_deref(), c))
        }
        Cmd::Claims(ClaimsArgs { range, question, kind, support, json }) => {
            let p = refreshed(io, sel, None)?;
            let l = crate::clicmd::claims_command(&p, &range, question, kind, support, json)?;
            Ok(io.report("claims", &l, None, 0))
        }
        Cmd::Answers(AnswersArgs { range }) => {
            let p = refreshed(io, sel, None)?;
            let l = crate::clicmd::answers_command(&p, range)?;
            Ok(io.report("answers", &l, None, 0))
        }
        Cmd::Phi(PhiArgs { key, many }) => {
            let p = refreshed(io, sel, None)?;
            let (l, e, c) = crate::clicmd::phi_command(&p, key, many)?;
            Ok(io.report("phi", &l, e.as_deref(), c))
        }
        Cmd::Exceptions => {
            let p = glue::config(sel, None)?;
            let mut es = crate::exceptions::of_project(&p.root);
            let targets: Vec<String> = p.targets.iter().map(|t| t.name.clone()).collect();
            es.extend(crate::exceptions::of_decls(&p.root, &targets));
            let n = |k: crate::exceptions::Kind| Tok::I(es.iter().filter(|e| e.kind == k).count() as i64);
            let mut l = vec![rec(&[("exceptions", Tok::I(es.len() as i64)), ("original", n(crate::exceptions::Kind::Original)),
                                   ("vc6", n(crate::exceptions::Kind::Checker)), ("overrun", n(crate::exceptions::Kind::Overrun)),
                                   ("unexplained", Tok::I(es.iter().filter(|e| e.why.is_empty()).count() as i64))])];
            for e in &es {
                l.push(format!("  {}", rec(&[("at", s(format!("{}:{}", e.file, e.line))), ("kind", s(e.kind.marker())),
                                            ("why", if e.why.is_empty() { s("-") } else { s(e.why.clone()) })])));
            }
            Ok(io.report("exceptions", &l, None, 0))
        }
        Cmd::Findings(FindingsArgs { category, severity, json, function }) => {
            let p = refreshed(io, sel, None)?;
            let (l, e, c) = crate::clicmd::findings_command(&p, category, severity.map(|s| s.as_str().to_string()), json, function.as_deref())?;
            Ok(io.report("findings", &l, e.as_deref(), c))
        }
        Cmd::Check(CheckArgs { strict, against }) => check(io, sel, strict, against),
        Cmd::Serve(ServeArgs { stop, status, foreground }) => Ok(crate::client::serve(io, sel.root.as_deref(), stop, status, foreground)),
        Cmd::Rules(RulesArgs { verbose }) => {
            let p = refreshed(io, sel, None)?;
            let l = crate::clicmd::rules_command(&p, verbose)?;
            Ok(io.report("rules", &l, None, 0))
        }
        Cmd::Toolchain(ToolchainArgs { verbose, sub }) => match sub {
            None => {
                let _ = verbose;
                let names = every_target(sel)?;
                for (i, name) in names.iter().enumerate() {
                    if i > 0 {
                        io.say("");
                    }
                    let p = refreshed(io, sel, Some(name))?;
                    let l = crate::decide::decide_toolchain_view(&p)?;
                    io.report("toolchain", &l, None, 0);
                }
                Ok(0)
            }
            Some(ToolchainCmd::Probe(ToolchainProbeArgs { verbose })) => probe(io, sel, verbose),
            Some(ToolchainCmd::Declare(ToolchainDeclareArgs { pairs, why })) => toolchain_declare(io, sel, pairs, why),
        },
        Cmd::Resources(ResourcesArgs { sub: ResourcesCmd::Extract(ResourcesExtractArgs { rc }) }) => {
            let p = glue::config(sel, None)?;
            match crate::resources::extract(&p, rc) {
                Ok(x) => {
                    io.report("resources extract", &x.lines, None, 0);
                    for l in &x.rc {
                        io.say(l);
                    }
                    Ok(0)
                }
                Err(e) => Ok(io.report("resources extract", &[], Some(&e), 2)),
            }
        }
        Cmd::Exports(ExportsArgs { sub: ExportsCmd::Def }) => {
            let p = glue::config(sel, None)?;
            match crate::link::exports_def_command(&p) {
                Ok(x) => {
                    io.report("exports def", &x.lines, None, 0);
                    for l in &x.draft {
                        io.say(l);
                    }
                    Ok(0)
                }
                Err(e) => Ok(io.report("exports def", &[], Some(&e), 2)),
            }
        }
        Cmd::Libs(LibsArgs { sub }) => match sub {
            LibsCmd::Candidates(LibsCandidatesArgs { force, verbose }) => {
                let p = open(sel, None)?;
                if p.toolchain_root().is_none() {
                    return Ok(io.report("libs candidates", &[], Some("no toolchain root declared: dcp toolchain declare root=DIR --why \"...\" first"), 2));
                }
                refresh(io, &p, false, false)?;
                let (lines, log) = crate::libcand::libs_candidates_lines(&p, crate::CORE_HASH, force)?;
                if verbose {
                    for l in &log {
                        io.warn(l);
                    }
                }
                Ok(io.report("libs candidates", &lines, None, 0))
            }
            LibsCmd::Hints(LibsHintsArgs { dirs }) => {
                let p = glue::config(sel, None)?;
                match crate::implib::hints_command(&p, &dirs) {
                    Ok(l) => Ok(io.report("libs hints", &l, None, 0)),
                    Err(e) => Ok(io.report("libs hints", &[], Some(&e), 2)),
                }
            }
            LibsCmd::Def(LibsDefArgs { dll }) => {
                let p = glue::config(sel, None)?;
                match crate::implib::def_command(&p, &dll) {
                    Ok(x) => {
                        io.report("libs def", &x.lines, None, 0);
                        for l in &x.draft {
                            io.say(l);
                        }
                        Ok(0)
                    }
                    Err(e) => Ok(io.report("libs def", &[], Some(&e), 2)),
                }
            }
            LibsCmd::Declare(LibsDeclareArgs { archives, why }) => {
                let p = glue::config(sel, None)?;
                let (l, e, c) = crate::decide::decide_libs_declare(&p, archives, why)?;
                let code = io.report("libs declare", &l, e.as_deref(), c);
                if code != 0 {
                    return Ok(code);
                }
                if let Some(p) = rerun(io, sel, &p.target_name)? {
                    let l = crate::decide::decide_libs_after(&p)?;
                    io.report("libs declare", &l, None, 0);
                }
                Ok(0)
            }
        },
        Cmd::Analyzer(AnalyzerArgs { sub: AnalyzerCmd::Declare(AnalyzerDeclareArgs { pairs, why }) }) => {
            let p = glue::config(sel, None)?;
            let (l, e, c) = crate::decide::decide_analyzer_declare(&p, pairs, why)?;
            let code = io.report("analyzer declare", &l, e.as_deref(), c);
            if code != 0 {
                return Ok(code);
            }
            if let Some(p) = rerun(io, sel, &p.target_name)? {
                obligation_tail(io, &p)?;
            }
            Ok(0)
        }
        Cmd::Data(DataArgs { sub }) => match sub {
            DataCmd::Map(DataMapArgs { unit, externs }) => {
                let p = refreshed(io, sel, None)?;
                let (lines, status) = crate::datafix::data_map(&p, unit, externs)?;
                io.say(&lines.join("\n"));
                Ok(status)
            }
            DataCmd::Commons(DataCommonsArgs { unit, verbose }) => {
                let p = refreshed(io, sel, None)?;
                let (lines, status) = crate::datafix::data_commons(&p, unit, verbose)?;
                io.say(&lines.join("\n"));
                Ok(status)
            }
            DataCmd::Fix(DataFixArgs { check, unit, write, limit, verbose }) => {
                let p = open(sel, None)?;
                let (out, err) = (std::cell::RefCell::new(Vec::<u8>::new()), ());
                let _ = (&out, err);
                // sync: build and refresh the store; emit: a line on stdout
                let io_cell = std::cell::RefCell::new(io);
                let mut sync = || -> Result<()> {
                    let mut io = io_cell.borrow_mut();
                    glue::ensure(&mut io, &p, false, false)?;
                    refresh(&mut io, &p, false, false)?;
                    Ok(())
                };
                let mut emit = |line: String| -> Result<()> {
                    io_cell.borrow_mut().say(&line);
                    Ok(())
                };
                crate::datafix::data_fix(&p, check, unit, write, limit, verbose, &mut sync, &mut emit)
            }
        },
        Cmd::Headers(HeadersArgs { sub: HeadersCmd::Conflicts(HeadersConflictsArgs { unit, headers, write, trial, at }) }) => {
            let p = refreshed(io, sel, None)?;
            let (lines, status) = crate::headers::headers_conflicts(&p, &unit, headers, write, at, trial)?;
            io.say(&lines.join("\n"));
            Ok(status)
        }
        Cmd::Headers(HeadersArgs { sub: HeadersCmd::Probe(HeadersProbeArgs { units, dry_run }) }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            let (lines, status) = crate::tiebreak::probe_command(&p, units, dry_run)?;
            if !dry_run {
                refresh(io, &p, false, false)?;
            }
            Ok(io.report("headers probe", &lines, None, status))
        }
        Cmd::Headers(HeadersArgs { sub: HeadersCmd::Sample(HeadersSampleArgs { name, n, seed, dry_run }) }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            let (lines, status) = crate::tiebreak::sample_command(&p, &name, n, seed, dry_run)?;
            if !dry_run {
                refresh(io, &p, false, false)?;
            }
            Ok(io.report("headers sample", &lines, None, status))
        }
        Cmd::Headers(HeadersArgs { sub: HeadersCmd::Sweep(HeadersSweepArgs { name, table, max, dry_run }) }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            let (lines, status) = crate::tiebreak::sweep_command(&p, &name, max, table, dry_run)?;
            refresh(io, &p, false, false)?;
            Ok(io.report("headers sweep", &lines, None, status))
        }
        Cmd::Grade(GradeArgs { what }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            // a close function below byte without a sweep of its text: swept now (tiebreak.rs), its verdict on the
            // grade's tiebreak line
            if let Some(name) = what.as_deref() {
                if crate::tiebreak::grade_sweep(&p, name)?.is_some() {
                    refresh(io, &p, false, false)?;
                }
            }
            let lint = current_lint(io, &p)?;
            let (l, e, c) = crate::matchcmd::grade_command(&p, what, &lint)?;
            Ok(io.report("grade", &l, e.as_deref(), c))
        }
        Cmd::Functions(a) => {
            let select = match select_of(a) {
                Ok(x) => x,
                Err(e) => return Ok(io.report("functions", &[], Some(&e), 2)),
            };
            let p = refreshed(io, sel, None)?;
            let (l, e, c) = crate::query::functions_command(&p, &select)?;
            Ok(io.report("functions", &l, e.as_deref(), c))
        }
        Cmd::Progress(ProgressArgs { units, all_targets, json }) => {
            for (i, name) in target_names(sel, all_targets)?.iter().enumerate() {
                if i > 0 && !json {
                    io.say("");
                }
                let p = refreshed(io, sel, name.as_deref())?;
                let l = crate::query::progress_command(&p, units, json)?;
                io.report("progress", &l, None, 0);
            }
            Ok(0)
        }
        Cmd::Journal(JournalArgs { sub }) => {
            let p = refreshed(io, sel, None)?;
            let (l, e, c) = match sub {
                JournalCmd::List(JournalListArgs { key, json }) => crate::journal::list_command(&p, key.as_deref(), json)?,
                JournalCmd::Add(JournalAddArgs { key, text, attempt }) => crate::journal::add_command(&p, &key, &text, attempt)?,
            };
            Ok(io.report("journal", &l, e.as_deref(), c))
        }
        Cmd::Asmdiff(AsmdiffArgs { name, regs, all, symbols, plain, changed, at, context, side, lines }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            // --context alone is --changed with that context (it printed the folded diff as if not given)
            let changed = changed || (context.is_some() && at.is_none());
            let view = crate::matchcmd::View { changed, at, context, side, lines };
            let (l, e, c) = crate::matchcmd::asmdiff_command(&p, &name, regs, all, symbols, plain, view)?;
            Ok(io.report("asmdiff", &l, e.as_deref(), c))
        }
        Cmd::Diffclass(DiffclassArgs { name, all }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            let (l, e, c) = crate::matchcmd::diffclass_command(&p, &name, all)?;
            Ok(io.report("diffclass", &l, e.as_deref(), c))
        }
        Cmd::Listing(ListingArgs { name }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            let (lines, status) = crate::listing::listing_command(&p, &name)?;
            Ok(io.report("listing", &lines, None, status))
        }
        Cmd::Frame(FrameArgs { name }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            let (l, e, c) = crate::matchcmd::frame_command(&p, &name)?;
            Ok(io.report("frame", &l, e.as_deref(), c))
        }
        Cmd::Migrate(MigrateArgs { what: _ }) => {
            let p = refreshed(io, sel, None)?;
            let lines = crate::journal::migrate_command(&p)?;
            Ok(io.report("migrate", &lines, None, 0))
        }
        Cmd::Promote(PromoteArgs { accept_falls }) => promote(io, sel, accept_falls),
        Cmd::Debt(DebtArgs { sub: DebtCmd::Add(DebtAddArgs { name, to, readability, why, waits_for }) }) => {
            let blank = why.split_whitespace().next().is_none();
            if blank || (to.is_none() && readability.is_none()) {
                let (l, e, c) = crate::matchcmd::debt_add_command(None, &name, to, readability, Some(why), waits_for)?;
                return Ok(io.report("debt", &l, e.as_deref(), c));
            }
            let p = refreshed(io, sel, None)?;
            let (l, e, c) = crate::matchcmd::debt_add_command(Some(&p), &name, to, readability, Some(why), waits_for)?;
            Ok(io.report("debt", &l, e.as_deref(), c))
        }
        Cmd::Debt(DebtArgs { sub: DebtCmd::List }) => {
            let p = glue::config(sel, None)?;
            let l = crate::matchcmd::debt_list_command(&p);
            Ok(io.report("debt", &l, None, 0))
        }
        Cmd::Link(LinkArgs { all_targets, rich }) => {
            let mut failed = false;
            for name in target_names(sel, all_targets)? {
                let (p, _) = build_target(io, sel, name.as_deref(), true, false)?;
                let (mut lines, ok, _, _, _) = crate::matchcmd::link_command(&p)?;
                let mut rich_ok = true;
                if rich && ok {
                    if let Some((l, same)) = crate::link::rich_report(&p).map_err(Error::runtime)? {
                        lines.extend(l.iter().map(|x| format!("  {x}")));
                        rich_ok = same;
                    }
                }
                io.report("link", &lines, None, 0);
                failed = failed || !ok || !rich_ok;
            }
            Ok(failed as i32)
        }
        Cmd::Rich(RichArgs { all_targets }) => {
            let mut failed = false;
            for name in target_names(sel, all_targets)? {
                let p = glue::config(sel, name.as_deref())?;
                match crate::link::rich_report(&p).map_err(Error::runtime)? {
                    Some((l, same)) => {
                        io.report("rich", &l, None, 0);
                        failed = failed || !same;
                    }
                    None => {
                        io.report("rich", &[], Some(&format!("target {}: no linked image yet (dcp link)", p.target_name)), 0);
                        failed = true;
                    }
                }
            }
            Ok(failed as i32)
        }
        Cmd::Lint(LintArgs { all_targets }) => {
            let mut failed = false;
            for name in target_names(sel, all_targets)? {
                let (p, _) = build_target(io, sel, name.as_deref(), true, false)?;
                if !crate::lintrun::lint_available(&p) {
                    return Ok(io.report("lint", &[], Some(crate::matchcmd::lint_not_found()), 2));
                }
                let (lines, bad) = crate::matchcmd::lint_command(&p)?;
                refresh(io, &p, false, false)?;
                io.report("lint", &lines, None, 0);
                failed = failed || bad;
            }
            Ok(failed as i32)
        }
        Cmd::Init(InitArgs { dir, target_path, name }) => {
            let (lines, error) = crate::init::init_project(&dir, &target_path, name);
            if let Some(e) = error {
                io.warn(&e);
                return Ok(1);
            }
            Ok(io.report("init", &lines, None, 0))
        }
        Cmd::Target(TargetArgs { sub }) => match sub {
            TargetCmd::List(TargetListArgs { json }) => {
                let p = glue::config(sel, None)?;
                let l = crate::clicmd::target_list(&p, json)?;
                Ok(io.report("target list", &l, None, 0))
            }
            TargetCmd::Add(TargetAddArgs { name, path }) => {
                let p = glue::config(sel, None)?;
                let (lines, error) = crate::init::target_add(&p.root.to_string_lossy(), &name, &path);
                if let Some(e) = error {
                    io.warn(&e);
                    return Ok(1);
                }
                Ok(io.report("target add", &lines, None, 0))
            }
        },
        Cmd::Decl(DeclArgs { sub: DeclCmd::Add(DeclAddArgs { line }) }) => {
            let p = open(sel, None)?;
            let (lines, error, code, made) = crate::clicmd::decl_add(&p, &line)?;
            io.report("decl add", &lines, error.as_deref(), 0);
            let Some((target, by)) = made else { return Ok(code) };
            let p = refreshed(io, sel, Some(&target))?;
            let (lines, code) = crate::clicmd::decl_conflicts(&p, &by)?;
            Ok(io.report("decl add", &lines, None, code))
        }
        Cmd::Layout(LayoutArgs { sub }) => layout(io, sel, sub),
        Cmd::Build(BuildArgs { all_targets, force, units, variant }) => build(io, sel, all_targets, force, units, variant),
        Cmd::Unit(UnitArgs { sub }) => unit(io, sel, sub),
        Cmd::Try(TryArgs { name, file, move_line, to, apply, show }) => {
            let (p, _) = build_target(io, sel, None, true, false)?;
            let (lines, status) = crate::variants::try_command(&p, &name, file.as_deref(), move_line, to.as_deref(), apply.as_deref(), show.as_deref())?;
            Ok(io.report("try", &lines, None, status))
        }
        Cmd::Fn(FnArgs { key }) => {
            let p = open(sel, None)?;
            let (l, e, c) = crate::clicmd::fn_command(&p, &key)?;
            Ok(io.report("fn", &l, e.as_deref(), c))
        }
        Cmd::Disasm(DisasmArgs { addr, len, ours, no_bytes, range }) => match ours {
            Some(n) => read(io, sel, "disasm", "disasm-ours", &[("name", Some(n)), ("addr", addr), ("len", len), ("no_bytes", flag(no_bytes)), ("range", range)]),
            None => read(io, sel, "disasm", "disasm", &[("addr", addr), ("len", len), ("no_bytes", flag(no_bytes)), ("range", range)]),
        },
        Cmd::Dump(DumpArgs { addr, len, str, dword, float }) => {
            read(io, sel, "dump", "dump", &[("addr", Some(addr)), ("len", len), ("str", flag(str)), ("dword", flag(dword)), ("float", flag(float))])
        }
        Cmd::Refs(RefsArgs { what }) => read(io, sel, "refs", "refs", &[("what", Some(what))]),
        Cmd::Draft(DraftArgs { addr, show, unit }) => {
            let p = refreshed(io, sel, None)?;
            let (l, e, c) = crate::draft::draft_command(&p, addr, show, unit)?;
            Ok(draft_report(io, "draft", l, e, c))
        }
        Cmd::Rename(RenameArgs { pairs, from_file, why }) => rename(io, sel, pairs, from_file, why),
        Cmd::Run(a) => run(io, sel, a),
        Cmd::SelfCmd(SelfCmdArgs { sub: SelfSub::Install }) => Ok(crate::selfinstall::install(io)),
    }
}

/// `dcp functions`'s options as the query's selection; the message of a malformed one.
fn select_of(a: FunctionsArgs) -> std::result::Result<crate::query::Select, String> {
    let range = a.range.filter(|r| !r.is_empty()).map(|r| crate::clicmd::parse_range(&r)).transpose()?;
    let attempts = a.attempts.map(|x| crate::query::parse_count_range(&x)).transpose()?;
    let shard = a.shard.map(|x| crate::grades::parse_shard(&x)).transpose()?.flatten();
    Ok(crate::query::Select {
        unit: a.unit, range, code: a.code, below: a.below, readable: if a.readable { Some(true) } else if a.unreadable { Some(false) } else { None },
        failing: a.failing, source: a.source.map(|x| x == "written"), risk: a.risk, attempts, noted: a.noted, shard, sort: a.sort, desc: a.desc,
        n: a.n, count: a.count, json: a.json,
    })
}

fn flag(b: bool) -> Option<String> {
    b.then(|| "1".to_string())
}

/// draft / unit reports: the lines joined, the error as `dcp CMD: error` (exit 1), else the status.
fn draft_report(io: &mut Io, cmd: &str, lines: Vec<String>, error: Option<String>, status: i32) -> i32 {
    if !lines.is_empty() {
        io.say(&lines.join("\n"));
    }
    match error.filter(|e| !e.is_empty()) {
        Some(e) => {
            io.warn(&format!("dcp {cmd}: {e}"));
            1
        }
        None => status,
    }
}

// ------------------------------------------------------------------------------------------------ setup / check

fn setup(io: &mut Io, sel: &Sel, verbose: bool, force: bool, all_targets: bool, no_analyzer: bool, analyzer_force: bool) -> Result<i32> {
    let mut failed = false;
    for (i, name) in target_names(sel, all_targets)?.iter().enumerate() {
        if i > 0 {
            io.say("");
        }
        let p = open(sel, name.as_deref())?;
        refresh(io, &p, verbose, force)?;
        // the opaque assets of the image's resources for the build (resources.rs); an image without any says nothing
        match crate::resources::extract(&p, false) {
            Ok(x) if x.none => {}
            Ok(x) => {
                io.report("setup", &x.lines, None, 0);
            }
            Err(e) => {
                io.warn(&format!("resources: {e}"));
                failed = true;
            }
        }
        if !no_analyzer {
            let (out, errs, ok, exported) = crate::analyzers::analyzer_step(&p, analyzer_force)?;
            io.report("setup", &out, None, 0);
            for l in &errs {
                io.warn(l);
            }
            if exported {
                refresh(io, &p, verbose, false)?;
            }
            failed = failed || !ok;
        }
        let l = crate::clicmd::report_command(&p, verbose)?;
        io.report("setup", &l, None, 0);
        obligation_tail(io, &p)?;
    }
    Ok(failed as i32)
}

fn check(io: &mut Io, sel: &Sel, strict: bool, against: Option<String>) -> Result<i32> {
    let p0 = glue::config(sel, None)?;
    let mut failed = false;
    let base = against.as_ref().map(|rev| crate::grades::grades_baseline_at(&p0.root.to_string_lossy(), rev));
    for name in every_target(sel)? {
        let (p, rep) = build_target(io, sel, Some(&name), true, false)?;
        // the grade changes of the compile this check made (an edit not built yet): a fall is named as it happens
        io.report("check", &rep.changes.iter().map(|c| format!("  {c}")).collect::<Vec<_>>(), None, 0);
        let built = glue::has_build(&p)?;
        if built && crate::lintrun::lint_available(&p) {
            crate::matchcmd::lint_command(&p)?;
            refresh(io, &p, false, false)?;
        }
        let (lines, mut reasons) = crate::clicmd::check_findings(&p, strict)?;
        io.report("check", &lines, None, 0);
        if built && p.toolchain_available() {
            let (lines, ok, why, _, _) = crate::matchcmd::link_command(&p)?;
            io.report("check", &lines, None, 0);
            if !ok {
                reasons.push(why.unwrap_or_default());
            }
        } else if built {
            io.say(&rec(&[("link", s(name.clone())), ("skipped", s("the toolchain is not available"))]));
        }
        let open_ = crate::decide::decide_gate(&p)?; // after the link: libs.archives reads the link's `library` class
        io.report("check", &open_, None, 0);
        if !open_.is_empty() {
            reasons.insert(0, format!("obligations={}", open_.len()));
        }
        if let (Some(rev), Some(base)) = (&against, &base) {
            let falls = crate::grades::grades_regressions(&p.target_name, &p.store_path(), base)?;
            io.say(&rec(&[("against", s(rev.clone())), ("target", s(name.clone())), ("falls", Tok::I(falls.len() as i64))]));
            let fell: Vec<String> = falls.iter().map(|l| format!("  fell: {l}")).collect();
            io.report("check", &fell, None, 0);
            if !falls.is_empty() {
                reasons.push(format!("falls={}", falls.len()));
            }
        }
        let mut kv = vec![("gate", s(if reasons.is_empty() { "ok" } else { "FAIL" })), ("target", s(name.clone()))];
        if !reasons.is_empty() {
            kv.push(("why", s(reasons.join(";"))));
        }
        io.say(&rec(&kv));
        failed = failed || !reasons.is_empty();
    }
    Ok(failed as i32)
}

// ------------------------------------------------------------------------------------------------ decisions

/// The open obligations of a target as findings (the tail of setup and of a declaration): an empty line, then one
/// line each, or nothing when none is open.
fn obligation_tail(io: &mut Io, p: &Project) -> Result<()> {
    let (lines, _, _) = crate::clicmd::findings_command(p, Some(crate::registry::Category::Obligation), None, false, None)?;
    if lines.len() > 1 {
        io.say("");
        for l in &lines {
            io.say(l);
        }
    }
    Ok(())
}

/// The rules again after a declaration, so the open obligations show at once: the project, or None before the first
/// `dcp setup` of the target (no store yet: setup runs the rules the first time, a declaration made before it only
/// writes).
fn rerun(io: &mut Io, sel: &Sel, target: &str) -> Result<Option<Project>> {
    let p = glue::config(sel, Some(target))?;
    if !std::path::Path::new(&p.store_path()).exists() {
        io.say("rules: not run yet (no store): `dcp setup` runs them and prints the open obligations");
        return Ok(None);
    }
    Ok(Some(refreshed(io, sel, Some(target))?))
}

fn toolchain_declare(io: &mut Io, sel: &Sel, pairs: Vec<String>, why: Option<String>) -> Result<i32> {
    let p = glue::config(sel, None)?;
    let (lines, error, code, root) = crate::decide::decide_toolchain_declare(&p, pairs, why)?;
    if error.is_some() || code != 0 {
        return Ok(io.report("toolchain declare", &lines, error.as_deref(), code));
    }
    io.report("toolchain declare", &lines, None, 0);
    let Some(p) = rerun(io, sel, &p.target_name)? else { return Ok(0) };
    let (lines, code) = crate::decide::decide_toolchain_after(&p, root)?;
    Ok(io.report("toolchain declare", &lines, None, code))
}

// ------------------------------------------------------------------------------------------------ match

/// Lint again when a unit changed since the last lint (only the changed units parse) so the consistency
/// calls (M7) are current; the note on where they come from.
fn current_lint(io: &mut Io, p: &Project) -> Result<String> {
    let (action, note) = crate::matchcmd::lint_plan(p)?;
    if action == "lint" {
        crate::matchcmd::lint_command(p)?;
        refresh(io, p, false, false)?;
    }
    Ok(note)
}

fn promote(io: &mut Io, sel: &Sel, accept_falls: bool) -> Result<i32> {
    let p0 = Project::find(sel.root.as_deref(), None)?;
    let mut projects = vec![];
    for t in &p0.targets {
        projects.push(build_target(io, sel, Some(&t.name), true, false)?.0);
    }
    let (l, e, c) = crate::matchcmd::promote_command(&projects[0].root.to_string_lossy(), &projects, accept_falls)?;
    Ok(io.report("promote", &l, e.as_deref(), c))
}

fn probe(io: &mut Io, sel: &Sel, verbose: bool) -> Result<i32> {
    let (p, _) = build_target(io, sel, None, true, false)?;
    let (result, line) = crate::probe::probe_run(&p)?;
    if verbose {
        io.say(&line);
    }
    p.forget_input("probe");
    refresh(io, &p, false, false)?;
    let l = crate::matchcmd::probe_report(&p, &result)?;
    Ok(io.report("toolchain probe", &l, None, 0))
}

fn build(io: &mut Io, sel: &Sel, all_targets: bool, force: bool, units: bool, variant: Option<String>) -> Result<i32> {
    let mut failed = false;
    for (i, name) in target_names(sel, all_targets)?.iter().enumerate() {
        if i > 0 {
            io.say("");
        }
        let before = crate::grades::grade_snapshot(&open(sel, name.as_deref())?.store_path());
        let (p, rep) = build_target(io, sel, name.as_deref(), false, force)?;
        let compile = (rep.units, rep.compiled, rep.removed, rep.ms);
        let (mut lines, bad) = crate::clicmd::build_summary(&p, compile, units)?;
        failed = failed || bad;
        // the declaration-set sweeps (tiebreak.rs): the functions that fell, so that M1 tells a declaration-set move
        // from a fall, and the close functions this tree changed, so that a text only the declaration set keeps from
        // byte counts as done
        // a failed build writes no record: its objects are not the tree's (a unit that did not compile, a truncated file)
        let probed = if bad {
            vec!["declaration-set sweep: none (a unit failed to compile: no tie-break record is written)".to_string()]
        } else {
            crate::tiebreak::build_sweeps(&p, &rep.names)?
        };
        io.report("build", &probed.iter().map(|l| format!("  {l}")).collect::<Vec<_>>(), None, 0);
        if !probed.is_empty() && !bad {
            refresh(io, &p, false, false)?;
        }
        let mut changes = rep.changes;
        if !probed.is_empty() && !bad {
            changes = crate::grades::grade_changes(&before, &crate::grades::grade_snapshot(&p.store_path()), glue::RAISED_SHOWN);
        }
        // the summary last, with the grade changes since the grades the build found before its `grades:` totals, the
        // target's last line
        let at = lines.iter().rposition(|l| l.starts_with("  grades: ")).unwrap_or(lines.len());
        lines.splice(at..at, changes.iter().map(|c| format!("  {c}")));
        // the full link follows the objects (cached when none changed): what reads build/link/ (dcp rich, dcp layout
        // icf, a project's own data tools) never reads a link older than the build. Its failure is dcp check's; its
        // line goes in front of the summary, whose `grades:` totals stay the target's last line
        if !bad && crate::vc6::Tools::of(&p).available() {
            let r = crate::link::full_link(&p).map_err(Error::runtime)?;
            let (link_lines, _) = crate::matchcmd::link_report_lines(&r);
            io.report("build", &link_lines[..1].iter().map(|l| format!("  {l}")).collect::<Vec<_>>(), None, 0);
            // the checks of the linked image (the record layout across units and sections, the removed functions
            // linked): named by the build that made the link, not first by dcp check; in front of the `grades:` totals
            let (layout, removed) = crate::matchcmd::link_checks(&p, &r)?;
            let at = lines.iter().rposition(|l| l.starts_with("  grades: ")).unwrap_or(lines.len());
            lines.splice(at..at, crate::clicmd::link_check_lines(&layout, &removed));
        }
        io.report("build", &lines, None, 0);
        if let Some(v) = &variant {
            let (lines, ok) = crate::run::variant_build_command(&p, v, force)?;
            io.report("build", &lines, None, 0);
            failed = failed || !ok;
        }
    }
    Ok(failed as i32)
}

// ------------------------------------------------------------------------------------------------ layout / reading

fn layout(io: &mut Io, sel: &Sel, sub: LayoutCmd) -> Result<i32> {
    match sub {
        LayoutCmd::Units(LayoutUnitsArgs { verbose, json }) => {
            let p = refreshed(io, sel, None)?;
            let l = crate::clicmd::layout_units(&p, verbose, json)?;
            Ok(io.report("layout units", &l, None, 0))
        }
        LayoutCmd::Literals(LayoutLiteralsArgs { what }) => read(io, sel, "layout literals", "literals", &[("what", what)]),
        LayoutCmd::Fptrs(LayoutFptrsArgs { what }) => read(io, sel, "layout fptrs", "fptrs", &[("what", what)]),
        LayoutCmd::Starts(LayoutStartsArgs { range }) => {
            let r = (!range.is_empty()).then(|| range.join(".."));
            read(io, sel, "layout starts", "starts", &[("range", r)])
        }
        LayoutCmd::Shared(LayoutSharedArgs { from, write, verbose }) => {
            let p = open(sel, None)?;
            let (l, e, c) = crate::shared::shared_command(&p, from.as_deref(), write, verbose)?;
            Ok(io.report("layout shared", &l, e.as_deref(), c))
        }
        LayoutCmd::Icf(LayoutIcfArgs { all }) => {
            let p = refreshed(io, sel, None)?;
            let (l, code) = crate::icf::icf_command(&p, all)?;
            io.report("layout icf", &l, None, 0);
            Ok(code)
        }
        LayoutCmd::Unit(LayoutUnitArgs { sub: LayoutUnitCmd::Propose(a) }) => propose(io, sel, a),
    }
}

fn propose(io: &mut Io, sel: &Sel, a: ProposeArgs) -> Result<i32> {
    let p = refreshed(io, sel, None)?;
    let (lines, error, code, written) = crate::clicmd::propose_command(&p, &a.range, &a.name, &a.why, a.by.clone(), a.dry_run)?;
    io.report("layout unit propose", &lines, error.as_deref(), 0);
    if !written {
        return Ok(code);
    }
    let p = refreshed(io, sel, None)?;
    let (lines, code) = crate::clicmd::propose_verdict(&p, &a.name)?;
    Ok(io.report("layout unit propose", &lines, None, code))
}

/// A reading command (cliread.rs): its lines, its error as `dcp TITLE: error` (exit 1).
fn read(io: &mut Io, sel: &Sel, title: &str, cmd: &str, args: &[(&str, Option<String>)]) -> Result<i32> {
    let p = refreshed(io, sel, None)?;
    let vals: HashMap<String, Option<String>> = args.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    let (lines, error) = crate::cliread::read_command(&p, cmd, vals)?;
    if !lines.is_empty() {
        io.say(&lines.join("\n"));
    }
    match error {
        Some(e) => {
            io.warn(&format!("dcp {title}: {e}"));
            Ok(1)
        }
        None => Ok(0),
    }
}

fn unit(io: &mut Io, sel: &Sel, sub: UnitCmd) -> Result<i32> {
    match sub {
        UnitCmd::New(UnitNewArgs { name, range, by, why }) => {
            let code = propose(io, sel, ProposeArgs { range: range.clone(), name: name.clone(), why: why.clone(), by: Some(by.clone()), dry_run: false })?;
            if code != 0 {
                return Ok(code);
            }
            let p = glue::config(sel, None)?;
            for l in crate::units::unit_create(&p.root.to_string_lossy(), &name, &range, Some(by), &why)? {
                io.say(&l);
            }
            Ok(0)
        }
        UnitCmd::Join(UnitJoinArgs { a, b, why }) => {
            let p = refreshed(io, sel, None)?;
            let cell = std::cell::RefCell::new(&mut *io);
            let mut build = || -> Result<()> {
                build_target(&mut cell.borrow_mut(), sel, sel.target.as_deref(), true, false)?;
                Ok(())
            };
            let (l, e, c) = crate::units::unit_join(&p, &a, &b, &why, &mut build)?;
            Ok(draft_report(cell.into_inner(), "unit join", l, e, c))
        }
        UnitCmd::Split(UnitSplitArgs { unit, at, new, dry_run, by, why }) => {
            let p = refreshed(io, sel, None)?;
            let cell = std::cell::RefCell::new(&mut *io);
            let mut build = || -> Result<()> {
                build_target(&mut cell.borrow_mut(), sel, None, true, false)?;
                Ok(())
            };
            let (l, e, c) = crate::units::unit_split(&p, &unit, &at, &new, by, why, dry_run, &mut build)?;
            Ok(draft_report(cell.into_inner(), "unit split", l, e, c))
        }
        UnitCmd::Move(UnitMoveArgs { from, at, to, dry_run, why }) => {
            let p = refreshed(io, sel, None)?;
            let cell = std::cell::RefCell::new(&mut *io);
            let mut build = || -> Result<()> {
                build_target(&mut cell.borrow_mut(), sel, None, true, false)?;
                Ok(())
            };
            let (l, e, c) = crate::units::unit_move(&p, &from, &at, &to, &why, dry_run, &mut build)?;
            Ok(draft_report(cell.into_inner(), "unit move", l, e, c))
        }
        UnitCmd::Rename(UnitRenameArgs { old, new, why, by }) => {
            let p = refreshed(io, sel, None)?;
            let cell = std::cell::RefCell::new(&mut *io);
            let mut rebuild = || glue::rebuilt(&mut cell.borrow_mut(), sel, None);
            let (l, e, c) = crate::units::unit_rename(&p, &old, &new, by, &why, &mut rebuild)?;
            Ok(draft_report(cell.into_inner(), "unit rename", l, e, c))
        }
    }
}

fn rename(io: &mut Io, sel: &Sel, words: Vec<String>, from_file: Option<String>, why: Option<String>) -> Result<i32> {
    let mut first2 = words.clone();
    first2.extend(["".to_string(), "".to_string()]);
    let (old0, new0) = (first2[0].clone(), first2[1].clone());
    let fail = |io: &mut Io, msg: &str, old: Option<&str>, new: Option<&str>| -> i32 {
        io.say(&rec(&[("rename", s(old.unwrap_or(&old0))), ("to", s(new.unwrap_or(&new0))), ("error", s(msg))]));
        io.warn(&format!("dcp rename: {msg}"));
        1
    };
    let (error, pairs, tgt, first) = crate::rename::rename_pairs(words, from_file, why);
    if let Some(e) = error {
        return Ok(fail(io, &e, None, None));
    }
    let p = match open(sel, tgt.as_deref().filter(|t| !t.is_empty())) {
        Ok(p) => p,
        Err(Error::Config(m)) => {
            let first = first.unwrap_or_default();
            return Ok(fail(io, &format!("{first}: {m}"), Some(&first), pairs.first().map(|x| x.1.as_str())));
        }
        Err(e) => return Err(e),
    };
    glue::rebuilt(io, sel, Some(&p))?; // the tree as it stands: the errors of an edit not built yet are from before
    let cell = std::cell::RefCell::new(&mut *io);
    let mut rebuild = || glue::rebuilt(&mut cell.borrow_mut(), sel, Some(&p));
    let (out, errs, status) = crate::rename::rename_command(&p, pairs, &mut rebuild)?;
    let io = cell.into_inner();
    if !out.is_empty() {
        io.say(&out.join("\n"));
    }
    for m in &errs {
        io.warn(m);
    }
    Ok(status)
}

// ------------------------------------------------------------------------------------------------ run

fn run(io: &mut Io, sel: &Sel, a: RunArgs) -> Result<i32> {
    let p = open(sel, None)?;
    let Some(name) = a.name.clone().filter(|_| !a.list) else {
        let l = crate::run::run_list(&p)?;
        return Ok(io.report("run", &l, None, 0));
    };
    let Some(target) = crate::run::run_target(&p, &name)? else {
        let (l, e, _) = crate::run::run_prepare(&p, &name, false, None, vec![], None, None)?;
        return Ok(io.report("run", &l, e.as_deref(), 2));
    };
    let p = if a.no_build { open(sel, Some(&target))? } else { build_target(io, sel, Some(&target), true, false)?.0 };
    let debug = if a.debug { Some(true) } else if a.no_debug { Some(false) } else { None };
    let (lines, error, spec) = crate::run::run_prepare(&p, &name, a.no_build, a.seconds, a.extra.clone(), debug, a.dump.clone())?;
    io.report("run", &lines, error.as_deref(), 0);
    let Some(spec) = spec.filter(|_| error.is_none()) else { return Ok(1) };
    if a.prepare_only || crate::launch::handoff(&spec) {
        io.say(&format!("spec={spec}"));
        return Ok(0);
    }
    Ok(crate::launch::launch(io, &spec))
}

