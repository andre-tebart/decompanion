//! What `dcp layout units|unit propose` and `dcp functions` read, computed from the current facts of one target's store
//!.
//!
//! Nothing here decides anything new: the units are L.unit.extent's facts, the evidence L.analyze's, the checks are
//! layout.rs's pure functions (run again on the units as a proposal would make them).

use crate::error::Result;
use crate::layout::{self, Bound as Boundary, Issue, Leak, Lit, Unit};
use crate::store::{self, Claim, OPEN};
use crate::with_db;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;


/// The layout-relevant facts of one store, indexed.
pub struct View {
    pub(crate) syms: Vec<Rc<Claim>>,
    pub(crate) game: (i64, i64, crate::store::Support),
    pub(crate) funcs: Vec<Rc<Claim>>,                 // function symbols above open, by (lo, hi)
    pub(crate) starts: BTreeMap<i64, Vec<Rc<Claim>>>, // addr -> start facts
    pub(crate) sources: HashMap<i64, Rc<Claim>>,      // addr -> source fact (functions)
    pub(crate) src_facts: Vec<Rc<Claim>>,
    pub(crate) units: Vec<Unit>,
    pub(crate) unit_facts: Vec<Rc<Claim>>,
    pub(crate) lits: Vec<Lit>,
    pub(crate) leaks: Vec<Leak>,
    pub(crate) fills: HashMap<i64, Value>,            // start -> fill evidence value
    pub(crate) bounds: Vec<Boundary>,
    pub(crate) drafted: HashSet<i64>,
}

impl View {
    pub fn load(db: &str, image: &str) -> Result<View> {
        let img = crate::image(image)?;
        let all = |k: &str| with_db(db, |c| store::claims_of(c, db, k, None, |_| true));
        let syms: Vec<Rc<Claim>> = all("symbol")?.into_iter().filter(|f| !f.rule.starts_with("M.")).collect();
        let libs = layout::lib_starts_of(&syms);
        let (glo, ghi) = layout::game_range(&img, &libs);
        let rs = layout::code_ranges(&img);
        let derived = libs.iter().any(|&a| rs.iter().any(|&(l, h)| l <= a && a < h));
        let game = (glo, ghi, if derived { store::DERIVED } else { store::OBSERVED });
        let mut funcs: Vec<Rc<Claim>> = syms.iter().filter(|f| f.s("skind") == Some("func") && f.support > OPEN).cloned().collect();
        funcs.sort_by_key(|f| (f.lo, f.hi));
        let mut starts: BTreeMap<i64, Vec<Rc<Claim>>> = BTreeMap::new();
        for f in all("start")? {
            starts.entry(f.lo).or_default().push(f);
        }
        let src_facts = all("source")?;
        let sources = src_facts.iter().filter(|f| f.s("what") == Some("func")).map(|f| (f.lo, f.clone())).collect();
        let unit_facts: Vec<Rc<Claim>> = all("unit")?.into_iter().filter(|f| f.value.get("status").is_some()).collect();
        let units = layout::game_units(&unit_facts);
        let ev = all("evidence")?;
        let fills = ev.iter().filter(|f| f.s("ekind") == Some("fill")).map(|f| (f.lo, f.value.clone())).collect();
        let drafted = with_db(db, |c| crate::names::draft_values(c))?.iter().filter_map(|v| v.get("start").and_then(|s| s.as_i64())).collect();
        Ok(View {
            game, funcs, starts, sources, units, lits: layout::lits_of(&ev), leaks: layout::leaks_of(&ev), fills,
            bounds: layout::bounds_of(&all("boundary")?), drafted, syms, unit_facts, src_facts,
        })
    }

    /// The game code in address order as (lo, hi, what, fact): func (a function symbol), start (a declared start
    /// inside unknown code), unknown (open bytes no start explains); other symbols skipped.
    pub(crate) fn items_of(&self) -> Vec<(i64, i64, &'static str, Rc<Claim>)> {
        let (glo, ghi, _) = self.game;
        let mut out = vec![];
        for f in &self.syms {
            if !(glo <= f.lo && f.lo < ghi) {
                continue;
            }
            match f.s("skind") {
                Some("func") if f.support > OPEN => out.push((f.lo, f.hi, "func", f.clone())),
                Some("unknown.code") => {
                    let mut pos = f.lo;
                    let inner: Vec<i64> = self.starts.range(f.lo..f.hi).map(|(a, _)| *a).collect();
                    for (k, &a) in inner.iter().enumerate() {
                        if a > pos {
                            out.push((pos, a, "unknown", f.clone()));
                        }
                        let nxt = inner.get(k + 1).copied().unwrap_or(f.hi);
                        out.push((a, nxt, "start", f.clone()));
                        pos = nxt;
                    }
                    if pos < f.hi {
                        out.push((pos, f.hi, "unknown", f.clone()));
                    }
                }
                _ => {}
            }
        }
        out.sort_by_key(|t| t.0);
        out
    }

    pub(crate) fn unit_index(&self, a: i64) -> Option<usize> {
        layout::unit_at(&self.units, a)
    }

    pub(crate) fn container(&self, a: i64) -> Option<&Rc<Claim>> {
        let i = self.funcs.partition_point(|f| f.lo <= a);
        (i > 0 && a < self.funcs[i - 1].hi && self.funcs[i - 1].lo <= a).then(|| &self.funcs[i - 1])
    }

    fn first_lits(&self, f: i64) -> Vec<&Lit> {
        let mut out: Vec<&Lit> = self.lits.iter().filter(|l| l.first == f).collect();
        out.sort_by_key(|l| l.lo);
        out
    }

    fn all_issues(&self, units: &[Unit], bounds: &[Boundary], lu: &layout::LitUnits) -> Vec<Issue> {
        let mut starts: HashSet<i64> = self.starts.keys().copied().collect();
        for f in &self.funcs {
            starts.insert(f.lo);
            starts.extend(f.value.get("inner").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|x| x.as_i64()));
        }
        let mut fills: Vec<(i64, i64)> = self.syms.iter().filter(|f| f.s("skind") == Some("fill")).map(|f| (f.lo, f.hi)).collect();
        fills.sort();
        let funcs: Vec<(i64, i64)> = self.funcs.iter().map(|f| (f.lo, f.hi)).collect();
        let mut out = layout::lit_issues(units, &self.lits, lu);
        out.extend(layout::boundary_issues(bounds, &starts, &funcs, &fills, self.game.1));
        out.extend(layout::leak_issues(units, &self.leaks));
        out
    }
}

impl View {
    /// The skind of the first symbol (not the match phase's) that starts at a, or None.
    pub(crate) fn symbol_kind(&self, a: i64) -> Option<String> {
        self.syms.iter().find(|f| f.lo == a).and_then(|f| f.s("skind")).map(|s| s.to_string())
    }
}

/// A value of a layout record (clicmd.rs prints it as a token or writes it as JSON).
pub enum LVal {
    I(i64),
    S(String),
    R(i64, i64),
    L(Vec<String>),
    V(Value),
}

/// One function of a unit proposal.
pub struct PropRow {
    pub lo: i64,
    pub size: i64,
    pub fill: Option<Value>,
    pub drafted: bool,
    pub lits: i64,
    pub first_lit: Option<i64>,
    pub leaks: Vec<String>,
}

/// A unit proposal evaluated: its range, the decl lines to write (addr, side), the evidence per function, the issues
/// the current state does not have.
pub struct Proposal {
    pub lo: i64,
    pub end: i64,
    pub lines: Vec<(i64, &'static str)>,
    pub table: Vec<PropRow>,
    pub new: Vec<Issue>,
}

impl View {
    /// L2: function starts inside game units without a source (informational).
    pub(crate) fn undrafted_items(&self) -> Vec<i64> {
        self.items_of().into_iter().filter(|(lo, _, what, _)| {
            (*what == "func" || *what == "start") && !self.sources.contains_key(lo) && self.unit_index(*lo).is_some()
        }).map(|t| t.0).collect()
    }

    /// The unit table: one row per game unit (L.unit.extent's facts), by address.
    pub(crate) fn unit_table(&self) -> Vec<Vec<(&'static str, LVal)>> {
        let mut ufs: Vec<&Rc<Claim>> = self.unit_facts.iter().collect();
        ufs.sort_by_key(|f| f.lo);
        ufs.into_iter().map(|f| {
            let v = &f.value;
            let leaks: BTreeSet<&str> = self.leaks.iter().filter(|l| f.lo <= l.func && l.func < f.hi && !l.header).map(|l| l.path.as_str()).collect();
            let g = |k: &str| LVal::V(v.get(k).cloned().unwrap_or(Value::Null));
            let n = |k: &str| v.get(k).and_then(|x| x.as_i64()).unwrap_or(0);
            vec![("unit", g("tu")), ("range", LVal::R(f.lo, f.hi)), ("status", g("status")), ("start", g("start_support")), ("end", g("end_support")),
                 ("named_by", g("named_by")), ("open_bytes", g("open_bytes")), ("functions", g("functions")), ("sourced", g("sourced")),
                 ("undrafted", LVal::I(n("functions") - n("sourced"))), ("dead_bytes", LVal::I(n("dead_bytes"))), ("walk_conflicts", LVal::I(n("walk_conflicts"))),
                 ("start_by", g("start_by")), ("end_by", g("end_by")), ("leaks", LVal::L(leaks.into_iter().map(|x| x.to_string()).collect())),
                 ("support", LVal::S(f.support.name().into()))]
        }).collect()
    }

    /// Evaluate a unit lo..hi named `name` against the current units: the units with the proposed boundaries added,
    /// L3 / L4 / L7 / L8 on them (L3 by `lu`: lit_units), the issues the current state does not have.
    pub(crate) fn proposal(&self, lo: i64, hi: Option<i64>, name: &str, lu: &layout::LitUnits) -> Proposal {
        let (glo, ghi, _) = self.game;
        let srcs: Vec<layout::SrcFn> = self.src_facts.iter().filter(|f| f.s("what") == Some("func")).map(|f| {
            (f.lo, f.s("unit").unwrap_or("").to_string(), f.s("symbol").unwrap_or("").to_string(), f.by.clone())
        }).collect();
        let fstarts: Vec<i64> = self.funcs.iter().map(|f| f.lo).filter(|&a| glo <= a && a < ghi).collect();
        let (cur_units, cur_l7) = layout::compute_units(self.game, &self.bounds, &srcs, &fstarts);
        let mut cur = cur_l7;
        cur.extend(self.all_issues(&cur_units, &self.bounds, lu));
        let mut new_bounds = self.bounds.clone();
        new_bounds.push((lo, "start".into(), name.into(), "proposal".into(), None));
        let (mut units, mut l7) = layout::compute_units(self.game, &new_bounds, &srcs, &fstarts);
        let mut lines = vec![(lo, "start")];
        if let Some(hi) = hi {
            if units.iter().find(|u| u.tu == name).is_none_or(|m| m.hi != hi) {
                new_bounds.push((hi, "end".into(), name.into(), "proposal".into(), None));
                (units, l7) = layout::compute_units(self.game, &new_bounds, &srcs, &fstarts);
                lines.push((hi, "end"));
            }
        }
        let mut hyp = l7;
        hyp.extend(self.all_issues(&units, &new_bounds, lu));
        let seen: HashSet<(&str, &str)> = cur.iter().map(|i| (i.0.as_str(), i.3.as_str())).collect();
        let new: Vec<Issue> = hyp.iter().filter(|i| !seen.contains(&(i.0.as_str(), i.3.as_str()))).cloned().collect();
        let end = units.iter().find(|u| u.tu == name).map(|u| u.hi).unwrap_or(hi.unwrap_or(lo + 1));
        let table = self.funcs.iter().filter(|f| lo <= f.lo && f.lo < end).map(|f| {
            let lits = self.first_lits(f.lo);
            PropRow { lo: f.lo, size: f.hi - f.lo, fill: self.fills.get(&f.lo).and_then(|v| v.get("pre")).cloned(), drafted: self.sources.contains_key(&f.lo),
                      lits: lits.len() as i64, first_lit: lits.first().map(|l| l.lo),
                      leaks: self.leaks.iter().filter(|l| l.func == f.lo).map(|l| l.path.clone()).collect::<BTreeSet<_>>().into_iter().collect() }
        }).collect();
        Proposal { lo, end, lines, table, new }
    }
}

/// What L3 orders the literals by for a proposal, as L3.lit.order does: the target's declared units and the literals
/// our sources define (layout::lit_owners; read when a proposal is checked, not when the view is made).
pub(crate) fn lit_units(p: &crate::project::Project, v: &View) -> Result<layout::LitUnits> {
    let order: Option<Vec<String>> = p.target.units.as_ref().map(|us| us.iter().map(|u| crate::project::unit_stem(u).to_string()).collect());
    let db = p.store_path();
    let root = p.root.to_string_lossy().into_owned();
    let img = crate::image(&p.target.path)?;
    let sources: Vec<Rc<Claim>> = v.src_facts.iter().filter(|f| &*f.rule == "L.src" && f.s("what") == Some("data")).cloned().collect();
    let objects = with_db(&db, |c| Ok(crate::rules::objects(c)))??;
    let owners = layout::lit_owners(&root, &objects, &img, &v.lits, &sources, &v.units, order.as_deref())?;
    Ok(layout::LitUnits { order, owners })
}

/// One row of the unit table.
pub(crate) struct UnitRow {
    pub(crate) unit: String,
    pub(crate) lo: i64,
    pub(crate) hi: i64,
    pub(crate) status: String,
}

pub(crate) fn unit_rows(v: &crate::layoutview::View) -> Vec<UnitRow> {
    let mut ufs: Vec<_> = v.unit_facts.iter().collect();
    ufs.sort_by_key(|f| f.lo);
    ufs.iter().map(|f| {
        let st = |k: &str| f.s(k).unwrap_or("").to_string();
        UnitRow { unit: st("tu"), lo: f.lo, hi: f.hi, status: st("status") }
    }).collect()
}

/// The layout view of a target's store, made once per state of its current runs (and of the drafts it reads).
pub(crate) fn view_of(p: &crate::project::Project) -> crate::error::Result<std::rc::Rc<crate::layoutview::View>> {
    let db = p.store_path();
    crate::storedb::st_open(&db)?;
    let image = p.target.path.clone();
    let drafts = crate::storedb::st_meta(&db, "drafts")?;
    crate::store::derived(&db, &format!("view {image} {drafts:?}"), || crate::layoutview::View::load(&db, &image))
}
