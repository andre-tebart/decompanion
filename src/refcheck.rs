//! The reference check of the object experiment: a relocated field's value is
//! masked by the compare, so the experiment checks instead that the field refers to the same thing on both sides.
//! For each relocation of ours whose instruction lines up with the original's (a byte match: every one, at its
//! offset; else the instruction alignment's pairs, the function's one alignment), the address the original's
//! field refers to is compared with φ(our symbol):
//!
//! - equal: the reference is reproduced;
//! - different: the experiment fails (a concrete difference naming both targets);
//! - φ undefined (our symbol has no address comment, declaration or library placement): open, listed, never learned.
//!
//! A literal (a string, a floating constant) has no name of ours: its bytes are its identity, and the original's field
//! must refer to the same bytes. Where φ gives that address one of our data objects, the two declarations
//! contradict each other (our literal, or the datum the original loads: VC6 pools its literals, and a layout may
//! have named one as a datum): open, listed, and the literal binds only in read-only data. G.grade, `dcp asmdiff`, `dcp
//! diffclass` and the binding (bind) all read this one check; M8 / M9 / M10 are
//! its findings.

use crate::coff::{Obj, FunctionCode, Reloc};
use crate::phi::{Origin, Phi};
use crate::dis::{self, Flow};
use crate::x86::Line;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// One of our relocated fields whose instruction lines up with one of the original's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    /// the index of the relocation in the function's relocations
    pub k: usize,
    /// our instruction's address (the function at the original's address)
    pub ins: u32,
    /// the address the original's field refers to, as the field holds it (an addend included)
    pub to: u32,
    /// the original's field's address (its base relocation, if the image has a table)
    pub field: u32,
    /// the two instructions are one by the alignment (equal texts, or a byte match); else they are paired by
    /// position in a hunk of equal length
    pub exact: bool,
    /// a positional pair: the addresses the original's instructions of that hunk refer to (a reordered pair
    /// crosses: the target is still the original's when that side of the hunk refers to it)
    pub near: Vec<u32>,
}

/// What a relocation of ours refers to.
#[derive(Clone, Debug)]
pub enum Target {
    /// a label of the function's own section (a jump, a switch table): the tables compare checks it
    Own,
    /// a string literal or a floating constant: its bytes and its rule (M9 / M10); `delta` the offset of the
    /// literal from the symbol the field is relocated against
    Lit { bytes: Vec<u8>, rule: &'static str, delta: u32 },
    /// a named object of ours: its C name and its offset from the symbol the field is relocated against (a section
    /// symbol plus an addend: the object at that offset of the section)
    Name { name: String, delta: u32 },
    /// a symbol nothing names (a section without a named object at the offset)
    Anon(String),
}

fn text_of(lit: &[u8]) -> String {
    let t: String = lit.iter().take_while(|&&c| c != 0).take(48).map(|&c| match c {
        b'\n' => "\\n".to_string(),
        b'\t' => "\\t".to_string(),
        b'\\' => "\\\\".to_string(),
        b'"' => "\\\"".to_string(),
        0x20..=0x7e => (c as char).to_string(),
        _ => format!("\\x{c:02x}"),
    }).collect();
    format!("\"{t}\"")
}

fn float_text(b: &[u8]) -> String {
    match b.len() {
        4 => format!("{:?}", f32::from_le_bytes(b.try_into().unwrap_or([0; 4]))),
        8 => format!("{:?}", f64::from_le_bytes(b.try_into().unwrap_or([0; 8]))),
        _ => "?".into(),
    }
}

fn lit_target(obj: &Obj, s: u32, delta: u32) -> Option<Target> {
    let kind = obj.symbol_at(s)?.constant()?;
    let bytes = literal(obj, s)?;
    Some(Target::Lit { bytes, rule: if kind == "float" { "M10" } else { "M9" }, delta })
}

/// How a literal reads: a string's text, a floating constant's value and its symbol (`1.0 (__real@3f800000)`).
fn lit_text(bytes: &[u8], rule: &str) -> String {
    if rule != "M10" {
        return text_of(bytes);
    }
    let bits = match bytes.len() {
        4 => format!("{:08x}", u32::from_le_bytes(bytes.try_into().unwrap_or([0; 4]))),
        _ => format!("{:016x}", u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8]))),
    };
    format!("{} (__real@{bits})", float_text(bytes))
}

/// What relocation `r` of the function refers to.
pub fn target(obj: &Obj, code: &FunctionCode, r: &Reloc) -> Target {
    let Some(sym) = obj.symbol_at(r.symbol_index) else { return Target::Anon("?".into()) };
    if sym.secnum as usize == code.secnum {
        return Target::Own;
    }
    if let Some(t) = lit_target(obj, r.symbol_index, 0) {
        return t;
    }
    // a section symbol (`.data` + addend): the named object of that section at the offset
    if sym.name.starts_with('.') && sym.cls == 3 && sym.value == 0 && sym.secnum > 0 {
        let addend = obj.addend(code.secnum, r);
        let at = obj.symbols.iter().filter(|t| t.secnum == sym.secnum && t.named() && !t.name.starts_with('.') && t.value <= addend)
            .max_by_key(|t| t.value);
        return match at {
            Some(t) => match lit_target(obj, t.index as u32, t.value) {
                Some(l) => l,
                None => Target::Name { name: crate::coff::undecorate(&t.name), delta: t.value },
            },
            None => Target::Anon(format!("{}+{addend:#x}", sym.name)),
        };
    }
    Target::Name { name: crate::coff::undecorate(sym.name.strip_prefix("__imp_").unwrap_or(&sym.name)), delta: 0 }
}

/// φ(name): the addresses φ gives an object of ours, sorted; without any, the address a placeholder name spells
/// (`net_Unk5eb9b8`).
pub fn phi_addrs(phi: &Phi, name: &str) -> Vec<i64> {
    match phi.of(name) {
        Some(m) if !m.is_empty() => m.keys().copied().collect(),
        _ => crate::srcscan::placeholder_whole(name).map(|a| vec![a as i64]).unwrap_or_default(),
    }
}

/// What each relocation of a function refers to (Target) and, for a named object, φ's addresses of it: computed
/// once per run and function, read by G.grade's key, the check and the binding (bind).
pub struct Refs {
    pub targets: Vec<Target>,
    pub expect: Vec<Vec<i64>>,
    /// our references outside their object (containment): ill-formed
    pub outside: Vec<Outside>,
    /// our addresses used as numbers (an immediate of a bitwise or multiplicative operation): M.addrnum
    pub numeric: Vec<Numeric>,
    /// fields of one record (two objects addressed through one register expression) the object defines in one
    /// section at another distance than the original's: M.layout before any link
    pub layout: Vec<crate::layoutcheck::Violation>,
}

/// The operations whose immediate is a number, never an address: no compiler places `&x + N` there.
const NUMERIC_OPS: &[&str] = &["and", "or", "xor", "test", "imul", "shl", "shr", "sar", "rol", "ror"];

/// A relocated immediate of ours to a named object, in an operation that uses it as a number (`and esi, offset
/// txt_Keys + 0x181c0`): the value equals the original's only while the object keeps the original's address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Numeric {
    /// the relocated field's offset in the function
    pub off: u32,
    pub name: String,
    pub within: i64,
    /// the operation
    pub mn: &'static str,
}

impl Numeric {
    /// `M.addrnum at +0x1c: and &txt_Keys + 0x181c0 uses an address as a number: ...`, with the value at φ's address.
    pub fn line(&self, expect: &[i64]) -> String {
        let at = if self.within < 0 { format!("- {:#x}", self.within.unsigned_abs()) } else { format!("+ {:#x}", self.within) };
        let value = expect.first().map(|e| format!(" ({:#x} at the original's layout)", (e + self.within) as u32)).unwrap_or_default();
        format!("M.addrnum at +{:#x}: `{}` with &{} {at}{value} uses an address as a number: it changes when {} moves; \
                 write the number", self.off, self.mn, self.name, self.name)
    }
}

/// A reference of ours at `name + within` outside the object's declared size (`size` bytes; one past the end is
/// inside): an absolute memory operand without a register, or an immediate more than one object size past either
/// end. The compiler's own arithmetic is no such reference: an indexed operand's displacement (`[arr-4+ecx*4]`),
/// and the pointers strength reduction makes of a loop over the elements' field (`cmp esi, &arr[N].f`: one element
/// past the end at most, an element no larger than the object). `&g_Ring + 0x4973c0` is the constant
/// 0xf00500 spelled as an address: it moves with g_Ring in a relinked image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outside {
    /// the relocated field's offset in the function
    pub off: u32,
    pub name: String,
    pub within: i64,
    pub size: i64,
    /// the field is an immediate (else a memory operand's displacement)
    pub imm: bool,
}

impl Outside {
    /// `M.contain at +0x1c: &g_Ring + 0x4973c0 (an immediate) lies outside g_Ring (4 bytes): ...`
    pub fn line(&self) -> String {
        let at = if self.within < 0 { format!("- {:#x}", self.within.unsigned_abs()) } else { format!("+ {:#x}", self.within) };
        let what = if self.imm { "an immediate" } else { "an absolute memory operand" };
        format!("M.contain at +{:#x}: &{} {at} ({what}) lies outside {} ({} bytes, declared): no address of it; write the number \
                 when the original's is a constant, else the object the address belongs to", self.off, self.name, self.name, self.size)
    }
}

/// The instruction of a decoded listing that holds the byte at `off` and the field that byte lies in.
pub fn field_at(ins: &[crate::dis::Ins], off: u32) -> Option<(&crate::dis::Ins, crate::dis::FieldKind)> {
    let i = ins.partition_point(|x| x.addr <= off);
    let x = ins.get(i.checked_sub(1)?)?;
    Some((x, x.field_at(off - x.addr)?))
}

/// The kind of the field at an offset of our function's code, for the containment check: Some(true) an
/// immediate, Some(false) a memory operand's displacement with no base and no index register; None any other.
fn bare_field(code: &FunctionCode, off: u32, ins: &[crate::dis::Ins]) -> Option<bool> {
    let (x, kind) = field_at(ins, off)?;
    match kind {
        crate::dis::FieldKind::Imm | crate::dis::FieldKind::Imm2 => Some(true),
        crate::dis::FieldKind::Disp => {
            let m = x.ops.iter().find(|o| o.typ == crate::dis::OpType::Mem)?;
            (m.base == crate::dis::Reg::None && m.index == crate::dis::Reg::None).then_some(false)
        }
        crate::dis::FieldKind::Branch => None,
    }
    .filter(|_| off < code.code_len.unwrap_or(u32::MAX))
}

impl Refs {
    pub fn new(obj: &Obj, code: &FunctionCode, phi: &Phi) -> Refs {
        let targets: Vec<Target> = code.relocs.iter().map(|(_, r)| target(obj, code, r)).collect();
        let expect = targets.iter().map(|t| match t {
            Target::Name { name, .. } => phi_addrs(phi, name),
            _ => vec![],
        }).collect();
        // containment: the decode only for a function with a reference past its object's declared size; an address
        // used as a number: only for an absolute relocation with an addend (`&x + N`: a bare `&x` as a mask is no
        // spelling anyone writes)
        let mut outside = vec![];
        let mut numeric = vec![];
        let mut ins: Option<Vec<crate::dis::Ins>> = None;
        let end = code.code_len.unwrap_or(u32::MAX);
        for ((off, r), t) in code.relocs.iter().zip(&targets) {
            let Target::Name { name, delta } = t else { continue };
            let within = obj.addend(code.secnum, r).wrapping_sub(*delta) as i32 as i64;
            if within != 0 && *off < end && r.kind_width() == (crate::coff::ABSOLUTE, 4) {
                let ins = ins.get_or_insert_with(|| crate::dis::decode(code.code().0, 0));
                if let Some((x, crate::dis::FieldKind::Imm | crate::dis::FieldKind::Imm2)) = field_at(ins, *off) {
                    if let Some(&mn) = NUMERIC_OPS.iter().find(|&&m| m == x.mn) {
                        numeric.push(Numeric { off: *off, name: name.clone(), within, mn });
                    }
                }
            }
            let Some(size) = phi.size_of(name) else { continue };
            if (0..=size).contains(&within) {
                continue;
            }
            let ins = ins.get_or_insert_with(|| crate::dis::decode(code.code().0, 0));
            match bare_field(code, *off, ins) {
                Some(true) if (-size..=2 * size).contains(&within) => {} // a loop pointer of strength reduction
                Some(imm) => outside.push(Outside { off: *off, name: name.clone(), within, size, imm }),
                None => {}
            }
        }
        let layout = layout_in_object(obj, code, &targets, phi, &mut ins);
        Refs { targets, expect, outside, numeric, layout }
    }
}

/// M.layout of one function before any link (layoutcheck::in_object): only for a function that refers to two named
/// objects its object defines in one section at another distance than φ's (the decode and the grouping then).
fn layout_in_object(obj: &Obj, code: &FunctionCode, targets: &[Target], phi: &Phi, ins: &mut Option<Vec<crate::dis::Ins>>)
    -> Vec<crate::layoutcheck::Violation> {
    let names: std::collections::BTreeSet<&str> = targets.iter().filter_map(|t| match t {
        Target::Name { name, .. } => Some(name.as_str()),
        _ => None,
    }).collect();
    if names.len() < 2 {
        return vec![];
    }
    let at: Vec<(i16, i64, i64)> = names.iter().filter_map(|n| {
        let m = phi.of(n).filter(|m| m.len() == 1)?;
        let s = obj.symbols.iter().find(|s| s.defined() && s.named() && crate::coff::undecorate(&s.name) == *n)?;
        Some((s.secnum, s.value as i64, *m.keys().next()?))
    }).collect();
    let suspect = at.iter().enumerate().any(|(i, x)| at[i + 1..].iter().any(|y| x.0 == y.0 && y.1 - x.1 != y.2 - x.2));
    if !suspect {
        return vec![];
    }
    let name = obj.symbols.iter().find(|s| s.secnum as usize == code.secnum && s.value == code.start && s.named() && !s.name.starts_with('.'))
        .map(|s| crate::coff::undecorate(&s.name)).unwrap_or_default();
    let ins = ins.get_or_insert_with(|| crate::dis::decode(code.code().0, 0));
    let groups = crate::layoutcheck::function_groups(obj, &name, code, ins, &Default::default());
    crate::layoutcheck::in_object(obj, &groups, phi)
}

/// The datum of ours φ gives the address, if any: an address comment's or a declaration's name, not a placeholder
/// (a placeholder names bytes not yet explained, a pooled literal among them).
pub fn datum_at(phi: &Phi, a: i64) -> Option<String> {
    phi.at(a).find(|e| matches!(e.origin, Origin::Source | Origin::Decl) && crate::srcscan::placeholder_whole(&e.name).is_none())
        .map(|e| e.name.clone())
}

/// The address a 4-byte field holds as a reference: an absolute one's value, a relative one's target.
fn field_to(r: &Reloc, field: u32, v: u32) -> Option<u32> {
    match r.kind_width() {
        (crate::coff::ABSOLUTE, 4) => Some(v),
        (crate::coff::RELATIVE, 4) => Some(field.wrapping_add(4).wrapping_add(v)),
        _ => None,
    }
}

/// The sites of a byte match: every relocation at its own offset (the compare already lined them up).
pub fn sites_matched(code: &FunctionCode, img: &crate::pe::Image, va: u32) -> Vec<Site> {
    let end = code.code_len.unwrap_or(code.data.len() as u32);
    let ins: Vec<(u32, u32)> = crate::dis::lengths(code.code().0, va);
    code.relocs.iter().enumerate().filter(|(_, (off, _))| *off < end).filter_map(|(k, (off, r))| {
        let field = va.wrapping_add(*off);
        let b = img.bytes(field, 4);
        let to = field_to(r, field, u32::from_le_bytes(b.get(..4)?.try_into().ok()?))?;
        let i = ins.partition_point(|l| l.0 <= field);
        let at = if i > 0 { ins[i - 1].0 } else { field };
        Some(Site { k, ins: at, to, field, exact: true, near: vec![] })
    }).collect()
}

/// The 4-byte reference fields of one of the original's instructions (displacement, immediates, branch target),
/// as addresses.
fn fields_of(x: &crate::dis::Ins, img: &crate::pe::Image) -> Vec<u32> {
    let mut out = vec![];
    for f in [x.disp, x.imm, x.imm2] {
        if f.size == 4 {
            let b = img.bytes(x.addr + f.at as u32, 4);
            out.push(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        }
    }
    if x.branch.size == 4 {
        out.extend(x.target);
    }
    out
}

/// The sites of a function that is no byte match: our relocations at the instructions the alignment pairs with
/// the original's (difflib over the listings' texts, relocated fields and image addresses read X): the equal
/// lines, exact; the same-mnemonic lines of a hunk of equal length on both sides, by position.
pub fn sites_aligned(code: &FunctionCode, img: &crate::pe::Image, va: u32, la: &[Line], lb: &[Line]) -> Vec<Site> {
    use crate::difflib::{opcodes, Tag};
    let (cd, _) = code.code();
    let ta: Vec<&str> = la.iter().map(|l| l.text.as_str()).collect();
    let tb: Vec<&str> = lb.iter().map(|l| l.text.as_str()).collect();
    let decode = |l: &Line, ours: bool| -> Option<crate::dis::Ins> {
        let o = (l.addr - va) as usize;
        if ours {
            crate::dis::decode(&cd[o.min(cd.len())..(o + l.size as usize).min(cd.len())], l.addr).into_iter().next()
        } else {
            crate::dis::decode(&img.read(l.addr, l.size as usize), l.addr).into_iter().next()
        }
    };
    let mut out = vec![];
    for (tag, i1, i2, j1, j2) in opcodes(&ta, &tb) {
        let exact = tag == Tag::Equal;
        if !exact && i2 - i1 != j2 - j1 {
            continue;
        }
        let mut near: Option<Vec<u32>> = None;
        for (i, j) in (i1..i2).zip(j1..j2) {
            if la[i].shape.mn != lb[j].shape.mn {
                continue;
            }
            let o = la[i].addr - va;
            let rs: Vec<(usize, &(u32, Reloc))> = code.relocs.iter().enumerate().filter(|(_, (off, _))| o <= *off && *off < o + la[i].size).collect();
            if rs.is_empty() {
                continue;
            }
            let (Some(x), Some(y)) = (decode(&la[i], true), decode(&lb[j], false)) else { continue };
            for (k, (off, r)) in rs {
                let Some(kind) = x.field_at(off - o) else { continue };
                let f = match kind {
                    crate::dis::FieldKind::Disp => y.disp,
                    crate::dis::FieldKind::Imm => y.imm,
                    crate::dis::FieldKind::Imm2 => y.imm2,
                    crate::dis::FieldKind::Branch => y.branch,
                };
                if f.size != 4 {
                    continue;
                }
                let field = lb[j].addr + f.at as u32;
                let b = img.bytes(field, 4);
                let Some(to) = field_to(r, field, u32::from_le_bytes([b[0], b[1], b[2], b[3]])) else { continue };
                let near = if exact {
                    vec![]
                } else {
                    near.get_or_insert_with(|| lb[j1..j2].iter().filter_map(|l| decode(l, false)).flat_map(|y| fields_of(&y, img)).collect()).clone()
                };
                out.push(Site { k, ins: la[i].addr, to, field, exact, near });
            }
        }
    }
    out
}

/// How one reference compares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// the original's field refers to φ(our symbol), or to our literal's bytes
    Same,
    /// it refers to something else
    Differs,
    /// our literal's bytes, at an address φ gives one of our data objects: the original loads the datum, or φ
    /// names a literal as one (open: two declarations contradict each other)
    Datum(String),
    /// φ says nothing about our symbol
    Open,
    /// our absolute relocation to a named object where the original's field holds a number (M.addrconst): the
    /// image's base-relocation table has no entry there (true), or, without a table, the value lies outside the
    /// image (false). Equal bytes are a coincidence of this layout.
    Constant(bool),
}

/// Whether the original's absolute field holds a number, not an address: `rebased` the image's base-relocation
/// table at the field (pe::Image::rebased), else the value against the image's range (one past the end is an
/// address: `&arr[N]`).
pub fn holds_number(rebased: Option<bool>, value: u32, base: u32, end: u32) -> Option<bool> {
    match rebased {
        Some(b) => (!b).then_some(true),
        None => (!(base..=end).contains(&value)).then_some(false),
    }
}

/// One reference of ours compared with the original's field.
#[derive(Clone, Debug)]
pub struct Ref {
    /// our instruction's address
    pub ins: u32,
    /// our relocated field's offset in the function
    pub off: u32,
    /// our symbol's C name, or a literal's text
    pub ours: String,
    /// M8 for a named object, M9 a string literal, M10 a floating constant
    pub rule: &'static str,
    /// the address the original's field refers to (the object's start: the addend taken off)
    pub theirs: u32,
    /// the address the original's field holds (the addend in it) and our offset into our object (`name+0x10`)
    pub raw: u32,
    pub within: i64,
    /// φ(our symbol), for a named object
    pub expect: Vec<i64>,
    pub state: State,
    /// literals: our bytes and the original's at `theirs`
    pub bytes: Option<(Vec<u8>, Vec<u8>)>,
}

impl Ref {
    /// A concrete difference: the experiment fails on it.
    pub fn differs(&self) -> bool {
        matches!(self.state, State::Differs | State::Constant(_))
    }

    /// Our object with the offset into it: `name`, `name+0x10`.
    pub fn ours_at(&self) -> String {
        match self.within {
            0 => self.ours.clone(),
            n => format!("{}{}{:#x}", self.ours, if n < 0 { "-" } else { "+" }, n.unsigned_abs()),
        }
    }

    /// Where our field refers to and where the original's does, for a listing: `name+0x10 0x5f0010 | 0x5f0014`.
    pub fn pair(&self) -> String {
        match &self.state {
            State::Datum(d) => format!("{} | the datum {d} {:#x}", self.ours, self.raw),
            _ if self.expect.is_empty() => format!("{} | {:#x}", self.ours_at(), self.raw),
            _ => format!("{} {} | {:#x}", self.ours_at(), self.ours_addrs(), self.raw),
        }
    }

    /// φ's addresses of our field's target, the offset in.
    fn ours_addrs(&self) -> String {
        self.expect.iter().map(|a| format!("{:#x}", a + self.within)).collect::<Vec<_>>().join("/")
    }
}

/// The references of one function that differ or that φ cannot decide, in site order: each site once (a reference
/// that agrees is left out).
#[derive(Clone, Debug, Default)]
pub struct Check {
    pub refs: Vec<Ref>,
}

/// The reference check over a function's sites, against φ (`refs`: Refs::new with the same φ) and the image.
pub fn check(obj: &Obj, code: &FunctionCode, img: &crate::pe::Image, sites: &[Site], refs_of: &Refs, phi: &Phi) -> Check {
    let mut refs = vec![];
    for s in sites {
        let (off, r) = &code.relocs[s.k];
        let t = &refs_of.targets[s.k];
        let addend = obj.addend(code.secnum, r);
        // the object's start, as the original's field refers to it
        let base = |to: u32, delta: u32| to.wrapping_sub(addend).wrapping_add(delta);
        let lit_ok = |a: u32, b: &[u8]| img.in_image(a) && *img.bytes(a, b.len()) == *b;
        let within = match t {
            Target::Lit { delta, .. } | Target::Name { delta, .. } => addend.wrapping_sub(*delta) as i32 as i64,
            _ => addend as i32 as i64,
        };
        let (ours, rule, theirs, expect, state, bytes) = match t {
            Target::Own => continue,
            Target::Anon(n) => (n.clone(), "M8", base(s.to, 0), vec![], State::Open, None),
            Target::Lit { bytes, rule, delta } => {
                let a = base(s.to, *delta);
                let state = if lit_ok(a, bytes) {
                    match datum_at(phi, a as i64) {
                        Some(d) => State::Datum(d),
                        None => State::Same,
                    }
                } else if !s.exact && s.near.iter().any(|&n| lit_ok(base(n, *delta), bytes)) {
                    State::Same
                } else {
                    State::Differs
                };
                if state == State::Same {
                    continue;
                }
                // the original's bytes there: a string to its NUL (the line names the whole string, not our
                // literal's length of it), a constant at its size
                let have = if !img.in_image(a) {
                    vec![]
                } else if *rule == "M9" {
                    let b = img.bytes(a, bytes.len().max(64));
                    b[..b.iter().position(|&c| c == 0).map_or(b.len(), |z| z + 1)].to_vec()
                } else {
                    img.bytes(a, bytes.len()).to_vec()
                };
                (lit_text(bytes, rule), *rule, a, vec![], state, Some((bytes.clone(), have)))
            }
            Target::Name { name, delta } => {
                let a = base(s.to, *delta);
                let expect = &refs_of.expect[s.k];
                let named_so = || phi.names_at(a as i64).iter().any(|n| same_symbol(name, n))
                    || img.imports().iter().find(|i| i.slot == a).and_then(|i| i.known_name()).is_some_and(|n| same_symbol(name, n));
                // an absolute relocation of ours to an object φ places in the image, at a field the original does not
                // relocate: the original's is a number (`and esi, 0xffffff` against `&txt_Keys + 0x181bf`)
                let placed = !expect.is_empty() && expect.iter().all(|&e| img.in_image(e as u32));
                let abs = r.kind_width() == (crate::coff::ABSOLUTE, 4) && obj.symbol_at(r.symbol_index).is_some_and(|y| y.secnum >= 0);
                let number = (placed && abs && s.exact).then(|| holds_number(img.rebased(s.field), s.to, img.base, img.end())).flatten();
                let state = if let Some(table) = number {
                    State::Constant(table)
                } else if expect.is_empty() && named_so() {
                    // no address of ours, but the original's field is at the address φ names by our symbol under
                    // the decoration (a library function or an import: strupr / _strupr, AIL_startup /
                    // _AIL_startup@0): the same callee, checked by its name
                    State::Same
                } else if expect.is_empty() {
                    State::Open
                } else if expect.contains(&(a as i64)) || (!s.exact && s.near.iter().any(|&n| expect.contains(&(base(n, *delta) as i64)))) {
                    State::Same
                } else {
                    State::Differs
                };
                if state == State::Same {
                    continue;
                }
                let rule = if matches!(state, State::Constant(_)) { "M.addrconst" } else { "M8" };
                (name.clone(), rule, a, expect.clone(), state, None)
            }
        };
        refs.push(Ref { ins: s.ins, off: *off, ours, rule, theirs, raw: s.to, within, expect, state, bytes });
    }
    Check { refs }
}

/// One call of a function's call sequence.
#[derive(Clone, Debug, PartialEq)]
enum Call {
    /// a call of a named callee: ours by φ's addresses of it (a direct call's or an import's `call [__imp_X]`), the
    /// original's by the one address it calls (or the import slot it calls through)
    To(Vec<i64>),
    /// a call through a register or a computed address (`call eax`, `call [esi+0x10]`): either side's, matched only
    /// by another
    Indirect,
    /// a call of ours whose callee φ does not place: it matches any direct call of the original's
    Unknown,
}

impl Call {
    fn agrees(&self, theirs: &Call) -> bool {
        match (self, theirs) {
            (Call::To(e), Call::To(t)) => t.iter().any(|t| e.contains(t)),
            (Call::Indirect, Call::Indirect) => true,
            (Call::Unknown, Call::To(_)) => true,
            _ => false,
        }
    }
}

/// Each call's callee in order, ours and the original's (None: a call of ours relocated against a symbol of no
/// callee, e.g. our own section).
fn call_sequences(obj: &Obj, code: &FunctionCode, refs_of: &Refs, theirs: &[u8], va: u32) -> Option<(Vec<Call>, Vec<Call>)> {
    let (cd, _) = code.code();
    let by_off: std::collections::HashMap<u32, usize> = code.relocs.iter().enumerate().map(|(k, (off, _))| (*off, k)).collect();
    let mut ours = vec![];
    for i in crate::dis::decode(cd, va) {
        if i.flow != crate::dis::Flow::Call {
            continue;
        }
        let o = i.addr - va;
        let field = if i.branch.size == 4 { Some(o + i.branch.at as u32) } else if i.disp.size == 4 { Some(o + i.disp.at as u32) } else { None };
        let Some(k) = field.and_then(|f| by_off.get(&f)) else {
            ours.push(Call::Indirect);
            continue;
        };
        // a relocated displacement with a base or an index register (`call [g_fns + eax*4]`): computed
        let computed = i.branch.size != 4 && i.ops.iter().any(|x| x.typ == crate::dis::OpType::Mem && (x.base != crate::dis::Reg::None || x.index != crate::dis::Reg::None));
        if computed {
            ours.push(Call::Indirect);
            continue;
        }
        let addend = obj.addend(code.secnum, &code.relocs[*k].1);
        ours.push(match &refs_of.targets[*k] {
            Target::Name { delta, .. } if !refs_of.expect[*k].is_empty() => {
                // a call's field: the callee's start (rel32: the addend is -4 past it, ignored), an import's slot
                let within = if i.branch.size == 4 { 0 } else { addend.wrapping_sub(*delta) as i32 as i64 };
                Call::To(refs_of.expect[*k].iter().map(|a| a + within).collect())
            }
            Target::Name { .. } | Target::Anon(_) => Call::Unknown,
            _ => return None,
        });
    }
    let mut orig = vec![];
    for i in crate::dis::decode(theirs, va) {
        if i.flow != crate::dis::Flow::Call {
            continue;
        }
        let o = (i.addr - va) as usize;
        orig.push(match i.target {
            Some(t) => Call::To(vec![t as i64]),
            None if i.disp.size == 4 && i.ops.iter().any(|x| x.typ == crate::dis::OpType::Mem && x.base == crate::dis::Reg::None && x.index == crate::dis::Reg::None) => {
                let at = o + i.disp.at as usize;
                Call::To(vec![u32::from_le_bytes(theirs.get(at..at + 4)?.try_into().ok()?) as i64])
            }
            None => Call::Indirect,
        });
    }
    Some((ours, orig))
}

impl Check {
    /// The named differences at calls left out when both functions call the same callees in the same order
    /// (seen: register-rotated hunks paired `call _strupr` with the
    /// original's `call sprintf` although both sides make the same calls): the alignment paired different calls, the
    /// calls themselves agree. `theirs`: the original's code at `va`.
    pub fn settle_calls(mut self, obj: &Obj, code: &FunctionCode, refs_of: &Refs, theirs: &[u8], va: u32) -> Check {
        let (cd, _) = code.code();
        let calls: std::collections::HashSet<u32> = crate::dis::decode(cd, va).into_iter().filter(|i| i.flow == crate::dis::Flow::Call).map(|i| i.addr).collect();
        if !self.refs.iter().any(|r| r.differs() && r.rule == "M8" && calls.contains(&r.ins)) {
            return self;
        }
        let Some((ours, orig)) = call_sequences(obj, code, refs_of, theirs, va) else { return self };
        if ours.len() != orig.len() || ours.iter().zip(&orig).any(|(e, t)| !e.agrees(t)) {
            return self;
        }
        self.refs.retain(|r| !(r.differs() && r.rule == "M8" && calls.contains(&r.ins)));
        self
    }

    /// The concrete differences.
    pub fn differs(&self) -> impl Iterator<Item = &Ref> {
        self.refs.iter().filter(|r| r.differs())
    }

    /// The references the check cannot decide: φ says nothing about our symbol, or names a datum where ours is a
    /// literal.
    pub fn open(&self) -> impl Iterator<Item = &Ref> {
        self.refs.iter().filter(|r| matches!(r.state, State::Open | State::Datum(_)))
    }


    /// The concrete differences, the same reference (our object and offset, the original's address) once.
    pub fn firsts(&self) -> Vec<&Ref> {
        let mut seen = std::collections::HashSet::new();
        self.differs().filter(|r| seen.insert((r.rule, r.ours.clone(), r.raw, r.within))).collect()
    }

    /// One line per concrete difference (firsts), `M8 at +0x1c: ...`, at the function at `va`; `unit`: a literal
    /// that spells the unit's source path hints at its file declaration.
    pub fn lines(&self, phi: &Phi, va: u32, unit: Option<&str>) -> Vec<String> {
        self.firsts().into_iter().map(|r| line(r, phi, va, unit)).collect()
    }

    /// `lines` of a function whose census is empty (every object and literal one side names, the other refers into
    /// too), each with what the rest of the function says of it. A named reference (M8) is `(crossed: both sides
    /// refer to both)` only when the original's function refers to our address somewhere and ours to the
    /// original's: the alignment paired reordered code crosswise. Else the line names the address one side never
    /// refers to: another element or field of the same object (seen: `txt_Ptrs[0x1c7c]` / `[0x1c7d]` against the
    /// original's `[0x1c7b]` / `[0x1c7c]`, a shifted index that read as a swap). A literal's line is crossed: the
    /// census found its bytes on the original's side.
    pub fn lines_noted(&self, phi: &Phi, va: u32, unit: Option<&str>, inp: &CensusInput) -> Vec<String> {
        self.firsts().into_iter().map(|r| {
            let mut l = line(r, phi, va, unit);
            if r.rule == "M.addrconst" {
                return l;
            }
            if r.rule != "M8" {
                l.push_str(CROSSED);
                return l;
            }
            let ours: Vec<u32> = r.expect.iter().map(|e| (e + r.within) as u32).collect();
            if !ours.iter().any(|a| inp.theirs.contains_key(a)) {
                l.push_str(&format!(" (not crossed: the original's function never refers to {})", r.ours_addrs()));
            } else if inp.fields.contains(&r.raw) {
                l.push_str(CROSSED);
            } else if inp.unbound == 0 {
                // an unbound field of ours could be the one that refers to it: undecided, no note
                l.push_str(&format!(" (not crossed: ours never refers to {:#x})", r.raw));
            }
            l
        }).collect()
    }

    /// One line per open reference (each symbol once).
    pub fn open_lines(&self, phi: &Phi, va: u32) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        self.open().filter(|r| seen.insert(r.ours.clone())).map(|r| match &r.state {
            State::Datum(d) => format!("{} at +{:#x}: our literal {} where the original refers to the datum {d} at {:#x} (φ): write the object; \
                                        or, when those bytes are a literal of the original, {d}'s address is wrong (not checked)",
                                       r.rule, r.ins - va, r.ours, r.theirs),
            _ => format!("{} at +{:#x}: {} has no address in φ (no address comment, declaration or placement): the original's field refers \
                          to {}; open, not checked", r.rule, r.ins - va, r.ours, named(phi, r.raw)),
        }).collect()
    }
}

/// Whether two symbol names are one C symbol under VC6's decorations: the import prefix (`__imp_`), the leading
/// underscores (cdecl's `_`, OLDNAMES' `strupr` for `_strupr`) and stdcall's `@N` set aside.
fn same_symbol(a: &str, b: &str) -> bool {
    fn bare(s: &str) -> &str {
        let s = s.rsplit_once('!').map_or(s, |x| x.1); // an import's label: DLL!name
        let s = s.strip_prefix("__imp_").unwrap_or(s).trim_start_matches('_');
        match s.rsplit_once('@') {
            Some((n, k)) if !n.is_empty() && !k.is_empty() && k.bytes().all(|c| c.is_ascii_digit()) => n,
            _ => s,
        }
    }
    let (x, y) = (bare(a), bare(b));
    !x.is_empty() && x == y
}

/// The note of a difference the alignment made: the difference class reads it (grades::risk), a line without it is a
/// meaning difference.
pub const CROSSED: &str = " (crossed: both sides refer to both)";

/// An address with the names φ gives it.
fn named(phi: &Phi, a: u32) -> String {
    let ns: Vec<String> = phi.names_at(a as i64).into_iter().collect();
    if ns.is_empty() { format!("{a:#x}") } else { format!("{a:#x} ({})", ns.join(", ")) }
}

/// The address the original's field holds, with φ's names there, else as an offset into our object when it lies
/// in its first 64 KB (another element or field of the same object).
fn theirs_named(phi: &Phi, r: &Ref) -> String {
    if !phi.names_at(r.raw as i64).is_empty() {
        return named(phi, r.raw);
    }
    match r.expect.iter().find(|&&e| e <= r.raw as i64 && (r.raw as i64) - e < 0x10000) {
        Some(&e) if r.raw as i64 != e => format!("{:#x} ({}+{:#x})", r.raw, r.ours, r.raw as i64 - e),
        Some(_) => format!("{:#x} ({})", r.raw, r.ours),
        None => format!("{:#x}", r.raw),
    }
}

fn line(r: &Ref, phi: &Phi, va: u32, unit: Option<&str>) -> String {
    let at = r.ins - va;
    match (&r.state, &r.bytes) {
        (State::Constant(table), _) => {
            let why = if *table { "no base relocation there" } else { "outside the image, which has no base relocations" };
            let ours = match r.within {
                0 => format!("&{}", r.ours),
                n => format!("&{} {} {:#x}", r.ours, if n < 0 { "-" } else { "+" }, n.unsigned_abs()),
            };
            let same = if r.expect.iter().any(|&e| (e + r.within) as u32 == r.raw) { "; the bytes match at this layout only" } else { "" };
            format!("M.addrconst at +{at:#x}: ours relocates {ours} ({} at φ's address), the original's field holds the number {:#x} \
                     ({why}){same}: write the number", r.ours_addrs(), r.raw)
        }
        (_, Some((_, have))) => {
            let theirs = if have.is_empty() {
                "outside the image".to_string()
            } else if r.rule == "M10" {
                float_text(have)
            } else {
                text_of(have)
            };
            let mut hint = String::new();
            if let Some(u) = unit.filter(|_| r.rule == "M9") {
                if r.ours.trim_matches('"').replace("\\\\", "/").starts_with(&format!("src/{u}/")) {
                    hint = format!("; the unit's original file name? dcp decl add \"{:#010x} file tu={u} path={} -- ...\"", r.theirs, theirs.trim_matches('"'));
                }
            }
            format!("{} at +{at:#x}: our {} {} where the original's field refers to {theirs} at {:#x}{hint}", r.rule,
                    if r.rule == "M9" { "literal" } else { "constant" }, r.ours, r.theirs)
        }
        _ => format!("{} at +{at:#x}: ours refers to {} ({}), the original's field to {}", r.rule, r.ours_at(), r.ours_addrs(), theirs_named(phi, r)),
    }
}

// ------------------------------------------------------------------------------------------------ the census

/// One of our named references as bind binds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundRef {
    /// the relocated field's offset in the function
    pub off: u32,
    pub name: String,
    /// the object's start where the binding puts it, and our offset into it
    pub start: u32,
    pub within: i64,
    /// a relative field (a call or jump to it): its start only counts
    pub call: bool,
}

/// What the census reads of one function, from its key alone (held with the function's results): our bound
/// references, every value our bound fields hold, the original's 4-byte fields and the unbound count.
#[derive(Clone, Debug, Default)]
pub struct CensusInput {
    pub ours: Vec<BoundRef>,
    pub fields: std::collections::BTreeSet<u32>,
    /// the original's 4-byte fields (displacements, immediates, branch targets): value -> its first instruction's
    /// address and the kinds of field it is (IMM, INDEXED, PLAIN)
    pub theirs: std::collections::BTreeMap<u32, (u32, u8)>,
    pub unbound: usize,
    pub va: u32,
    pub len: u32,
    /// our literals (a string, a floating constant) whose bytes no field of the original's function refers to:
    /// (our field's offset, the literal as it reads)
    pub lits: Vec<(u32, String)>,
}

/// How far below an object's start the compiler's indexing reaches (`[x-4+ecx*4]`: an indexed displacement only).
const BIAS: i64 = 0x10;
/// The kinds of an original's field: an immediate, a displacement with an index register, a plain displacement or
/// a branch target.
const IMM: u8 = 1;
const INDEXED: u8 = 2;
const PLAIN: u8 = 4;

/// The census input of a function: `bound` our code as bind binds it, `unbound` its count of unbound fields,
/// `theirs` the original's code at `va`.
pub fn census_input(obj: &Obj, code: &FunctionCode, refs: &Refs, bound: &[u8], unbound: usize, theirs: &[u8], va: u32,
                    img: &crate::pe::Image) -> CensusInput {
    let end = code.code_len.unwrap_or(bound.len() as u32);
    let mut ours = vec![];
    let mut fields = std::collections::BTreeSet::new();
    for (k, (off, r)) in code.relocs.iter().enumerate() {
        let o = *off as usize;
        if *off >= end || o + 4 > bound.len() {
            continue;
        }
        let v = u32::from_le_bytes(bound[o..o + 4].try_into().unwrap_or([0; 4]));
        let (to, call) = match r.kind_width() {
            (crate::coff::ABSOLUTE, 4) => (v, false),
            (crate::coff::RELATIVE, 4) => (va.wrapping_add(*off).wrapping_add(4).wrapping_add(v), true),
            _ => continue,
        };
        if to >= 0xf000_0000 {
            continue; // unbound (bind's placeholder addresses)
        }
        fields.insert(to);
        if let (Target::Name { name, delta }, false) = (&refs.targets[k], refs.expect[k].is_empty()) {
            let addend = obj.addend(code.secnum, r);
            let within = addend.wrapping_sub(*delta) as i32 as i64;
            ours.push(BoundRef { off: *off, name: name.clone(), start: (to as i64 - within) as u32, within, call });
        }
    }
    // every 4-byte field of our bound code as well: a number of ours equal to an address of the original's (a
    // flag word that happens to be one) is the same number on both sides
    let ours_code = &bound[..(end as usize).min(bound.len())];
    for x in crate::dis::decode(ours_code, va) {
        fields.extend(fields_in(&x, ours_code, va).into_iter().map(|(v, _)| v).filter(|&v| v < 0xf000_0000));
    }
    let mut their = std::collections::BTreeMap::new();
    for x in crate::dis::decode(theirs, va) {
        for (f, kind) in fields_in(&x, theirs, va) {
            their.entry(f).or_insert((x.addr, 0)).1 |= kind;
        }
    }
    // our literals by their bytes: present when a field of the original's refers to the same bytes anywhere in the
    // function (whatever instruction the alignment pairs it with)
    let mut lits = vec![];
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    for ((off, _), t) in code.relocs.iter().zip(&refs.targets) {
        let Target::Lit { bytes, rule, .. } = t else { continue };
        if *off >= end || !seen.insert(bytes.clone()) {
            continue;
        }
        let present = their.keys().any(|&f| img.in_image(f) && *img.bytes(f, bytes.len()) == **bytes);
        if !present {
            lits.push((*off, lit_text(bytes, rule)));
        }
    }
    CensusInput { ours, fields, theirs: their, unbound, va, len: theirs.len() as u32, lits }
}

/// The 4-byte reference fields of one instruction of `code` (at `va`), as addresses: fields_of on the code's own
/// bytes instead of the image.
fn fields_in(x: &crate::dis::Ins, code: &[u8], va: u32) -> Vec<(u32, u8)> {
    let base = (x.addr - va) as usize;
    let indexed = x.ops.iter().any(|o| o.typ == crate::dis::OpType::Mem && o.index != crate::dis::Reg::None);
    let mut out = vec![];
    for (f, kind) in [(x.disp, if indexed { INDEXED } else { PLAIN }), (x.imm, IMM), (x.imm2, IMM)] {
        let o = base + f.at as usize;
        if let (4, Some(b)) = (f.size, code.get(o..o + 4)) {
            out.push((u32::from_le_bytes([b[0], b[1], b[2], b[3]]), kind));
        }
    }
    if x.branch.size == 4 {
        out.extend(x.target.map(|t| (t, PLAIN)));
    }
    out
}

/// A census difference: an object one side refers to and the other never refers into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CensusDiff {
    /// ours (our relocated field's offset) or the original's (its instruction's offset)
    pub ours: bool,
    pub off: u32,
    pub name: String,
    pub addr: u32,
}

impl CensusDiff {
    pub fn line(&self) -> String {
        if self.ours && self.addr == 0 {
            format!("M.census at +{:#x}: our literal {}; the original's function refers to no such bytes", self.off, self.name)
        } else if self.ours {
            format!("M.census at +{:#x}: ours refers to {} ({:#x}); the original never refers into it", self.off, self.name, self.addr)
        } else {
            format!("M.census at +{:#x} (the original's): the original refers to {} ({:#x}); ours never refers into it", self.off, self.name,
                    self.addr)
        }
    }
}

/// The census: the named objects one side refers to and the other never refers into,
/// whatever the alignment. Ours: an object of our relocations without any field of the original's in its extent
/// (its declared size; one past the end and the indexing bias below its start included; a call: its start). The
/// original's: a field equal to the start φ gives one of our objects (a function, a datum) that none of our
/// references names or holds, checked only when every one of our fields is bound (an unbound one could be it).
pub fn census(inp: &CensusInput, phi: &Phi) -> Vec<CensusDiff> {
    let mut out = vec![];
    let mut seen = std::collections::HashSet::new();
    for b in &inp.ours {
        if !seen.insert(&b.name) {
            continue;
        }
        let refs: Vec<&BoundRef> = inp.ours.iter().filter(|x| x.name == b.name).collect();
        let touched = refs.iter().any(|x| {
            let (start, at) = (x.start as i64, x.start as i64 + x.within);
            if x.call {
                return inp.theirs.contains_key(&(at as u32));
            }
            // the object's bytes (an unsized one: up to our offset's 4 bytes), an immediate up to one more object
            // size past its end (strength reduction's loop pointers and limits, as M.contain), the indexing bias
            // below its start as an indexed displacement
            let end = phi.size_of(&x.name).unwrap_or(0).max(x.within + 4);
            let r = |lo: i64, hi: i64| inp.theirs.range(lo.max(0) as u32..=hi.max(0) as u32);
            r(start.min(at), start + end - 1).next().is_some()
                || r(start + end, start + 2 * end).any(|(_, &(_, k))| k & IMM != 0)
                || r(start - BIAS, start - 1).any(|(_, &(_, k))| k & INDEXED != 0)
        });
        if !touched {
            out.push(CensusDiff { ours: true, off: b.off, name: b.name.clone(), addr: (b.start as i64 + b.within) as u32 });
        }
    }
    for (off, text) in &inp.lits {
        out.push(CensusDiff { ours: true, off: *off, name: text.clone(), addr: 0 });
    }
    if inp.unbound > 0 {
        return out;
    }
    let ours_names: std::collections::HashSet<&str> = inp.ours.iter().map(|b| b.name.as_str()).collect();
    for (&f, &(at, kind)) in &inp.theirs {
        if (inp.va..inp.va.wrapping_add(inp.len)).contains(&f) || inp.fields.contains(&f) {
            continue;
        }
        let names: Vec<String> = phi.at(f as i64).filter(|e| matches!(e.origin, Origin::Source | Origin::Decl | Origin::Lib | Origin::Import))
            .map(|e| e.name.clone()).collect();
        if names.is_empty() || names.iter().any(|n| ours_names.contains(n.as_str())) {
            continue;
        }
        // inside an object one of our references names (a view of it under another name, a field of it): the
        // same extent as our side's check
        // or an immediate up to one more object size past its end (a loop limit: `cmp edi, offset next_object`)
        if inp.ours.iter().any(|b| {
            let end = phi.size_of(&b.name).unwrap_or(0).max(b.within + 4);
            let (lo, f) = (b.start as i64, f as i64);
            !b.call && ((lo..lo + end).contains(&f) || (kind & IMM != 0 && (lo..=lo + 2 * end).contains(&f))) || b.start as i64 == f
        }) {
            continue;
        }
        let mut names = names;
        names.sort();
        names.dedup();
        out.push(CensusDiff { ours: false, off: at - inp.va, name: names.join("|"), addr: f });
    }
    out
}

// ------------------------------------------------------------------------------------------------ the binding, the call set, the witness

/// The bytes of a literal symbol: a floating constant's (`__real@3f800000`, little-endian) or a string's up to
/// its zero; None for any other symbol.
pub(crate) fn literal(obj: &crate::coff::Obj, s: u32) -> Option<Vec<u8>> {
    let sym = obj.symbol_at(s)?;
    match sym.constant()? {
        "float" => {
            let hex = sym.name.rsplit('@').next()?;
            let n = hex.len() / 2;
            (n == 4 || n == 8).then_some(())?;
            Some(u64::from_str_radix(hex, 16).ok()?.to_le_bytes()[..n].to_vec())
        }
        _ => {
            // an uninitialized section (VC6 puts "" in .bss): zeros, the string is its terminator
            let Some(d) = obj.sections.get(sym.secnum as usize)?.data.as_ref() else { return Some(vec![0]) };
            let lit = d.get(sym.value as usize..)?;
            Some(lit[..lit.iter().position(|&c| c == 0).map(|z| z + 1).unwrap_or(lit.len())].to_vec())
        }
    }
}

/// Our function's code with each relocated field holding the address its object has in the original: φ's where φ
/// knows our symbol (the reference check compares it with the original's field); a literal, or a
/// symbol φ says nothing about (open), the address the original's field holds at its aligned sites (`sites`),
/// the same at every one, a literal only where the original holds its bytes (and, where φ gives a datum of ours
/// there, in read-only data);
/// any other symbol an address the original cannot hold. Returns the code and how many relocations stayed unbound.
pub fn bind(obj: &crate::coff::Obj, code: &crate::coff::FunctionCode, img: &crate::pe::Image, va: u32,
            sites: &[Site], refs: &Refs, phi: &Phi) -> (Vec<u8>, usize) {
    let (cd, _) = code.code();
    let mut bound: HashMap<u32, Option<u32>> = HashMap::new();
    let mut by_phi: BTreeSet<u32> = BTreeSet::new();
    // per symbol: what it refers to and φ's addresses (its first relocation's)
    let mut targets: HashMap<u32, (&Target, &[i64])> = HashMap::new();
    for (k, (_, r)) in code.relocs.iter().enumerate() {
        targets.entry(r.symbol_index).or_insert((&refs.targets[k], &refs.expect[k]));
    }
    // φ first: the symbol's address there (of several, the one an aligned site of the original refers to)
    for (&s, &(t, expect)) in &targets {
        let Target::Name { delta, .. } = t else { continue };
        let Some(&first) = expect.first() else { continue };
        let seen = sites.iter().filter(|x| code.relocs[x.k].1.symbol_index == s).find_map(|x| {
            let a = x.to.wrapping_sub(obj.addend(code.secnum, &code.relocs[x.k].1)).wrapping_add(*delta);
            expect.contains(&(a as i64)).then_some(a as i64)
        });
        bound.insert(s, Some((seen.unwrap_or(first) as u32).wrapping_sub(*delta)));
        by_phi.insert(s);
    }
    // the rest learn from the aligned sites
    for x in sites {
        let r = &code.relocs[x.k].1;
        let s = r.symbol_index;
        if by_phi.contains(&s) {
            continue;
        }
        let a = x.to.wrapping_sub(obj.addend(code.secnum, r));
        let ok = match targets.get(&s).map(|t| t.0) {
            Some(Target::Lit { bytes, delta, .. }) => {
                let at = a.wrapping_add(*delta);
                // where φ names a datum the literal binds only in read-only data: there the datum holds these bytes for
                // good (a variable may change, and the original reads it)
                img.in_image(at) && *img.bytes(at, bytes.len()) == **bytes
                    && (datum_at(phi, at as i64).is_none() || img.section_of(at).is_some_and(|x| !x.writable()))
            }
            // a label of our own section (a switch table): the tables compare checks it
            _ => true,
        };
        let e = bound.entry(s).or_insert(Some(a));
        if *e != Some(a) || !ok {
            *e = None; // two addresses for one symbol, or a literal's other bytes: no binding
        }
    }
    // two learned symbols at one address: an aligned site paired a call or a load with another one (reordered
    // calls); neither binding is trusted (a symbol's name: one literal or function may be referenced through two
    // symbol entries). φ's addresses stand: two names of one address are an alias.
    let name = |s: u32| obj.symbol_at(s).map(|x| x.name.clone());
    let mut by: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&s, a) in &bound {
        if let Some(a) = a {
            by.entry(*a).or_default().push(s);
        }
    }
    for v in by.into_values().filter(|v| v.iter().map(|&s| name(s)).collect::<BTreeSet<_>>().len() > 1) {
        for s in v.into_iter().filter(|s| !by_phi.contains(s)) {
            bound.insert(s, None);
        }
    }
    let mut out = cd.to_vec();
    let mut unbound = 0;
    for (off, r) in &code.relocs {
        let o = *off as usize;
        if o + 4 > out.len() {
            continue;
        }
        let s = match bound.get(&r.symbol_index).copied().flatten() {
            Some(s) => s,
            None => {
                unbound += 1;
                0xf000_0000u32.wrapping_add(r.symbol_index.wrapping_mul(0x100))
            }
        };
        let addend = obj.addend(code.secnum, r);
        let v = match r.kind_width().0 {
            crate::coff::ABSOLUTE => s.wrapping_add(addend),
            crate::coff::RELATIVE => s.wrapping_add(addend).wrapping_sub(va + *off + 4),
            _ => continue,
        };
        out[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    (out, unbound)
}

/// What one side does that no allocation, layout or order explains: a call (direct, through an absolute address,
/// a jump out of the function) or a store to an absolute address the other side never refers to.
#[derive(Clone, Debug, PartialEq)]
pub struct Witness {
    /// true: ours does it and the original does not
    pub ours: bool,
    /// the instruction's address
    pub at: u32,
    /// "calls" or "stores to"
    pub what: &'static str,
    /// the callee's or the store's address
    pub addr: u32,
}

/// How near an address the other side must refer to for a store to count as explained: an address kept in a
/// register (`mov eax, offset G` ... `mov [eax + 8], ecx`) refers to the object's start, not the field's.
const NEAR: u32 = 0x1000;

/// The calls and absolute stores one side reaches (from its entry; a switch's cases are not followed: fewer
/// witnesses, never false ones), and every address it refers to anywhere (each instruction of the linear
/// decode: an immediate, a displacement, a branch target).
fn acts(code: &[u8], va: u32) -> (Vec<(u32, &'static str, u32)>, BTreeSet<u32>) {
    let ins = dis::decode(code, va);
    let mut refs = BTreeSet::new();
    for i in &ins {
        refs.extend(i.target);
        for o in &i.ops {
            match o.typ {
                dis::OpType::Imm if o.size == 4 => { refs.insert(o.imm as u32); }
                dis::OpType::Mem => { refs.insert(o.disp as u32); }
                _ => {}
            }
        }
    }
    let mut out = reached(&ins, va, va + code.len() as u32);
    out.sort();
    (out, refs)
}

/// Walks the instructions from the entry: each call (direct, through an absolute address), each jump out of the
/// function (a tail call, `jmp [abs]` an import's) as "calls", each write to an absolute address as "stores to",
/// as (instruction address, what, address). A switch's cases are not followed.
fn reached(ins: &[dis::Ins], va: u32, end: u32) -> Vec<(u32, &'static str, u32)> {
    const WRITES: &[&str] = &["mov", "add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol",
                              "ror", "xchg", "fst", "fstp", "fist", "fistp", "pop", "seta", "setae", "setb", "setbe",
                              "sete", "setne", "setg", "setge", "setl", "setle", "sets", "setns"];
    let at: HashMap<u32, usize> = ins.iter().enumerate().map(|(k, i)| (i.addr, k)).collect();
    let mut seen = BTreeSet::new();
    let mut todo = vec![va];
    let mut out = vec![];
    while let Some(a) = todo.pop() {
        let Some(&k) = at.get(&a) else { continue };
        if !seen.insert(a) {
            continue;
        }
        let i = &ins[k];
        let abs = i.ops.first().filter(|o| o.typ == dis::OpType::Mem && o.base == dis::Reg::None && o.index == dis::Reg::None)
                   .map(|o| o.disp as u32);
        let next = i.addr + i.size;
        match i.flow {
            Flow::Call => {
                if let Some(t) = i.target.or(abs) {
                    out.push((i.addr, "calls", t));
                }
                todo.push(next);
            }
            Flow::Jump => match i.target {
                Some(t) if va <= t && t < end => todo.push(t),
                Some(t) => out.push((i.addr, "calls", t)),
                None => {}
            },
            Flow::CondJump => todo.extend(i.target.into_iter().chain([next])),
            Flow::Next => {
                // the destination of a writing instruction
                if let Some(d) = abs.filter(|_| WRITES.contains(&i.mn)) {
                    out.push((i.addr, "stores to", d));
                }
                todo.push(next);
            }
            Flow::IndirectJump if abs.is_some() => out.push((i.addr, "calls", abs.unwrap())),
            _ => {}
        }
    }
    out
}

/// The call set of one side (the one witness reads): each callee it reaches from its entry with how often,
/// a tail `jmp` to a symbol and a `jmp [abs]` counted as calls.
pub fn calls(code: &[u8], va: u32) -> BTreeMap<u32, usize> {
    let mut m = BTreeMap::new();
    for (_, what, t) in reached(&dis::decode(code, va), va, va + code.len() as u32) {
        if what == "calls" {
            *m.entry(t).or_default() += 1;
        }
    }
    m
}

/// The callees our function (bound: bind) and the original's call a different number of times, as (callee, ours,
/// the original's), and how many of our calls go to a symbol bind could not place (left out: any of the
/// original's callees could be theirs).
pub fn calls_differ(ours: &[u8], theirs: &[u8], va: u32) -> (Vec<(u32, usize, usize)>, usize) {
    let (ca, cb) = (calls(ours, va), calls(theirs, va));
    let unbound = ca.range(0xf000_0000..).map(|(_, n)| n).sum();
    let keys: BTreeSet<u32> = ca.keys().chain(cb.keys()).copied().filter(|&t| t < 0xf000_0000).collect();
    let diff = keys.into_iter().map(|t| (t, ca.get(&t).copied().unwrap_or(0), cb.get(&t).copied().unwrap_or(0)))
                   .filter(|&(_, a, b)| a != b).collect();
    (diff, unbound)
}

/// A concrete difference between our function (bound: bind) and the original's: a callee or a stored global
/// address one side has and the other never refers to (for a store: within NEAR). The original's side is
/// checked only when every one of our relocations is bound (an unbound one could be the address it names).
pub fn witness(ours: &[u8], theirs: &[u8], va: u32, unbound: usize) -> Option<Witness> {
    let (aa, ra) = acts(ours, va);
    let (ab, rb) = acts(theirs, va);
    let near = |r: &BTreeSet<u32>, what: &str, x: u32| if what == "calls" { r.contains(&x) } else { r.range(x.saturating_sub(NEAR)..=x.saturating_add(NEAR)).next().is_some() };
    let ours_only = aa.iter().find(|&&(_, what, x)| x < 0xf000_0000 && !near(&rb, what, x));
    let theirs_only = ab.iter().find(|&&(_, what, x)| unbound == 0 && !near(&ra, what, x));
    ours_only.map(|&(at, what, addr)| Witness { ours: true, at, what, addr })
             .or(theirs_only.map(|&(at, what, addr)| Witness { ours: false, at, what, addr }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::testpe::{build_relocated, build_with, BASE, DATA, TEXT};
    use serde_json::json;
    use std::rc::Rc;

    const VA: u32 = BASE + TEXT;
    const A: u32 = BASE + DATA;
    const B: u32 = BASE + DATA + 4;
    const C: u32 = BASE + DATA + 8;

    #[test]
    fn text_and_float() {
        assert_eq!(text_of(b"a\\b\n\0"), "\"a\\\\b\\n\"");
        assert_eq!(float_text(&50.0f32.to_le_bytes()), "50.0");
        assert_eq!(float_text(&(-0.5f64).to_le_bytes()), "-0.5");
        assert_eq!(lit_text(&1.0f32.to_le_bytes(), "M10"), "1.0 (__real@3f800000)");
    }

    /// Our f: `mov eax, [g_a]; mov ecx, [g_b]; fld [__real@3f800000]; mov eax, [g_c]; ret`, every field relocated.
    fn ours() -> (Obj, FunctionCode) {
        let code = [0xa1u8, 0, 0, 0, 0, 0x8b, 0x0d, 0, 0, 0, 0, 0xd9, 0x05, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0xc3];
        let relocs = [(1u32, 2u32, 6u16), (7, 3, 6), (13, 4, 6), (18, 5, 6)];
        let syms = [(".text", 0, 1, 3), ("_f", 0, 1, 2), ("_g_a", 0, 0, 2), ("_g_b", 0, 0, 2), ("__real@3f800000", 0, 0, 2), ("_g_c", 0, 0, 2)];
        let obj = Obj::parse(&crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap();
        let code = obj.function_code(obj.function_index()["f"]);
        (obj, code)
    }

    /// The original: our instructions with these addresses in the first three fields and g_c's, 1.0 at +0x40 and
    /// 2.0 at +0x44.
    fn image(a: u32, b: u32, f: u32) -> crate::pe::Image {
        let mut t = vec![0xa1u8];
        t.extend(a.to_le_bytes());
        t.extend([0x8b, 0x0d]);
        t.extend(b.to_le_bytes());
        t.extend([0xd9, 0x05]);
        t.extend(f.to_le_bytes());
        t.push(0xa1);
        t.extend(C.to_le_bytes());
        t.push(0xc3);
        t.resize(0x40, 0xcc);
        t.extend(1.0f32.to_le_bytes());
        t.extend(2.0f32.to_le_bytes());
        t.resize(0x60, 0xcc);
        crate::pe::Image::parse(build_relocated(&t, &[TEXT + 1, TEXT + 7, TEXT + 13, TEXT + 18])).unwrap()
    }

    /// φ: g_a and g_b at their addresses (address comments), and these names; g_c has none.
    fn phi(extra: &[(u32, &str)]) -> Phi {
        let claim = |lo: u32, n: &str| {
            let v = json!({"name": n, "origin": "source"});
            let mut text = String::new();
            crate::store::canon(&mut text, &v);
            Rc::new(crate::store::Claim { id: lo as i64, rule: Rc::from("L.src"), lo: lo as i64, hi: lo as i64 + 1, text, value: v,
                                          support: crate::store::DECLARED, by: "t".into(), reason: None })
        };
        let mut cs = vec![claim(A, "g_a"), claim(B, "g_b")];
        cs.extend(extra.iter().map(|&(a, n)| claim(a, n)));
        Phi::new(&cs, &[])
    }

    fn run(img: &crate::pe::Image, phi: &Phi) -> Check {
        let (obj, code) = ours();
        let refs = Refs::new(&obj, &code, phi);
        check(&obj, &code, img, &sites_matched(&code, img, VA), &refs, phi)
    }

    /// Register-rotated hunks paired `call _strupr` with the original's `call sprintf` although both sides make the
    /// same calls (bug report false-m8-from-misaligned-calls): the call sequences settle it, also when a call
    /// through a register stands between them (that made the sequence unknown, the M8 stayed).
    #[test]
    fn misaligned_calls_settle_through_indirect_calls() {
        // ours: call _g_a; call eax; call _g_b; ret
        let code = [0xe8u8, 0, 0, 0, 0, 0xff, 0xd0, 0xe8, 0, 0, 0, 0, 0xc3];
        let relocs = [(1u32, 2u32, 0x14u16), (8, 3, 0x14)];
        let syms = [(".text", 0, 1, 3), ("_f", 0, 1, 2), ("_g_a", 0, 0, 2), ("_g_b", 0, 0, 2)];
        let obj = Obj::parse(&crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap();
        let code = obj.function_code(obj.function_index()["f"]);
        let theirs = |x: u32, y: u32| {
            let mut t = vec![0xe8u8];
            t.extend(x.wrapping_sub(VA + 5).to_le_bytes());
            t.extend([0xff, 0xd0, 0xe8]);
            t.extend(y.wrapping_sub(VA + 12).to_le_bytes());
            t.push(0xc3);
            t.resize(0x60, 0xcc);
            crate::pe::Image::parse(build_with(None, Some(&t))).unwrap()
        };
        let p = phi(&[]);
        let refs = Refs::new(&obj, &code, &p);
        // the same calls; the alignment paired our first call with the original's second
        let img = theirs(A, B);
        let sites = vec![Site { k: 0, ins: VA, to: B, field: VA + 1, exact: true, near: vec![] }, Site { k: 1, ins: VA + 7, to: B, field: VA + 8, exact: true, near: vec![] }];
        let c = check(&obj, &code, &img, &sites, &refs, &p);
        assert_eq!(c.differs().count(), 1);
        assert_eq!(c.settle_calls(&obj, &code, &refs, &img.read(VA, 13), VA).differs().count(), 0);
        // the calls swapped: a difference of the sequence, it stays
        let img = theirs(B, A);
        let c = check(&obj, &code, &img, &sites_matched(&code, &img, VA), &refs, &p);
        assert_eq!(c.differs().count(), 2);
        assert_eq!(c.settle_calls(&obj, &code, &refs, &img.read(VA, 13), VA).differs().count(), 2);
    }

    #[test]
    fn a_byte_match_checks_every_reference_through_phi() {
        // every field where φ puts our object, the constant's bytes where the original's field refers: byte; g_c
        // has no φ: open and listed, not failing
        let (img, p) = (image(A, B, VA + 0x40), phi(&[]));
        let c = run(&img, &p);
        assert_eq!(c.differs().count(), 0);
        assert_eq!(c.open().map(|r| r.ours.as_str()).collect::<Vec<_>>(), ["g_c"]);
        assert!(c.open_lines(&p, VA)[0].starts_with("M8 at +0x11: g_c has no address in φ"), "{:?}", c.open_lines(&p, VA));
        assert_eq!(crate::grade::code_grade(true, &c), "byte");
        // the original's field is where φ names our symbol decorated (a library function, an import's slot): checked
        // by the name, not open; another name there stays open
        for n in ["_g_c", "_g_c@4", "__imp__g_c@8"] {
            let c = run(&img, &phi(&[(C, n)]));
            assert_eq!((c.open().count(), c.differs().count()), (0, 0), "{n}");
        }
        assert_eq!(run(&img, &phi(&[(C, "_g_d")])).open().count(), 1);
        assert!(!same_symbol("g_c", "_g_cd") && !same_symbol("", "_") && same_symbol("strupr", "_strupr"));
        // the two loads swapped (a match-base report: v1a4 / v1a0, the bytes equal at this layout): two concrete
        // differences naming both targets; draft
        let c = run(&image(B, A, VA + 0x40), &p);
        assert!(c.differs().all(|r| r.rule == "M8"));
        let lines = c.lines(&p, VA, None);
        assert_eq!(lines[0], format!("M8 at +0x0: ours refers to g_a ({A:#x}), the original's field to {B:#x} (g_b)"));
        assert_eq!(lines.len(), 2);
        assert_eq!(crate::grade::code_grade(true, &c), "draft");
        assert_eq!(c.refs[0].pair(), format!("g_a {A:#x} | {B:#x}"));
    }

    #[test]
    fn a_literal_is_checked_by_its_bytes_and_is_no_datum() {
        let p = phi(&[]);
        // the original's constant is 2.0: a meaning difference
        let c = run(&image(A, B, VA + 0x44), &p);
        assert!(c.differs().count() > 0 && c.differs().all(|r| r.rule != "M8"));
        assert_eq!(c.lines(&p, VA, None), [format!("M10 at +0xb: our constant 1.0 (__real@3f800000) where the original's field refers to 2.0 at {:#x}",
                                                   VA + 0x44)]);
        assert_eq!(crate::grade::code_grade(true, &c), "draft");
        // the bytes agree, but φ gives the address one of our data objects: the original loads the datum, or the
        // datum is a literal of the original's: open (no binding), listed
        let p = phi(&[(VA + 0x40, "one")]);
        let c = run(&image(A, B, VA + 0x40), &p);
        assert_eq!(c.refs[0].state, State::Datum("one".into()));
        assert_eq!(c.differs().count(), 0);
        assert!(c.open_lines(&p, VA)[0].contains("where the original refers to the datum one at"));
        // a placeholder name is no datum (a pooled literal the layout has not explained yet)
        let p = phi(&[(VA + 0x40, "net_Unk10001040")]);
        assert_eq!(run(&image(A, B, VA + 0x40), &p).differs().count(), 0);
    }

    /// Containment: `mov eax, [g_a+0x10]` and `mov eax, offset g_b+9` lie outside the 4-byte objects (one past the end
    /// is inside); `mov eax, [g_c-4+ecx*4]` is the compiler's indexing and `cmp esi, offset g_b+6` a loop pointer
    /// one element past the end, not checked.
    #[test]
    fn a_reference_outside_its_declared_object_is_listed() {
        let code = [0xa1u8, 0x10, 0, 0, 0, 0xb8, 0x09, 0, 0, 0, 0x8b, 0x04, 0x8d, 0xfc, 0xff, 0xff, 0xff, 0xa1, 0x04, 0, 0, 0, 0x81, 0xfe, 0x06, 0, 0, 0,
                    0xc3];
        let relocs = [(1u32, 2u32, 6u16), (6, 3, 6), (13, 4, 6), (18, 2, 6), (24, 3, 6)];
        let syms = [(".text", 0, 1, 3), ("_f", 0, 1, 2), ("_g_a", 0, 0, 2), ("_g_b", 0, 0, 2), ("_g_c", 0, 0, 2)];
        let obj = Obj::parse(&crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap();
        let code = obj.function_code(obj.function_index()["f"]);
        let claim = |lo: u32, n: &str| {
            let v = json!({"name": n, "origin": "source", "size": 4});
            Rc::new(crate::store::Claim { id: lo as i64, rule: Rc::from("L.src"), lo: lo as i64, hi: lo as i64 + 1, text: String::new(), value: v,
                                          support: crate::store::DECLARED, by: "t".into(), reason: None })
        };
        let p = Phi::new(&[claim(A, "g_a"), claim(B, "g_b"), claim(C, "g_c")], &[]);
        let refs = Refs::new(&obj, &code, &p);
        let got: Vec<(u32, &str, i64, bool)> = refs.outside.iter().map(|o| (o.off, o.name.as_str(), o.within, o.imm)).collect();
        assert_eq!(got, [(1, "g_a", 0x10, false), (6, "g_b", 9, true)]);
        assert!(refs.outside[0].line().starts_with("M.contain at +0x1: &g_a + 0x10 (an absolute memory operand) lies outside g_a (4 bytes, declared)"),
                "{}", refs.outside[0].line());
    }

    #[test]
    fn the_alignment_lines_up_the_same_sites_and_bind_takes_phi() {
        let (obj, code) = ours();
        let img = image(B, A, VA + 0x40);
        let p = phi(&[]);
        let fills: std::collections::HashSet<Vec<u8>> = [vec![0xccu8]].into_iter().collect();
        let range = (img.base as i64, img.end() as i64);
        let (cd, cm) = code.code();
        let la = crate::x86::strip_fill(crate::x86::listing(cd, VA, Some(cm), range, &fills));
        let lb = crate::x86::strip_fill(crate::x86::listing(&img.read(VA, 0x17), VA, None, range, &fills));
        let aligned = sites_aligned(&code, &img, VA, &la, &lb);
        assert_eq!(aligned, sites_matched(&code, &img, VA));
        assert!(aligned.iter().all(|s| s.exact));
        // the binding: φ's addresses whatever the original's swapped fields hold; the literal and g_c
        // (no φ: open) where the original's field refers
        let refs = Refs::new(&obj, &code, &p);
        let (bound, unbound) = bind(&obj, &code, &img, VA, &aligned, &refs, &p);
        let at = |o: usize| u32::from_le_bytes(bound[o..o + 4].try_into().unwrap());
        assert_eq!((at(1), at(7), at(13), at(18), unbound), (A, B, VA + 0x40, C, 0));
        // φ names a datum where the constant lies: read-only data holds these bytes for good, the literal binds
        let p = phi(&[(VA + 0x40, "one")]);
        let refs = Refs::new(&obj, &code, &p);
        let (bound, unbound) = bind(&obj, &code, &img, VA, &aligned, &refs, &p);
        assert_eq!((u32::from_le_bytes(bound[13..17].try_into().unwrap()), unbound), (VA + 0x40, 0));
    }

    /// The census of our f against an original whose first two fields hold `a` and `b`.
    fn census_of(a: u32, b: u32, p: &Phi) -> Vec<CensusDiff> {
        let (obj, code) = ours();
        let img = image(a, b, VA + 0x40);
        let refs = Refs::new(&obj, &code, p);
        let sites = sites_matched(&code, &img, VA);
        let (bound, unbound) = bind(&obj, &code, &img, VA, &sites, &refs, p);
        census(&census_input(&obj, &code, &refs, &bound, unbound, &img.read(VA, 0x17), VA, &img), p)
    }

    #[test]
    fn the_census_tells_crossed_references_from_another_object() {
        // the loads swapped: M8 names both sites, but both sides refer to g_a and g_b: no census difference
        let p = phi(&[]);
        assert_eq!(census_of(B, A, &p), []);
        assert_eq!(census_of(A, B, &p), []);
        // the original loads g_d where ours loads g_b: ours refers to g_b, the original never does; the original
        // refers to g_d, ours never does
        let d = BASE + DATA + 0x20;
        let p = phi(&[(d, "g_d")]);
        let got = census_of(A, d, &p);
        assert_eq!(got, [CensusDiff { ours: true, off: 7, name: "g_b".into(), addr: B }, CensusDiff { ours: false, off: 5, name: "g_d".into(), addr: d }],
                   "{got:?}");
        assert_eq!(got[0].line(), format!("M.census at +0x7: ours refers to g_b ({B:#x}); the original never refers into it"));
        // a neighbour 4 bytes below is no reference into the object (g_Width / g_Height)
        let p = phi(&[]);
        assert_eq!(census_of(A, A, &p).iter().map(|c| (c.ours, c.name.as_str())).collect::<Vec<_>>(), [(true, "g_b")]);
    }

    /// The noted lines of our f against an original whose first two fields hold `a` and `b`.
    fn noted(a: u32, b: u32, p: &Phi) -> Vec<String> {
        let (obj, code) = ours();
        let img = image(a, b, VA + 0x40);
        let refs = Refs::new(&obj, &code, p);
        let sites = sites_matched(&code, &img, VA);
        let (bound, unbound) = bind(&obj, &code, &img, VA, &sites, &refs, p);
        let inp = census_input(&obj, &code, &refs, &bound, unbound, &img.read(VA, 0x17), VA, &img);
        assert_eq!(census(&inp, p), []);
        check(&obj, &code, &img, &sites, &refs, p).lines_noted(p, VA, None, &inp)
    }

    #[test]
    fn crossed_is_both_sides_referring_to_both_addresses() {
        // the loads swapped: each side refers to both addresses
        let p = phi(&[]);
        let got = noted(B, A, &p);
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|l| l.ends_with(CROSSED)), "{got:?}");
        // one object, the index shifted by an element (ours g_t[1] / g_t[2], the original's g_t[0] / g_t[1]): the
        // census finds g_t on both sides, the addresses are not the same two
        let (obj, code) = {
            let code = [0xa1u8, 4, 0, 0, 0, 0x8b, 0x0d, 8, 0, 0, 0, 0xc3];
            let relocs = [(1u32, 2u32, 6u16), (7, 2, 6)];
            let syms = [(".text", 0, 1, 3), ("_f", 0, 1, 2), ("_g_t", 0, 0, 2)];
            let obj = Obj::parse(&crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap();
            let code = obj.function_code(obj.function_index()["f"]);
            (obj, code)
        };
        let mut t = vec![0xa1u8];
        t.extend(A.to_le_bytes());
        t.extend([0x8b, 0x0d]);
        t.extend((A + 4).to_le_bytes());
        t.push(0xc3);
        t.resize(0x60, 0xcc);
        let img = crate::pe::Image::parse(build_relocated(&t, &[TEXT + 1, TEXT + 7])).unwrap();
        let v = json!({"name": "g_t", "origin": "source", "size": 0x40});
        let p = Phi::new(&[Rc::new(crate::store::Claim { id: 1, rule: Rc::from("L.src"), lo: A as i64, hi: A as i64 + 1, text: String::new(), value: v,
                                                         support: crate::store::DECLARED, by: "t".into(), reason: None })], &[]);
        let refs = Refs::new(&obj, &code, &p);
        let sites = sites_matched(&code, &img, VA);
        let (bound, unbound) = bind(&obj, &code, &img, VA, &sites, &refs, &p);
        let inp = census_input(&obj, &code, &refs, &bound, unbound, &img.read(VA, 0xc), VA, &img);
        assert_eq!(census(&inp, &p), []);
        let got = check(&obj, &code, &img, &sites, &refs, &p).lines_noted(&p, VA, None, &inp);
        assert_eq!(got, [format!("M8 at +0x0: ours refers to g_t+0x4 ({:#x}), the original's field to {A:#x} (g_t) (not crossed: ours never refers to {A:#x})", A + 4),
                         format!("M8 at +0x5: ours refers to g_t+0x8 ({:#x}), the original's field to {:#x} (g_t+0x4) (not crossed: the original's function \
                                  never refers to {:#x})", A + 8, A + 4, A + 8)]);
    }

    /// `and eax, offset g_a + 0x10` uses an address as a number; `mov eax, offset g_a + 0x10` and `and eax, offset g_a`
    /// do not.
    #[test]
    fn an_address_used_as_a_number_is_listed() {
        let code = [0x25u8, 0x10, 0, 0, 0, 0xb8, 0x10, 0, 0, 0, 0x25, 0, 0, 0, 0, 0xc3];
        let relocs = [(1u32, 2u32, 6u16), (6, 2, 6), (11, 2, 6)];
        let syms = [(".text", 0, 1, 3), ("_f", 0, 1, 2), ("_g_a", 0, 0, 2)];
        let obj = Obj::parse(&crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap();
        let code = obj.function_code(obj.function_index()["f"]);
        let p = phi(&[]);
        let refs = Refs::new(&obj, &code, &p);
        assert_eq!(refs.numeric, [Numeric { off: 1, name: "g_a".into(), within: 0x10, mn: "and" }]);
        assert!(refs.numeric[0].line(&[A as i64]).starts_with(&format!("M.addrnum at +0x1: `and` with &g_a + 0x10 ({:#x} at the original's layout)", A + 0x10)),
                "{}", refs.numeric[0].line(&[A as i64]));
    }
    /// `mov eax, offset g_a + 0x10` against an original whose field holds the same value: an address when the image
    /// relocates the field, a number (M.addrconst, the grade draft) when it does not; `mov eax, fs:[__except_list]`
    /// (an absolute symbol: no base relocation in any link) is no such reference.
    #[test]
    fn our_address_where_the_original_has_a_number_is_a_difference() {
        let code = [0xb8u8, 0x10, 0, 0, 0, 0x64, 0xa1, 0, 0, 0, 0, 0xc3];
        let relocs = [(1u32, 2u32, 6u16), (7, 3, 6)];
        let syms = [(".text", 0, 1, 3), ("_f", 0, 1, 2), ("_g_a", 0, 0, 2), ("__except_list", 0, -1, 2)];
        let obj = Obj::parse(&crate::coff::testlib::code_obj(&code, &relocs, &syms)).unwrap();
        let code = obj.function_code(obj.function_index()["f"]);
        let mut t = vec![0xb8u8];
        t.extend((A + 0x10).to_le_bytes());
        t.extend([0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
        t.resize(0x60, 0xcc);
        let p = phi(&[(0, "__except_list")]);
        let refs = Refs::new(&obj, &code, &p);
        let run = |relocated: &[u32]| {
            let img = crate::pe::Image::parse(build_relocated(&t, relocated)).unwrap();
            check(&obj, &code, &img, &sites_matched(&code, &img, VA), &refs, &p)
        };
        // the original relocates the field: the reference agrees
        let c = run(&[TEXT + 1]);
        assert_eq!((c.differs().count(), crate::grade::code_grade(true, &c)), (0, "byte"));
        // it does not: the original's 0x10002010 is a number; equal bytes at this layout only
        let c = run(&[]);
        assert_eq!(c.differs().map(|r| r.rule).collect::<Vec<_>>(), ["M.addrconst"]);
        assert_eq!(crate::grade::code_grade(true, &c), "draft");
        assert_eq!(c.lines(&p, VA, None), [format!("M.addrconst at +0x0: ours relocates &g_a + 0x10 ({:#x} at φ's address), the original's field \
                                                    holds the number {:#x} (no base relocation there); the bytes match at this layout only: write the number",
                                                   A + 0x10, A + 0x10)]);
        // without a table: a value outside the image is a number, one inside (one past the end too) undecided
        assert_eq!(holds_number(None, 0xff_0000, 0x40_0000, 0x80_0000), Some(false));
        assert_eq!(holds_number(None, 0x80_0000, 0x40_0000, 0x80_0000), None);
        assert_eq!(holds_number(Some(true), 0xff_0000, 0x40_0000, 0x80_0000), None);
        assert_eq!(holds_number(Some(false), 0x50_0000, 0x40_0000, 0x80_0000), Some(true));
    }

    #[test]
    fn call_set_counts_both_sides() {
        let va = 0x401000;
        // call 0x500000; call 0x500000; ret
        let twice = [0xe8, 0xfb, 0xef, 0x0f, 0x00, 0xe8, 0xf6, 0xef, 0x0f, 0x00, 0xc3];
        // call 0x500000; jmp 0x600000 (a tail call)
        let tail = [0xe8, 0xfb, 0xef, 0x0f, 0x00, 0xe9, 0xf6, 0xef, 0x1f, 0x00];
        assert_eq!(calls(&tail, va), BTreeMap::from([(0x500000, 1), (0x600000, 1)]));
        assert_eq!(calls_differ(&twice, &tail, va), (vec![(0x500000, 2, 1), (0x600000, 0, 1)], 0));
        assert_eq!(calls_differ(&tail, &tail, va), (vec![], 0));
        // call 0xf0000100 (a symbol bind could not place): left out, counted
        let unplaced = [0xe8, 0xfb, 0xf0, 0xbf, 0xef, 0xc3];
        assert_eq!(calls_differ(&unplaced, &[0xc3], va), (vec![], 1));
    }

    /// `fld qword ptr [A]; jmp _ftol`: the tail call converts st0, so another constant is another result
    /// (seen: the mutants of a `fadd [g_Half]; jmp _ftol` proved equal).
    #[test]
    fn witnesses() {
        let va = 0x401000;
        let call = [0xe8, 0xfb, 0xef, 0x0f, 0x00, 0xc3]; // call 0x500000; ret
        let ret = [0xc3];
        let w = |ours: bool, what, addr| Some(Witness { ours, at: va, what, addr });
        assert_eq!(witness(&call, &ret, va, 0), w(true, "calls", 0x500000));
        assert_eq!(witness(&ret, &call, va, 0), w(false, "calls", 0x500000));
        // an unbound relocation of ours could be the callee
        assert_eq!(witness(&ret, &call, va, 1), None);
        // mov eax, 0x500000; call eax: the callee kept in a register
        let reg = [0xb8, 0x00, 0x00, 0x50, 0x00, 0xff, 0xd0, 0xc3];
        assert_eq!((witness(&call, &reg, va, 0), witness(&reg, &call, va, 0)), (None, None));
        // mov dword ptr [0x600010], 1 against mov eax, 0x600000; mov dword ptr [eax + 0x10], 1: the object's start
        let store = [0xc7, 0x05, 0x10, 0x00, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc3];
        let field = [0xb8, 0x00, 0x00, 0x60, 0x00, 0xc7, 0x40, 0x10, 0x01, 0x00, 0x00, 0x00, 0xc3];
        assert_eq!((witness(&store, &field, va, 0), witness(&field, &store, va, 0)), (None, None));
        assert_eq!(witness(&store, &ret, va, 0), w(true, "stores to", 0x600010));
        // a load is no store: cmp dword ptr [0x600010], 1
        let cmp = [0x83, 0x3d, 0x10, 0x00, 0x60, 0x00, 0x01, 0xc3];
        assert_eq!(witness(&cmp, &ret, va, 0), None);
    }
}
