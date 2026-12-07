//! The import area of the full link (link.rs): the import libraries' hints patched to the image's own, and after the
//! link every DLL's address table compared with the image's (a fact of the report, nothing is changed).
//!
//! LINK 6 lays the hint/name table out in pull order (which the library order on the command line settles) and sorts
//! the address tables (.idata$5 / .idata$4) by module name with qsort: the order inside one DLL's block is a
//! function of every contribution of the link, the imports /OPT:REF drops later included. The declared toolchain's
//! LINK.EXE sorts with VC6 LIBC's own qsort, not the host msvcrt's, so the order depends on the inputs alone: an
//! order that differs from the image's is a difference of the import set or the library set, and it is reported.

use crate::pe::Import;
use std::collections::{HashMap, HashSet};

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}

/// The name a short import member imports, by its name type: (symbol, name type, hint) -> the import name, None for
/// an import by ordinal.
pub fn short_import_name(symbol: &str, name_type: u16) -> Option<String> {
    let stripped = symbol.trim_start_matches(['?', '@', '_']);
    match name_type {
        0 => None,
        1 => Some(symbol.to_string()),
        2 => Some(stripped.to_string()),
        3 => Some(stripped.split('@').next().unwrap_or("").to_string()),
        _ => Some(symbol.to_string()),
    }
}

/// The short import members of an archive: (data offset in the archive, import name, symbol).
fn short_members(lib: &[u8]) -> Vec<(usize, Option<String>, String)> {
    let mut out = vec![];
    if lib.len() < 8 || &lib[..8] != b"!<arch>\n" {
        return out;
    }
    let mut i = 8usize;
    while i + 60 <= lib.len() {
        let Some(size) = std::str::from_utf8(&lib[i + 48..i + 58]).ok().and_then(|s| s.trim().parse::<usize>().ok()) else { break };
        let d = i + 60;
        if d + 20 <= lib.len() && crate::coff::is_import_member(&lib[d..]) {
            let end = (d + size).min(lib.len());
            let sym: String = lib[d + 20..end].split(|&c| c == 0).next().unwrap_or(&[]).iter().map(|&c| c as char).collect();
            let typ = u16_at(lib, d + 18) >> 2 & 7;
            out.push((d, short_import_name(&sym, typ), sym));
        }
        i += 60 + size + (size & 1);
    }
    out
}

/// The archive with the hint of every short import member whose name the image imports set to the image's hint:
/// (the bytes, the number of hints changed, the imported names no short member imports).
pub fn patch_hints(lib: &[u8], imports: &[&Import]) -> (Vec<u8>, usize, Vec<String>) {
    let mut out = lib.to_vec();
    let want: HashMap<&str, u16> = imports.iter().filter_map(|i| Some((i.name.as_deref()?, i.hint.unwrap_or(0)))).collect();
    let mut found: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut changed = 0;
    for (d, name, _) in short_members(lib) {
        let Some(n) = name else { continue };
        let Some(&h) = want.get(n.as_str()) else { continue };
        found.insert(n);
        if u16_at(&out, d + 16) != h {
            out[d + 16..d + 18].copy_from_slice(&h.to_le_bytes());
            changed += 1;
        }
    }
    let mut missing: Vec<String> = want.keys().filter(|n| !found.contains(**n)).map(|n| n.to_string()).collect();
    missing.sort();
    (out, changed, missing)
}

fn import_key(i: &Import) -> String {
    match &i.name {
        Some(n) => n.clone(),
        None => format!("#{}", i.ordinal.unwrap_or(0)),
    }
}

/// One DLL's address table in our link against the original's: our entries, the original's, how many of ours sit
/// at the index the original gives the same import, and the imports only one side has (each in its side's order).
#[derive(Debug, PartialEq)]
pub struct IatOrder {
    pub dll: String,
    pub entries: usize,
    pub original: usize,
    pub in_place: usize,
    pub only_ours: Vec<String>,
    pub only_original: Vec<String>,
}

/// Every DLL's address table of `ours` (the linked image's imports, descriptor order) against `original`'s
/// address table of the DLL of that name (case ignored), then the DLLs only the original imports from.
pub fn iat_order(ours: &[Import], original: &[Import]) -> Vec<IatOrder> {
    let mut dlls: Vec<&str> = vec![];
    for i in ours.iter().chain(original) {
        if !dlls.iter().any(|d| d.eq_ignore_ascii_case(&i.dll)) {
            dlls.push(&i.dll);
        }
    }
    let of = |side: &[Import], dll: &str| -> Vec<String> { side.iter().filter(|i| i.dll.eq_ignore_ascii_case(dll)).map(import_key).collect() };
    dlls.into_iter().map(|dll| {
        let (a, b) = (of(ours, dll), of(original, dll));
        let (sa, sb): (HashSet<&String>, HashSet<&String>) = (a.iter().collect(), b.iter().collect());
        IatOrder {
            dll: dll.to_string(), entries: a.len(), original: b.len(),
            in_place: a.iter().zip(&b).filter(|(x, y)| x == y).count(),
            only_ours: a.iter().filter(|n| !sb.contains(n)).cloned().collect(),
            only_original: b.iter().filter(|n| !sa.contains(n)).cloned().collect(),
        }
    }).collect()
}

/// The link report's notes of iat_order: one line of the DLLs whose table is not the original's entry for entry
/// (ours at the original's index / ours, the original's count when it differs), one line per DLL whose imports
/// differ (at most 8 names a side); one line when every table is the original's.
pub fn iat_notes(rows: &[IatOrder]) -> Vec<String> {
    let names = |v: &[String]| -> String {
        let more = if v.len() > 8 { format!(" (+{} more)", v.len() - 8) } else { String::new() };
        format!("{}{more}", v.iter().take(8).cloned().collect::<Vec<_>>().join(", "))
    };
    let off: Vec<&IatOrder> = rows.iter().filter(|r| r.in_place != r.entries || r.entries != r.original).collect();
    if off.is_empty() {
        return vec![format!("import address tables in the image's order: {} entries in {} DLLs", rows.iter().map(|r| r.entries).sum::<usize>(), rows.len())];
    }
    let row = |r: &IatOrder| -> String {
        let of = if r.original != r.entries { format!(" (the image's: {})", r.original) } else { String::new() };
        format!("{} {}/{}{of}", r.dll, r.in_place, r.entries)
    };
    let mut out = vec![format!("import address tables at the image's index: {}{}", off.iter().map(|r| row(r)).collect::<Vec<_>>().join(", "),
                               if off.len() < rows.len() { format!("; {} other DLLs in the image's order", rows.len() - off.len()) } else { String::new() })];
    for r in rows.iter().filter(|r| !r.only_ours.is_empty() || !r.only_original.is_empty()) {
        let mut sides = vec![];
        if !r.only_ours.is_empty() {
            sides.push(format!("only ours: {}", names(&r.only_ours)));
        }
        if !r.only_original.is_empty() {
            sides.push(format!("only the image's: {}", names(&r.only_original)));
        }
        out.push(format!("imports of {}: {}", r.dll, sides.join("; ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn short(sym: &str, dll: &str, hint: u16, typ: u16) -> Vec<u8> {
        let mut d = vec![0, 0, 0xff, 0xff, 0, 0, 0x4c, 0x01, 0, 0, 0, 0];
        let body = [sym.as_bytes(), &[0], dll.as_bytes(), &[0]].concat();
        d.extend((body.len() as u32).to_le_bytes());
        d.extend(hint.to_le_bytes());
        d.extend((typ << 2).to_le_bytes());
        d.extend(body);
        d
    }

    #[test]
    fn hints_patched_by_import_name() {
        let lib = crate::coff::testlib::archive(&[("KERNEL32.dll", short("_Sleep@4", "KERNEL32.dll", 662, 3)),
                                            ("KERNEL32.dll", short("_FreeConsole@0", "KERNEL32.dll", 177, 3)),
                                            ("KERNEL32.dll", short("_lstrlenA@4", "KERNEL32.dll", 5, 3))]);
        let imp = |n: &str, h: u16| Import { dll: "KERNEL32.dll".into(), name: Some(n.into()), ordinal: None, slot: 0, hint: Some(h) };
        let (a, b, c) = (imp("Sleep", 839), imp("FreeConsole", 236), imp("GetVersion", 300));
        let (out, changed, missing) = patch_hints(&lib, &[&a, &b, &c]);
        assert_eq!((changed, missing), (2, vec!["GetVersion".to_string()]));
        let hints: Vec<(Option<String>, u16)> = short_members(&out).iter().map(|(d, n, _)| (n.clone(), u16_at(&out, d + 16))).collect();
        assert_eq!(hints, [(Some("Sleep".into()), 839), (Some("FreeConsole".into()), 236), (Some("lstrlenA".into()), 5)]);
        assert_eq!(out.len(), lib.len());
    }

    #[test]
    fn import_names_by_type() {
        assert_eq!(short_import_name("_DirectDrawCreate@12", 3).as_deref(), Some("DirectDrawCreate"));
        assert_eq!(short_import_name("_foo", 2).as_deref(), Some("foo"));
        assert_eq!(short_import_name("_foo@8", 1).as_deref(), Some("_foo@8"));
        assert_eq!(short_import_name("x", 0), None);
    }

    #[test]
    fn iat_order_against_the_image() {
        let imp = |dll: &str, n: &str| Import { dll: dll.into(), name: Some(n.into()), ordinal: None, slot: 0, hint: None };
        let ours = [imp("KERNEL32.dll", "Sleep"), imp("KERNEL32.dll", "ExitProcess"), imp("KERNEL32.dll", "GetVersion"),
                    imp("USER32.dll", "MessageBoxA"), imp("GDI32.dll", "TextOutA")];
        let theirs = [imp("kernel32.dll", "Sleep"), imp("kernel32.dll", "GetVersion"), imp("kernel32.dll", "ExitProcess"),
                      imp("kernel32.dll", "lstrlenA"), imp("USER32.dll", "MessageBoxA"), imp("ADVAPI32.dll", "RegCloseKey")];
        let rows = iat_order(&ours, &theirs);
        assert_eq!(rows.iter().map(|r| (r.dll.as_str(), r.entries, r.original, r.in_place)).collect::<Vec<_>>(),
                   [("KERNEL32.dll", 3, 4, 1), ("USER32.dll", 1, 1, 1), ("GDI32.dll", 1, 0, 0), ("ADVAPI32.dll", 0, 1, 0)]);
        assert_eq!((rows[0].only_ours.len(), rows[0].only_original.clone()), (0, vec!["lstrlenA".to_string()]));
        assert_eq!(iat_notes(&rows), ["import address tables at the image's index: KERNEL32.dll 1/3 (the image's: 4), GDI32.dll 0/1 (the image's: 0), \
                                       ADVAPI32.dll 0/0 (the image's: 1); 1 other DLLs in the image's order",
                                      "imports of KERNEL32.dll: only the image's: lstrlenA", "imports of GDI32.dll: only ours: TextOutA",
                                      "imports of ADVAPI32.dll: only the image's: RegCloseKey"]);
        let same = iat_order(&theirs, &theirs);
        assert_eq!(iat_notes(&same), ["import address tables in the image's order: 6 entries in 3 DLLs"]);
    }
}
