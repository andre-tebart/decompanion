//! The import area of the full link (link.rs), read only: after the link the import directory and every DLL's hints
//! and address table are compared with the image's (facts of the report, nothing is changed).
//!
//! A hint is an index into the DLL's export name table, which the import library's member carries and LINK copies
//! into the hint/name table. The image's hints are the ones of the import libraries the original was linked with:
//! they tell which SDK's libraries those were, and the client's link takes its library unchanged.
//!
//! LINK 6 lays the hint/name table out in pull order (which the library order on the command line settles) and sorts
//! the address tables (.idata$5 / .idata$4) by module name with qsort: the order inside one DLL's block is a
//! function of every contribution of the link, the imports /OPT:REF drops later included. The patched toolchain's
//! LINK.EXE sorts with VC6 LIBC's own qsort, not the host msvcrt's, so the order depends on the inputs alone: an
//! order that differs from the image's is a difference of the import set or the library set, and it is reported.

use crate::pe::Import;
use std::collections::{HashMap, HashSet};

/// One DLL's hints in our link against the original's: the imports by name both images have, how many of them
/// carry the image's hint, and the ones that do not (name, ours, the image's), in our order.
#[derive(Debug, PartialEq)]
pub struct HintRow {
    pub dll: String,
    pub named: usize,
    pub same: usize,
    pub differ: Vec<(String, u16, u16)>,
}

/// Every DLL's hints of `ours` (the linked image's imports, descriptor order) against `original`'s imports of the
/// DLL of that name (case ignored), by import name; DLLs without an import by name on both sides are left out.
pub fn hint_rows(ours: &[Import], original: &[Import]) -> Vec<HintRow> {
    let mut theirs: HashMap<(String, &str), u16> = HashMap::new();
    for i in original {
        if let (Some(n), Some(h)) = (&i.name, i.hint) {
            theirs.insert((i.dll.to_lowercase(), n.as_str()), h);
        }
    }
    let mut out: Vec<HintRow> = vec![];
    for i in ours {
        let (Some(n), Some(h)) = (&i.name, i.hint) else { continue };
        let Some(&t) = theirs.get(&(i.dll.to_lowercase(), n.as_str())) else { continue };
        let k = match out.iter().position(|r| r.dll.eq_ignore_ascii_case(&i.dll)) {
            Some(k) => k,
            None => {
                out.push(HintRow { dll: i.dll.clone(), named: 0, same: 0, differ: vec![] });
                out.len() - 1
            }
        };
        let r = &mut out[k];
        r.named += 1;
        if h == t {
            r.same += 1;
        } else {
            r.differ.push((n.clone(), h, t));
        }
    }
    out
}

/// The link report's notes of hint_rows: one line per DLL whose hints are not all the image's (the import library
/// linked for it, from `libs`: DLL lower case -> library; at most 4 examples), then one line of the DLLs whose hints
/// are; one line when every hint is the image's.
pub fn hint_notes(rows: &[HintRow], libs: &HashMap<String, String>) -> Vec<String> {
    let total: usize = rows.iter().map(|r| r.named).sum();
    let off: Vec<&HintRow> = rows.iter().filter(|r| r.same != r.named).collect();
    if off.is_empty() {
        return if rows.is_empty() { vec![] } else { vec![format!("import hints the image's: {total} imports by name in {} DLLs", rows.len())] };
    }
    let mut out = vec![];
    for r in &off {
        let lib = libs.get(&r.dll.to_lowercase()).map(|l| format!(" ({l})")).unwrap_or_default();
        let ex: Vec<String> = r.differ.iter().take(4).map(|(n, a, b)| format!("{n} {a}/{b}")).collect();
        let more = if r.differ.len() > 4 { format!(" (+{} more)", r.differ.len() - 4) } else { String::new() };
        out.push(format!("import hints of {}{lib}: {} of {} the image's; ours/the image's: {}{more}", r.dll, r.same, r.named, ex.join(", ")));
    }
    if off.len() < rows.len() {
        let same: Vec<&HintRow> = rows.iter().filter(|r| r.same == r.named).collect();
        out.push(format!("import hints the image's in {} other DLLs: {}", same.len(),
                         same.iter().map(|r| format!("{} {}", r.dll, r.named)).collect::<Vec<_>>().join(", ")));
    }
    out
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

/// Our import directory against the image's: the DLLs in descriptor order. `import directory: the image's (N DLLs)`
/// when both hold the same DLLs in the same order (case ignored), else the DLLs only one side has and the order of the
/// common ones. LINK pulls the descriptors in the order it searches the import libraries (the link line's order); a DLL
/// only the image has is one whose imports nothing of ours references yet, or one no library of the link line provides.
pub fn descriptor_note(ours: &[Import], original: &[Import]) -> String {
    let (a, b) = (crate::implib::dlls_of(ours), crate::implib::dlls_of(original));
    let has = |v: &[String], d: &str| v.iter().any(|x| x.eq_ignore_ascii_case(d));
    let common_a: Vec<&String> = a.iter().filter(|d| has(&b, d)).collect();
    let common_b: Vec<&String> = b.iter().filter(|d| has(&a, d)).collect();
    let same_order = common_a.iter().zip(&common_b).all(|(x, y)| x.eq_ignore_ascii_case(y));
    if a.len() == b.len() && common_a.len() == a.len() && same_order {
        return format!("import directory: the image's ({} DLLs in its descriptor order)", b.len());
    }
    let mut parts = vec![];
    let only_b: Vec<&str> = b.iter().filter(|d| !has(&a, d)).map(|d| d.as_str()).collect();
    let only_a: Vec<&str> = a.iter().filter(|d| !has(&b, d)).map(|d| d.as_str()).collect();
    if !only_b.is_empty() {
        parts.push(format!("only the image's: {}", only_b.join(", ")));
    }
    if !only_a.is_empty() {
        parts.push(format!("only ours: {}", only_a.join(", ")));
    }
    if !same_order {
        let line = |v: &[&String]| v.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(" < ");
        parts.push(format!("descriptor order ours {}, the image's {} (LINK pulls the descriptors in the order it searches the import \
                            libraries: the link line's library order)", line(&common_a), line(&common_b)));
    }
    format!("import directory: {} DLLs (the image's {}): {}", a.len(), b.len(), parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_against_the_image() {
        let imp = |dll: &str, n: &str, h: u16| Import { dll: dll.into(), name: Some(n.into()), ordinal: None, slot: 0, hint: Some(h) };
        let ord = Import { dll: "WS2_32.dll".into(), name: None, ordinal: Some(9), slot: 0, hint: None };
        let ours = [imp("KERNEL32.dll", "Sleep", 662), imp("KERNEL32.dll", "ExitProcess", 125), imp("KERNEL32.dll", "GetVersion", 300),
                    imp("USER32.dll", "MessageBoxA", 446), ord.clone()];
        let theirs = [imp("kernel32.dll", "Sleep", 839), imp("kernel32.dll", "ExitProcess", 125), imp("kernel32.dll", "GetVersion", 301),
                      imp("USER32.dll", "MessageBoxA", 446), ord];
        let rows = hint_rows(&ours, &theirs);
        assert_eq!(rows.iter().map(|r| (r.dll.as_str(), r.named, r.same)).collect::<Vec<_>>(), [("KERNEL32.dll", 3, 1), ("USER32.dll", 1, 1)]);
        let libs: HashMap<String, String> = [("kernel32.dll".to_string(), "C:/VC98/Lib/KERNEL32.LIB".to_string())].into();
        assert_eq!(hint_notes(&rows, &libs), ["import hints of KERNEL32.dll (C:/VC98/Lib/KERNEL32.LIB): 1 of 3 the image's; ours/the image's: \
                                               Sleep 662/839, GetVersion 300/301",
                                              "import hints the image's in 1 other DLLs: USER32.dll 1"]);
        assert_eq!(hint_notes(&hint_rows(&theirs, &theirs), &libs), ["import hints the image's: 4 imports by name in 2 DLLs"]);
        assert!(hint_notes(&[], &libs).is_empty());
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
        assert_eq!(descriptor_note(&ours, &theirs), "import directory: 3 DLLs (the image's 3): only the image's: ADVAPI32.dll; only ours: GDI32.dll");
        let swapped = [imp("USER32.dll", "MessageBoxA"), imp("KERNEL32.dll", "Sleep")];
        assert_eq!(descriptor_note(&swapped, &theirs), "import directory: 2 DLLs (the image's 3): only the image's: ADVAPI32.dll; descriptor order \
                                                        ours USER32.dll < KERNEL32.dll, the image's kernel32.dll < USER32.dll (LINK pulls the \
                                                        descriptors in the order it searches the import libraries: the link line's library order)");
        assert_eq!(descriptor_note(&theirs, &theirs), "import directory: the image's (3 DLLs in its descriptor order)");
        let same = iat_order(&theirs, &theirs);
        assert_eq!(iat_notes(&same), ["import address tables in the image's order: 6 entries in 3 DLLs"]);
    }
}
