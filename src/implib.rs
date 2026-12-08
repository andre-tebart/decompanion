//! Import libraries of the client's link line: which of them provides each DLL the image imports. A library provides
//! a DLL when its file name is the one the toolchain names for it (KERNEL32.dll: kernel32.lib,
//! Toolchain.import_library_name), else when its first linker member names the DLL's import descriptor
//! (`__IMPORT_DESCRIPTOR_<stem>`). The link report compares the import directory and hints of the linked image with
//! the image's by it (importfix.rs).

use crate::pe::Import;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

fn name_of(p: &str) -> String {
    Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn stem_of(p: &str) -> String {
    Path::new(p).file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// The DLLs of the image's import directory, in its order, once (case ignored).
pub fn dlls_of(imports: &[Import]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for i in imports {
        if !out.iter().any(|d| d.eq_ignore_ascii_case(&i.dll)) {
            out.push(i.dll.clone());
        }
    }
    out
}

/// DLL (lower case) -> the library of `libs` that provides it: the one of the toolchain's name for it, else the first
/// whose first linker member names the DLL's import descriptor (read only for a DLL no name matches).
pub fn library_of_dlls(dlls: &[String], libs: &[String]) -> HashMap<String, String> {
    let tc = crate::toolchain::Vc6;
    let mut out = HashMap::new();
    let mut stems: Vec<Option<HashSet<String>>> = vec![None; libs.len()];
    for dll in dlls {
        let name = tc.import_library_name(dll);
        if let Some(l) = libs.iter().find(|l| name_of(l).eq_ignore_ascii_case(&name)) {
            out.insert(dll.to_lowercase(), l.clone());
            continue;
        }
        let stem = stem_of(dll).to_lowercase();
        for (i, l) in libs.iter().enumerate() {
            let s = stems[i].get_or_insert_with(|| descriptor_stems(Path::new(l)).flatten().unwrap_or_default());
            if s.contains(&stem) {
                out.insert(dll.to_lowercase(), l.clone());
                break;
            }
        }
    }
    out
}

/// The DLL stems (lower case) whose import descriptor an archive's first linker member names
/// (`__IMPORT_DESCRIPTOR_<stem>`), read from the file's head only; None when the file is no archive, Some(None) when
/// it has no first linker member.
fn descriptor_stems(path: &Path) -> Option<Option<HashSet<String>>> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut head = [0u8; 68];
    f.read_exact(&mut head).ok()?;
    if &head[..8] != b"!<arch>\n" {
        return None;
    }
    if &head[8..10] != b"/ " {
        return Some(None);
    }
    let size: usize = std::str::from_utf8(&head[56..66]).ok()?.trim().parse().ok()?;
    let mut table = vec![0u8; size];
    f.read_exact(&mut table).ok()?;
    const TAG: &[u8] = b"__IMPORT_DESCRIPTOR_";
    let mut out = HashSet::new();
    for at in memchr::memmem::find_iter(&table, TAG) {
        let rest = &table[at + TAG.len()..];
        let end = memchr::memchr(0, rest).unwrap_or(rest.len());
        out.insert(String::from_utf8_lossy(&rest[..end]).to_lowercase());
    }
    Some(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A library provides a DLL by the toolchain's name for it or by its import descriptor.
    #[test]
    fn libraries_of_the_dlls() {
        let d = crate::testkit::scratch("implib-provides");
        std::fs::write(d.join("KERNEL32.LIB"), b"").unwrap();
        // an import library of another name: its first linker member names DSOUND's descriptor
        let mut table = vec![0u8; 4];
        table.extend(b"__IMPORT_DESCRIPTOR_DSOUND\0");
        let mut head = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "/", 0, 0, 0, 0, table.len()).into_bytes();
        head.extend(&table);
        std::fs::write(d.join("dx.lib"), [&b"!<arch>\n"[..], &head].concat()).unwrap();
        let libs: Vec<String> = ["KERNEL32.LIB", "dx.lib"].iter().map(|n| d.join(n).to_string_lossy().into_owned()).collect();
        let dlls: Vec<String> = ["KERNEL32.dll", "DSOUND.dll", "mss32.dll"].iter().map(|s| s.to_string()).collect();
        let by = library_of_dlls(&dlls, &libs);
        assert_eq!((by.get("kernel32.dll"), by.get("dsound.dll"), by.get("mss32.dll")), (Some(&libs[0]), Some(&libs[1]), None));
        let imp = |dll: &str| Import { dll: dll.into(), name: None, ordinal: Some(1), slot: 0, hint: None };
        assert_eq!(dlls_of(&[imp("A.dll"), imp("b.dll"), imp("a.DLL")]), ["A.dll", "b.dll"]);
    }
}
