//! The import area of the full link as the original has it (link.rs): the import libraries' hints patched to the
//! image's own, and after the link the address tables of every DLL put into the image's order.
//!
//! LINK 6 lays the hint/name table out in pull order (which the library order on the command line settles), but it
//! sorts the address tables (.idata$5 / .idata$4) with the host msvcrt's unstable qsort by module name: the order
//! inside one DLL's block is a function of every contribution of the link, the imports /OPT:REF drops later
//! included, and of the qsort of the Windows the original was linked on. No order of ours reproduces it, so the
//! link runs with /FIXED:NO, every DLL's entries are permuted into the image's order, every relocated reference to
//! a moved slot follows it, and the relocations go again where the original has none.

use crate::pe::{Image, Import};
use std::collections::HashMap;

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}

fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

fn put32(d: &mut [u8], o: usize, v: u32) {
    d[o..o + 4].copy_from_slice(&v.to_le_bytes());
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

/// The image's import descriptors: (dll, IAT VA, INT VA or 0).
fn descriptors(img: &Image) -> Vec<(String, u32, u32)> {
    let Some(dd) = img.directory("import") else { return vec![] };
    let mut out = vec![];
    let mut desc = dd.va;
    loop {
        let (ilt, name, iat) = (img.u32(desc), img.u32(desc + 12), img.u32(desc + 16));
        if name == 0 && iat == 0 {
            break;
        }
        let dll: String = img.cstr(img.base.wrapping_add(name)).iter().map(|&c| c as char).collect();
        out.push((dll, img.base.wrapping_add(iat), if ilt != 0 { img.base.wrapping_add(ilt) } else { 0 }));
        desc += 20;
    }
    out
}

fn import_key(i: &Import) -> String {
    match &i.name {
        Some(n) => n.clone(),
        None => format!("#{}", i.ordinal.unwrap_or(0)),
    }
}

/// What reorder_iat did: the entries moved, the references rewritten, the DLLs whose imports differ from the
/// original's (their common entries ordered as the original, the others after them).
#[derive(Debug, Default, PartialEq)]
pub struct IatFix {
    pub moved: usize,
    pub references: usize,
    pub differing: Vec<String>,
}

/// Every DLL's address table (and lookup table) entries of `exe` in the order of `original`'s imports of that DLL;
/// every base-relocated dword that held a moved slot's address holds its new one. `exe` must carry its relocations
/// (a /FIXED:NO link).
pub fn reorder_iat(exe: &mut [u8], original: &[Import]) -> Result<IatFix, String> {
    let img = Image::parse(exe.to_vec())?;
    if img.directory("basereloc").is_none() {
        return Err("the linked image has no relocations to follow the address table with".into());
    }
    let ours = img.imports();
    let mut fix = IatFix::default();
    let mut moved: HashMap<u32, u32> = HashMap::new();
    let mut writes: Vec<(u32, u32)> = vec![];
    for (dll, iat, int) in descriptors(&img) {
        let mine: Vec<&Import> = ours.iter().filter(|i| i.dll == dll && i.slot >= iat).collect();
        let theirs: Vec<String> = original.iter().filter(|i| i.dll.eq_ignore_ascii_case(&dll)).map(import_key).collect();
        let rank: HashMap<&str, usize> = theirs.iter().enumerate().map(|(k, n)| (n.as_str(), k)).collect();
        let keys: Vec<String> = mine.iter().map(|i| import_key(i)).collect();
        let mut a = keys.clone();
        let mut b = theirs.clone();
        a.sort();
        b.sort();
        if a != b {
            fix.differing.push(dll.clone());
        }
        let mut order: Vec<usize> = (0..mine.len()).collect();
        order.sort_by_key(|&k| (rank.get(keys[k].as_str()).copied().unwrap_or(usize::MAX), k));
        let old_iat: Vec<u32> = (0..mine.len()).map(|k| img.u32(iat + 4 * k as u32)).collect();
        let old_int: Vec<u32> = if int != 0 { (0..mine.len()).map(|k| img.u32(int + 4 * k as u32)).collect() } else { vec![] };
        for (new, &old) in order.iter().enumerate() {
            if new != old {
                fix.moved += 1;
                moved.insert(iat + 4 * old as u32, iat + 4 * new as u32);
            }
            writes.push((iat + 4 * new as u32, old_iat[old]));
            if int != 0 {
                writes.push((int + 4 * new as u32, old_int[old]));
            }
        }
    }
    let off = |va: u32| img.off(va).map(|(o, _)| o).ok_or_else(|| format!("{va:#x} has no file bytes"));
    for (va, v) in writes {
        put32(exe, off(va)?, v);
    }
    if !moved.is_empty() {
        for site in img.relocations() {
            let o = off(site)?;
            if let Some(&to) = moved.get(&u32_at(exe, o)) {
                put32(exe, o, to);
                fix.references += 1;
            }
        }
    }
    Ok(fix)
}

/// The image as a link without /FIXED:NO writes it: the last section, `.reloc`, gone from the file and the section
/// table, the base-relocation directory cleared, RELOCS_STRIPPED set, SizeOfImage and SizeOfInitializedData without
/// it (the checksum computed again when the image has one). An error when .reloc is not the last section.
pub fn strip_relocations(exe: &mut Vec<u8>) -> Result<(), String> {
    let pe = u32_at(exe, 0x3c) as usize;
    let nsec = u16_at(exe, pe + 6) as usize;
    let optsz = u16_at(exe, pe + 20) as usize;
    let opt = pe + 24;
    let table = opt + optsz;
    if nsec == 0 {
        return Err("no sections".into());
    }
    let h = table + 40 * (nsec - 1);
    if &exe[h..h + 8] != b".reloc\0\0" {
        return Err("the last section is not .reloc".into());
    }
    let (va, raw_size, raw_off) = (u32_at(exe, h + 12), u32_at(exe, h + 16), u32_at(exe, h + 20) as usize);
    exe[h..h + 40].fill(0);
    exe[pe + 6..pe + 8].copy_from_slice(&((nsec - 1) as u16).to_le_bytes());
    let chars = u16_at(exe, pe + 22) | 1;
    exe[pe + 22..pe + 24].copy_from_slice(&chars.to_le_bytes());
    let init = u32_at(exe, opt + 8).saturating_sub(raw_size);
    put32(exe, opt + 8, init);
    put32(exe, opt + 56, va);
    put32(exe, opt + 96 + 8 * 5, 0);
    put32(exe, opt + 100 + 8 * 5, 0);
    if raw_size != 0 && raw_off <= exe.len() {
        exe.truncate(raw_off);
    }
    if u32_at(exe, opt + 64) != 0 {
        let sum = checksum(exe, opt + 64);
        put32(exe, opt + 64, sum);
    }
    Ok(())
}

/// The PE checksum (imagehlp's CheckSumMappedFile): the 16-bit folded sum of the file's words, the checksum field
/// counted as zero, plus the file length.
pub fn checksum(d: &[u8], field: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i < d.len() {
        let w = if i + 1 < d.len() { u16_at(d, i) as u64 } else { d[i] as u64 };
        if i != field && i != field + 2 {
            sum += w;
            sum = (sum & 0xffff) + (sum >> 16);
        }
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32 & 0xffff) + d.len() as u32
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

    /// A PE32 image of these sections (name, rva, bytes, characteristics) and directories (index, rva, size).
    pub(crate) fn pe_image(base: u32, secs: &[(&str, u32, Vec<u8>, u32)], dirs: &[(usize, u32, u32)]) -> Vec<u8> {
        let (falign, hdr) = (0x200usize, 0x400usize);
        let mut out = vec![0u8; hdr];
        out[0..2].copy_from_slice(b"MZ");
        let pe = 0x80usize;
        put32(&mut out, 0x3c, pe as u32);
        out[pe..pe + 4].copy_from_slice(b"PE\0\0");
        out[pe + 4..pe + 6].copy_from_slice(&0x14cu16.to_le_bytes());
        out[pe + 6..pe + 8].copy_from_slice(&(secs.len() as u16).to_le_bytes());
        out[pe + 20..pe + 22].copy_from_slice(&0xe0u16.to_le_bytes());
        out[pe + 22..pe + 24].copy_from_slice(&0x0102u16.to_le_bytes());
        let opt = pe + 24;
        out[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        put32(&mut out, opt + 8, secs.iter().map(|s| s.2.len().div_ceil(falign) as u32 * falign as u32).sum());
        put32(&mut out, opt + 28, base);
        put32(&mut out, opt + 32, 0x1000);
        put32(&mut out, opt + 36, falign as u32);
        put32(&mut out, opt + 56, secs.last().map(|s| s.1 + 0x1000).unwrap_or(0x1000));
        put32(&mut out, opt + 60, hdr as u32);
        put32(&mut out, opt + 92, 16);
        for &(k, rva, size) in dirs {
            put32(&mut out, opt + 96 + 8 * k, rva);
            put32(&mut out, opt + 100 + 8 * k, size);
        }
        for (k, (name, rva, body, ch)) in secs.iter().enumerate() {
            let s = opt + 0xe0 + 40 * k;
            out[s..s + name.len()].copy_from_slice(name.as_bytes());
            let roff = out.len();
            let rs = body.len().div_ceil(falign) * falign;
            put32(&mut out, s + 8, body.len() as u32);
            put32(&mut out, s + 12, *rva);
            put32(&mut out, s + 16, rs as u32);
            put32(&mut out, s + 20, roff as u32);
            put32(&mut out, s + 36, *ch);
            out.extend(body);
            out.resize(roff + rs, 0);
        }
        out
    }

    /// A minimal image: .text holds `call [slot]` for each slot, .idata the descriptors, INT, IAT and names, .reloc
    /// the call sites.
    fn image(names: &[&str]) -> Vec<u8> {
        let base = 0x400000u32;
        let n = names.len() as u32;
        // .idata at rva 0x2000: desc (2*20), INT at 0x40, IAT at 0x80, names at 0xc0
        let mut idata = vec![0u8; 0x200];
        let (int, iat, hn) = (0x2040u32, 0x2080u32, 0x20c0u32);
        put32(&mut idata, 0, int);
        put32(&mut idata, 12, 0x21f0);
        put32(&mut idata, 16, iat);
        idata[0x1f0..0x1f8].copy_from_slice(b"K32.dll\0");
        let mut p = hn;
        for (k, nm) in names.iter().enumerate() {
            put32(&mut idata, (int - 0x2000) as usize + 4 * k, p);
            put32(&mut idata, (iat - 0x2000) as usize + 4 * k, p);
            let o = (p - 0x2000) as usize;
            idata[o + 2..o + 2 + nm.len()].copy_from_slice(nm.as_bytes());
            p += 2 + nm.len() as u32 + 1;
            p += p & 1;
        }
        let mut text = vec![0xccu8; 0x200];
        for k in 0..n {
            text[6 * k as usize..6 * k as usize + 2].copy_from_slice(&[0xff, 0x15]);
            put32(&mut text, 6 * k as usize + 2, base + iat + 4 * k);
        }
        let mut reloc = vec![0u8; 0x200];
        put32(&mut reloc, 0, 0x1000);
        put32(&mut reloc, 4, 8 + 2 * n + 2 * (n & 1));
        for k in 0..n as usize {
            let e = (3u16 << 12) | (6 * k as u16 + 2);
            reloc[8 + 2 * k..10 + 2 * k].copy_from_slice(&e.to_le_bytes());
        }
        pe_image(base, &[(".text", 0x1000, text, 0x6000_0020), (".idata", 0x2000, idata, 0xc000_0040), (".reloc", 0x3000, reloc, 0x4200_0040)],
                                 &[(1, 0x2000, 40), (5, 0x3000, 8 + 2 * n + 2 * (n & 1))])
    }

    #[test]
    fn iat_reordered_and_references_follow() {
        let mut exe = image(&["Sleep", "ExitProcess", "GetVersion"]);
        let want: Vec<Import> = ["GetVersion", "Sleep", "ExitProcess"].iter()
            .map(|n| Import { dll: "K32.dll".into(), name: Some(n.to_string()), ordinal: None, slot: 0, hint: None }).collect();
        let fix = reorder_iat(&mut exe, &want).unwrap();
        assert_eq!(fix, IatFix { moved: 3, references: 3, differing: vec![] });
        let img = Image::parse(exe.clone()).unwrap();
        let got: Vec<String> = img.imports().iter().map(|i| i.name.clone().unwrap()).collect();
        assert_eq!(got, ["GetVersion", "Sleep", "ExitProcess"]);
        // the call that called Sleep (the first) still reaches Sleep's slot
        let sleep = img.imports().iter().find(|i| i.name.as_deref() == Some("Sleep")).unwrap().slot;
        assert_eq!(img.u32(0x401002), sleep);
        let exit = img.imports().iter().find(|i| i.name.as_deref() == Some("ExitProcess")).unwrap().slot;
        assert_eq!(img.u32(0x401008), exit);
        strip_relocations(&mut exe).unwrap();
        let img = Image::parse(exe.clone()).unwrap();
        assert_eq!((img.sections.len(), img.image_size, img.directory("basereloc").is_none(), img.file_chars & 1), (2, 0x3000, true, 1));
        assert_eq!(exe.len(), img.sections[1].raw_off as usize + img.sections[1].raw_size as usize);
    }
}
