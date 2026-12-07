//! The target's resources from source: the resource scripts a target declares (`resources = ["res/NAME.rc"]`), the
//! opaque assets they name and RC.EXE between them.
//!
//! `dcp resources extract` (and `dcp setup`) writes the assets from the user's own copy of the target, its sha256
//! checked first, into build/res/<target>/ (git-ignored): an icon group as an .ico file, a cursor group as a .cur
//! file (the hotspot from the cursor's data), a bitmap as a .bmp file (a BITMAPFILEHEADER before the DIB), every
//! other binary resource as it is (.bin, .fnt). A file is written only when its content changes. With `--rc` it
//! drafts a resource script that names them, the image's languages and names in the image's order; the script
//! carries no byte of an asset, and the resources written as .rc text (dialogs, menus, string tables, version
//! information) are comments in the draft, one per resource (type, name, language, size).
//!
//! The full link (link.rs) runs RC.EXE of the declared toolchain for each declared script in build/res/<target>/
//! (`/i` that directory and the script's own) and links the .res files; an asset the script names that is not there
//! is an error naming `dcp resources extract`: the build never reads the image for it.

use crate::project::{native_path, sha256_parts, Project};
use crate::pe::{Resource, Resources};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The standard resource types by number, as the comments name them.
fn type_label(t: &str) -> String {
    let n: Option<u32> = t.strip_prefix('#').and_then(|x| x.parse().ok());
    let name = match n {
        Some(1) => "CURSOR", Some(2) => "BITMAP", Some(3) => "ICON", Some(4) => "MENU", Some(5) => "DIALOG",
        Some(6) => "STRING", Some(7) => "FONTDIR", Some(8) => "FONT", Some(9) => "ACCELERATOR", Some(10) => "RCDATA",
        Some(11) => "MESSAGETABLE", Some(12) => "GROUP_CURSOR", Some(14) => "GROUP_ICON", Some(16) => "VERSION",
        Some(17) => "DLGINCLUDE", Some(19) => "PLUGPLAY", Some(20) => "VXD", Some(21) => "ANICURSOR", Some(22) => "ANIICON",
        Some(23) => "HTML", Some(24) => "MANIFEST",
        Some(n) => return n.to_string(),
        None => return t.to_string(),
    };
    name.to_string()
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// The entries of an icon or cursor group (GRPICONDIR / CURSORDIR): each 14 bytes, the image's id last.
fn group_entries(group: &[u8], kind: u16) -> Result<Vec<&[u8]>, String> {
    if group.len() < 6 || u16_at(group, 0) != 0 || u16_at(group, 2) != kind {
        return Err(format!("not a {} group", if kind == 1 { "icon" } else { "cursor" }));
    }
    let n = u16_at(group, 4) as usize;
    if group.len() < 6 + 14 * n {
        return Err(format!("the group names {n} images in {} bytes", group.len()));
    }
    Ok((0..n).map(|i| &group[6 + 14 * i..6 + 14 * i + 14]).collect())
}

/// The ids of the images a group names, in its order.
pub fn group_ids(group: &[u8], kind: u16) -> Result<Vec<u16>, String> {
    Ok(group_entries(group, kind)?.iter().map(|e| u16_at(e, 12)).collect())
}

/// An .ico file from an icon group (RT_GROUP_ICON) and its images (RT_ICON by id): ICONDIR {0, 1, count}; per
/// image the group entry's fields (width, height, colours, reserved, planes, bit count, size) and the offset of its
/// bytes; then the images' bytes in the group's order. RC makes the same group and images of it.
pub fn icon_file<'a>(group: &[u8], image: &dyn Fn(u16) -> Option<&'a [u8]>) -> Result<Vec<u8>, String> {
    let es = group_entries(group, 1)?;
    let mut head = vec![0, 0, 1, 0];
    head.extend_from_slice(&(es.len() as u16).to_le_bytes());
    let mut body = vec![];
    let mut at = 6 + 16 * es.len() as u32;
    for e in &es {
        let id = u16_at(e, 12);
        let data = image(id).ok_or_else(|| format!("the group names icon {id}, the image has none"))?;
        if u32_at(e, 8) as usize != data.len() {
            return Err(format!("the group gives icon {id} {} bytes, it has {}", u32_at(e, 8), data.len()));
        }
        head.extend_from_slice(&e[..12]);
        head.extend_from_slice(&at.to_le_bytes());
        at += data.len() as u32;
        body.extend_from_slice(data);
    }
    head.extend(body);
    Ok(head)
}

/// A .cur file from a cursor group (RT_GROUP_CURSOR) and its cursors (RT_CURSOR by id: the hotspot, then the DIB):
/// ICONDIR {0, 2, count}; per cursor its width, half the group's height (the DIB's two masks), the hotspot, the DIB's
/// size and offset; then the DIBs in the group's order. RC takes the planes and the bit count from the DIB.
pub fn cursor_file<'a>(group: &[u8], image: &dyn Fn(u16) -> Option<&'a [u8]>) -> Result<Vec<u8>, String> {
    let es = group_entries(group, 2)?;
    let mut head = vec![0, 0, 2, 0];
    head.extend_from_slice(&(es.len() as u16).to_le_bytes());
    let mut body = vec![];
    let mut at = 6 + 16 * es.len() as u32;
    for e in &es {
        let id = u16_at(e, 12);
        let data = image(id).ok_or_else(|| format!("the group names cursor {id}, the image has none"))?;
        if data.len() < 4 || u32_at(e, 8) as usize != data.len() {
            return Err(format!("the group gives cursor {id} {} bytes, it has {}", u32_at(e, 8), data.len()));
        }
        let dib = &data[4..];
        head.push(u16_at(e, 0) as u8);
        head.push((u16_at(e, 2) / 2) as u8);
        head.extend_from_slice(&[0, 0]);
        head.extend_from_slice(&data[..4]);
        head.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        head.extend_from_slice(&at.to_le_bytes());
        at += dib.len() as u32;
        body.extend_from_slice(dib);
    }
    head.extend(body);
    Ok(head)
}

/// A .bmp file from a bitmap resource (RT_BITMAP: a packed DIB): the BITMAPFILEHEADER ("BM", the file's size, the
/// offset of the pixels: past the header, the colour table and the BI_BITFIELDS masks), then the DIB. RC drops the
/// file header again.
pub fn bitmap_file(dib: &[u8]) -> Result<Vec<u8>, String> {
    if dib.len() < 12 {
        return Err(format!("a DIB of {} bytes", dib.len()));
    }
    let hsize = u32_at(dib, 0) as usize;
    let colours = if hsize == 12 {
        let bits = u16_at(dib, 10) as u32;
        if bits <= 8 { 3 << bits } else { 0 }
    } else if hsize >= 40 && dib.len() >= 40 {
        let (bits, compression, used) = (u16_at(dib, 14) as u32, u32_at(dib, 16), u32_at(dib, 32));
        let n = if used != 0 { used } else if bits <= 8 { 1 << bits } else { 0 };
        4 * n + if compression == 3 && hsize == 40 { 12 } else { 0 }
    } else {
        return Err(format!("a DIB header of {hsize} bytes"));
    };
    let mut out = b"BM".to_vec();
    out.extend_from_slice(&(14 + dib.len() as u32).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(14 + hsize as u32 + colours).to_le_bytes());
    out.extend_from_slice(dib);
    Ok(out)
}

/// One file of the assets: its name in build/res/<target>/ and its bytes.
#[derive(Debug, PartialEq)]
pub struct Asset {
    pub file: String,
    pub data: Vec<u8>,
    pub what: String,
}

/// The assets of the image's resources and the draft of a resource script that names them.
pub struct Draft {
    pub assets: Vec<Asset>,
    pub rc: String,
}

fn lang_of(r: &Resource) -> u16 {
    r.path.get(2).and_then(|l| l.strip_prefix('#')).and_then(|l| l.parse().ok()).unwrap_or(0)
}

/// A name or type as the script writes it: the number of `#N`, a name as it is (quoted when it is no identifier).
fn rc_word(s: &str) -> String {
    match s.strip_prefix('#') {
        Some(n) => n.to_string(),
        None if s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => s.to_string(),
        None => format!("\"{}\"", s.replace('"', "\"\"")),
    }
}

/// A name as a file name's part: the number of `#N`, a name in lower case with every other character than
/// [a-z0-9_-] an underscore.
fn file_word(s: &str) -> String {
    match s.strip_prefix('#') {
        Some(n) => n.to_string(),
        None => s.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect(),
    }
}

/// The draft of the image's resources for the target `target`: the assets and the script, in the tree's order.
/// An icon or cursor group is one statement (its images go with it); a bitmap, RCDATA, FONT, MESSAGETABLE or a
/// resource of another binary type is one statement of its file; MENU, DIALOG, STRING, ACCELERATOR, VERSION,
/// DLGINCLUDE, PLUGPLAY, VXD, FONTDIR (RC writes it from the FONT statements) and an image no group names are
/// comments. A file is `<type>_<name>` (`_<language>` when the name has several languages).
pub fn draft(r: &Resources, target: &str) -> Result<Draft, String> {
    let mut langs_of: HashMap<(&str, &str), usize> = HashMap::new();
    for e in &r.entries {
        if e.path.len() != 3 {
            return Err(format!("the resource {} is not type/name/language", e.path.join("/")));
        }
        *langs_of.entry((e.path[0].as_str(), e.path[1].as_str())).or_default() += 1;
    }
    let image_of = |ty: &str, id: u16, lang: u16| -> Option<&[u8]> {
        let name = format!("#{id}");
        let all: Vec<&Resource> = r.entries.iter().filter(|e| e.path[0] == ty && e.path[1] == name).collect();
        all.iter().find(|e| lang_of(e) == lang).or(if all.len() == 1 { all.first() } else { None }).map(|e| r.data(e))
    };
    let mut grouped: Vec<(String, u16)> = vec![]; // (type, id) of the images a group names
    for e in &r.entries {
        let (ty, img) = match e.path[0].as_str() { "#14" => (1, "#3"), "#12" => (2, "#1"), _ => continue };
        if let Ok(ids) = group_ids(r.data(e), ty) {
            grouped.extend(ids.into_iter().map(|i| (img.to_string(), i)));
        }
    }
    let mut assets: Vec<Asset> = vec![];
    let mut lines = vec![
        format!("// {target}: the resource script dcp resources extract --rc drafted from the image; commit it and name it in"),
        format!("// decompanion.toml (resources = [...]). RC reads the files it names from build/res/{target}/, which"),
        "// dcp resources extract writes from the image: no byte of them is committed.".to_string(),
        String::new(),
    ];
    let mut lang_now: Option<u16> = None;
    let mut next_image = 1u32; // RC numbers the icon and cursor images of a script from 1, both kinds alike
    for e in &r.entries {
        let (ty, name, lang) = (e.path[0].as_str(), e.path[1].as_str(), lang_of(e));
        let data = r.data(e);
        let several = langs_of[&(ty, name)] > 1;
        let file = |kind: &str, ext: &str| {
            let mut f = format!("{kind}_{}", file_word(name));
            if several {
                f.push_str(&format!("_{lang}"));
            }
            format!("{f}.{ext}")
        };
        let comment = |why: &str| format!("// {} {} language {lang}, {} bytes: {why}", type_label(ty), rc_word(name), data.len());
        let (keyword, file, bytes, images) = match ty {
            "#14" | "#12" => {
                let (kind, img, word, ext) = if ty == "#14" { (1, "#3", "ICON", "ico") } else { (2, "#1", "CURSOR", "cur") };
                let ids = group_ids(data, kind).map_err(|x| format!("{} {}: {x}", type_label(ty), rc_word(name)))?;
                let get = |id: u16| image_of(img, id, lang);
                let bytes = if kind == 1 { icon_file(data, &get) } else { cursor_file(data, &get) }
                    .map_err(|x| format!("{} {}: {x}", type_label(ty), rc_word(name)))?;
                (word.to_string(), file(&word.to_lowercase(), ext), bytes, ids)
            }
            "#3" | "#1" if grouped.iter().any(|(t, i)| t == ty && format!("#{i}") == name) => continue,
            "#3" | "#1" => {
                lines.push(comment("an image no group names"));
                continue;
            }
            "#2" => ("BITMAP".to_string(), file("bitmap", "bmp"), bitmap_file(data).map_err(|x| format!("BITMAP {}: {x}", rc_word(name)))?, vec![]),
            "#8" => ("FONT".to_string(), file("font", "fnt"), data.to_vec(), vec![]),
            "#10" => ("RCDATA".to_string(), file("rcdata", "bin"), data.to_vec(), vec![]),
            "#11" => ("MESSAGETABLE".to_string(), file("messagetable", "bin"), data.to_vec(), vec![]),
            "#7" => {
                lines.push(comment("RC writes it from the FONT statements"));
                continue;
            }
            "#4" | "#5" | "#6" | "#9" | "#16" | "#17" | "#19" | "#20" => {
                lines.push(comment("written as .rc text, not drafted"));
                continue;
            }
            t if t.starts_with('#') => (rc_word(t), file(&format!("type{}", file_word(t)), "bin"), data.to_vec(), vec![]),
            t => (rc_word(t), file(&file_word(t), "bin"), data.to_vec(), vec![]),
        };
        if lang_now != Some(lang) {
            lines.push(format!("LANGUAGE {}, {}", lang & 0x3ff, lang >> 10));
            lang_now = Some(lang);
        }
        if let Some(a) = assets.iter().find(|a| a.file == file) {
            return Err(format!("{} {} and {} both write {file}", type_label(ty), rc_word(name), a.what));
        }
        lines.push(format!("{} {keyword} \"{file}\"", rc_word(name)));
        if !images.is_empty() {
            let rc_ids: Vec<u32> = (next_image..next_image + images.len() as u32).collect();
            next_image += images.len() as u32;
            if !rc_ids.iter().map(|&i| i as u16).eq(images.iter().copied()) {
                let list = |v: Vec<String>| v.join(", ");
                lines.push(format!("// RC numbers the images of {} {} {}; the image's are {}", type_label(ty), rc_word(name),
                                   list(rc_ids.iter().map(|i| i.to_string()).collect()), list(images.iter().map(|i| i.to_string()).collect())));
            }
        }
        assets.push(Asset { file, data: bytes, what: format!("{} {} language {lang}", type_label(ty), rc_word(name)) });
    }
    Ok(Draft { assets, rc: lines.join("\n") + "\n" })
}

/// build/res/<target>/: the assets of the target.
pub fn asset_dir(p: &Project) -> PathBuf {
    p.build_dir().join("res").join(&p.target_name)
}

/// The script of a target's resources: the first declared one, else res/<target>.rc.
fn script_path(p: &Project) -> (String, String) {
    let rel = p.resources_decl().0.first().cloned().unwrap_or_else(|| format!("res/{}.rc", p.target_name));
    (p.expand(&rel), rel)
}

/// What `dcp resources extract` did: one line per asset and the script's lines (`--rc`).
pub struct Extracted {
    pub lines: Vec<String>,
    pub rc: Vec<String>,
    pub none: bool,
}

/// `dcp resources extract`: the target's sha256 checked against the declared one (none declared, or another one:
/// an error; an image without resources writes nothing either way), then every asset of its resources written into build/res/<target>/ where its content changed; with
/// `rc` the draft script, written to the declared script's path (else res/<target>.rc) when no file is there yet,
/// else returned to print.
pub fn extract(p: &Project, rc: bool) -> Result<Extracted, String> {
    let t = &p.target;
    let data = std::fs::read(&t.path).map_err(|e| format!("target {}: {}: {e}", t.name, t.path))?;
    let sha = crate::fsmemo::hex(&<sha2::Sha256 as sha2::Digest>::digest(&data));
    let img = crate::pe::Image::parse(data)?;
    let Some(r) = img.resources()? else {
        return Ok(Extracted { lines: vec![format!("resources  target={}  none (the image has no resources)", t.name)], rc: vec![], none: true });
    };
    if t.sha256.is_empty() {
        return Err(format!("target {} declares no sha256: the assets come only from the declared image", t.name));
    }
    if !sha.eq_ignore_ascii_case(&t.sha256) {
        return Err(format!("target {}: {} has sha256 {sha}, the declared one is {}: nothing extracted", t.name, t.path, t.sha256));
    }
    let d = draft(&r, &t.name)?;
    let dir = asset_dir(p);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut rows = vec![];
    let mut written = 0;
    for a in &d.assets {
        let path = dir.join(&a.file);
        let same = std::fs::read(&path).ok().as_deref() == Some(a.data.as_slice());
        if !same {
            std::fs::write(&path, &a.data).map_err(|e| format!("{}: {e}", path.display()))?;
            written += 1;
        }
        rows.push(format!("  {}  {}  bytes={}  {}", a.file, a.what, a.data.len(), if same { "same" } else { "written" }));
    }
    let rel_dir = crate::vc6::rel_to(&p.root.to_string_lossy(), &dir.to_string_lossy());
    let mut lines = vec![format!("resources  target={}  dir={rel_dir}  assets={}  written={written}", t.name, d.assets.len())];
    lines.extend(rows);
    let mut rc_out = vec![];
    if rc {
        let (path, rel) = script_path(p);
        if Path::new(&path).exists() {
            lines.push(format!("rc: {rel} exists: the draft follows (not written)"));
            rc_out = d.rc.lines().map(String::from).collect();
        } else {
            if let Some(parent) = Path::new(&path).parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            std::fs::write(&path, &d.rc).map_err(|e| format!("{path}: {e}"))?;
            lines.push(format!("rc: wrote the draft {rel}{}", if p.resources_decl().0.is_empty() {
                format!(" (declare it: resources = [\"{rel}\"] in [target] of decompanion.toml)")
            } else { String::new() }));
        }
    }
    Ok(Extracted { lines, rc: rc_out, none: false })
}

/// The files a resource script names: the last word of a statement `NAME TYPE [options] "FILE"` (no comma before it;
/// not a directive or a comment).
pub fn script_files(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut in_comment = false;
    for line in text.lines() {
        let mut l = line.trim().to_string();
        if in_comment {
            match l.find("*/") {
                Some(k) => {
                    l = l[k + 2..].trim().to_string();
                    in_comment = false;
                }
                None => continue,
            }
        }
        if let Some(k) = l.find("/*") {
            in_comment = !l[k..].contains("*/");
            l.truncate(k);
        }
        if let Some(k) = l.find("//") {
            l.truncate(k);
        }
        let l = l.trim();
        if l.starts_with('#') || !l.ends_with('"') {
            continue;
        }
        let Some(open) = l[..l.len() - 1].rfind('"') else { continue };
        let head: Vec<&str> = l[..open].split_whitespace().collect();
        if head.len() >= 2 && !head.iter().any(|w| w.ends_with(',')) && !head[0].eq_ignore_ascii_case("VALUE") {
            out.push(l[open + 1..l.len() - 1].replace("\\\\", "\\"));
        }
    }
    out
}

/// One declared script compiled: the .res and the key of its inputs (the link's cache key takes it).
pub struct Compiled {
    pub res: String,
    pub key: String,
}

/// A declared script's .res (build/res/<target>/out/<stem>.res) and the key of its inputs: the toolchain root, the
/// script's content and every file it names (an asset of build/res/<target>/, else a file beside the script). A file
/// it names that is in neither place is an error naming `dcp resources extract`.
pub fn script_key(p: &Project, root: Option<&str>, rel: &str) -> Result<(String, String), String> {
    let dir = native_path(&asset_dir(p).to_string_lossy());
    let rc = p.expand(rel);
    let text = std::fs::read(&rc).map_err(|e| format!("resources: {rel}: {e}"))?;
    let rc_dir = Path::new(&rc).parent().map(|d| native_path(&d.to_string_lossy())).unwrap_or_default();
    let mut parts = vec!["rc".to_string(), "1".into(), root.unwrap_or("").to_string(), rel.to_string(),
                         crate::fsmemo::hex(&<sha2::Sha256 as sha2::Digest>::digest(&text))];
    let mut missing = vec![];
    for f in script_files(&crate::vc6::cp1252(&text)) {
        let found = [native_path(&format!("{dir}/{f}")), native_path(&format!("{rc_dir}/{f}"))].into_iter().find(|c| Path::new(c).is_file());
        match found {
            Some(c) => {
                let h = crate::fsmemo::sha256(&c).map_err(|e| format!("{c}: {e}"))?;
                parts.push(format!("{f}:{h}"));
            }
            None => missing.push(f),
        }
    }
    if !missing.is_empty() {
        return Err(format!("resources: {rel} names {} that build/res/{}/ does not hold: dcp resources extract writes the image's assets there",
                           missing.join(", "), p.target_name));
    }
    let stem = Path::new(&rc).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    Ok((native_path(&format!("{dir}/out/{stem}.res")), sha256_parts(&parts)))
}

/// The declared resource scripts of the target compiled by RC.EXE, run in build/res/<target>/ with `/i` it and the
/// script's directory; a script again only when its key (script_key) changed.
pub fn compile_scripts(p: &Project, tools: &crate::vc6::Tools) -> Result<Vec<Compiled>, String> {
    let (scripts, _) = p.resources_decl();
    let dir = native_path(&asset_dir(p).to_string_lossy());
    let mut out = vec![];
    for rel in &scripts {
        let (res, key) = script_key(p, tools.root.as_deref(), rel)?;
        let key_file = format!("{res}.key");
        if Path::new(&res).exists() && std::fs::read_to_string(&key_file).ok().as_deref() == Some(key.as_str()) {
            out.push(Compiled { res, key });
            continue;
        }
        if let Some(d) = Path::new(&res).parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        let _ = std::fs::remove_file(&res);
        let rc = native_path(&p.expand(rel));
        let rc_dir = Path::new(&rc).parent().map(|d| native_path(&d.to_string_lossy())).unwrap_or_default();
        let args = vec!["/r".to_string(), format!("/fo{res}"), format!("/i{dir}"), format!("/i{rc_dir}"), rc];
        let (code, o, e) = tools.run_rc(&args, &dir)?;
        if code != 0 || !Path::new(&res).exists() {
            return Err(format!("resources: RC.EXE failed on {rel}: {}", format!("{o}{e}").replace("\r\n", "\n").trim()));
        }
        std::fs::write(&key_file, &key).map_err(|e| format!("{key_file}: {e}"))?;
        out.push(Compiled { res, key });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block of resources from (path, data): the data one after another, no tree (draft reads the entries).
    fn resources(es: &[(&str, Vec<u8>)]) -> Resources {
        let mut bytes = vec![];
        let entries = es.iter().map(|(p, d)| {
            let at = bytes.len() as u32;
            bytes.extend_from_slice(d);
            Resource { path: p.split('/').map(String::from).collect(), at, size: d.len() as u32, entry: 0 }
        }).collect();
        Resources { va: 0x40_5000, bytes, entries }
    }

    /// A group of (width, height, colours, planes, bits, size, id) entries: kind 1 icon, 2 cursor.
    fn group(kind: u16, es: &[(u8, u8, u8, u16, u16, u32, u16)]) -> Vec<u8> {
        let mut g = vec![0, 0];
        g.extend_from_slice(&kind.to_le_bytes());
        g.extend_from_slice(&(es.len() as u16).to_le_bytes());
        for &(w, h, c, planes, bits, size, id) in es {
            if kind == 1 {
                g.extend_from_slice(&[w, h, c, 0]);
            } else {
                g.extend_from_slice(&(w as u16).to_le_bytes());
                g.extend_from_slice(&(h as u16).to_le_bytes());
            }
            g.extend_from_slice(&planes.to_le_bytes());
            g.extend_from_slice(&bits.to_le_bytes());
            g.extend_from_slice(&size.to_le_bytes());
            g.extend_from_slice(&id.to_le_bytes());
        }
        g
    }

    #[test]
    fn icon_and_cursor_files_of_a_group() {
        let g = group(1, &[(32, 32, 16, 1, 4, 3, 1), (16, 16, 16, 1, 4, 2, 2)]);
        let imgs: HashMap<u16, Vec<u8>> = [(1, vec![0xa1, 0xa2, 0xa3]), (2, vec![0xb1, 0xb2])].into();
        let get = |id: u16| imgs.get(&id).map(|v| v.as_slice());
        let ico = icon_file(&g, &get).unwrap();
        let mut want = vec![0, 0, 1, 0, 2, 0];
        want.extend_from_slice(&[32, 32, 16, 0, 1, 0, 4, 0, 3, 0, 0, 0, 38, 0, 0, 0]);
        want.extend_from_slice(&[16, 16, 16, 0, 1, 0, 4, 0, 2, 0, 0, 0, 41, 0, 0, 0]);
        want.extend_from_slice(&[0xa1, 0xa2, 0xa3, 0xb1, 0xb2]);
        assert_eq!(ico, want);
        assert!(icon_file(&group(1, &[(32, 32, 16, 1, 4, 9, 1)]), &get).unwrap_err().contains("9 bytes, it has 3"));
        assert!(icon_file(&group(1, &[(32, 32, 16, 1, 4, 3, 7)]), &get).unwrap_err().contains("icon 7"));
        assert!(icon_file(&g[..10], &get).is_err());
        // a cursor: the group's height is the DIB's (both masks), the data opens with the hotspot
        let g = group(2, &[(32, 64, 0, 1, 1, 7, 3)]);
        let cur = [5u8, 0, 7, 0, 0xc1, 0xc2, 0xc3];
        let cur = cursor_file(&g, &|id| (id == 3).then_some(&cur[..])).unwrap();
        let mut want = vec![0, 0, 2, 0, 1, 0];
        want.extend_from_slice(&[32, 32, 0, 0, 5, 0, 7, 0, 3, 0, 0, 0, 22, 0, 0, 0, 0xc1, 0xc2, 0xc3]);
        assert_eq!(cur, want);
        assert!(cursor_file(&group(1, &[]), &|_| None).unwrap_err().contains("not a cursor group"));
    }

    #[test]
    fn bitmap_file_header() {
        // 8 bits: 256 colours of 4 bytes; 24 bits: none; a BI_BITFIELDS 16-bit DIB: three masks; a core header
        let info = |bits: u16, compression: u32, used: u32| {
            let mut h = vec![0u8; 40];
            h[0] = 40;
            h[14..16].copy_from_slice(&bits.to_le_bytes());
            h[16..20].copy_from_slice(&compression.to_le_bytes());
            h[32..36].copy_from_slice(&used.to_le_bytes());
            h.extend_from_slice(&[9; 6]);
            h
        };
        let off = |b: &[u8]| (u32_at(b, 2), u32_at(b, 10));
        let b = bitmap_file(&info(8, 0, 0)).unwrap();
        assert_eq!((&b[..2], off(&b), &b[14..]), (&b"BM"[..], (60, 14 + 40 + 1024), &info(8, 0, 0)[..]));
        assert_eq!(off(&bitmap_file(&info(24, 0, 0)).unwrap()), (60, 54));
        assert_eq!(off(&bitmap_file(&info(4, 0, 3)).unwrap()), (60, 54 + 12));
        assert_eq!(off(&bitmap_file(&info(16, 3, 0)).unwrap()), (60, 54 + 12));
        let mut core = vec![0u8; 12];
        core[0] = 12;
        core[10] = 1;
        assert_eq!(off(&bitmap_file(&core).unwrap()), (26, 14 + 12 + 6));
        assert!(bitmap_file(&[1, 2]).is_err());
    }

    #[test]
    fn the_draft_script() {
        let icon = group(1, &[(32, 32, 16, 1, 4, 3, 1), (16, 16, 16, 1, 4, 2, 2)]);
        let cursor = group(2, &[(32, 64, 0, 1, 1, 5, 7)]);
        let r = resources(&[
            ("#1/#7/#1031", vec![1, 0, 2, 0, 0xcc]),
            ("#2/LOGO/#1031", { let mut h = vec![0u8; 40]; h[0] = 40; h[14] = 24; h }),
            ("#3/#1/#1031", vec![0xa1, 0xa2, 0xa3]),
            ("#3/#2/#1031", vec![0xb1, 0xb2]),
            ("#3/#9/#1031", vec![0xee]),
            ("#5/#100/#1031", vec![0; 12]),
            ("#5/#100/#1033", vec![0; 14]),
            ("#10/#5/#1031", b"raw".to_vec()),
            ("#10/#5/#1033", b"RAW".to_vec()),
            ("#12/#200/#1031", cursor),
            ("#14/#101/#1031", icon),
            ("#300/#1/#0", b"x".to_vec()),
            ("WAVE/BOOM 2/#0", b"y".to_vec()),
        ]);
        let d = draft(&r, "game").unwrap();
        let body: Vec<&str> = d.rc.lines().skip(4).collect();
        assert_eq!(body, [
            "LANGUAGE 7, 1",
            "LOGO BITMAP \"bitmap_logo.bmp\"",
            "// ICON 9 language 1031, 1 bytes: an image no group names",
            "// DIALOG 100 language 1031, 12 bytes: written as .rc text, not drafted",
            "// DIALOG 100 language 1033, 14 bytes: written as .rc text, not drafted",
            "5 RCDATA \"rcdata_5_1031.bin\"",
            "LANGUAGE 9, 1",
            "5 RCDATA \"rcdata_5_1033.bin\"",
            "LANGUAGE 7, 1",
            "200 CURSOR \"cursor_200.cur\"",
            "// RC numbers the images of GROUP_CURSOR 200 1; the image's are 7",
            "101 ICON \"icon_101.ico\"",
            "// RC numbers the images of GROUP_ICON 101 2, 3; the image's are 1, 2",
            "LANGUAGE 0, 0",
            "1 300 \"type300_1.bin\"",
            "\"BOOM 2\" WAVE \"wave_boom_2.bin\"",
        ]);
        assert!(d.rc.starts_with("// game: "));
        let files: Vec<&str> = d.assets.iter().map(|a| a.file.as_str()).collect();
        assert_eq!(files, ["bitmap_logo.bmp", "rcdata_5_1031.bin", "rcdata_5_1033.bin", "cursor_200.cur", "icon_101.ico", "type300_1.bin", "wave_boom_2.bin"]);
        assert_eq!(&d.assets[4].data[6 + 32..], [0xa1, 0xa2, 0xa3, 0xb1, 0xb2]);
        assert_eq!(&d.assets[3].data[6 + 16..], [0xcc]);
        // the files the draft names are the ones it writes
        assert_eq!(script_files(&d.rc), files);
        // one icon group alone: RC's numbering is the image's, no comment
        let r = resources(&[("#3/#1/#1031", vec![0xa1, 0xa2, 0xa3]), ("#3/#2/#1031", vec![0xb1, 0xb2]),
                            ("#14/#101/#1031", group(1, &[(32, 32, 16, 1, 4, 3, 1), (16, 16, 16, 1, 4, 2, 2)]))]);
        assert_eq!(draft(&r, "g").unwrap().rc.lines().skip(4).collect::<Vec<_>>(), ["LANGUAGE 7, 1", "101 ICON \"icon_101.ico\""]);
    }

    /// A project of one target (no image needed) declaring res/t.rc.
    fn project(d: &Path, root: &str) -> Project {
        std::fs::write(d.join(crate::project::CONFIG_NAME),
                       format!("[target]\nname = \"t\"\npath = \"t.exe\"\nresources = [\"res/t.rc\"]\n[toolchain]\nroot = \"{root}\"\n")).unwrap();
        Project::open(d, None, "core").unwrap()
    }

    #[test]
    fn the_key_of_a_script() {
        let d = crate::testkit::scratch("rc-key");
        let p = project(&d, "C:/nowhere");
        std::fs::create_dir_all(d.join("res")).unwrap();
        std::fs::write(d.join("res/t.rc"), "LANGUAGE 7, 1\n101 ICON \"icon_101.ico\"\n1 24 \"t.manifest\"\n").unwrap();
        std::fs::write(d.join("res/t.manifest"), "<assembly/>").unwrap();
        let e = script_key(&p, None, "res/t.rc").unwrap_err();
        assert!(e.contains("names icon_101.ico that build/res/t/ does not hold: dcp resources extract"), "{e}");
        let dir = asset_dir(&p);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("icon_101.ico"), [1, 2, 3]).unwrap();
        let key = |root: Option<&str>| {
            crate::fsmemo::new_epoch();
            script_key(&p, root, "res/t.rc").unwrap()
        };
        let (res, k0) = key(None);
        assert!(res.replace('\\', "/").ends_with("build/res/t/out/t.res"), "{res}");
        assert_eq!(key(None).1, k0);
        assert_ne!(key(Some("C:/vc6")).1, k0);
        std::fs::write(dir.join("icon_101.ico"), [1, 2, 3, 4]).unwrap(); // another size: another stamp
        let k1 = key(None).1;
        assert_ne!(k1, k0);
        std::fs::write(d.join("res/t.manifest"), "<assembly />").unwrap();
        let k2 = key(None).1;
        assert_ne!(k2, k1);
        std::fs::write(d.join("res/t.rc"), "LANGUAGE 7, 2\n101 ICON \"icon_101.ico\"\n1 24 \"t.manifest\"\n").unwrap();
        assert_ne!(key(None).1, k2);
    }

    /// RC and LINK of VC6 (DCP_VC6) on a script of a synthetic icon group: the linked image's resources are the
    /// group and its images, and the draft of them writes the .ico RC read.
    #[test]
    #[ignore]
    fn rc_and_link_round_trip() {
        let Some(vc6) = crate::testkit::vc6_root() else { return };
        let d = crate::testkit::scratch("rc-e2e");
        let p = project(&d, &vc6);
        // an icon image is a DIB: RC refuses one without a BITMAPINFOHEADER
        let dib = |w: u8, fill: u8| {
            let mut h = vec![0u8; 40];
            (h[0], h[4], h[8], h[12], h[14]) = (40, w, 2 * w, 1, 4);
            h.extend(std::iter::repeat_n(fill, 24));
            h
        };
        let (i1, i2) = (dib(32, 0x5a), dib(16, 0xa5));
        let g = group(1, &[(32, 32, 16, 1, 4, 64, 1), (16, 16, 16, 1, 4, 64, 2)]);
        let imgs: HashMap<u16, Vec<u8>> = [(1, i1), (2, i2)].into();
        let ico = icon_file(&g, &|id| imgs.get(&id).map(|v| v.as_slice())).unwrap();
        std::fs::create_dir_all(d.join("res")).unwrap();
        std::fs::write(d.join("res/t.rc"), "LANGUAGE 7, 1\n101 ICON \"icon_101.ico\"\n").unwrap();
        std::fs::create_dir_all(asset_dir(&p)).unwrap();
        std::fs::write(asset_dir(&p).join("icon_101.ico"), &ico).unwrap();
        let tools = crate::vc6::Tools::of(&p);
        let c = compile_scripts(&p, &tools).unwrap();
        assert_eq!(c.len(), 1);
        let ds = d.to_string_lossy().into_owned();
        std::fs::write(d.join("m.c"), "int __stdcall WinMainCRTStartup(void) { return 0; }\n").unwrap();
        let r = tools.compile("m.c", "m.obj", &["/O2".into()], &[], &ds).unwrap();
        assert!(r.ok, "{}", r.log);
        let (code, o, e) = tools.run("LINK.EXE", &["/NOLOGO".into(), "/NODEFAULTLIB".into(), "/SUBSYSTEM:WINDOWS".into(), "/OUT:t.exe".into(),
                                                  "m.obj".into(), c[0].res.clone()], &ds).unwrap();
        assert_eq!(code, 0, "{o}{e}");
        let img = crate::pe::Image::parse(std::fs::read(d.join("t.exe")).unwrap()).unwrap();
        let rs = img.resources().unwrap().unwrap();
        let paths: Vec<String> = rs.entries.iter().map(|e| e.path.join("/")).collect();
        assert_eq!(paths, ["#3/#1/#1031", "#3/#2/#1031", "#14/#101/#1031"]);
        assert_eq!(rs.data(&rs.entries[2]), g.as_slice());
        let dr = draft(&rs, "t").unwrap();
        assert_eq!(dr.assets[0].data, ico);
        // the same key: the .res is not made again
        let at = std::fs::metadata(&c[0].res).unwrap().modified().unwrap();
        assert_eq!(compile_scripts(&p, &tools).unwrap()[0].key, c[0].key);
        assert_eq!(std::fs::metadata(&c[0].res).unwrap().modified().unwrap(), at);
    }

    #[test]
    fn files_a_script_names() {
        let text = "#include \"resource.h\"\n// 1 ICON \"no.ico\"\n/* 2 ICON \"no.ico\"\n 3 ICON \"no.ico\" */\nLANGUAGE 7, 1\n\
                    101 ICON \"icon_101.ico\"\nIDB_X BITMAP DISCARDABLE \"a\\\\b.bmp\" // the logo\nSTRINGTABLE\nBEGIN\n  1 \"text\"\nEND\n\
                    FONT 8, \"MS Sans Serif\"\n  VALUE \"CompanyName\", \"X\\0\"\nCAPTION \"About\"\n";
        assert_eq!(script_files(text), ["icon_101.ico", "a\\b.bmp"]);
    }
}
