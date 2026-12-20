//! Cross-platform inspection and bounded extraction of externally supplied NetFilter2
//! components (`nfapi.dll` + `netfilter2.sys`) from a local directory or `.zip` archive.
//!
//! Pure binary/archive verification lives here so PE64 parsing, C API export table checks,
//! `VS_VERSION_INFO` version checks, and Zip Bomb / Zip Slip guards are unit-tested on
//! every host platform without downloading or bundling third-party SDK files.

use crate::{Result, inspect_directory, reject};
use flate2::{Crc, read::DeflateDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt, fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

pub const DRIVER_SERVICE_NAME: &str = "cage_nf2";
pub const DRIVER_FILENAME: &str = "cage_nf2.sys";
pub const API_FILENAME: &str = "nfapi.dll";

const MAX_SCAN_DEPTH: usize = 5;
const MAX_SCAN_ENTRIES: usize = 4096;
const MAX_ZIP_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MEMBER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXPORTS: usize = 4096;

/// C API exports required by `netfilter2-sys::dynamic::Api` and driver registration.
pub const REQUIRED_C_API_EXPORTS: &[&str] = &[
    "nf_init",
    "nf_free",
    "nf_setOptions",
    "nf_setRules",
    "nf_setRulesEx",
    "nf_registerDriverEx",
    "nf_unRegisterDriver",
    "nf_getDriverType",
    "nf_tcpPostSend",
    "nf_tcpPostReceive",
    "nf_udpPostSend",
    "nf_udpPostReceive",
    "nf_getUDPConnInfo",
    "nf_getProcessNameFromKernel",
    "nf_getProcessNameW",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileVersion {
    pub major: u16,
    pub minor: u16,
    pub build: u16,
    pub revision: u16,
}

impl FileVersion {
    pub fn is_supported_netfilter_abi(self) -> bool {
        self.major == 1 && self.minor >= 4
    }
}

impl fmt::Display for FileVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.build, self.revision
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeInspection {
    pub machine: u16,
    pub is_pe64: bool,
    pub exports: BTreeSet<String>,
    pub file_version: Option<FileVersion>,
}

impl PeInspection {
    pub fn missing_c_api_exports(&self) -> Vec<&'static str> {
        REQUIRED_C_API_EXPORTS
            .iter()
            .copied()
            .filter(|name| !self.exports.contains(*name))
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        let end = section.virtual_address.checked_add(span)?;
        if rva >= section.virtual_address && rva < end {
            let delta = rva - section.virtual_address;
            if delta < section.raw_size {
                return section.raw_offset.checked_add(delta).map(|v| v as usize);
            }
        }
    }
    None
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_c_string(bytes: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let slice = bytes.get(offset..bytes.len().min(offset.saturating_add(max_len)))?;
    let end = slice.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&slice[..end]).ok().map(str::to_owned)
}

/// Inspect a PE binary in memory: architecture, export names, and `VS_FIXEDFILEINFO` file version.
pub fn inspect_pe(bytes: &[u8]) -> Result<PeInspection> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err(reject("not a valid Windows PE file"));
    }
    let e_lfanew =
        read_u32_le(bytes, 0x3c).ok_or_else(|| reject("invalid PE header offset"))? as usize;
    if bytes.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return Err(reject("missing PE signature"));
    }
    let machine =
        read_u16_le(bytes, e_lfanew + 4).ok_or_else(|| reject("missing PE architecture field"))?;
    let num_sections = read_u16_le(bytes, e_lfanew + 6)
        .ok_or_else(|| reject("missing PE section count"))? as usize;
    let opt_size = read_u16_le(bytes, e_lfanew + 20)
        .ok_or_else(|| reject("missing PE optional header size"))? as usize;
    let opt_off = e_lfanew
        .checked_add(24)
        .ok_or_else(|| reject("PE offset overflow"))?;
    let sections_off = opt_off
        .checked_add(opt_size)
        .ok_or_else(|| reject("PE section table offset overflow"))?;
    let sections_end = sections_off
        .checked_add(num_sections.saturating_mul(40))
        .ok_or_else(|| reject("PE section table size overflow"))?;
    if sections_end > bytes.len() {
        return Err(reject("truncated PE header"));
    }

    let opt_magic =
        read_u16_le(bytes, opt_off).ok_or_else(|| reject("missing PE optional header magic"))?;
    let (is_pe64, num_rva_off, data_dir_off) = match opt_magic {
        0x20b => (true, 108usize, 112usize),
        0x10b => (false, 92usize, 96usize),
        _ => return Err(reject("unsupported PE optional header format")),
    };

    let mut sections = Vec::with_capacity(num_sections.min(128));
    for idx in 0..num_sections {
        let base = sections_off + idx * 40;
        let virtual_size = read_u32_le(bytes, base + 8).unwrap_or(0);
        let virtual_address = read_u32_le(bytes, base + 12).unwrap_or(0);
        let raw_size = read_u32_le(bytes, base + 16).unwrap_or(0);
        let raw_offset = read_u32_le(bytes, base + 20).unwrap_or(0);
        sections.push(Section {
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
        });
    }

    let mut export_dir = (0u32, 0u32);
    let mut resource_dir = (0u32, 0u32);
    if opt_size >= num_rva_off + 4 {
        let num_rva = read_u32_le(bytes, opt_off + num_rva_off).unwrap_or(0) as usize;
        if num_rva > 0 && opt_size >= data_dir_off + 8 {
            export_dir = (
                read_u32_le(bytes, opt_off + data_dir_off).unwrap_or(0),
                read_u32_le(bytes, opt_off + data_dir_off + 4).unwrap_or(0),
            );
        }
        if num_rva > 2 && opt_size >= data_dir_off + 3 * 8 {
            let off = opt_off + data_dir_off + 2 * 8;
            resource_dir = (
                read_u32_le(bytes, off).unwrap_or(0),
                read_u32_le(bytes, off + 4).unwrap_or(0),
            );
        }
    }

    let exports = parse_exports(bytes, &sections, export_dir);
    let file_version = parse_file_version(bytes, &sections, resource_dir);

    Ok(PeInspection {
        machine,
        is_pe64,
        exports,
        file_version,
    })
}

fn parse_exports(bytes: &[u8], sections: &[Section], dir: (u32, u32)) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let (dir_rva, dir_size) = dir;
    if dir_rva == 0 || dir_size < 40 {
        return out;
    }
    let Some(dir_off) = rva_to_offset(sections, dir_rva) else {
        return out;
    };
    let Some(num_names) = read_u32_le(bytes, dir_off + 24) else {
        return out;
    };
    let Some(names_rva) = read_u32_le(bytes, dir_off + 32) else {
        return out;
    };
    let Some(names_off) = rva_to_offset(sections, names_rva) else {
        return out;
    };
    for idx in 0..(num_names as usize).min(MAX_EXPORTS) {
        let Some(name_rva) = read_u32_le(bytes, names_off + idx * 4) else {
            break;
        };
        let Some(name_off) = rva_to_offset(sections, name_rva) else {
            continue;
        };
        if let Some(name) = read_c_string(bytes, name_off, 256) {
            out.insert(name);
        }
    }
    out
}

fn parse_file_version(bytes: &[u8], sections: &[Section], dir: (u32, u32)) -> Option<FileVersion> {
    let (rsrc_rva, rsrc_size) = dir;
    if rsrc_rva == 0 || rsrc_size < 16 {
        return None;
    }
    let rsrc_base = rva_to_offset(sections, rsrc_rva)?;

    // Level 1: find RT_VERSION (ID == 16)
    let type_sub = find_rsrc_entry(bytes, rsrc_base, rsrc_base, Some(16))?;
    if type_sub & 0x8000_0000 == 0 {
        return None;
    }
    let level2_off = rsrc_base.checked_add((type_sub & 0x7fff_ffff) as usize)?;

    // Level 2: first resource ID entry
    let name_sub = find_rsrc_entry(bytes, rsrc_base, level2_off, None)?;
    if name_sub & 0x8000_0000 == 0 {
        return None;
    }
    let level3_off = rsrc_base.checked_add((name_sub & 0x7fff_ffff) as usize)?;

    // Level 3: first language leaf -> IMAGE_RESOURCE_DATA_ENTRY
    let data_entry_rel = find_rsrc_entry(bytes, rsrc_base, level3_off, None)?;
    if data_entry_rel & 0x8000_0000 != 0 {
        return None;
    }
    let data_entry_off = rsrc_base.checked_add(data_entry_rel as usize)?;
    let data_rva = read_u32_le(bytes, data_entry_off)?;
    let data_size = read_u32_le(bytes, data_entry_off + 4)? as usize;
    let data_off = rva_to_offset(sections, data_rva)?;
    let blob = bytes.get(data_off..data_off.checked_add(data_size.min(64 * 1024))?)?;

    // Locate VS_FIXEDFILEINFO (signature 0xFEEF04BD) on a 4-byte boundary.
    let mut pos = 0usize;
    while pos + 52 <= blob.len() {
        if read_u32_le(blob, pos) == Some(0xFEEF_04BD) {
            let ms = read_u32_le(blob, pos + 8)?;
            let ls = read_u32_le(blob, pos + 12)?;
            return Some(FileVersion {
                major: (ms >> 16) as u16,
                minor: (ms & 0xffff) as u16,
                build: (ls >> 16) as u16,
                revision: (ls & 0xffff) as u16,
            });
        }
        pos += 4;
    }
    None
}

fn find_rsrc_entry(
    bytes: &[u8],
    _rsrc_base: usize,
    dir_off: usize,
    wanted_id: Option<u32>,
) -> Option<u32> {
    let named = read_u16_le(bytes, dir_off + 12)? as usize;
    let id_count = read_u16_le(bytes, dir_off + 14)? as usize;
    let total = named.saturating_add(id_count).min(512);
    for idx in 0..total {
        let entry_off = dir_off.checked_add(16 + idx * 8)?;
        let name_or_id = read_u32_le(bytes, entry_off)?;
        let offset_to_data = read_u32_le(bytes, entry_off + 4)?;
        match wanted_id {
            Some(target) => {
                if name_or_id & 0x8000_0000 == 0 && name_or_id == target {
                    return Some(offset_to_data);
                }
            }
            None => return Some(offset_to_data),
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceKind {
    Directory,
    ZipArchive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedComponent {
    pub source_kind: SourceKind,
    pub api_path: PathBuf,
    pub driver_path: PathBuf,
    pub api_display: String,
    pub driver_display: String,
    /// FileVersion of nfapi.dll. The SDK and driver have separate versions.
    pub version: String,
    pub api_sha256: String,
    pub driver_sha256: String,
    pub signer_cn: Option<String>,
}

#[derive(Debug, Clone)]
struct CandidateFile {
    path: PathBuf,
    logical_rel: String,
    kind: CandidateKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateKind {
    Api,
    Driver,
}

fn classify_filename(name: &str) -> Option<CandidateKind> {
    let lower = name.to_ascii_lowercase();
    if lower == API_FILENAME {
        Some(CandidateKind::Api)
    } else if lower == "netfilter2.sys" || lower == DRIVER_FILENAME {
        Some(CandidateKind::Driver)
    } else {
        None
    }
}

fn is_safe_archive_path(raw: &str) -> bool {
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with('\\') || raw.contains(':') {
        return false;
    }
    !raw.split(['/', '\\']).any(|seg| seg == "..")
}

/// Extract only `nfapi.dll` and `netfilter2.sys`/`cage_nf2.sys` entries from a `.zip` archive
/// into `staging_dir` under generated safe filenames, enforcing strict size/entry/CRC limits.
pub fn extract_candidates_from_zip(
    zip_path: &Path,
    staging_dir: &Path,
) -> Result<Vec<(PathBuf, String)>> {
    inspect_directory(zip_path)?;
    inspect_directory(staging_dir)?;
    let mut file = fs::File::open(zip_path)?;
    let file_len = file.metadata()?.len();
    if !(22..=MAX_ZIP_BYTES).contains(&file_len) {
        return Err(reject("archive size is out of allowed range or invalid"));
    }

    // Locate End of Central Directory (EOCD) record within the trailing 65,557 bytes.
    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    let mut tail = vec![0u8; tail_len];
    file.seek(SeekFrom::Start(tail_start))?;
    file.read_exact(&mut tail)?;

    let mut eocd_pos = None;
    for pos in (0..=tail.len().saturating_sub(22)).rev() {
        if read_u32_le(&tail, pos) == Some(0x0605_4b50) {
            let comment_len = read_u16_le(&tail, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == tail.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd_pos = eocd_pos.ok_or_else(|| reject("not a valid ZIP archive"))?;
    let total_entries = read_u16_le(&tail, eocd_pos + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(&tail, eocd_pos + 12).unwrap_or(0) as u64;
    let cd_offset = read_u32_le(&tail, eocd_pos + 16).unwrap_or(0) as u64;
    if total_entries == 0 || total_entries > MAX_SCAN_ENTRIES {
        return Err(reject("ZIP archive is empty or has too many entries"));
    }
    if cd_offset
        .checked_add(cd_size)
        .is_none_or(|end| end > file_len)
    {
        return Err(reject("invalid ZIP central directory bounds"));
    }

    let mut cd = vec![0u8; cd_size as usize];
    file.seek(SeekFrom::Start(cd_offset))?;
    file.read_exact(&mut cd)?;

    fs::create_dir_all(staging_dir)?;
    let mut extracted = Vec::new();
    let mut cursor = 0usize;
    for idx in 0..total_entries {
        if cursor + 46 > cd.len() || read_u32_le(&cd, cursor) != Some(0x0201_4b50) {
            return Err(reject("corrupt ZIP central directory entry"));
        }
        let version_made_by = read_u16_le(&cd, cursor + 4).unwrap_or(0);
        let flags = read_u16_le(&cd, cursor + 8).unwrap_or(0);
        let method = read_u16_le(&cd, cursor + 10).unwrap_or(0);
        let expected_crc = read_u32_le(&cd, cursor + 16).unwrap_or(0);
        let compressed_size = read_u32_le(&cd, cursor + 20).unwrap_or(0) as u64;
        let uncompressed_size = read_u32_le(&cd, cursor + 24).unwrap_or(0) as u64;
        let name_len = read_u16_le(&cd, cursor + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(&cd, cursor + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(&cd, cursor + 32).unwrap_or(0) as usize;
        let ext_attrs = read_u32_le(&cd, cursor + 38).unwrap_or(0);
        let local_header_off = read_u32_le(&cd, cursor + 42).unwrap_or(0) as u64;

        let name_start = cursor + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| reject("ZIP entry name length overflow"))?;
        let next_cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| reject("ZIP entry offset overflow"))?;
        if next_cursor > cd.len() {
            return Err(reject("truncated ZIP central directory"));
        }
        let raw_name = String::from_utf8_lossy(&cd[name_start..name_end]).into_owned();
        cursor = next_cursor;

        if !is_safe_archive_path(&raw_name) {
            return Err(reject("ZIP archive contains an unsafe path"));
        }
        if raw_name.ends_with('/') || raw_name.ends_with('\\') {
            continue;
        }
        // Reject Unix symlinks encoded in external attributes.
        if (version_made_by >> 8) == 3 && ((ext_attrs >> 16) & 0o170000) == 0o120000 {
            continue;
        }
        let normalized = raw_name.replace('\\', "/");
        let basename = normalized.rsplit('/').next().unwrap_or(&normalized);
        let Some(kind) = classify_filename(basename) else {
            continue;
        };
        if flags & 0x0001 != 0 {
            return Err(reject("encrypted ZIP archives are not supported"));
        }
        if uncompressed_size > MAX_MEMBER_BYTES || compressed_size > MAX_MEMBER_BYTES {
            return Err(reject("candidate component file in ZIP exceeds size limit"));
        }
        if local_header_off
            .checked_add(30)
            .is_none_or(|end| end > file_len)
        {
            return Err(reject("invalid ZIP local file header offset"));
        }
        let mut lfh = [0u8; 30];
        file.seek(SeekFrom::Start(local_header_off))?;
        file.read_exact(&mut lfh)?;
        if read_u32_le(&lfh, 0) != Some(0x0403_4b50) {
            return Err(reject("corrupt ZIP local file header"));
        }
        let lfh_name_len = read_u16_le(&lfh, 26).unwrap_or(0) as u64;
        let lfh_extra_len = read_u16_le(&lfh, 28).unwrap_or(0) as u64;
        let data_start = local_header_off
            .checked_add(30)
            .and_then(|v| v.checked_add(lfh_name_len))
            .and_then(|v| v.checked_add(lfh_extra_len))
            .ok_or_else(|| reject("ZIP data offset overflow"))?;
        if data_start
            .checked_add(compressed_size)
            .is_none_or(|end| end > file_len)
        {
            return Err(reject("ZIP data extends beyond end of file"));
        }
        file.seek(SeekFrom::Start(data_start))?;
        let mut compressed = vec![0u8; compressed_size as usize];
        file.read_exact(&mut compressed)?;

        let bytes = match method {
            0 => compressed,
            8 => {
                let mut decoder = DeflateDecoder::new(compressed.as_slice());
                let mut out = Vec::with_capacity(uncompressed_size.min(1024 * 1024) as usize);
                (&mut decoder)
                    .take(MAX_MEMBER_BYTES + 1)
                    .read_to_end(&mut out)?;
                if out.len() as u64 > MAX_MEMBER_BYTES {
                    return Err(reject("extracted ZIP file exceeds size limit"));
                }
                out
            }
            _ => {
                return Err(reject(format!(
                    "unsupported ZIP compression method: {method}"
                )));
            }
        };
        if bytes.len() as u64 != uncompressed_size {
            return Err(reject("extracted ZIP file size does not match header"));
        }
        let mut crc = Crc::new();
        crc.update(&bytes);
        if crc.sum() != expected_crc {
            return Err(reject(format!("ZIP CRC check failed: {normalized}")));
        }

        let ext = match kind {
            CandidateKind::Api => "dll",
            CandidateKind::Driver => "sys",
        };
        let target = staging_dir.join(format!("candidate-{idx}.{ext}"));
        fs::write(&target, &bytes)?;
        extracted.push((target, normalized));
    }

    Ok(extracted)
}

fn collect_directory_candidates(root: &Path) -> Result<Vec<CandidateFile>> {
    inspect_directory(root)?;
    let mut visited = 0usize;
    let mut out = Vec::new();

    fn walk(
        root: &Path,
        current: &Path,
        depth: usize,
        visited: &mut usize,
        out: &mut Vec<CandidateFile>,
    ) -> Result<()> {
        if depth > MAX_SCAN_DEPTH {
            return Ok(());
        }
        let entries = fs::read_dir(current)?;
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry?;
            *visited += 1;
            if *visited > MAX_SCAN_ENTRIES {
                return Err(reject(
                    "selected directory has too many files; select the component directory directly",
                ));
            }
            paths.push(entry.path());
        }
        paths.sort();
        for path in paths {
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(root, &path, depth + 1, visited, out)?;
            } else if meta.is_file()
                && let Some(name) = path.file_name().and_then(|s| s.to_str())
                && let Some(kind) = classify_filename(name)
            {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(CandidateFile {
                    path,
                    logical_rel: rel,
                    kind,
                });
            }
        }
        Ok(())
    }

    walk(root, root, 0, &mut visited, &mut out)?;
    Ok(out)
}

fn path_preference_score(logical_rel: &str) -> i32 {
    let lower = logical_rel.to_ascii_lowercase();
    let mut score = 0i32;
    if lower.contains("wfp") {
        score += 100;
    }
    if lower.contains("tdi") {
        score -= 200;
    }
    if lower.contains("release_c_api") || lower.contains("c_api") {
        score += 40;
    }
    if lower.contains("x64") || lower.contains("amd64") {
        score += 20;
    }
    if lower.contains("win32") || lower.contains("x86") {
        score -= 50;
    }
    if lower.contains("debug") {
        score -= 30;
    }
    score
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Scan a local directory or `.zip` archive for an x64 C API pair
/// of `nfapi.dll` and `netfilter2.sys` (or `cage_nf2.sys`).
///
/// `verify_driver_sig` is invoked on candidate `.sys` files (on Windows this runs
/// `WinVerifyTrust` + revocation check and returns the leaf signer CN).
pub fn scan_source<F>(
    source: &Path,
    staging_dir: &Path,
    mut verify_driver_sig: F,
) -> Result<ScannedComponent>
where
    F: FnMut(&Path) -> Result<Option<String>>,
{
    inspect_directory(source)?;
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        return Err(reject("symbolic link paths are not supported"));
    }

    let (source_kind, candidates) = if meta.is_dir() {
        (SourceKind::Directory, collect_directory_candidates(source)?)
    } else if meta.is_file() {
        let is_zip = source
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"));
        if !is_zip {
            return Err(reject(
                "select a folder containing the components or a .zip archive",
            ));
        }
        let extracted = extract_candidates_from_zip(source, staging_dir)?;
        let list = extracted
            .into_iter()
            .filter_map(|(path, logical_rel)| {
                let name = logical_rel.rsplit('/').next()?;
                let kind = classify_filename(name)?;
                Some(CandidateFile {
                    path,
                    logical_rel,
                    kind,
                })
            })
            .collect();
        (SourceKind::ZipArchive, list)
    } else {
        return Err(reject(
            "selected path is neither a folder nor a .zip archive",
        ));
    };

    let mut api_total = 0usize;
    let mut driver_total = 0usize;
    let mut api_reasons = Vec::new();
    let mut driver_reasons = Vec::new();

    struct ValidApi {
        file: CandidateFile,
        version: FileVersion,
        sha256: String,
    }
    struct ValidDriver {
        file: CandidateFile,
        sha256: String,
        signer_cn: Option<String>,
    }

    let mut valid_apis = Vec::new();
    let mut valid_drivers = Vec::new();

    for cand in candidates {
        let Ok(bytes) = fs::read(&cand.path) else {
            continue;
        };
        if bytes.len() as u64 > MAX_MEMBER_BYTES {
            continue;
        }
        match cand.kind {
            CandidateKind::Api => {
                api_total += 1;
                match inspect_pe(&bytes) {
                    Ok(pe) => {
                        if pe.machine != 0x8664 || !pe.is_pe64 {
                            api_reasons
                                .push(format!("{} is not a 64-bit (x64) DLL", cand.logical_rel));
                            continue;
                        }
                        let missing = pe.missing_c_api_exports();
                        if !missing.is_empty() {
                            api_reasons.push(format!(
                                "{} is missing C API exports (e.g. {}; may be the C++ build)",
                                cand.logical_rel, missing[0]
                            ));
                            continue;
                        }
                        let Some(version) = pe.file_version else {
                            api_reasons.push(format!(
                                "{} is missing PE file version info",
                                cand.logical_rel
                            ));
                            continue;
                        };
                        if !version.is_supported_netfilter_abi() {
                            api_reasons.push(format!(
                                "{} version {version} is not compatible (requires 1.4+)",
                                cand.logical_rel
                            ));
                            continue;
                        }
                        valid_apis.push(ValidApi {
                            file: cand,
                            version,
                            sha256: sha256_bytes(&bytes),
                        });
                    }
                    Err(e) => api_reasons.push(format!("{}: {e}", cand.logical_rel)),
                }
            }
            CandidateKind::Driver => {
                driver_total += 1;
                match inspect_pe(&bytes) {
                    Ok(pe) => {
                        if pe.machine != 0x8664 || !pe.is_pe64 {
                            driver_reasons
                                .push(format!("{} is not a 64-bit (x64) driver", cand.logical_rel));
                            continue;
                        }
                        let Some(version) = pe.file_version else {
                            driver_reasons.push(format!(
                                "{} is missing PE file version info",
                                cand.logical_rel
                            ));
                            continue;
                        };
                        if !version.is_supported_netfilter_abi() {
                            driver_reasons.push(format!(
                                "{} version {version} is not compatible (requires 1.4+)",
                                cand.logical_rel
                            ));
                            continue;
                        }
                        match verify_driver_sig(&cand.path) {
                            Ok(signer_cn) => valid_drivers.push(ValidDriver {
                                file: cand,
                                sha256: sha256_bytes(&bytes),
                                signer_cn,
                            }),
                            Err(e) => {
                                driver_reasons.push(format!(
                                    "{} signature verification failed: {e}",
                                    cand.logical_rel
                                ));
                            }
                        }
                    }
                    Err(e) => driver_reasons.push(format!("{}: {e}", cand.logical_rel)),
                }
            }
        }
    }

    if api_total == 0 {
        return Err(reject("nfapi.dll not found in the selected location"));
    }
    if driver_total == 0 {
        return Err(reject(
            "netfilter2.sys driver not found in the selected location",
        ));
    }
    if valid_apis.is_empty() {
        return Err(reject(format!(
            "no usable 64-bit C API nfapi.dll found ({})",
            api_reasons
                .first()
                .map(String::as_str)
                .unwrap_or("verification failed")
        )));
    }
    if valid_drivers.is_empty() {
        return Err(reject(format!(
            "no usable signed 64-bit driver found ({})",
            driver_reasons
                .first()
                .map(String::as_str)
                .unwrap_or("verification failed")
        )));
    }

    // The DLL and driver have independent FileVersions. Prefer WFP, release_c_api
    // and x64 paths, but never break ties between different binaries by walk order.
    fn preferred<'a, T>(
        candidates: &'a [T],
        name: &str,
        details: impl Fn(&T) -> (&CandidateFile, &str),
    ) -> Result<&'a T> {
        let score = |item: &T| path_preference_score(&details(item).0.logical_rel);
        let best = candidates
            .iter()
            .max_by_key(|item| score(item))
            .ok_or_else(|| reject(format!("no usable {name} found")))?;
        let best_score = score(best);
        if candidates
            .iter()
            .any(|item| score(item) == best_score && details(item).1 != details(best).1)
        {
            return Err(reject(format!(
                "multiple equally preferred {name} files found; select a single SDK folder or archive"
            )));
        }
        Ok(best)
    }
    let api = preferred(&valid_apis, "nfapi.dll", |a| (&a.file, &a.sha256))?;
    let drv = preferred(&valid_drivers, "driver", |d| (&d.file, &d.sha256))?;

    Ok(ScannedComponent {
        source_kind,
        api_path: api.file.path.clone(),
        driver_path: drv.file.path.clone(),
        api_display: api.file.logical_rel.clone(),
        driver_display: drv.file.logical_rel.clone(),
        version: api.version.to_string(),
        api_sha256: api.sha256.clone(),
        driver_sha256: drv.sha256.clone(),
        signer_cn: drv.signer_cn.clone(),
    })
}

/// Re-verify a staged or installed `(nfapi.dll, cage_nf2.sys)` pair on disk without scanning.
pub fn verify_pair_files(
    api_path: &Path,
    driver_path: &Path,
) -> Result<(FileVersion, String, String)> {
    let api_bytes = fs::read(api_path)?;
    let drv_bytes = fs::read(driver_path)?;
    if api_bytes.len() as u64 > MAX_MEMBER_BYTES || drv_bytes.len() as u64 > MAX_MEMBER_BYTES {
        return Err(reject("component file exceeds size limit"));
    }
    let api_pe = inspect_pe(&api_bytes)?;
    if api_pe.machine != 0x8664 || !api_pe.is_pe64 {
        return Err(reject("nfapi.dll is not a 64-bit PE file"));
    }
    let missing = api_pe.missing_c_api_exports();
    if !missing.is_empty() {
        return Err(reject(format!(
            "nfapi.dll is missing C API export symbol: {}",
            missing[0]
        )));
    }
    let api_ver = api_pe
        .file_version
        .ok_or_else(|| reject("nfapi.dll is missing PE version info"))?;
    if !api_ver.is_supported_netfilter_abi() {
        return Err(reject(format!("unsupported nfapi.dll version {api_ver}")));
    }

    let drv_pe = inspect_pe(&drv_bytes)?;
    if drv_pe.machine != 0x8664 || !drv_pe.is_pe64 {
        return Err(reject("driver file is not a 64-bit PE file"));
    }
    let drv_ver = drv_pe
        .file_version
        .ok_or_else(|| reject("driver file is missing PE version info"))?;
    if !drv_ver.is_supported_netfilter_abi() {
        return Err(reject(format!("unsupported driver version {drv_ver}")));
    }
    Ok((api_ver, sha256_bytes(&api_bytes), sha256_bytes(&drv_bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;
    use tempfile::tempdir;

    /// Build a synthetic PE32+ image with optional exports and `RT_VERSION` `VS_FIXEDFILEINFO`.
    fn synthetic_pe(machine: u16, exports: &[&str], version: Option<FileVersion>) -> Vec<u8> {
        let e_lfanew = 0x80usize;
        let is_pe64 = machine == 0x8664;
        let opt_size = if is_pe64 { 240usize } else { 224usize };
        let sections_off = e_lfanew + 24 + opt_size;
        let raw_ptr = 0x400usize;
        let rva_base = 0x1000u32;

        let mut sec = Vec::new();

        // Build export directory at offset 0 of section if exports provided.
        let (exp_rva, exp_size) = if !exports.is_empty() {
            let dir_rva = rva_base;
            let names_table_off = 40usize;
            let strings_off = names_table_off + exports.len() * 4;
            let mut string_rvas = Vec::new();
            let mut string_buf = Vec::new();
            for &name in exports {
                string_rvas.push(rva_base + (strings_off + string_buf.len()) as u32);
                string_buf.extend_from_slice(name.as_bytes());
                string_buf.push(0);
            }
            let total = strings_off + string_buf.len();
            sec.resize(total, 0);
            // NumberOfNames at +24, AddressOfNames at +32
            sec[24..28].copy_from_slice(&(exports.len() as u32).to_le_bytes());
            sec[32..36].copy_from_slice(&(rva_base + names_table_off as u32).to_le_bytes());
            for (i, rva) in string_rvas.iter().enumerate() {
                let p = names_table_off + i * 4;
                sec[p..p + 4].copy_from_slice(&rva.to_le_bytes());
            }
            sec[strings_off..strings_off + string_buf.len()].copy_from_slice(&string_buf);
            (dir_rva, total as u32)
        } else {
            (0u32, 0u32)
        };

        // Align to 16 bytes before resource directory.
        while sec.len() % 16 != 0 {
            sec.push(0);
        }

        let (rsrc_rva, rsrc_size) = if let Some(ver) = version {
            let rsrc_start = sec.len();
            let rsrc_rva = rva_base + rsrc_start as u32;
            // Layout relative to rsrc_start:
            //   0..24:  Level 1 dir (16) + 1 ID entry (8) -> ID 16 -> 0x8000_0018
            //   24..48: Level 2 dir (16) + 1 ID entry (8) -> ID 1  -> 0x8000_0030
            //   48..72: Level 3 dir (16) + 1 ID entry (8) -> ID 1033 -> 0x0000_0048
            //   72..88: IMAGE_RESOURCE_DATA_ENTRY (16): rva = rsrc_rva + 88, size = 64
            //   88..152: Version blob with VS_FIXEDFILEINFO at offset 4 (4-byte aligned)
            let mut rsrc = vec![0u8; 152];
            // L1
            rsrc[14..16].copy_from_slice(&1u16.to_le_bytes());
            rsrc[16..20].copy_from_slice(&16u32.to_le_bytes());
            rsrc[20..24].copy_from_slice(&(0x8000_0000u32 | 24).to_le_bytes());
            // L2
            rsrc[24 + 14..24 + 16].copy_from_slice(&1u16.to_le_bytes());
            rsrc[24 + 16..24 + 20].copy_from_slice(&1u32.to_le_bytes());
            rsrc[24 + 20..24 + 24].copy_from_slice(&(0x8000_0000u32 | 48).to_le_bytes());
            // L3
            rsrc[48 + 14..48 + 16].copy_from_slice(&1u16.to_le_bytes());
            rsrc[48 + 16..48 + 20].copy_from_slice(&1033u32.to_le_bytes());
            rsrc[48 + 20..48 + 24].copy_from_slice(&72u32.to_le_bytes());
            // Data entry
            rsrc[72..76].copy_from_slice(&(rsrc_rva + 88).to_le_bytes());
            rsrc[76..80].copy_from_slice(&64u32.to_le_bytes());
            // VS_FIXEDFILEINFO at 88 + 4
            let ffi = 92;
            rsrc[ffi..ffi + 4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
            let ms = ((ver.major as u32) << 16) | (ver.minor as u32);
            let ls = ((ver.build as u32) << 16) | (ver.revision as u32);
            rsrc[ffi + 8..ffi + 12].copy_from_slice(&ms.to_le_bytes());
            rsrc[ffi + 12..ffi + 16].copy_from_slice(&ls.to_le_bytes());
            sec.extend_from_slice(&rsrc);
            (rsrc_rva, rsrc.len() as u32)
        } else {
            (0u32, 0u32)
        };

        if sec.is_empty() {
            sec.resize(64, 0);
        }
        let mut pe = vec![0u8; raw_ptr + sec.len()];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        pe[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        pe[e_lfanew + 4..e_lfanew + 6].copy_from_slice(&machine.to_le_bytes());
        pe[e_lfanew + 6..e_lfanew + 8].copy_from_slice(&1u16.to_le_bytes());
        pe[e_lfanew + 20..e_lfanew + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = e_lfanew + 24;
        pe[opt..opt + 2]
            .copy_from_slice(&(if is_pe64 { 0x20bu16 } else { 0x10bu16 }).to_le_bytes());
        let (num_rva_off, dd_off) = if is_pe64 { (108, 112) } else { (92, 96) };
        pe[opt + num_rva_off..opt + num_rva_off + 4].copy_from_slice(&16u32.to_le_bytes());
        // Export dir (index 0)
        pe[opt + dd_off..opt + dd_off + 4].copy_from_slice(&exp_rva.to_le_bytes());
        pe[opt + dd_off + 4..opt + dd_off + 8].copy_from_slice(&exp_size.to_le_bytes());
        // Resource dir (index 2)
        pe[opt + dd_off + 16..opt + dd_off + 20].copy_from_slice(&rsrc_rva.to_le_bytes());
        pe[opt + dd_off + 20..opt + dd_off + 24].copy_from_slice(&rsrc_size.to_le_bytes());
        // Section header
        pe[sections_off..sections_off + 6].copy_from_slice(b".rdata");
        pe[sections_off + 8..sections_off + 12].copy_from_slice(&(sec.len() as u32).to_le_bytes());
        pe[sections_off + 12..sections_off + 16].copy_from_slice(&rva_base.to_le_bytes());
        pe[sections_off + 16..sections_off + 20].copy_from_slice(&(sec.len() as u32).to_le_bytes());
        pe[sections_off + 20..sections_off + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
        pe[raw_ptr..raw_ptr + sec.len()].copy_from_slice(&sec);
        pe
    }

    fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data, deflate) in entries {
            let local_off = out.len() as u32;
            let mut crc = Crc::new();
            crc.update(data);
            let crc32 = crc.sum();
            let (method, payload) = if deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                (8u16, enc.finish().unwrap())
            } else {
                (0u16, data.to_vec())
            };
            // Local file header
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&crc32.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&payload);

            // Central directory header
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&crc32.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);
        // EOCD
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn scans_sdk_1_7_8_5_zip_and_prefers_wfp_x64_c_api() {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let api_ver = FileVersion {
            major: 1,
            minor: 5,
            build: 2,
            revision: 7,
        };
        let good_dll = synthetic_pe(0x8664, REQUIRED_C_API_EXPORTS, Some(api_ver));
        let cpp_dll = synthetic_pe(
            0x8664,
            &["?nf_init@nfapi@@YAHPEBDPEAVNF_EventHandler@1@@Z"],
            Some(api_ver),
        );
        let x86_dll = synthetic_pe(0x014c, REQUIRED_C_API_EXPORTS, Some(api_ver));
        let good_sys = synthetic_pe(
            0x8664,
            &[],
            Some(FileVersion {
                major: 1,
                minor: 7,
                build: 2,
                revision: 9,
            }),
        );

        let archive = build_zip(&[
            ("pkg/tdi/bin/driver/x64/netfilter2.sys", &good_sys, true),
            ("pkg/wfp/bin/release/x64/nfapi.dll", &cpp_dll, true),
            ("pkg/wfp/bin/release_c_api/win32/nfapi.dll", &x86_dll, false),
            ("pkg/wfp/bin/release_c_api/x64/nfapi.dll", &good_dll, true),
            ("pkg/wfp/bin/driver/x64/netfilter2.sys", &good_sys, true),
            ("pkg/readme.txt", b"ignored", true),
        ]);
        let zip_path = base.join("bundle.zip");
        fs::write(&zip_path, &archive).unwrap();

        let staging = base.join("stage");
        let found =
            scan_source(&zip_path, &staging, |_| Ok(Some("Example Signer".into()))).unwrap();
        assert_eq!(found.source_kind, SourceKind::ZipArchive);
        assert_eq!(found.version, "1.5.2.7");
        assert_eq!(
            verify_pair_files(&found.api_path, &found.driver_path).unwrap(),
            (api_ver, found.api_sha256, found.driver_sha256)
        );
        assert_eq!(found.api_display, "pkg/wfp/bin/release_c_api/x64/nfapi.dll");
        assert_eq!(
            found.driver_display,
            "pkg/wfp/bin/driver/x64/netfilter2.sys"
        );
        assert_eq!(found.signer_cn.as_deref(), Some("Example Signer"));
    }

    #[test]
    fn scans_sdk_1_7_9_8_directory_and_rechecks_each_version() {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let api_ver = FileVersion {
            major: 1,
            minor: 5,
            build: 2,
            revision: 9,
        };
        let drv_ver = FileVersion {
            major: 1,
            minor: 7,
            build: 3,
            revision: 4,
        };
        let api = base.join("nfapi.dll");
        let drv = base.join("netfilter2.sys");
        let scan = || scan_source(&base, &base.join("stage"), |_| Ok(None));
        for (dll, driver, invalid) in [
            (api_ver, drv_ver, None),
            (
                api_ver,
                FileVersion {
                    minor: 3,
                    ..drv_ver
                },
                Some("driver"),
            ),
            (
                FileVersion {
                    major: 2,
                    ..api_ver
                },
                drv_ver,
                Some("nfapi.dll"),
            ),
        ] {
            fs::write(
                &api,
                synthetic_pe(0x8664, REQUIRED_C_API_EXPORTS, Some(dll)),
            )
            .unwrap();
            fs::write(&drv, synthetic_pe(0x8664, &[], Some(driver))).unwrap();
            if let Some(name) = invalid {
                assert!(scan().unwrap_err().0.contains(name));
                assert!(verify_pair_files(&api, &drv).unwrap_err().0.contains(name));
            } else {
                let found = scan().unwrap();
                assert_eq!(found.version, "1.5.2.9");
                assert_eq!(
                    verify_pair_files(&api, &drv).unwrap(),
                    (api_ver, found.api_sha256, found.driver_sha256)
                );
            }
        }
    }

    #[test]
    fn rejects_ambiguous_sdk_directories() {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        for revision in [7, 9] {
            let root = base.join(revision.to_string());
            fs::create_dir(&root).unwrap();
            let version = FileVersion {
                major: 1,
                minor: 5,
                build: 2,
                revision,
            };
            fs::write(
                root.join("nfapi.dll"),
                synthetic_pe(0x8664, REQUIRED_C_API_EXPORTS, Some(version)),
            )
            .unwrap();
            fs::write(
                root.join("netfilter2.sys"),
                synthetic_pe(0x8664, &[], Some(version)),
            )
            .unwrap();
        }
        let err = scan_source(&base, &base.join("stage"), |_| Ok(None)).unwrap_err();
        assert!(err.0.contains("multiple equally preferred"), "{err}");
    }

    #[test]
    fn rejects_zip_traversal() {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let evil_zip = base.join("evil.zip");
        fs::write(&evil_zip, build_zip(&[("../nfapi.dll", b"bad", false)])).unwrap();
        let err = scan_source(&evil_zip, &base.join("s2"), |_| Ok(None)).unwrap_err();
        assert!(err.0.contains("unsafe path"), "{err}");
    }
}
