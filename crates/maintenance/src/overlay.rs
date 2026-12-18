//! PE overlay payload archive appended after the Windows installer executable.
//!
//! Layout before Authenticode signing:
//! ```text
//! [PE executable]
//! [Payload region: manifest_len (u32 LE) | manifest_json | file_0 | file_1 | ...]
//! [Zero padding: 0..7 bytes so (end of footer) % 8 == 0]
//! [Footer (64 bytes): MAGIC (16) | payload_offset (u64 LE) | payload_len (u64 LE) | payload_sha256 (32)]
//! ```
//! When Authenticode signs the finished setup executable, the PKCS#7 certificate table
//! (`IMAGE_DIRECTORY_ENTRY_SECURITY`) is appended after the footer and covers the entire
//! PE + payload + footer bytes. Reading stops at `cert_table_offset` when signed.

use crate::{Manifest, Result, inspect_directory, reject};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub const MAGIC: &[u8; 16] = b"CAGE_PAYLOAD_001";
pub const FOOTER_LEN: usize = 64;
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_IN_MEMORY_FILE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct PayloadArchive {
    path: PathBuf,
    manifest: Manifest,
    payload_offset: u64,
    payload_len: u64,
    data_offset: u64,
    payload_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct PeBounds {
    image_end: u64,
    cert_offset: u32,
    cert_size: u32,
}

fn open_readonly(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Compatible with the installer's own FILE_SHARE_READ lock on current_exe().
        options.share_mode(1);
    }
    options.open(path)
}

fn parse_pe_bounds(file: &mut fs::File, file_len: u64) -> Result<PeBounds> {
    if file_len < 0x40 {
        return Err(reject("executable too small to be a PE image"));
    }
    let mut dos = [0u8; 0x40];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut dos)?;
    if &dos[0..2] != b"MZ" {
        return Err(reject("missing PE MZ header"));
    }
    let e_lfanew = u32::from_le_bytes(dos[0x3c..0x40].try_into().unwrap()) as u64;
    if e_lfanew.checked_add(24).is_none_or(|end| end > file_len) {
        return Err(reject("invalid PE header offset"));
    }
    let mut pe_and_coff = [0u8; 24];
    file.seek(SeekFrom::Start(e_lfanew))?;
    file.read_exact(&mut pe_and_coff)?;
    if &pe_and_coff[0..4] != b"PE\0\0" {
        return Err(reject("missing PE signature"));
    }
    let num_sections = u16::from_le_bytes(pe_and_coff[6..8].try_into().unwrap()) as u64;
    let opt_header_size = u16::from_le_bytes(pe_and_coff[20..22].try_into().unwrap()) as u64;
    let opt_offset = e_lfanew + 24;
    let sections_offset = opt_offset
        .checked_add(opt_header_size)
        .ok_or_else(|| reject("PE optional header overflow"))?;
    let headers_end = sections_offset
        .checked_add(num_sections.saturating_mul(40))
        .ok_or_else(|| reject("PE section table overflow"))?;
    if headers_end > file_len {
        return Err(reject("truncated PE headers"));
    }

    let mut cert_offset = 0u32;
    let mut cert_size = 0u32;
    if opt_header_size >= 2 {
        let mut opt = vec![0u8; opt_header_size as usize];
        file.seek(SeekFrom::Start(opt_offset))?;
        file.read_exact(&mut opt)?;
        let magic = u16::from_le_bytes(opt[0..2].try_into().unwrap());
        let (num_rva_off, data_dir_off) = match magic {
            0x20b => (108usize, 112usize), // PE32+
            0x10b => (92usize, 96usize),   // PE32
            _ => return Err(reject("unsupported PE optional header magic")),
        };
        if opt.len() >= data_dir_off + 5 * 8 {
            let num_rva = u32::from_le_bytes(opt[num_rva_off..num_rva_off + 4].try_into().unwrap());
            if num_rva > 4 {
                let sec = data_dir_off + 4 * 8;
                cert_offset = u32::from_le_bytes(opt[sec..sec + 4].try_into().unwrap());
                cert_size = u32::from_le_bytes(opt[sec + 4..sec + 8].try_into().unwrap());
            }
        }
    }

    let mut image_end = headers_end;
    if num_sections > 0 {
        let mut sections = vec![0u8; (num_sections * 40) as usize];
        file.seek(SeekFrom::Start(sections_offset))?;
        file.read_exact(&mut sections)?;
        for section in sections.as_chunks::<40>().0 {
            let size_of_raw_data = u32::from_le_bytes(section[16..20].try_into().unwrap()) as u64;
            let ptr_to_raw_data = u32::from_le_bytes(section[20..24].try_into().unwrap()) as u64;
            if size_of_raw_data > 0 {
                let end = ptr_to_raw_data
                    .checked_add(size_of_raw_data)
                    .ok_or_else(|| reject("PE section bounds overflow"))?;
                if end > image_end {
                    image_end = end;
                }
            }
        }
    }
    if image_end > file_len {
        return Err(reject("PE sections extend beyond file"));
    }
    Ok(PeBounds {
        image_end,
        cert_offset,
        cert_size,
    })
}

fn read_footer(file: &mut fs::File, footer_offset: u64) -> Result<[u8; FOOTER_LEN]> {
    let mut footer = [0u8; FOOTER_LEN];
    file.seek(SeekFrom::Start(footer_offset))?;
    file.read_exact(&mut footer)?;
    Ok(footer)
}

/// Inspect a Windows PE executable for an appended Cage payload archive.
/// Returns `Ok(None)` if the executable is a clean stub without an embedded payload.
pub fn open(executable: &Path) -> Result<Option<PayloadArchive>> {
    let mut file = open_readonly(executable)?;
    let file_len = file.metadata()?.len();
    let pe = parse_pe_bounds(&mut file, file_len)?;

    let signed = pe.cert_offset != 0 || pe.cert_size != 0;
    let trailer_end = if signed {
        if pe.cert_offset == 0 || pe.cert_size == 0 {
            return Err(reject("malformed PE certificate directory"));
        }
        let cert_offset = pe.cert_offset as u64;
        let cert_end = cert_offset
            .checked_add(pe.cert_size as u64)
            .ok_or_else(|| reject("PE certificate directory overflow"))?;
        if cert_offset < pe.image_end || cert_end != file_len {
            return Err(reject(
                "PE certificate directory must terminate at exact EOF",
            ));
        }
        cert_offset
    } else {
        file_len
    };

    if trailer_end < pe.image_end.saturating_add(FOOTER_LEN as u64) {
        return Ok(None);
    }

    // Locate the 64-byte footer. Packager 8-byte-aligns the pre-signing EOF so signtool
    // appends no alignment zeros; allow up to 7 trailing zero alignment bytes if a signer
    // ever pads a non-8-byte-aligned image.
    let mut footer_end = trailer_end;
    let mut footer = read_footer(&mut file, footer_end - FOOTER_LEN as u64)?;
    if &footer[0..16] != MAGIC && signed {
        let max_trim = (trailer_end - pe.image_end - FOOTER_LEN as u64).min(7);
        if max_trim > 0 {
            let mut tail = vec![0u8; max_trim as usize];
            file.seek(SeekFrom::Start(trailer_end - max_trim))?;
            file.read_exact(&mut tail)?;
            let mut found = false;
            for trim in 1..=max_trim {
                if tail[(max_trim - trim) as usize] != 0 {
                    break;
                }
                let candidate_end = trailer_end - trim;
                let candidate = read_footer(&mut file, candidate_end - FOOTER_LEN as u64)?;
                if &candidate[0..16] == MAGIC {
                    footer_end = candidate_end;
                    footer = candidate;
                    found = true;
                    break;
                }
            }
            if !found {
                return Ok(None);
            }
        } else {
            return Ok(None);
        }
    } else if &footer[0..16] != MAGIC {
        return Ok(None);
    }

    let footer_offset = footer_end - FOOTER_LEN as u64;
    let payload_offset = u64::from_le_bytes(footer[16..24].try_into().unwrap());
    let payload_len = u64::from_le_bytes(footer[24..32].try_into().unwrap());
    let mut payload_sha256 = [0u8; 32];
    payload_sha256.copy_from_slice(&footer[32..64]);

    let payload_end = payload_offset
        .checked_add(payload_len)
        .ok_or_else(|| reject("payload bounds overflow"))?;
    if payload_offset < pe.image_end || payload_end > footer_offset {
        return Err(reject("invalid embedded payload bounds"));
    }
    let pad_len = footer_offset - payload_end;
    if pad_len >= 8 {
        return Err(reject("unexpected padding before payload footer"));
    }
    if pad_len > 0 {
        let mut pad = [0u8; 7];
        file.seek(SeekFrom::Start(payload_end))?;
        file.read_exact(&mut pad[..pad_len as usize])?;
        if pad[..pad_len as usize].iter().any(|&b| b != 0) {
            return Err(reject("non-zero padding before payload footer"));
        }
    }

    if payload_len < 4 {
        return Err(reject("truncated embedded payload header"));
    }
    let mut len_bytes = [0u8; 4];
    file.seek(SeekFrom::Start(payload_offset))?;
    file.read_exact(&mut len_bytes)?;
    let manifest_len = u32::from_le_bytes(len_bytes) as usize;
    if manifest_len == 0
        || manifest_len > MAX_MANIFEST_BYTES
        || 4u64 + manifest_len as u64 > payload_len
    {
        return Err(reject("invalid embedded manifest length"));
    }
    let mut manifest_bytes = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_bytes)?;
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)?;
    manifest.validate()?;

    let data_offset = payload_offset + 4 + manifest_len as u64;
    let mut expected_end = data_offset;
    for entry in &manifest.files {
        expected_end = expected_end
            .checked_add(entry.size)
            .ok_or_else(|| reject("embedded payload size overflow"))?;
    }
    if expected_end != payload_end {
        return Err(reject("embedded payload size mismatch"));
    }

    Ok(Some(PayloadArchive {
        path: executable.to_path_buf(),
        manifest,
        payload_offset,
        payload_len,
        data_offset,
        payload_sha256,
    }))
}

impl PayloadArchive {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Read and SHA-256-verify a single file from the embedded payload without loading
    /// the entire archive into memory.
    pub fn read_file(&self, relative_path: &str) -> Result<Option<Vec<u8>>> {
        let mut offset = self.data_offset;
        for entry in &self.manifest.files {
            if entry.path == relative_path {
                if entry.size > MAX_IN_MEMORY_FILE_BYTES {
                    return Err(reject("embedded payload file too large to read in memory"));
                }
                let mut file = open_readonly(&self.path)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut bytes = vec![0u8; entry.size as usize];
                file.read_exact(&mut bytes)?;
                let digest = format!("{:x}", Sha256::digest(&bytes));
                if digest != entry.sha256.to_ascii_lowercase() {
                    return Err(reject(format!(
                        "embedded payload hash mismatch: {}",
                        entry.path
                    )));
                }
                return Ok(Some(bytes));
            }
            offset = offset
                .checked_add(entry.size)
                .ok_or_else(|| reject("embedded payload offset overflow"))?;
        }
        Ok(None)
    }

    /// Stream-extract all payload files into `destination`, verifying both per-file
    /// SHA-256 digests and the overall payload SHA-256 recorded in the footer.
    pub fn extract_all(&self, destination: &Path) -> Result<()> {
        inspect_directory(destination)?;
        let mut input = open_readonly(&self.path)?;
        input.seek(SeekFrom::Start(self.payload_offset))?;

        let mut payload_hasher = Sha256::new();
        let header_len = (self.data_offset - self.payload_offset) as usize;
        let mut header = vec![0u8; header_len];
        input.read_exact(&mut header)?;
        payload_hasher.update(&header);

        let mut buffer = [0u8; 64 * 1024];
        for entry in &self.manifest.files {
            let target = destination.join(&entry.path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut output = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&target)?;
            let mut entry_hasher = Sha256::new();
            let mut remaining = entry.size;
            while remaining > 0 {
                let chunk = remaining.min(buffer.len() as u64) as usize;
                input.read_exact(&mut buffer[..chunk])?;
                output.write_all(&buffer[..chunk])?;
                entry_hasher.update(&buffer[..chunk]);
                payload_hasher.update(&buffer[..chunk]);
                remaining -= chunk as u64;
            }
            output.sync_all()?;
            let digest = format!("{:x}", entry_hasher.finalize());
            if digest != entry.sha256.to_ascii_lowercase() {
                return Err(reject(format!(
                    "embedded payload hash mismatch: {}",
                    entry.path
                )));
            }
        }

        let actual_payload_sha256: [u8; 32] = payload_hasher.finalize().into();
        if actual_payload_sha256 != self.payload_sha256 {
            return Err(reject("embedded payload archive digest mismatch"));
        }
        if self.data_offset + self.manifest.files.iter().map(|f| f.size).sum::<u64>()
            - self.payload_offset
            != self.payload_len
        {
            return Err(reject("embedded payload length mismatch"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Component, PayloadFile};
    use tempfile::tempdir;

    /// Build a minimal valid PE32+ (x64) stub image with 1 section.
    fn synthetic_pe(section_bytes: usize) -> Vec<u8> {
        let e_lfanew: usize = 0x80;
        let opt_size: usize = 240; // PE32+ standard optional header with 16 data directories
        let sections_off = e_lfanew + 24 + opt_size;
        let raw_ptr: usize = 0x400;
        let mut pe = vec![0u8; raw_ptr + section_bytes];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        pe[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        // Machine = AMD64 (0x8664), NumberOfSections = 1
        pe[e_lfanew + 4..e_lfanew + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[e_lfanew + 6..e_lfanew + 8].copy_from_slice(&1u16.to_le_bytes());
        // SizeOfOptionalHeader
        pe[e_lfanew + 20..e_lfanew + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
        // Optional header magic = PE32+ (0x20b), NumberOfRvaAndSizes = 16
        let opt = e_lfanew + 24;
        pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        // Section 0 header
        pe[sections_off..sections_off + 5].copy_from_slice(b".text");
        pe[sections_off + 16..sections_off + 20]
            .copy_from_slice(&(section_bytes as u32).to_le_bytes());
        pe[sections_off + 20..sections_off + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
        pe
    }

    fn append_overlay(pe: &[u8], manifest: &Manifest, contents: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = pe.to_vec();
        let payload_offset = out.len() as u64;
        let manifest_bytes = serde_json::to_vec(manifest).unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(&manifest_bytes);
        for (_, data) in contents {
            payload.extend_from_slice(data);
        }
        let payload_len = payload.len() as u64;
        let payload_sha256: [u8; 32] = Sha256::digest(&payload).into();
        out.extend_from_slice(&payload);
        let pad_len = (8 - ((out.len() + FOOTER_LEN) % 8)) % 8;
        out.extend(std::iter::repeat_n(0u8, pad_len));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&payload_offset.to_le_bytes());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&payload_sha256);
        assert_eq!(out.len() % 8, 0);
        out
    }

    fn attach_fake_authenticode(image: &mut Vec<u8>, extra_zero_pad: usize) {
        image.extend(std::iter::repeat_n(0u8, extra_zero_pad));
        let cert_offset = image.len() as u32;
        let cert = vec![0x30u8; 128];
        let cert_size = cert.len() as u32;
        image.extend_from_slice(&cert);
        let e_lfanew = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
        let sec_dir = e_lfanew + 24 + 112 + 4 * 8;
        image[sec_dir..sec_dir + 4].copy_from_slice(&cert_offset.to_le_bytes());
        image[sec_dir + 4..sec_dir + 8].copy_from_slice(&cert_size.to_le_bytes());
    }

    fn sample_payload() -> (Manifest, Vec<(&'static str, &'static [u8])>) {
        let files: Vec<(&'static str, &'static [u8])> = vec![
            ("desktop.exe", b"fake desktop binary"),
            ("cage.exe", b"fake runtime binary"),
            (
                "installer/MicrosoftEdgeWebview2Setup.exe",
                b"webview2-setup",
            ),
        ];
        let manifest = Manifest {
            schema: 1,
            version: "0.2.3".into(),
            target: "x86_64-pc-windows-msvc".into(),
            runtime_protocol: 1,
            runtime_version: "0.2.3".into(),
            files: vec![
                PayloadFile {
                    path: files[0].0.into(),
                    size: files[0].1.len() as u64,
                    sha256: format!("{:x}", Sha256::digest(files[0].1)),
                    component: Component::Desktop,
                },
                PayloadFile {
                    path: files[1].0.into(),
                    size: files[1].1.len() as u64,
                    sha256: format!("{:x}", Sha256::digest(files[1].1)),
                    component: Component::Runtime,
                },
                PayloadFile {
                    path: files[2].0.into(),
                    size: files[2].1.len() as u64,
                    sha256: format!("{:x}", Sha256::digest(files[2].1)),
                    component: Component::Resource,
                },
            ],
        };
        (manifest, files)
    }

    #[test]
    fn clean_pe_has_no_overlay() {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let exe = base.join("installer.exe");
        fs::write(&exe, synthetic_pe(512)).unwrap();
        assert!(open(&exe).unwrap().is_none());
    }

    #[test]
    fn reads_and_extracts_unsigned_and_signed_overlays() {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (manifest, files) = sample_payload();
        let pe = synthetic_pe(513);

        for (label, signed_pad) in [
            ("unsigned", None),
            ("signed-aligned", Some(0)),
            ("signed-padded", Some(4)),
        ] {
            let mut image = append_overlay(&pe, &manifest, &files);
            if let Some(pad) = signed_pad {
                attach_fake_authenticode(&mut image, pad);
            }
            let exe = base.join(format!("setup-{label}.exe"));
            fs::write(&exe, &image).unwrap();

            let archive = open(&exe).unwrap().expect("payload archive present");
            assert_eq!(archive.manifest(), &manifest);
            assert_eq!(
                archive
                    .read_file("installer/MicrosoftEdgeWebview2Setup.exe")
                    .unwrap()
                    .as_deref(),
                Some(b"webview2-setup".as_slice())
            );
            let out = base.join(format!("out-{label}"));
            fs::create_dir(&out).unwrap();
            archive.extract_all(&out).unwrap();
            for (path, expected) in &files {
                assert_eq!(fs::read(out.join(path)).unwrap(), *expected);
            }
        }
    }

    #[test]
    fn rejects_tampered_overlay_bytes() {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (manifest, files) = sample_payload();
        let pe = synthetic_pe(512);
        let mut image = append_overlay(&pe, &manifest, &files);
        // Flip one byte inside the payload data region.
        let flip_at = image.len() - FOOTER_LEN - 10;
        image[flip_at] ^= 0xff;
        let exe = base.join("tampered.exe");
        fs::write(&exe, &image).unwrap();

        let archive = open(&exe).unwrap().expect("header still parses");
        let out = base.join("out");
        fs::create_dir(&out).unwrap();
        assert!(archive.extract_all(&out).is_err());
    }

    #[test]
    fn rejects_trailing_bytes_after_certificate_table() {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (manifest, files) = sample_payload();
        let pe = synthetic_pe(512);
        let mut image = append_overlay(&pe, &manifest, &files);
        attach_fake_authenticode(&mut image, 0);
        image.extend_from_slice(b"trailing");
        let exe = base.join("trailing.exe");
        fs::write(&exe, &image).unwrap();
        assert!(open(&exe).is_err());
    }
}
