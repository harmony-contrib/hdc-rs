//! Custom 512-byte USTAR tar dialect matching `src/common/header.cpp`, `entry.cpp`,
//! `compress.cpp`, and `decompress.cpp`.
//!
//! CRITICAL COMPATIBILITY QUIRKS VS STANDARD TAR:
//! 1. `magic` = `b"ustar "` (6 bytes), `version` = `b" \0"` (2 bytes).
//! 2. `chksum` = sum of all 512 header bytes **without zeroing `chksum` first** + `256`
//!    (`8 * 0x20`), exactly like `header.cpp:150-165`. Fresh headers have a zero
//!    `chksum` field, so first-call output matches the usual tar definition.
//! 3. `Name()` concatenates `prefix + name` **directly without** an implicit `'/'`.
//! 4. **NO trailing 1024-byte zero EOF blocks**: C++ `Decompress::DecompressToLocal` reads
//!    512-byte headers until EOF and fails if a zero block (`typeflage == 0`) is encountered!
//! 5. Streams directly to/from disk in small buffers (no whole-file RAM buffering).

use crate::error_codes::check_path_traversal;
use crate::{ProtoError, Result};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

pub const HEADER_LEN: usize = 512;
pub const HEADER_NAME_LEN: usize = 100;
pub const HEADER_SIZE_LEN: usize = 12;
pub const HEADER_CHKSUM_LEN: usize = 8;
pub const HEADER_PREFIX_LEN: usize = 155;
pub const HEADER_MAX_FILE_LEN: usize = 255;
pub const ENTRY_MAX_FILE_SIZE: u64 = 4 * 1024 * 1024 * 1024;
const MAGIC: [u8; 6] = [b'u', b's', b't', b'a', b'r', 0x20];
const VERSION: [u8; 2] = [0x20, 0x00];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TypeFlag {
    Invalid = 0,
    OrdinaryFile = b'0',
    HardLink = b'1',
    SoftLink = b'2',
    CharacterDevice = b'3',
    BlockDevice = b'4',
    Directory = b'5',
    Fifo = b'6',
    Reserve = b'7',
}

impl From<u8> for TypeFlag {
    fn from(b: u8) -> Self {
        match b {
            b'0' => Self::OrdinaryFile,
            b'1' => Self::HardLink,
            b'2' => Self::SoftLink,
            b'3' => Self::CharacterDevice,
            b'4' => Self::BlockDevice,
            b'5' => Self::Directory,
            b'6' => Self::Fifo,
            b'7' => Self::Reserve,
            _ => Self::Invalid,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HdcTarHeader {
    pub raw: [u8; HEADER_LEN],
}

impl Default for HdcTarHeader {
    fn default() -> Self {
        let mut raw = [0u8; HEADER_LEN];
        raw[257..263].copy_from_slice(&MAGIC);
        raw[263..265].copy_from_slice(&VERSION);
        Self { raw }
    }
}

impl HdcTarHeader {
    pub fn from_bytes(bytes: &[u8; HEADER_LEN]) -> Self {
        Self { raw: *bytes }
    }

    pub fn set_name(&mut self, file_name: &str) -> bool {
        let bytes = file_name.as_bytes();
        let len = bytes.len();
        if len >= HEADER_MAX_FILE_LEN {
            return false;
        }
        self.raw[0..HEADER_NAME_LEN].fill(0);
        self.raw[345..345 + HEADER_PREFIX_LEN].fill(0);
        if len < HEADER_NAME_LEN {
            self.raw[..len].copy_from_slice(bytes);
        } else {
            let split = len - (HEADER_NAME_LEN - 1);
            let prefix = &bytes[..split];
            let name = &bytes[split..];
            self.raw[..name.len()].copy_from_slice(name);
            // C++ `UpdataName` uses `snprintf_s(prefix, HEADER_NAME_LEN, HEADER_NAME_LEN - 1, ...)`
            // (`header.cpp:81-92`), silently truncating a prefix longer than 99 bytes even
            // though the prefix field itself is 155 bytes. Mirror that lossy behavior.
            let prefix_len = prefix.len().min(HEADER_NAME_LEN - 1);
            self.raw[345..345 + prefix_len].copy_from_slice(&prefix[..prefix_len]);
        }
        true
    }

    pub fn name(&self) -> String {
        let prefix_slice = &self.raw[345..345 + HEADER_PREFIX_LEN];
        let prefix_len = prefix_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(HEADER_PREFIX_LEN);
        let name_slice = &self.raw[0..HEADER_NAME_LEN];
        let name_len = name_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(HEADER_NAME_LEN);
        let mut out = Vec::with_capacity(prefix_len + name_len);
        out.extend_from_slice(&prefix_slice[..prefix_len]);
        out.extend_from_slice(&name_slice[..name_len]);
        String::from_utf8_lossy(&out).into_owned()
    }

    pub fn set_size(&mut self, file_len: u64) {
        let octal = format!("{file_len:011o}");
        self.raw[124..136].fill(0);
        let b = octal.as_bytes();
        let copy_len = b.len().min(HEADER_SIZE_LEN - 1);
        self.raw[124..124 + copy_len].copy_from_slice(&b[..copy_len]);
    }

    pub fn size(&self) -> u64 {
        let slice = &self.raw[124..124 + (HEADER_SIZE_LEN - 1)];
        let s = match std::str::from_utf8(slice) {
            Ok(s) => s.trim_end_matches('\0'),
            Err(_) => return 0,
        };
        if s.is_empty() || !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return 0;
        }
        u64::from_str_radix(s, 8).unwrap_or(0)
    }

    pub fn set_file_type(&mut self, file_type: TypeFlag) {
        self.raw[156] = file_type as u8;
    }

    pub fn file_type(&self) -> TypeFlag {
        TypeFlag::from(self.raw[156])
    }

    pub fn set_link_name(&mut self, link_target: &str) -> bool {
        let bytes = link_target.as_bytes();
        if bytes.len() >= HEADER_NAME_LEN {
            return false;
        }
        self.raw[157..157 + HEADER_NAME_LEN].fill(0);
        self.raw[157..157 + bytes.len()].copy_from_slice(bytes);
        true
    }

    pub fn link_name(&self) -> String {
        let slice = &self.raw[157..157 + HEADER_NAME_LEN];
        let len = slice.iter().position(|&b| b == 0).unwrap_or(HEADER_NAME_LEN);
        String::from_utf8_lossy(&slice[..len]).into_owned()
    }

    pub fn update_checksum(&mut self) {
        // C++ `Header::UpdataCheckSum` (`header.cpp:150-165`) does NOT zero the
        // `chksum` field before summing. Freshly built headers have zeroes there,
        // so the first call matches standard tar; calling this twice produces a
        // different value, exactly as the C++ implementation does on reuse.
        let sum: u64 = self.raw.iter().map(|&b| u64::from(b)).sum::<u64>() + 256;
        let octal = format!("{sum:07o}");
        let b = octal.as_bytes();
        let copy_len = b.len().min(HEADER_CHKSUM_LEN - 1);
        self.raw[148..148 + copy_len].copy_from_slice(&b[..copy_len]);
    }

    pub fn to_bytes(&mut self) -> [u8; HEADER_LEN] {
        self.update_checksum();
        self.raw
    }
}

fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(c) => out.push(c),
        }
    }
    Some(out)
}

fn is_safe_relative_symlink(base_root: &Path, entry_path: &Path, target: &Path) -> bool {
    if target.as_os_str().is_empty() || target.is_absolute() {
        return false;
    }
    if target.to_string_lossy().contains('\0') {
        return false;
    }
    let Some(norm_root) = normalize_lexical(base_root) else {
        return false;
    };
    let parent = entry_path.parent().unwrap_or(base_root);
    let Some(resolved) = normalize_lexical(&parent.join(target)) else {
        return false;
    };
    resolved.starts_with(&norm_root)
}

/// Packs all files, subdirectories, and safe relative symlinks of `src_dir` into `out_tar_path`
/// using HDC's custom 512-byte tar format (no trailing 1024-byte zero blocks).
pub fn compress_dir_to_tar(src_dir: &Path, out_tar_path: &Path) -> Result<()> {
    let mut out = File::create(out_tar_path)?;
    let prefix = src_dir.to_string_lossy();
    let prefix_with_sep = if prefix.ends_with(['/', '\\']) {
        prefix.into_owned()
    } else {
        format!("{prefix}{}", std::path::MAIN_SEPARATOR)
    };
    write_dir_recursive(src_dir, src_dir, &prefix_with_sep, &mut out)?;
    out.flush()?;
    Ok(())
}

fn write_dir_recursive(
    root_dir: &Path,
    dir: &Path,
    root_prefix: &str,
    out: &mut File,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let path_str = path.to_string_lossy();
        let rel = path_str
            .strip_prefix(root_prefix)
            .unwrap_or(&path_str)
            .replace('\\', "/");

        if meta.file_type().is_symlink() {
            let Ok(link_target) = fs::read_link(&path) else {
                continue;
            };
            if !is_safe_relative_symlink(root_dir, &path, &link_target) {
                log::warn!(
                    "Skipping unsafe or external symlink in tar: {} -> {}",
                    path.display(),
                    link_target.display()
                );
                continue;
            }
            let target_str = link_target.to_string_lossy().replace('\\', "/");
            let mut header = HdcTarHeader::default();
            header.set_file_type(TypeFlag::SoftLink);
            header.set_size(0);
            if !header.set_name(&rel) || !header.set_link_name(&target_str) {
                log::warn!("Skipping overlong symlink entry in tar: {rel}");
                continue;
            }
            out.write_all(&header.to_bytes())?;
        } else if meta.is_dir() {
            let mut header = HdcTarHeader::default();
            header.set_file_type(TypeFlag::Directory);
            header.set_size(0);
            if !header.set_name(&rel) {
                return Err(ProtoError::SizeLimitExceeded);
            }
            out.write_all(&header.to_bytes())?;
            write_dir_recursive(root_dir, &path, root_prefix, out)?;
        } else if meta.is_file() {
            let file_size = meta.len();
            if file_size >= ENTRY_MAX_FILE_SIZE {
                // Upstream skips files >= 4GB with a warning.
                log::warn!("File size {file_size}B exceeds 4GB tar entry limit, ignored");
                continue;
            }
            let mut header = HdcTarHeader::default();
            header.set_file_type(TypeFlag::OrdinaryFile);
            header.set_size(file_size);
            if !header.set_name(&rel) {
                return Err(ProtoError::SizeLimitExceeded);
            }
            out.write_all(&header.to_bytes())?;

            let mut infile = File::open(&path)?;
            let mut buf = [0u8; 64 * 1024];
            let mut written: u64 = 0;
            loop {
                let n = infile.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                written += n as u64;
            }
            let rem = (written % HEADER_LEN as u64) as usize;
            if rem != 0 {
                let pad = [0u8; HEADER_LEN];
                out.write_all(&pad[..HEADER_LEN - rem])?;
            }
        }
    }
    Ok(())
}

/// Unpacks an HDC custom `.tar` file into `dst_dir` in streaming chunks.
pub fn decompress_tar_to_dir(tar_path: &Path, dst_dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(tar_path)?;
    if !meta.is_file() || meta.len() == 0 || meta.len() % HEADER_LEN as u64 != 0 {
        return Err(ProtoError::InvalidTar("invalid tar file size or type"));
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst_dir) {
        if dst_meta.file_type().is_symlink() || dst_meta.is_file() {
            return Err(ProtoError::InvalidTar("destination is symlink or file"));
        }
    } else {
        fs::create_dir_all(dst_dir)?;
    }

    let mut infile = File::open(tar_path)?;
    let mut hdr_buf = [0u8; HEADER_LEN];
    let mut io_buf = [0u8; 4096];

    loop {
        match infile.read(&mut hdr_buf)? {
            0 => break,
            n if n != HEADER_LEN => {
                // Read exact remainder if short read occurred on buffered stream
                infile.read_exact(&mut hdr_buf[n..])?;
            }
            _ => {}
        }
        let header = HdcTarHeader::from_bytes(&hdr_buf);
        let rel_name = header.name();
        if !check_path_traversal(&rel_name) {
            return Err(ProtoError::InvalidTar(
                "path traversal detected in tar entry",
            ));
        }
        let clean_rel = rel_name.trim_start_matches(['/', '\\']);
        let target_path = dst_dir.join(clean_rel);

        match header.file_type() {
            TypeFlag::Directory => {
                fs::create_dir_all(&target_path)?;
            }
            TypeFlag::OrdinaryFile => {
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                // C++ `Entry::PayloadToFile` opens with `std::ios::app | std::ios::binary`
                // (`entry.cpp:152`), so an existing destination is appended to, not replaced.
                let mut outfile = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&target_path)?;
                let mut remaining = header.size();
                while remaining > 0 {
                    let to_read = remaining.min(io_buf.len() as u64) as usize;
                    infile.read_exact(&mut io_buf[..to_read])?;
                    outfile.write_all(&io_buf[..to_read])?;
                    remaining -= to_read as u64;
                }
                let rem = (header.size() % HEADER_LEN as u64) as usize;
                if rem != 0 {
                    let skip = HEADER_LEN - rem;
                    infile.read_exact(&mut io_buf[..skip])?;
                }
                outfile.flush()?;
            }
            TypeFlag::SoftLink => {
                let link_target = header.link_name();
                if !is_safe_relative_symlink(dst_dir, &target_path, Path::new(&link_target)) {
                    return Err(ProtoError::InvalidTar(
                        "unsafe symlink target in tar archive",
                    ));
                }
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = fs::remove_file(&target_path);
                #[cfg(unix)]
                {
                    std::os::unix::fs::symlink(&link_target, &target_path)?;
                }
                #[cfg(windows)]
                {
                    let _ = std::os::windows::fs::symlink_file(&link_target, &target_path);
                }
            }
            _ => {
                return Err(ProtoError::InvalidTar("invalid tar entry typeflag"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn header_checksum_octal_and_long_name_split() {
        let mut h = HdcTarHeader::default();
        assert_eq!(&h.raw[257..263], b"ustar ");
        assert_eq!(&h.raw[263..265], b" \0");
        h.set_file_type(TypeFlag::OrdinaryFile);
        h.set_size(1024);
        assert_eq!(h.size(), 1024);
        assert_eq!(&h.raw[124..136], b"00000002000\0");

        let long_name = format!("{}/entry.hap", "a".repeat(120));
        assert!(h.set_name(&long_name));
        assert_eq!(h.name(), long_name);

        let bytes = h.to_bytes();
        let parsed = HdcTarHeader::from_bytes(&bytes);
        assert_eq!(parsed.size(), 1024);
        assert_eq!(parsed.file_type(), TypeFlag::OrdinaryFile);
    }

    #[test]
    fn compress_and_decompress_roundtrip_without_zero_eof_blocks() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("pkgdir");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("entry.hap"), b"hap-bytes-123456789").unwrap();
        fs::write(src.join("sub/feature.hsp"), vec![0x5a; 1025]).unwrap();

        let tar_path = tmp.path().join("bundle.tar");
        compress_dir_to_tar(&src, &tar_path).unwrap();

        let tar_bytes = fs::read(&tar_path).unwrap();
        assert_eq!(tar_bytes.len() % HEADER_LEN, 0);
        // Verify last block is NOT an all-zero EOF block
        assert!(!tar_bytes[tar_bytes.len() - HEADER_LEN..]
            .iter()
            .all(|&b| b == 0));

        let dst = tmp.path().join("unpacked");
        decompress_tar_to_dir(&tar_path, &dst).unwrap();
        assert_eq!(
            fs::read(dst.join("entry.hap")).unwrap(),
            b"hap-bytes-123456789"
        );
        assert_eq!(
            fs::read(dst.join("sub/feature.hsp")).unwrap(),
            vec![0x5a; 1025]
        );
    }

    #[cfg(unix)]
    #[test]
    fn safe_relative_symlink_roundtrips_and_escaping_symlink_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("pkgdir");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("entry.hap"), b"hap").unwrap();
        std::os::unix::fs::symlink("../entry.hap", src.join("sub/alias.hap")).unwrap();
        std::os::unix::fs::symlink("../../outside", src.join("escape")).unwrap();

        let tar_path = tmp.path().join("sym.tar");
        compress_dir_to_tar(&src, &tar_path).unwrap();

        let dst = tmp.path().join("out");
        decompress_tar_to_dir(&tar_path, &dst).unwrap();
        assert_eq!(
            fs::read_link(dst.join("sub/alias.hap")).unwrap(),
            Path::new("../entry.hap")
        );
        assert!(!dst.join("escape").exists());

        // Malicious crafted tar header with escaping symlink target must fail extraction.
        let bad_tar = tmp.path().join("bad.tar");
        let mut hdr = HdcTarHeader::default();
        hdr.set_file_type(TypeFlag::SoftLink);
        assert!(hdr.set_name("evil"));
        assert!(hdr.set_link_name("../../etc/passwd"));
        fs::write(&bad_tar, hdr.to_bytes()).unwrap();
        let bad_dst = tmp.path().join("bad_out");
        assert!(decompress_tar_to_dir(&bad_tar, &bad_dst).is_err());
    }

    #[test]
    fn long_names_truncate_prefix_like_cpp_snprintf() {
        // 199 bytes: prefix (100) is silently truncated to 99; name keeps the last 99.
        let mut h = HdcTarHeader::default();
        let name_199 = format!("{}{}", "P".repeat(100), "N".repeat(99));
        assert_eq!(name_199.len(), 199);
        assert!(h.set_name(&name_199));
        assert_eq!(h.name(), format!("{}{}", "P".repeat(99), "N".repeat(99)));

        // 254 bytes is the longest accepted name (C++ rejects len >= 255).
        let mut h = HdcTarHeader::default();
        let name_254 = format!("{}{}", "P".repeat(155), "N".repeat(99));
        assert_eq!(name_254.len(), 254);
        assert!(h.set_name(&name_254));
        assert_eq!(h.name(), format!("{}{}", "P".repeat(99), "N".repeat(99)));
        assert_eq!(&h.raw[0..99], "N".repeat(99).as_bytes());
        assert_eq!(&h.raw[345..444], "P".repeat(99).as_bytes());
        assert!(h.raw[444..500].iter().all(|&b| b == 0));

        // 255+ bytes is rejected, matching `HEADER_MAX_FILE_LEN`.
        let mut h = HdcTarHeader::default();
        assert!(!h.set_name(&"x".repeat(255)));
    }

    #[test]
    fn checksum_does_not_zero_field_before_summing_like_cpp() {
        let mut h = HdcTarHeader::default();
        h.set_file_type(TypeFlag::OrdinaryFile);
        h.set_size(7);
        assert!(h.set_name("file.txt"));

        // Fresh header has a zero chksum field, so the first call equals the
        // classic "zero chksum" sum.
        let expected: u64 = h.raw.iter().map(|&b| u64::from(b)).sum::<u64>() + 256;
        h.update_checksum();
        assert_eq!(&h.raw[148..155], format!("{expected:07o}").as_bytes());
        let first = h.raw[148..156].to_vec();

        // C++ sums the existing chksum bytes on reuse, so a second call differs.
        h.update_checksum();
        assert_ne!(&h.raw[148..156], &first[..]);
    }

    #[test]
    fn extraction_appends_to_existing_file_like_cpp() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("pkg");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("payload.bin"), b"NEW").unwrap();

        let tar_path = tmp.path().join("payload.tar");
        compress_dir_to_tar(&src, &tar_path).unwrap();

        let dst = tmp.path().join("out");
        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("payload.bin"), b"OLD").unwrap();

        decompress_tar_to_dir(&tar_path, &dst).unwrap();
        // `std::ios::app`: existing content is preserved and appended to.
        assert_eq!(fs::read(dst.join("payload.bin")).unwrap(), b"OLDNEW");
    }
}
