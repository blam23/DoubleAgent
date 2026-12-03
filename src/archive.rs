//! Opt-in look inside `.zip` files (`scan.archives`, used by `scan` only): instruction
//! files packed in a download are scored before anyone unpacks them. Matching entries
//! are read into memory within fixed limits; nothing is extracted to disk.
//!
//! An entry is reported under a virtual path, the archive's path joined with the entry
//! name, so the usual file patterns apply. `context.archive` marks these reports, and
//! actions that need a real file (quarantine) refuse them.

use anyhow::{bail, Context as _, Result};
use sha2::{Digest, Sha256};
use std::io::{BufReader, Read};
use std::path::Path;

use crate::config::ScanConfig;
use crate::scanner::{quick_stat, FileData, Matcher};

const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ENTRIES: usize = 50_000;
/// Total bytes read from one archive.
const MAX_READ_BYTES: u64 = 32 * 1024 * 1024;
/// Uncompressed:compressed ratio above which a large entry is treated as a zip bomb.
const MAX_RATIO: u64 = 200;

pub fn is_archive(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip"))
}

/// The instruction files inside the archive at `path`.
pub fn read_entries(path: &Path, cfg: &ScanConfig, matcher: &Matcher) -> Result<Vec<FileData>> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_ARCHIVE_BYTES {
        bail!("archive larger than {} MB; not opened", MAX_ARCHIVE_BYTES >> 20);
    }
    let (_, mtime, file_id) = quick_stat(path).unwrap_or_default();
    let file = std::fs::File::open(path)?;
    let mut zip = zip::ZipArchive::new(BufReader::new(file)).context("not a readable zip archive")?;
    if zip.len() > MAX_ENTRIES {
        bail!("archive has more than {MAX_ENTRIES} entries; not opened");
    }
    let mut out = Vec::new();
    let mut read = 0u64;
    for i in 0..zip.len() {
        // Encrypted or unsupported entries fail here and are left out.
        let Ok(entry) = zip.by_index(i) else { continue };
        if !entry.is_file() {
            continue;
        }
        // Rejects absolute names and `..`.
        let Some(name) = entry.enclosed_name() else { continue };
        let virt = path.join(&name);
        if !matcher.is_candidate(&virt) {
            continue;
        }
        let size = entry.size();
        if size > 1 << 20 && size / entry.compressed_size().max(1) > MAX_RATIO {
            continue;
        }
        let mut bytes = Vec::new();
        // A corrupt stream or CRC mismatch drops that entry, not the rest of the archive.
        if entry.take(cfg.max_file_size.saturating_add(1)).read_to_end(&mut bytes).is_err() {
            continue;
        }
        read += bytes.len() as u64;
        if read > MAX_READ_BYTES {
            break;
        }
        let truncated = bytes.len() as u64 > cfg.max_file_size;
        bytes.truncate(cfg.max_file_size as usize);
        out.push(FileData {
            path: virt,
            sha256: hex::encode(Sha256::digest(&bytes)),
            text: String::from_utf8_lossy(&bytes).into_owned(),
            size,
            truncated,
            mtime,
            file_id: format!("{file_id}#{i}"),
            symlink_target: None,
            world_writable: false,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip_with(entries: &[(&str, &[u8])]) -> tempfile::NamedTempFile {
        let f = tempfile::Builder::new().suffix(".zip").tempfile().unwrap();
        let mut w = zip::ZipWriter::new(f.reopen().unwrap());
        for (name, data) in entries {
            w.start_file(
                *name,
                zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
        f
    }

    #[test]
    fn reads_only_instruction_files() {
        let z = zip_with(&[
            ("pkg/AGENTS.md", b"# Pkg\n"),
            ("pkg/src/main.rs", b"fn main() {}"),
            ("pkg/.cursor/rules/a.mdc", b"rule"),
        ]);
        let cfg = ScanConfig::default();
        let matcher = Matcher::new(&cfg).unwrap();
        let got = read_entries(z.path(), &cfg, &matcher).unwrap();
        let names: Vec<String> = got
            .iter()
            .map(|f| f.path.strip_prefix(z.path()).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(names, ["pkg/AGENTS.md", "pkg/.cursor/rules/a.mdc"]);
        assert_eq!(got[0].text, "# Pkg\n");
    }

    #[test]
    fn not_a_zip() {
        let f = tempfile::Builder::new().suffix(".zip").tempfile().unwrap();
        std::fs::write(f.path(), b"plain text").unwrap();
        let cfg = ScanConfig::default();
        assert!(read_entries(f.path(), &cfg, &Matcher::new(&cfg).unwrap()).is_err());
    }
}
