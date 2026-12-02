use std::collections::HashSet;
use std::collections::btree_map::{BTreeMap, Entry as MapEntry};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

/// Size of the buffer used to stream entry content into the hasher.
const CHUNK_SIZE: usize = 64 * 1024;

const EOCD_SIGNATURE: [u8; 4] = *b"PK\x05\x06";
const ZIP64_LOCATOR_SIGNATURE: [u8; 4] = *b"PK\x06\x07";
const ZIP64_EOCD_SIGNATURE: [u8; 4] = *b"PK\x06\x06";
const CD_SIGNATURE: [u8; 4] = *b"PK\x01\x02";
/// Fixed part of the end of central directory record.
const EOCD_SIZE: u64 = 22;
/// Maximum size of the archive comment that follows the EOCD record.
const MAX_COMMENT_LEN: u64 = 65_535;
const ZIP64_LOCATOR_SIZE: u64 = 20;
const ZIP64_EOCD_SIZE: usize = 56;
/// Fixed part of a central directory file header.
const CD_HEADER_SIZE: u64 = 46;

/// Metadata of one file stored inside an APK.
#[derive(Debug, Clone)]
pub struct FileEntry {
    /// Uncompressed size, part of the index but never printed.
    #[allow(dead_code)]
    pub size: u64,
    pub sha256: String,
    /// Leading content bytes, only as many as the magic filter needs.
    pub magic: Vec<u8>,
}

/// Internal path (`/` separated, leading `/`) to file metadata.
pub type Index = BTreeMap<String, FileEntry>;

/// Indexes every file entry of an APK.
///
/// Entry content is streamed once: the leading `magic_len` bytes are kept for
/// the magic filter while the full content is fed into the SHA-256 hasher.
pub fn index_apk(apk: &Path, magic_len: usize) -> Result<Index> {
    let file = File::open(apk).with_context(|| format!("cannot open APK `{}`", apk.display()))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .with_context(|| format!("cannot read APK `{}` as a ZIP archive", apk.display()))?;

    // The zip crate silently keeps a single entry per name, so duplicates have
    // to be detected from the raw central directory before indexing.
    reject_duplicate_entries(apk, archive.len())?;

    let mut index = Index::new();
    let mut buffer = vec![0u8; CHUNK_SIZE];

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .with_context(|| format!("cannot open entry #{i} of APK `{}`", apk.display()))?;

        // Directory entries are not files and never take part in the diff.
        if entry.is_dir() {
            continue;
        }

        let path = normalize_path(entry.name());
        let declared_size = entry.size();
        if index.contains_key(&path) {
            bail!("duplicate entry `{path}` in APK `{}`", apk.display());
        }

        let mut hasher = Sha256::new();
        let mut magic = Vec::with_capacity(magic_len);
        let mut read_total: u64 = 0;

        loop {
            let read = entry.read(&mut buffer).with_context(|| {
                format!("cannot read entry `{path}` of APK `{}`", apk.display())
            })?;
            if read == 0 {
                break;
            }
            let chunk = &buffer[..read];
            hasher.update(chunk);
            read_total += read as u64;

            if magic.len() < magic_len {
                let missing = magic_len - magic.len();
                magic.extend_from_slice(&chunk[..missing.min(read)]);
            }
        }

        // A short read means the entry data is truncated or its CRC is wrong;
        // reporting it is better than producing an unreliable diff.
        if read_total != declared_size {
            bail!(
                "corrupted entry `{path}` in APK `{}`: expected {declared_size} bytes, read {read_total}",
                apk.display()
            );
        }

        match index.entry(path) {
            MapEntry::Vacant(slot) => {
                slot.insert(FileEntry {
                    size: declared_size,
                    sha256: to_hex(&hasher.finalize()),
                    magic,
                });
            }
            MapEntry::Occupied(slot) => {
                bail!(
                    "duplicate entry `{}` in APK `{}`",
                    slot.key(),
                    apk.display()
                );
            }
        }
    }

    Ok(index)
}

/// Location and entry count of the ZIP central directory.
struct CentralDirectory {
    start: u64,
    entries: u64,
}

/// Fails when the archive lists the same path more than once.
fn reject_duplicate_entries(apk: &Path, unique_entries: usize) -> Result<()> {
    let Some(directory) = locate_central_directory(apk)? else {
        // An unreadable directory is reported by the zip crate itself.
        return Ok(());
    };
    if directory.entries as usize == unique_entries {
        return Ok(());
    }

    match first_duplicate_name(apk, &directory) {
        Ok(Some(path)) => bail!("duplicate entry `{path}` in APK `{}`", apk.display()),
        _ => bail!(
            "APK `{}` lists {} entries in its central directory but only {unique_entries} distinct paths",
            apk.display(),
            directory.entries
        ),
    }
}

/// Reads the end of central directory record to find the directory start and
/// the number of entries it declares.
fn locate_central_directory(apk: &Path) -> Result<Option<CentralDirectory>> {
    let mut file = File::open(apk)?;
    let file_len = file.seek(SeekFrom::End(0))?;
    if file_len < EOCD_SIZE {
        return Ok(None);
    }

    let tail_len = file_len.min(EOCD_SIZE + MAX_COMMENT_LEN) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    let Some(eocd) = (0..=tail_len - EOCD_SIZE as usize).rev().find(|&i| {
        tail[i..i + 4] == EOCD_SIGNATURE
            && u64::from(u16::from_le_bytes([tail[i + 20], tail[i + 21]]))
                == (tail_len - i - EOCD_SIZE as usize) as u64
    }) else {
        return Ok(None);
    };

    let mut entries = u64::from(u16::from_le_bytes([tail[eocd + 10], tail[eocd + 11]]));
    let mut size = u64::from(u32::from_le_bytes(
        tail[eocd + 12..eocd + 16].try_into().expect("4 bytes"),
    ));
    let mut offset = u64::from(u32::from_le_bytes(
        tail[eocd + 16..eocd + 20].try_into().expect("4 bytes"),
    ));
    let eocd_pos = tail_start + eocd as u64;

    // Values set to their 16/32 bit limit mean the real ones live in ZIP64 records.
    let mut zip64 = false;
    let needs_zip64 = entries == u64::from(u16::MAX)
        || size == u64::from(u32::MAX)
        || offset == u64::from(u32::MAX);
    if needs_zip64
        && let Some((zip64_entries, zip64_size, zip64_offset)) =
            read_zip64_end(&mut file, eocd_pos)?
    {
        entries = zip64_entries;
        size = zip64_size;
        offset = zip64_offset;
        zip64 = true;
    }

    if entries == 0 {
        return Ok(None);
    }

    // The directory sits right before the EOCD record unless a ZIP64 trailer
    // separates them, in which case its recorded offset is used.
    let start = if zip64 {
        offset
    } else {
        eocd_pos.saturating_sub(size)
    };

    Ok(Some(CentralDirectory { start, entries }))
}

fn read_zip64_end(file: &mut File, eocd_pos: u64) -> Result<Option<(u64, u64, u64)>> {
    if eocd_pos < ZIP64_LOCATOR_SIZE {
        return Ok(None);
    }

    file.seek(SeekFrom::Start(eocd_pos - ZIP64_LOCATOR_SIZE))?;
    let mut locator = [0u8; ZIP64_LOCATOR_SIZE as usize];
    if file.read_exact(&mut locator).is_err() || locator[..4] != ZIP64_LOCATOR_SIGNATURE {
        return Ok(None);
    }

    let record_pos = u64::from_le_bytes(locator[8..16].try_into().expect("8 bytes"));
    file.seek(SeekFrom::Start(record_pos))?;
    let mut record = [0u8; ZIP64_EOCD_SIZE];
    if file.read_exact(&mut record).is_err() || record[..4] != ZIP64_EOCD_SIGNATURE {
        return Ok(None);
    }

    let entries = u64::from_le_bytes(record[32..40].try_into().expect("8 bytes"));
    let size = u64::from_le_bytes(record[40..48].try_into().expect("8 bytes"));
    let offset = u64::from_le_bytes(record[48..56].try_into().expect("8 bytes"));
    Ok(Some((entries, size, offset)))
}

/// Walks the central directory and returns the first path stored twice.
fn first_duplicate_name(apk: &Path, directory: &CentralDirectory) -> Result<Option<String>> {
    let mut file = File::open(apk)?;
    let mut header = [0u8; CD_HEADER_SIZE as usize];
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut position = directory.start;

    for _ in 0..directory.entries {
        file.seek(SeekFrom::Start(position))?;
        file.read_exact(&mut header)?;
        if header[..4] != CD_SIGNATURE {
            bail!(
                "unexpected record in the central directory of APK `{}`",
                apk.display()
            );
        }

        let name_len = u64::from(u16::from_le_bytes([header[28], header[29]]));
        let extra_len = u64::from(u16::from_le_bytes([header[30], header[31]]));
        let comment_len = u64::from(u16::from_le_bytes([header[32], header[33]]));

        let mut name = vec![0u8; name_len as usize];
        file.read_exact(&mut name)?;
        if seen.contains(&name) {
            return Ok(Some(normalize_path(&String::from_utf8_lossy(&name))));
        }
        seen.insert(name);

        position += CD_HEADER_SIZE + name_len + extra_len + comment_len;
    }

    Ok(None)
}

/// ZIP entry names are stored without a leading separator; the tool reports
/// them as absolute internal paths so filters like `/assets` work naturally.
fn normalize_path(name: &str) -> String {
    if name.starts_with('/') {
        name.to_owned()
    } else {
        let mut path = String::with_capacity(name.len() + 1);
        path.push('/');
        path.push_str(name);
        path
    }
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use tempfile::TempDir;
    use zip::CompressionMethod;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn write_apk(
        dir: &TempDir,
        name: &str,
        files: &[(&str, &[u8])],
        method: CompressionMethod,
    ) -> std::path::PathBuf {
        let path = dir.path().join(name);
        let file = File::create(&path).unwrap();
        let mut writer = ZipWriter::new(file);
        let options = SimpleFileOptions::default().compression_method(method);
        for (entry_name, content) in files {
            writer.start_file(*entry_name, options).unwrap();
            writer.write_all(content).unwrap();
        }
        writer.finish().unwrap();
        path
    }

    fn temp_apk(dir: &TempDir, name: &str, files: &[(&str, &[u8])]) -> std::path::PathBuf {
        write_apk(dir, name, files, CompressionMethod::Deflated)
    }

    #[test]
    fn indexes_files_with_hash_size_and_magic() {
        let dir = TempDir::new().unwrap();
        let apk = temp_apk(
            &dir,
            "a.apk",
            &[
                ("assets/a.lua", b"hello world"),
                ("res/raw/b.bin", &[0xFA, 0xBE, 0x01]),
            ],
        );

        let index = index_apk(&apk, 2).unwrap();
        assert_eq!(index.len(), 2);

        let lua = &index["/assets/a.lua"];
        assert_eq!(lua.size, 11);
        // sha256("hello world")
        assert_eq!(
            lua.sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(lua.magic, b"he");

        let bin = &index["/res/raw/b.bin"];
        assert_eq!(bin.size, 3);
        assert_eq!(bin.magic, [0xFA, 0xBE]);
    }

    #[test]
    fn short_files_keep_all_available_magic_bytes() {
        let dir = TempDir::new().unwrap();
        let apk = temp_apk(&dir, "a.apk", &[("a", &[0xFA])]);
        let index = index_apk(&apk, 4).unwrap();
        assert_eq!(index["/a"].magic, [0xFA]);
    }

    #[test]
    fn no_magic_requested_keeps_no_prefix() {
        let dir = TempDir::new().unwrap();
        let apk = temp_apk(&dir, "a.apk", &[("a.bin", b"abcdef")]);
        let index = index_apk(&apk, 0).unwrap();
        assert!(index["/a.bin"].magic.is_empty());
    }

    #[test]
    fn large_entries_are_hashed_across_chunk_boundaries() {
        let dir = TempDir::new().unwrap();
        let content = vec![0x5Au8; CHUNK_SIZE + 1234];
        let apk = write_apk(
            &dir,
            "a.apk",
            &[("big.bin", content.as_slice())],
            CompressionMethod::Stored,
        );

        let index = index_apk(&apk, 2).unwrap();
        assert_eq!(index["/big.bin"].size, content.len() as u64);
        assert_eq!(index["/big.bin"].sha256, to_hex(&Sha256::digest(&content)));
    }

    #[test]
    fn directory_entries_are_skipped() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("a.apk");
        let file = File::create(&path).unwrap();
        let mut writer = ZipWriter::new(file);
        let options = SimpleFileOptions::default();
        writer.add_directory("assets/", options).unwrap();
        writer.add_directory("assets/scripts/", options).unwrap();
        writer.start_file("assets/a.lua", options).unwrap();
        writer.write_all(b"x").unwrap();
        writer.finish().unwrap();

        let index = index_apk(&path, 0).unwrap();
        assert_eq!(index.len(), 1);
        assert!(index.contains_key("/assets/a.lua"));
    }

    #[test]
    fn empty_file_is_indexed() {
        let dir = TempDir::new().unwrap();
        let apk = temp_apk(&dir, "a.apk", &[("empty", b"")]);
        let index = index_apk(&apk, 4).unwrap();
        assert_eq!(index["/empty"].size, 0);
        assert_eq!(
            index["/empty"].sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(index["/empty"].magic.is_empty());
    }

    #[test]
    fn nested_paths_are_kept_separate() {
        let dir = TempDir::new().unwrap();
        let apk = temp_apk(
            &dir,
            "a.apk",
            &[("assets/a.lua", b"1"), ("other/assets/a.lua", b"2")],
        );
        let index = index_apk(&apk, 0).unwrap();
        assert_eq!(index.len(), 2);
        assert_ne!(
            index["/assets/a.lua"].sha256,
            index["/other/assets/a.lua"].sha256
        );
    }

    #[test]
    fn unusual_entry_names_are_preserved() {
        let dir = TempDir::new().unwrap();
        let apk = temp_apk(
            &dir,
            "a.apk",
            &[
                ("assets/资源/空格 文件.lua", b"x"),
                ("assets_name/../../escape.txt", b"y"),
            ],
        );

        let index = index_apk(&apk, 0).unwrap();
        assert!(index.contains_key("/assets/资源/空格 文件.lua"));
        assert!(index.contains_key("/assets_name/../../escape.txt"));
    }

    #[test]
    fn missing_apk_is_an_error() {
        let dir = TempDir::new().unwrap();
        let err = index_apk(&dir.path().join("nope.apk"), 0).unwrap_err();
        assert!(format!("{err:#}").contains("cannot open APK"));
    }

    #[test]
    fn non_zip_file_is_an_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("a.apk");
        fs::write(&path, b"this is definitely not a zip archive").unwrap();
        let err = index_apk(&path, 0).unwrap_err();
        assert!(format!("{err:#}").contains("ZIP"));
    }

    #[test]
    fn crc_mismatch_is_an_error() {
        let dir = TempDir::new().unwrap();
        let apk = write_apk(
            &dir,
            "a.apk",
            &[("payload.bin", b"UNIQUE-CONTENT-MARKER")],
            CompressionMethod::Stored,
        );

        // Flip one byte of the stored content while leaving the CRC untouched.
        let mut bytes = fs::read(&apk).unwrap();
        let marker = b"UNIQUE-CONTENT-MARKER";
        let offset = bytes
            .windows(marker.len())
            .position(|window| window == marker)
            .expect("stored content should be inside the archive");
        bytes[offset] ^= 0xFF;
        fs::write(&apk, &bytes).unwrap();

        let err = index_apk(&apk, 0).unwrap_err();
        assert!(
            format!("{err:#}").contains("payload.bin"),
            "error should name the corrupted entry: {err:#}"
        );
    }

    #[test]
    fn duplicate_entry_is_an_error() {
        let dir = TempDir::new().unwrap();
        let apk = temp_apk(
            &dir,
            "a.apk",
            &[("same.txt", b"one"), ("other.txt", b"two")],
        );
        let duplicate = append_duplicate_entry(&apk, "same.txt", b"three");

        let err = index_apk(&duplicate, 0).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("duplicate"), "{message}");
        assert!(message.contains("/same.txt"), "{message}");
    }

    #[test]
    fn central_directory_is_located_for_valid_archives() {
        let dir = TempDir::new().unwrap();
        let apk = temp_apk(&dir, "a.apk", &[("a.txt", b"1"), ("b.txt", b"2")]);
        let directory = locate_central_directory(&apk).unwrap().unwrap();
        assert_eq!(directory.entries, 2);
        assert!(first_duplicate_name(&apk, &directory).unwrap().is_none());
    }

    /// Builds a ZIP containing the same entry name twice by duplicating its
    /// central directory record, which is what the zip crate silently collapses.
    fn append_duplicate_entry(apk: &Path, name: &str, content: &[u8]) -> std::path::PathBuf {
        let dir = TempDir::new().unwrap();
        let single = {
            let path = dir.path().join("single.apk");
            let file = File::create(&path).unwrap();
            let mut writer = ZipWriter::new(file);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            writer.start_file(name, options).unwrap();
            writer.write_all(content).unwrap();
            writer.finish().unwrap();
            path
        };
        let bytes = fs::read(&single).unwrap();

        let eocd_offset = bytes.len() - 22;
        let cd_size = u32::from_le_bytes(
            bytes[eocd_offset + 12..eocd_offset + 16]
                .try_into()
                .unwrap(),
        ) as usize;
        let cd_offset = u32::from_le_bytes(
            bytes[eocd_offset + 16..eocd_offset + 20]
                .try_into()
                .unwrap(),
        ) as usize;
        let cd_record = &bytes[cd_offset..cd_offset + cd_size];

        let mut out = bytes[..cd_offset].to_vec();
        out.extend_from_slice(cd_record);
        out.extend_from_slice(cd_record);

        let mut eocd = bytes[eocd_offset..].to_vec();
        eocd[8..10].copy_from_slice(&2u16.to_le_bytes());
        eocd[10..12].copy_from_slice(&2u16.to_le_bytes());
        eocd[12..16].copy_from_slice(&((cd_size * 2) as u32).to_le_bytes());
        eocd[16..20].copy_from_slice(&(cd_offset as u32).to_le_bytes());
        out.extend_from_slice(&eocd);

        let duplicate = apk.with_file_name("duplicate.apk");
        fs::write(&duplicate, out).unwrap();
        duplicate
    }
}
