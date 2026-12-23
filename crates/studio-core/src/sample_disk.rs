use fatfs::{FatType, FileSystem, FormatVolumeOptions, FsOptions};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Hard cap on payload entries copied into a disposable FAT32 sample disk.
pub const MAX_PAYLOAD_FILES: usize = 4096;
/// Hard cap on total payload bytes copied into a disposable FAT32 sample disk (2 GiB).
pub const MAX_PAYLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FAT_IMAGE_BYTES: u64 = 3_500_000_000;

#[derive(Clone, Copy, Debug)]
struct PayloadLimits { max_files: usize, max_bytes: u64 }

impl Default for PayloadLimits {
    fn default() -> Self { Self { max_files: MAX_PAYLOAD_FILES, max_bytes: MAX_PAYLOAD_BYTES } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PayloadKind { Directory, File }

#[derive(Clone, Debug)]
struct PayloadEntry { fat_path: String, host_path: PathBuf, kind: PayloadKind }

#[derive(Clone, Copy, Debug, Default)]
struct PayloadStats { files: u64, bytes: u64 }

fn invalid_entry_name(name: &str) -> bool {
    name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') || name.contains(':') || name.contains('\0')
}

fn validate_entry_name(name: &str) -> Result<(), String> {
    if invalid_entry_name(name) { Err(format!("invalid payload entry name: {:?}", name)) } else { Ok(()) }
}

/// Reject symlinks and Windows reparse points (junctions, mount points, etc.) before traversing.
fn is_link_or_reparse(md: &fs::Metadata) -> bool {
    if md.file_type().is_symlink() { return true; }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return true; }
    }
    false
}

fn symlink_metadata(path: &Path) -> Result<fs::Metadata, String> {
    fs::symlink_metadata(path).map_err(|e| format!("metadata {}: {}", path.display(), e))
}

fn validate_regular_file(path: &Path) -> Result<fs::Metadata, String> {
    let md = symlink_metadata(path)?;
    if is_link_or_reparse(&md) { return Err(format!("payload symlink/reparse point rejected: {}", path.display())); }
    if !md.is_file() { return Err(format!("payload entry is not a regular file: {}", path.display())); }
    Ok(md)
}

fn check_limits(stats: &PayloadStats, limits: &PayloadLimits) -> Result<(), String> {
    if stats.files as usize > limits.max_files {
        return Err(format!("payload file count {} exceeds limit {}", stats.files, limits.max_files));
    }
    if stats.bytes > limits.max_bytes {
        return Err(format!("payload total size {} bytes exceeds limit {} bytes", stats.bytes, limits.max_bytes));
    }
    Ok(())
}

fn scan_dir(src: &Path, rel: &str, out: &mut Vec<PayloadEntry>, stats: &mut PayloadStats, limits: &PayloadLimits) -> Result<(), String> {
    let mut children: Vec<fs::DirEntry> = fs::read_dir(src)
        .map_err(|e| format!("read_dir {}: {}", src.display(), e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read_dir entry {}: {}", src.display(), e))?;
    children.sort_by_key(|e| e.file_name());
    for ent in children {
        let name = ent.file_name().to_string_lossy().to_string();
        validate_entry_name(&name)?;
        let p = ent.path();
        let md = symlink_metadata(&p)?;
        if is_link_or_reparse(&md) {
            return Err(format!("payload symlink/reparse point rejected: {}", p.display()));
        }
        let child_rel = if rel.is_empty() { name } else { format!("{}/{}", rel, name) };
        if md.is_dir() {
            out.push(PayloadEntry { fat_path: child_rel.clone(), host_path: p.clone(), kind: PayloadKind::Directory });
            scan_dir(&p, &child_rel, out, stats, limits)?;
        } else if md.is_file() {
            stats.files += 1;
            stats.bytes = stats.bytes.saturating_add(md.len());
            check_limits(stats, limits)?;
            out.push(PayloadEntry { fat_path: child_rel, host_path: p, kind: PayloadKind::File });
        } else {
            return Err(format!("payload entry is neither regular file nor directory: {}", p.display()));
        }
    }
    Ok(())
}

fn scan_payload_dir_with_limits(src: &Path, limits: &PayloadLimits) -> Result<(Vec<PayloadEntry>, PayloadStats), String> {
    let md = symlink_metadata(src)?;
    if is_link_or_reparse(&md) { return Err(format!("payload directory symlink/reparse point rejected: {}", src.display())); }
    if !md.is_dir() { return Err(format!("payload directory not found: {}", src.display())); }
    let mut entries = Vec::new();
    let mut stats = PayloadStats::default();
    scan_dir(src, "", &mut entries, &mut stats, limits)?;
    Ok((entries, stats))
}

fn single_file_entry(sample_file: &Path, limits: &PayloadLimits) -> Result<(PayloadEntry, PayloadStats), String> {
    let md = validate_regular_file(sample_file)?;
    let name = sample_file.file_name().ok_or_else(|| format!("sample file has no file name: {}", sample_file.display()))?.to_string_lossy().to_string();
    validate_entry_name(&name)?;
    let stats = PayloadStats { files: 1, bytes: md.len() };
    check_limits(&stats, limits)?;
    Ok((PayloadEntry { fat_path: name, host_path: sample_file.to_path_buf(), kind: PayloadKind::File }, stats))
}

fn add_extra_file(entries: &mut Vec<PayloadEntry>, stats: &mut PayloadStats, host: &Path, fat_name: &str, limits: &PayloadLimits) -> Result<(), String> {
    validate_entry_name(fat_name)?;
    let md = validate_regular_file(host)?;
    stats.files += 1;
    stats.bytes = stats.bytes.saturating_add(md.len());
    check_limits(stats, limits)?;
    entries.push(PayloadEntry { fat_path: fat_name.to_string(), host_path: host.to_path_buf(), kind: PayloadKind::File });
    Ok(())
}

fn check_duplicate_paths(entries: &[PayloadEntry], extra_texts: &[(&str, String)]) -> Result<(), String> {
    use std::collections::BTreeSet;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for e in entries {
        let key = e.fat_path.to_ascii_lowercase();
        if !seen.insert(key) { return Err(format!("duplicate FAT payload path: {}", e.fat_path)); }
    }
    for (name, _) in extra_texts {
        let key = name.to_ascii_lowercase();
        if !seen.insert(key) { return Err(format!("duplicate FAT payload path: {}", name)); }
    }
    Ok(())
}

fn build_sample_disk(entries: &[PayloadEntry], extra_texts: &[(&str, String)], stats: PayloadStats, out: &Path) -> Result<(u64, u64, u64), String> {
    let content_bytes = stats.bytes;
    let mut part_size = content_bytes + content_bytes / 4 + 64 * 1024 * 1024;
    part_size = part_size.div_ceil(16 * 1024 * 1024) * (16 * 1024 * 1024);
    let part_size = part_size.max(96 * 1024 * 1024);
    if part_size > MAX_FAT_IMAGE_BYTES { return Err("payload too large for scratch FAT32 image (max ~3.5GB)".into()); }
    if let Some(parent) = out.parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    let part_path = out.with_extension("part.img");
    let _ = fs::remove_file(out); let _ = fs::remove_file(&part_path);
    // Build the FAT32 partition in a temporary file
    {
        let f = OpenOptions::new().create(true).read(true).write(true).truncate(true).open(&part_path).map_err(|e| format!("create sample partition: {}", e))?;
        f.set_len(part_size).map_err(|e| format!("size sample partition: {}", e))?;
        let total_sectors = (part_size / 512) as u32;
        fatfs::format_volume(f, FormatVolumeOptions::new().total_sectors(total_sectors).fat_type(FatType::Fat32).bytes_per_cluster(8192).volume_label(*b"OMNISAMPLE ")).map_err(|e| format!("format sample FAT32: {}", e))?;
    }
    {
        let f2 = OpenOptions::new().read(true).write(true).open(&part_path).map_err(|e| e.to_string())?;
        let fs = FileSystem::new(f2, FsOptions::new()).map_err(|e| format!("mount sample FAT32: {}", e))?;
        {
            let root = fs.root_dir();
            for entry in entries {
                match entry.kind {
                    PayloadKind::Directory => { root.create_dir(&entry.fat_path).map_err(|e| format!("fat mkdir {}: {}", entry.fat_path, e))?; }
                    PayloadKind::File => {
                        let mut sf = File::open(&entry.host_path).map_err(|e| format!("open {}: {}", entry.host_path.display(), e))?;
                        let mut df = root.create_file(&entry.fat_path).map_err(|e| format!("fat create {}: {}", entry.fat_path, e))?;
                        io::copy(&mut sf, &mut df).map_err(|e| format!("fat copy {}: {}", entry.fat_path, e))?;
                    }
                }
            }
            for (name, text) in extra_texts {
                let mut df = root.create_file(name).map_err(|e| format!("fat create text {}: {}", name, e))?;
                df.write_all(text.as_bytes()).map_err(|e| format!("fat write text {}: {}", name, e))?;
            }
        }
        drop(fs);
    }
    // Wrap in an MBR disk (partition 1 starts at LBA 2048, type 0x0C FAT32 LBA) so Windows assigns a drive letter to this fixed IDE disk.
    let lba_start: u32 = 2048;
    let part_sectors: u32 = (part_size / 512) as u32;
    let total_size = 1024 * 1024 + part_size;
    let mut dst = OpenOptions::new().create(true).read(true).write(true).truncate(true).open(out).map_err(|e| format!("create sample disk: {}", e))?;
    dst.set_len(total_size).map_err(|e| e.to_string())?;
    use std::io::{Seek, SeekFrom};
    let mut mbr = vec![0u8; 1024 * 1024];
    mbr[446] = 0x00; mbr[447] = 0xFE; mbr[448] = 0xFF; mbr[449] = 0xFF;
    mbr[450] = 0x0C; mbr[451] = 0xFE; mbr[452] = 0xFF; mbr[453] = 0xFF;
    mbr[454..458].copy_from_slice(&lba_start.to_le_bytes());
    mbr[458..462].copy_from_slice(&part_sectors.to_le_bytes());
    mbr[510] = 0x55; mbr[511] = 0xAA;
    dst.write_all(&mbr).map_err(|e| e.to_string())?;
    dst.seek(SeekFrom::Start(1024 * 1024)).map_err(|e| e.to_string())?;
    let mut src = File::open(&part_path).map_err(|e| e.to_string())?;
    io::copy(&mut src, &mut dst).map_err(|e| format!("assemble sample disk: {}", e))?;
    drop(dst); drop(src);
    let _ = fs::remove_file(&part_path);
    Ok((total_size, stats.files, content_bytes))
}

/// Build a disposable FAT32 disk image containing a validated copy of a host payload directory (VFAT long names).
/// Symlinks/reparse points are rejected; file count and total size are bounded. Only use this when the user
/// explicitly requested directory payload injection (`--payload-dir`).
pub fn create_sample_fat_disk(source_dir: &Path, out: &Path) -> Result<(u64, u64, u64), String> {
    create_sample_fat_disk_with_extras(source_dir, &[], &[], out)
}

/// Same as create_sample_fat_disk, plus optional extra host files and generated text files written to the disk root.
/// The source directory is scanned with the same symlink rejection and payload limits; extra files/texts count toward limits.
pub fn create_sample_fat_disk_with_extras(source_dir: &Path, extra_files: &[(PathBuf, String)], extra_texts: &[(&str, String)], out: &Path) -> Result<(u64, u64, u64), String> {
    let limits = PayloadLimits::default();
    let (mut entries, mut stats) = scan_payload_dir_with_limits(source_dir, &limits)?;
    for (host, fat_name) in extra_files {
        add_extra_file(&mut entries, &mut stats, host, fat_name, &limits)?;
    }
    for (name, text) in extra_texts {
        validate_entry_name(name)?;
        stats.files += 1;
        stats.bytes = stats.bytes.saturating_add(text.len() as u64);
        check_limits(&stats, &limits)?;
    }
    check_duplicate_paths(&entries, extra_texts)?;
    build_sample_disk(&entries, extra_texts, stats, out)
}

/// Build a disposable FAT32 disk image containing ONLY the single target sample file (no sibling/parent directory scan).
pub fn create_sample_fat_disk_from_file(sample_file: &Path, out: &Path) -> Result<(u64, u64, u64), String> {
    let limits = PayloadLimits::default();
    let (entry, stats) = single_file_entry(sample_file, &limits)?;
    check_duplicate_paths(std::slice::from_ref(&entry), &[])?;
    build_sample_disk(&[entry], &[], stats, out)
}

/// Copy ONLY the target sample file into a fresh staging directory under the work area.
/// Used as the default `--guest-frida` payload so the sample's parent directory is never recursively copied.
pub fn stage_single_file_payload(sample_file: &Path, staging_dir: &Path) -> Result<PathBuf, String> {
    let limits = PayloadLimits::default();
    let (entry, _) = single_file_entry(sample_file, &limits)?;
    if staging_dir.exists() {
        let md = symlink_metadata(staging_dir)?;
        if is_link_or_reparse(&md) { return Err(format!("staging directory is a symlink/reparse point: {}", staging_dir.display())); }
        fs::remove_dir_all(staging_dir).map_err(|e| format!("reset staging dir {}: {}", staging_dir.display(), e))?;
    }
    fs::create_dir_all(staging_dir).map_err(|e| format!("create staging dir {}: {}", staging_dir.display(), e))?;
    let dest = staging_dir.join(&entry.fat_path);
    fs::copy(sample_file, &dest).map_err(|e| format!("copy single sample {} -> {}: {}", sample_file.display(), dest.display(), e))?;
    Ok(staging_dir.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("omni-sample-disk-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn single_file_payload_copies_only_target_not_parent_directory() {
        let base = tmp_dir("single");
        let src = base.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("sample.exe"), b"TARGET-BYTES").unwrap();
        fs::write(src.join("sibling-secret.txt"), b"SHOULD-NOT-BE-COPIED").unwrap();
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("nested").join("other.bin"), b"NO").unwrap();
        let staging = base.join("staging");
        let staged = stage_single_file_payload(&src.join("sample.exe"), &staging).unwrap();
        let names: Vec<String> = fs::read_dir(&staged).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        assert_eq!(names, vec!["sample.exe".to_string()]);
        assert_eq!(fs::read(staged.join("sample.exe")).unwrap(), b"TARGET-BYTES");
        assert!(!staged.join("sibling-secret.txt").exists());
        // The single-file FAT builder counts exactly one file and its bytes.
        let disk = base.join("single.img");
        let (size, files, bytes) = create_sample_fat_disk_from_file(&src.join("sample.exe"), &disk).unwrap();
        assert_eq!(files, 1);
        assert_eq!(bytes, 12);
        assert!(size >= 96 * 1024 * 1024);
        let _ = fs::remove_file(&disk);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn explicit_directory_payload_recurses_and_enforces_file_and_byte_limits() {
        let base = tmp_dir("dir");
        let src = base.join("payload");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"abc").unwrap();
        fs::write(src.join("sub").join("b.txt"), b"defg").unwrap();
        let limits = PayloadLimits { max_files: 10, max_bytes: 100 };
        let (entries, stats) = scan_payload_dir_with_limits(&src, &limits).unwrap();
        assert_eq!(stats.files, 2);
        assert_eq!(stats.bytes, 7);
        assert!(entries.iter().any(|e| e.fat_path == "sub" && e.kind == PayloadKind::Directory));
        assert!(entries.iter().any(|e| e.fat_path == "sub/b.txt" && e.kind == PayloadKind::File));
        let err = scan_payload_dir_with_limits(&src, &PayloadLimits { max_files: 1, max_bytes: 100 }).unwrap_err();
        assert!(err.contains("file count"), "{}", err);
        let err = scan_payload_dir_with_limits(&src, &PayloadLimits { max_files: 10, max_bytes: 5 }).unwrap_err();
        assert!(err.contains("total size"), "{}", err);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    fn make_symlink(target: &Path, link: &Path) -> io::Result<()> { std::os::unix::fs::symlink(target, link) }
    #[cfg(windows)]
    fn make_symlink(target: &Path, link: &Path) -> io::Result<()> { std::os::windows::fs::symlink_file(target, link) }

    #[test]
    fn payload_symlink_entries_are_rejected() {
        let base = tmp_dir("symlink");
        let src = base.join("payload");
        fs::create_dir_all(&src).unwrap();
        let target = src.join("target.txt");
        fs::write(&target, b"hello").unwrap();
        let link = src.join("link.txt");
        match make_symlink(&target, &link) {
            Ok(()) => {
                let err = scan_payload_dir_with_limits(&src, &PayloadLimits::default()).unwrap_err();
                assert!(err.contains("symlink") || err.contains("reparse"), "{}", err);
            }
            Err(e) => {
                // Windows without Developer Mode / SeCreateSymbolicLinkPrivilege cannot create symlinks.
                eprintln!("symlink creation not permitted on this host; rejection path exercised only when available: {}", e);
            }
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn duplicate_extra_fat_paths_are_rejected() {
        let base = tmp_dir("dup");
        let src = base.join("payload"); fs::create_dir_all(&src).unwrap();
        let a = base.join("a.bin"); fs::write(&a, b"a").unwrap();
        let b = base.join("b.bin"); fs::write(&b, b"b").unwrap();
        let out = base.join("out.img");
        let err = create_sample_fat_disk_with_extras(&src, &[(a, "dup.bin".into()), (b, "DUP.BIN".into())], &[], &out).unwrap_err();
        assert!(err.contains("duplicate FAT payload path"), "{}", err);
        let _ = fs::remove_dir_all(&base);
    }
}
