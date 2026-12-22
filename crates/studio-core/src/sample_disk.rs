use fatfs::{FatType, FileSystem, FormatVolumeOptions, FsOptions};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

fn dir_stats(src: &Path) -> io::Result<(u64, u64)> {
    let mut bytes = 0u64; let mut files = 0u64;
    for ent in fs::read_dir(src)? { let ent = ent?; let p = ent.path(); let md = ent.metadata()?; if md.is_dir() { let (b, f) = dir_stats(&p)?; bytes += b; files += f; } else if md.is_file() { bytes += md.len(); files += 1; } }
    Ok((bytes, files))
}

fn copy_into(src: &Path, rel: &str, root: &fatfs::Dir<'_, File>) -> Result<(), String> {
    for ent in fs::read_dir(src).map_err(|e| format!("read_dir {}: {}", src.display(), e))? {
        let ent = ent.map_err(|e| e.to_string())?;
        let name = ent.file_name().to_string_lossy().to_string();
        let child_rel = if rel.is_empty() { name.clone() } else { format!("{}/{}", rel, name) };
        let p = ent.path(); let md = ent.metadata().map_err(|e| e.to_string())?;
        if md.is_dir() {
            root.create_dir(&child_rel).map_err(|e| format!("fat mkdir {}: {}", child_rel, e))?;
            copy_into(&p, &child_rel, root)?;
        } else if md.is_file() {
            let mut sf = File::open(&p).map_err(|e| format!("open {}: {}", p.display(), e))?;
            let mut df = root.create_file(&child_rel).map_err(|e| format!("fat create {}: {}", child_rel, e))?;
            io::copy(&mut sf, &mut df).map_err(|e| format!("fat copy {}: {}", child_rel, e))?;
        }
    }
    Ok(())
}

/// Build a disposable FAT32 disk image containing a full copy of a host payload directory (VFAT long names).
/// The image is attached read-write to the isolated guest as a scratch disk; the host source directory is never exposed or modified.
pub fn create_sample_fat_disk(source_dir: &Path, out: &Path) -> Result<(u64, u64, u64), String> {
    create_sample_fat_disk_with_extras(source_dir, &[], &[], out)
}

/// Same as create_sample_fat_disk, plus optional extra host files and generated text files written to the disk root.
pub fn create_sample_fat_disk_with_extras(source_dir: &Path, extra_files: &[(std::path::PathBuf, String)], extra_texts: &[(&str, String)], out: &Path) -> Result<(u64, u64, u64), String> {
    if !source_dir.is_dir() { return Err(format!("payload directory not found: {}", source_dir.display())); }
    let (mut content_bytes, mut files) = dir_stats(source_dir).map_err(|e| format!("scan payload: {}", e))?;
    let mut part_size = content_bytes + content_bytes / 4 + 64 * 1024 * 1024;
    part_size = ((part_size + 16 * 1024 * 1024 - 1) / (16 * 1024 * 1024)) * (16 * 1024 * 1024);
    let part_size = part_size.max(96 * 1024 * 1024);
    if part_size > 3_500_000_000 { return Err("payload too large for scratch FAT32 image (max ~3.5GB)".into()); }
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
            copy_into(source_dir, "", &root)?;
            for (host, name) in extra_files {
                let mut sf = File::open(host).map_err(|e| format!("open extra {}: {}", host.display(), e))?;
                content_bytes += sf.metadata().map(|m| m.len()).unwrap_or(0); files += 1;
                let mut df = root.create_file(name).map_err(|e| format!("fat create extra {}: {}", name, e))?;
                io::copy(&mut sf, &mut df).map_err(|e| format!("fat copy extra {}: {}", name, e))?;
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
    use std::io::{Seek, SeekFrom, Write};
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
    Ok((total_size, files, content_bytes))
}
