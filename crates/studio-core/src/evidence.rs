use serde::Serialize;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use crate::util::sha256_hex;

#[derive(Clone, Debug, Serialize)]
pub struct BlobRef {
    pub sha256: String,
    pub size: u64,
    pub path: PathBuf,
}

pub struct EvidenceStore {
    root: PathBuf,
}

fn safe_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") || name.contains(':') {
        return Err(format!("unsafe relative name: {}", name));
    }
    Ok(())
}

impl EvidenceStore {
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("cas").join("blobs"))?;
        fs::create_dir_all(root.join("sessions"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path { &self.root }

    pub fn put_blob(&self, bytes: &[u8]) -> io::Result<BlobRef> {
        let sha = sha256_hex(bytes);
        let dir = self.root.join("cas").join("blobs").join(&sha[..2]);
        fs::create_dir_all(&dir)?;
        let path = dir.join(&sha);
        if !path.exists() {
            let tmp = dir.join(format!("{}.tmp.{}", sha, std::process::id()));
            fs::write(&tmp, bytes)?;
            fs::rename(&tmp, &path)?;
            let mut perm = fs::metadata(&path)?.permissions();
            perm.set_readonly(true);
            let _ = fs::set_permissions(&path, perm);
        }
        Ok(BlobRef { sha256: sha, size: bytes.len() as u64, path })
    }

    pub fn read_blob(&self, sha: &str) -> io::Result<Vec<u8>> {
        if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid sha256"));
        }
        fs::read(self.root.join("cas").join("blobs").join(&sha[..2]).join(sha))
    }

    pub fn ingest_untrusted(&self, bytes: &[u8], max_bytes: usize) -> Result<BlobRef, String> {
        if bytes.len() > max_bytes {
            return Err(format!("artifact exceeds limit: {} > {} bytes", bytes.len(), max_bytes));
        }
        let r = self.put_blob(bytes).map_err(|e| e.to_string())?;
        // Host always recomputes the digest; never trust guest-provided hashes.
        if r.sha256 != sha256_hex(bytes) {
            return Err("host digest recomputation mismatch".into());
        }
        Ok(r)
    }

    pub fn session_dir(&self, analysis_id: &str) -> PathBuf {
        self.root.join("sessions").join(analysis_id)
    }

    pub fn write_session_json<T: Serialize>(&self, analysis_id: &str, name: &str, value: &T) -> io::Result<PathBuf> {
        safe_name(analysis_id).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        safe_name(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let dir = self.session_dir(analysis_id);
        fs::create_dir_all(&dir)?;
        let path = dir.join(name);
        let data = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
        fs::write(&path, data)?;
        Ok(path)
    }

    pub fn write_session_text(&self, analysis_id: &str, name: &str, text: &str) -> io::Result<PathBuf> {
        safe_name(analysis_id).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        safe_name(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let dir = self.session_dir(analysis_id);
        fs::create_dir_all(&dir)?;
        let path = dir.join(name);
        fs::write(&path, text)?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::sha256_hex;

    fn tmp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("omni-studio-test-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn cas_is_content_addressed_deduplicated_and_readonly() {
        let root = tmp_root("cas");
        let store = EvidenceStore::new(&root).unwrap();
        let a = store.put_blob(b"hello world").unwrap();
        let b = store.put_blob(b"hello world").unwrap();
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(a.sha256, sha256_hex(b"hello world"));
        assert_eq!(store.read_blob(&a.sha256).unwrap(), b"hello world");
        let meta = fs::metadata(&a.path).unwrap();
        assert!(meta.permissions().readonly());
    }

    #[test]
    fn ingest_rejects_oversize_and_bad_hashes() {
        let root = tmp_root("ingest");
        let store = EvidenceStore::new(&root).unwrap();
        assert!(store.ingest_untrusted(&vec![1u8; 100], 10).is_err());
        assert!(store.ingest_untrusted(b"ok", 10).is_ok());
        assert!(store.read_blob("../bad").is_err());
    }

    #[test]
    fn session_writes_reject_traversal() {
        let root = tmp_root("session");
        let store = EvidenceStore::new(&root).unwrap();
        assert!(store.write_session_text("an_1", "../escape.md", "x").is_err());
        let p = store.write_session_text("an_1", "report.md", "ok").unwrap();
        assert!(p.exists());
    }
}
