//! The artifact files (spec 6.6, C3 "Artifacts"): uploads under
//! `state_dir/artifacts/<64 hex digits>`, packaged artifacts under
//! `/usr/share/shrike/artifacts/<name>`.
//!
//! The methods do file I/O and block; the server calls them on the blocking
//! thread pool.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use sha2::{Digest, Sha256};
use shrike_core::{Artifact, ArtifactRef, ArtifactStore, Sha256Digest, StoreError};

use crate::auth::{hex, random_bytes};

/// The largest upload (C3: 256 MiB).
pub const MAX_UPLOAD_BYTES: u64 = 256 << 20;

/// Metadata of one artifact (C3 `Artifact`, without `revisions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// `builtin:<name>` or `sha256:<hex>`.
    pub reference: String,
    /// `sha256:<hex>`.
    pub digest: String,
    /// Packaged.
    pub builtin: bool,
    /// Size in bytes.
    pub size: u64,
    /// When it was uploaded or installed (the file's modification time).
    pub created_at: SystemTime,
}

/// The two artifact directories.
#[derive(Debug)]
pub struct Artifacts {
    uploads: PathBuf,
    builtin: PathBuf,
    /// Digests of packaged files, by path, valid while size and
    /// modification time are unchanged: hashing a model bundle on every
    /// list would be slow.
    digests: Mutex<HashMap<PathBuf, (u64, SystemTime, String)>>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_label(s: &str) -> bool {
    format!("builtin:{s}").parse::<ArtifactRef>().is_ok()
}

/// SHA-256 of a file, as lowercase hex.
fn hash_file(path: &Path) -> io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

impl Artifacts {
    /// Uses `uploads` and `builtin` for reading only; either may be
    /// missing. Nothing is created (`shriked --check`).
    pub fn read_only(uploads: &Path, builtin: &Path) -> Self {
        Artifacts {
            uploads: uploads.to_owned(),
            builtin: builtin.to_owned(),
            digests: Mutex::new(HashMap::new()),
        }
    }

    /// Uses `uploads` (created with mode 0700 if missing) and `builtin`
    /// (read only; may be missing).
    pub fn open(uploads: &Path, builtin: &Path) -> Result<Self, String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(uploads)
            .map_err(|e| format!("cannot create directory {}: {e}", uploads.display()))?;
        Ok(Artifacts {
            uploads: uploads.to_owned(),
            builtin: builtin.to_owned(),
            digests: Mutex::new(HashMap::new()),
        })
    }

    /// Every artifact, ordered by reference. Files that are not artifacts
    /// (wrong names, temporary uploads) are skipped.
    pub fn list(&self) -> io::Result<Vec<Meta>> {
        let mut out = Vec::new();
        match fs::read_dir(&self.builtin) {
            Ok(entries) => {
                for e in entries.flatten() {
                    let name = e.file_name();
                    if let Some(name) = name.to_str().filter(|n| is_label(n))
                        && let Some(m) = self.builtin_meta(name)?
                    {
                        out.push(m);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        for e in fs::read_dir(&self.uploads)?.flatten() {
            let name = e.file_name();
            if let Some(name) = name.to_str().filter(|n| is_hex64(n))
                && let Some(m) = self.upload_meta(name)?
            {
                out.push(m);
            }
        }
        out.sort_by(|a, b| a.reference.cmp(&b.reference));
        Ok(out)
    }

    /// One artifact.
    pub fn get(&self, reference: &ArtifactRef) -> io::Result<Option<Meta>> {
        match reference {
            ArtifactRef::Builtin(name) => self.builtin_meta(name),
            ArtifactRef::Sha256(d) => self.upload_meta(&d.to_string()),
        }
    }

    fn builtin_meta(&self, name: &str) -> io::Result<Option<Meta>> {
        let path = self.builtin.join(name);
        let md = match fs::metadata(&path) {
            Ok(m) if m.is_file() => m,
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mtime = md.modified()?;
        let cached = self
            .digests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&path)
            .filter(|(len, t, _)| *len == md.len() && *t == mtime)
            .map(|(_, _, d)| d.clone());
        let digest = match cached {
            Some(d) => d,
            None => {
                let d = hash_file(&path)?;
                self.digests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(path, (md.len(), mtime, d.clone()));
                d
            }
        };
        Ok(Some(Meta {
            reference: format!("builtin:{name}"),
            digest: format!("sha256:{digest}"),
            builtin: true,
            size: md.len(),
            created_at: mtime,
        }))
    }

    fn upload_meta(&self, hex: &str) -> io::Result<Option<Meta>> {
        let md = match fs::metadata(self.uploads.join(hex)) {
            Ok(m) if m.is_file() => m,
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(Some(Meta {
            reference: format!("sha256:{hex}"),
            digest: format!("sha256:{hex}"),
            builtin: false,
            size: md.len(),
            created_at: md.modified()?,
        }))
    }

    /// A new temporary file for an upload, in the uploads directory (so
    /// that the final rename stays on one file system), mode 0600.
    pub fn temp_file(&self) -> io::Result<(PathBuf, fs::File)> {
        let name = format!(".upload-{}.tmp", hex(&random_bytes(8)?));
        let path = self.uploads.join(name);
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok((path, f))
    }

    /// Moves a finished upload with digest `hex` into place. Returns its
    /// metadata and whether it is new; when the same bytes were stored
    /// already, the temporary file is removed.
    pub fn commit(&self, tmp: &Path, hex: &str) -> io::Result<(Meta, bool)> {
        let path = self.uploads.join(hex);
        let created = if path.exists() {
            let _ = fs::remove_file(tmp);
            false
        } else {
            fs::set_permissions(tmp, fs::Permissions::from_mode(0o600))?;
            fs::rename(tmp, &path)?;
            if let Ok(d) = fs::File::open(&self.uploads) {
                let _ = d.sync_all();
            }
            true
        };
        let meta = self
            .upload_meta(hex)?
            .ok_or_else(|| io::Error::other("the artifact disappeared after upload"))?;
        Ok((meta, created))
    }

    /// Removes an uploaded artifact. `false` if it did not exist.
    pub fn delete(&self, hex: &str) -> io::Result<bool> {
        match fs::remove_file(self.uploads.join(hex)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Removes temporary upload files left by a crash.
    pub fn clean_temp(&self) {
        if let Ok(entries) = fs::read_dir(&self.uploads) {
            for e in entries.flatten() {
                let name = e.file_name();
                if name
                    .to_str()
                    .is_some_and(|n| n.starts_with(".upload-") && n.ends_with(".tmp"))
                {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }
}

/// Engines read artifacts through this (contract C1, spec 6.6): the whole
/// file, its SHA-256 computed while reading. An upload whose bytes no
/// longer match its name (a damaged disk, a file changed by hand) is
/// refused rather than served under the wrong digest.
impl Artifacts {
    fn path_of(&self, reference: &ArtifactRef) -> PathBuf {
        match reference {
            ArtifactRef::Builtin(name) => self.builtin.join(name),
            ArtifactRef::Sha256(d) => self.uploads.join(d.to_string()),
        }
    }
}

impl ArtifactStore for Artifacts {
    fn size(&self, reference: &ArtifactRef) -> Result<Option<u64>, StoreError> {
        match fs::metadata(self.path_of(reference)) {
            Ok(m) if m.is_file() => Ok(Some(m.len())),
            Ok(_) => Err(StoreError::new(format!("artifact {reference} not found"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(StoreError::new(format!("artifact {reference} not found")))
            }
            Err(e) => Err(StoreError::new(format!(
                "artifact {reference} cannot be read: {e}"
            ))),
        }
    }

    fn open(&self, reference: &ArtifactRef) -> Result<Artifact, StoreError> {
        let path = self.path_of(reference);
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(StoreError::new(format!("artifact {reference} not found")));
            }
            Err(e) => {
                return Err(StoreError::new(format!(
                    "artifact {reference} cannot be read: {e}"
                )));
            }
        };
        let mut contents = Vec::new();
        file.take(MAX_UPLOAD_BYTES + 1)
            .read_to_end(&mut contents)
            .map_err(|e| StoreError::new(format!("artifact {reference} cannot be read: {e}")))?;
        if contents.len() as u64 > MAX_UPLOAD_BYTES {
            return Err(StoreError::new(format!(
                "artifact {reference} is larger than {MAX_UPLOAD_BYTES} bytes"
            )));
        }
        let digest = Sha256Digest(Sha256::digest(&contents).into());
        if let ArtifactRef::Sha256(expected) = reference
            && *expected != digest
        {
            return Err(StoreError::new(format!(
                "artifact {reference} is damaged: its contents have digest sha256:{digest}"
            )));
        }
        Ok(Artifact {
            digest,
            contents: contents.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn upload_list_get_delete() {
        let dir = std::env::temp_dir().join(format!("shrike-api-art-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let builtin = dir.join("builtin");
        fs::create_dir_all(&builtin).unwrap();
        fs::write(builtin.join("general"), b"abc").unwrap();
        fs::write(builtin.join("Not_A_Label"), b"x").unwrap();
        let a = Artifacts::open(&dir.join("uploads"), &builtin).unwrap();

        let (tmp, mut f) = a.temp_file().unwrap();
        f.write_all(b"foo").unwrap();
        drop(f);
        let foo = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
        let (m, created) = a.commit(&tmp, foo).unwrap();
        assert!(created);
        assert_eq!(m.reference, format!("sha256:{foo}"));
        assert_eq!(m.size, 3);
        let (tmp2, _) = a.temp_file().unwrap();
        let (_, created) = a.commit(&tmp2, foo).unwrap();
        assert!(!created);
        assert!(!tmp2.exists());

        let list = a.list().unwrap();
        let refs: Vec<&str> = list.iter().map(|m| m.reference.as_str()).collect();
        assert_eq!(refs, ["builtin:general", &format!("sha256:{foo}")]);
        assert_eq!(
            list[0].digest,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(list[0].builtin);

        let r: ArtifactRef = format!("sha256:{foo}").parse().unwrap();
        assert!(a.get(&r).unwrap().is_some());
        // Engines read the bytes through ArtifactStore, digest checked.
        assert_eq!(ArtifactStore::size(&a, &r).unwrap(), Some(3));
        let art = ArtifactStore::open(&a, &r).unwrap();
        assert_eq!(
            (&*art.contents, art.digest.to_string().as_str()),
            (&b"foo"[..], foo)
        );
        let general: ArtifactRef = "builtin:general".parse().unwrap();
        assert_eq!(
            &*ArtifactStore::open(&a, &general).unwrap().contents,
            b"abc"
        );
        fs::write(dir.join("uploads").join(foo), b"changed").unwrap();
        let e = ArtifactStore::open(&a, &r).unwrap_err();
        assert!(e.message().contains("is damaged"), "{e}");
        fs::write(dir.join("uploads").join(foo), b"foo").unwrap();
        assert!(a.delete(foo).unwrap());
        assert!(!a.delete(foo).unwrap());
        assert!(a.get(&r).unwrap().is_none());
        let missing: ArtifactRef = "builtin:nope".parse().unwrap();
        assert!(a.get(&missing).unwrap().is_none());

        let (tmp3, _) = a.temp_file().unwrap();
        a.clean_temp();
        assert!(!tmp3.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
