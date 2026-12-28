//! The artifact files (spec 6.6, C3 "Artifacts"): uploads under
//! `state_dir/artifacts/<64 hex digits>`, packaged artifacts under
//! `/usr/share/shrike/artifacts/<name>`.
//!
//! A packaged artifact is served only when its SHA-256 equals the digest in
//! the built-in digest list, `builtin-artifacts.sha256` next to the packaged
//! directory (`/usr/share/shrike/builtin-artifacts.sha256`, contract C9).
//! The list is in `sha256sum` format: one `<64 lowercase hex>  <name>` line
//! per artifact. A missing list, a missing entry, a malformed line or a
//! different digest is an error, never a reason to trust the file: the API
//! does not list or find such a file and says why (`get`), and `list` logs
//! the reason once at warn.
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

/// File name of the built-in digest list, in the parent of the packaged
/// artifact directory (C9).
pub const BUILTIN_LIST_NAME: &str = "builtin-artifacts.sha256";

/// The largest built-in digest list read.
const MAX_LIST_BYTES: u64 = 64 << 10;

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
    /// The built-in digest list.
    builtin_list: PathBuf,
    /// Digests of packaged files, by path, valid while size and
    /// modification time are unchanged: hashing a model bundle on every
    /// list would be slow.
    digests: Mutex<HashMap<PathBuf, (u64, SystemTime, String)>>,
    /// The last reason logged by `list` for each packaged file that fails
    /// the digest list, so that each failure is logged once.
    warned: Mutex<HashMap<String, String>>,
}

/// Appended to every error a reinstall fixes.
const REINSTALL: &str = "reinstall the shrike package";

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
            builtin_list: builtin.parent().unwrap_or(builtin).join(BUILTIN_LIST_NAME),
            digests: Mutex::new(HashMap::new()),
            warned: Mutex::new(HashMap::new()),
        }
    }

    /// Uses `uploads` (created with mode 0700 if missing) and `builtin`
    /// (read only; may be missing). Packaged artifacts are checked against
    /// [`BUILTIN_LIST_NAME`] in the parent of `builtin`.
    pub fn open(uploads: &Path, builtin: &Path) -> Result<Self, String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(uploads)
            .map_err(|e| format!("cannot create directory {}: {e}", uploads.display()))?;
        Ok(Artifacts {
            uploads: uploads.to_owned(),
            builtin: builtin.to_owned(),
            builtin_list: builtin.parent().unwrap_or(builtin).join(BUILTIN_LIST_NAME),
            digests: Mutex::new(HashMap::new()),
            warned: Mutex::new(HashMap::new()),
        })
    }

    /// Every artifact, ordered by reference. Files that are not artifacts
    /// (wrong names, temporary uploads, packaged files that fail the
    /// digest list) are skipped; the reason a packaged file fails is
    /// logged once at warn.
    pub fn list(&self) -> io::Result<Vec<Meta>> {
        let mut out = Vec::new();
        match fs::read_dir(&self.builtin) {
            Ok(entries) => {
                for e in entries.flatten() {
                    let name = e.file_name();
                    let Some(name) = name.to_str().filter(|n| is_label(n)) else {
                        continue;
                    };
                    let warned = |reason: Option<&String>| {
                        let mut w = self.warned.lock().unwrap_or_else(|e| e.into_inner());
                        match reason {
                            None => {
                                w.remove(name);
                            }
                            Some(r) if w.get(name) != Some(r) => {
                                tracing::warn!("artifact builtin:{name} is not listed: it {r}");
                                w.insert(name.to_owned(), r.clone());
                            }
                            Some(_) => {}
                        }
                    };
                    match self.builtin_meta(name)? {
                        Some(Ok(m)) => {
                            warned(None);
                            out.push(m);
                        }
                        Some(Err(r)) => warned(Some(&r)),
                        None => {}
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

    /// One artifact, or why it does not exist: `artifact <ref> does not
    /// exist`, with the reason when a packaged file fails the digest list.
    pub fn get(&self, reference: &ArtifactRef) -> io::Result<Result<Meta, String>> {
        let missing = format!("artifact {reference} does not exist");
        Ok(match reference {
            ArtifactRef::Builtin(name) => match self.builtin_meta(name)? {
                Some(Ok(m)) => Ok(m),
                Some(Err(r)) => Err(format!("{missing}: it {r}")),
                None => Err(missing),
            },
            ArtifactRef::Sha256(d) => self.upload_meta(&d.to_string())?.ok_or(missing),
        })
    }

    /// The digest the built-in list gives for `name`, as lowercase hex.
    /// The error is a predicate naming the problem (C6 check 1), to follow
    /// `artifact builtin:<name> `.
    fn listed_digest(&self, name: &str) -> Result<String, String> {
        let list = self.builtin_list.display();
        let fail = |what: String| format!("cannot be verified: {what}; {REINSTALL}");
        let file = match fs::File::open(&self.builtin_list) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(fail(format!("the built-in digest list {list} is missing")));
            }
            Err(e) => return Err(fail(format!("cannot read {list}: {e}"))),
        };
        let mut text = String::new();
        file.take(MAX_LIST_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| fail(format!("cannot read {list}: {e}")))?;
        if text.len() as u64 > MAX_LIST_BYTES {
            return Err(fail(format!(
                "{list} is larger than {MAX_LIST_BYTES} bytes"
            )));
        }
        let mut found = None;
        for (i, line) in text.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            // `sha256sum` format: digest, a space, ` ` or `*`, the name.
            let parsed = line
                .split_at_checked(64)
                .filter(|(d, _)| is_hex64(d))
                .and_then(|(d, rest)| {
                    let n = rest
                        .strip_prefix("  ")
                        .or_else(|| rest.strip_prefix(" *"))?;
                    is_label(n).then_some((d, n))
                });
            let Some((digest, entry)) = parsed else {
                return Err(fail(format!(
                    "line {} of {list} is not `<64 lowercase hex>  <name>`",
                    i + 1
                )));
            };
            if entry == name {
                if found.is_some() {
                    return Err(fail(format!("{list} lists it twice")));
                }
                found = Some(digest.to_owned());
            }
        }
        found.ok_or_else(|| fail(format!("it is not listed in {list}")))
    }

    /// The predicate for a packaged file whose digest is `actual` while the
    /// list has `listed`.
    fn mismatch(&self, actual: &str, listed: &str) -> String {
        format!(
            "does not match the built-in digest list {}: its contents have digest sha256:{actual}, the list has sha256:{listed}; {REINSTALL}",
            self.builtin_list.display()
        )
    }

    /// A packaged file's metadata: `None` if there is no such file,
    /// `Some(Err(predicate))` if it fails the digest list.
    fn builtin_meta(&self, name: &str) -> io::Result<Option<Result<Meta, String>>> {
        let path = self.builtin.join(name);
        let md = match fs::metadata(&path) {
            Ok(m) if m.is_file() => m,
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        // The list first: no file is hashed that could not be trusted.
        let listed = match self.listed_digest(name) {
            Ok(d) => d,
            Err(r) => return Ok(Some(Err(r))),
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
        // Only a verified file is an artifact.
        if listed != digest {
            return Ok(Some(Err(self.mismatch(&digest, &listed))));
        }
        Ok(Some(Ok(Meta {
            reference: format!("builtin:{name}"),
            digest: format!("sha256:{digest}"),
            builtin: true,
            size: md.len(),
            created_at: mtime,
        })))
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

    /// Removes temporary files (uploads, delivery fetches) left by a
    /// crash. Call it once at start, before anything can create one: the
    /// daemon does so before the admin API and the control plane link
    /// start.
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
        // The file first, then the list: a run with neither says "not found".
        match fs::metadata(self.path_of(reference)) {
            Ok(m) if m.is_file() => {
                if let ArtifactRef::Builtin(name) = reference {
                    self.listed_digest(name)
                        .map_err(|r| StoreError::new(format!("artifact {reference} {r}")))?;
                }
                Ok(Some(m.len()))
            }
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
        // The file first, then the list: a run with neither says "not found".
        let listed = match reference {
            ArtifactRef::Builtin(name) => Some(
                self.listed_digest(name)
                    .map_err(|r| StoreError::new(format!("artifact {reference} {r}")))?,
            ),
            ArtifactRef::Sha256(_) => None,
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
        if let Some(expected) = listed
            && expected != digest.to_string()
        {
            return Err(StoreError::new(format!(
                "artifact {reference} {}",
                self.mismatch(&digest.to_string(), &expected)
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

    /// SHA-256 of `abc`.
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn testdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("shrike-api-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("builtin")).unwrap();
        dir
    }

    /// Every way a packaged artifact fails the digest list is an error
    /// naming the problem, from `size` and from `open`, and the file is
    /// not listed by the API.
    #[test]
    fn builtin_digest_list() {
        let dir = testdir("art-list");
        fs::write(dir.join("builtin").join("general"), b"abc").unwrap();
        let a = Artifacts::open(&dir.join("uploads"), &dir.join("builtin")).unwrap();
        let general: ArtifactRef = "builtin:general".parse().unwrap();
        let fails = |list: Option<String>, want: &str| {
            match list {
                Some(l) => fs::write(dir.join(BUILTIN_LIST_NAME), l).unwrap(),
                None => {
                    let _ = fs::remove_file(dir.join(BUILTIN_LIST_NAME));
                }
            }
            let e = ArtifactStore::open(&a, &general).unwrap_err();
            assert!(e.message().contains(want), "{e}");
            assert!(e.message().starts_with("artifact builtin:general "), "{e}");
            assert!(
                e.message().ends_with("; reinstall the shrike package"),
                "{e}"
            );
            if want != "does not match" {
                let e = ArtifactStore::size(&a, &general).unwrap_err();
                assert!(e.message().contains(want), "{e}");
            }
            // The API does not find it and says why.
            let e = a.get(&general).unwrap().unwrap_err();
            assert!(
                e.starts_with("artifact builtin:general does not exist: it ") && e.contains(want),
                "{e}"
            );
            assert!(e.ends_with("; reinstall the shrike package"), "{e}");
            assert!(a.list().unwrap().is_empty());
            // Logged once per reason.
            let warned = a.warned.lock().unwrap().get("general").cloned().unwrap();
            assert!(warned.contains(want), "{warned}");
        };
        let other = "0".repeat(64);
        fails(None, "is missing");
        fails(Some(format!("{other}  other\n")), "it is not listed in");
        fails(Some(format!("{other}  other\nnonsense\n")), "line 2 of");
        fails(
            Some(format!("{}  general\n", ABC.to_uppercase())),
            "line 1 of",
        );
        fails(Some(format!("{ABC} general\n")), "line 1 of");
        fails(
            Some(format!("{ABC}  general\n{ABC}  general\n")),
            "lists it twice",
        );
        fails(Some("x".repeat(70 << 10)), "is larger than");
        fails(Some(format!("{other}  general\n")), "does not match");
        let e = ArtifactStore::open(&a, &general).unwrap_err();
        assert!(e.message().contains(&format!("sha256:{ABC}")), "{e}");

        // Both `sha256sum` separators are accepted.
        for sep in ["  ", " *"] {
            fs::write(dir.join(BUILTIN_LIST_NAME), format!("{ABC}{sep}general\n")).unwrap();
            assert_eq!(
                &*ArtifactStore::open(&a, &general).unwrap().contents,
                b"abc"
            );
            assert_eq!(ArtifactStore::size(&a, &general).unwrap(), Some(3));
            assert_eq!(
                a.get(&general).unwrap().unwrap().digest,
                format!("sha256:{ABC}")
            );
            assert_eq!(a.list().unwrap().len(), 1);
            assert!(a.warned.lock().unwrap().is_empty());
        }

        // With neither the file nor the list (a dev run), the error is
        // "not found", not a digest list problem.
        let _ = fs::remove_file(dir.join(BUILTIN_LIST_NAME));
        fs::remove_file(dir.join("builtin").join("general")).unwrap();
        for e in [
            ArtifactStore::size(&a, &general).unwrap_err(),
            ArtifactStore::open(&a, &general).unwrap_err(),
        ] {
            assert_eq!(e.message(), "artifact builtin:general not found");
        }
        assert_eq!(
            a.get(&general).unwrap().unwrap_err(),
            "artifact builtin:general does not exist"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upload_list_get_delete() {
        let dir = testdir("art");
        let builtin = dir.join("builtin");
        fs::write(builtin.join("general"), b"abc").unwrap();
        fs::write(builtin.join("Not_A_Label"), b"x").unwrap();
        // Listed with the wrong digest: not an artifact.
        fs::write(builtin.join("other"), b"x").unwrap();
        fs::write(
            dir.join(BUILTIN_LIST_NAME),
            format!("{ABC}  general\n{ABC} *other\n"),
        )
        .unwrap();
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
        assert_eq!(list[0].digest, format!("sha256:{ABC}"));
        assert!(list[0].builtin);

        let r: ArtifactRef = format!("sha256:{foo}").parse().unwrap();
        assert!(a.get(&r).unwrap().is_ok());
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
        assert_eq!(
            a.get(&r).unwrap().unwrap_err(),
            format!("artifact sha256:{foo} does not exist")
        );
        let missing: ArtifactRef = "builtin:nope".parse().unwrap();
        assert!(a.get(&missing).unwrap().is_err());

        let (tmp3, _) = a.temp_file().unwrap();
        a.clean_temp();
        assert!(!tmp3.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
