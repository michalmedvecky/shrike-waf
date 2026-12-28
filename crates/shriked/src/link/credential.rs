//! The enrolment token file and `state_dir/control-plane/credential.json`
//! (C10 "Enrolment and the credential", rules 3 to 13).
//!
//! The daemon decides at start whether it must enrol ([`decide`]); an
//! attempt never destroys a working credential: the new secret is written
//! as `pending` first and becomes the active credential only on `201`.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};

use super::ids::is_ulid;
use super::status::Code;
use crate::config::CpUrl;
use crate::state_fs;

/// The largest token file read (C10 "Limits").
pub const MAX_TOKEN_FILE: u64 = 512;

/// `n` bytes from the system CSPRNG.
fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // The system RNG fails only if the kernel has none; nothing sensible
    // can continue without one.
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("the system random number generator failed");
    b
}

/// A random `u64` from the system CSPRNG (backoff jitter).
pub fn random_u64() -> u64 {
    u64::from_le_bytes(random_bytes::<8>())
}

/// A new instance secret: 256 random bits, base64url without padding (43
/// characters, `EnrolRequest.secret`).
pub fn new_secret() -> String {
    base64url(&random_bytes::<32>())
}

fn base64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// SHA-256 of `s`, lowercase hex (`token_sha256`).
pub fn sha256_hex(s: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn is_secret(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The enrolment token, read from its file.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    /// The token. Never logged.
    pub value: String,
    /// Its SHA-256.
    pub sha256: String,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("sha256", &self.sha256)
            .finish()
    }
}

/// What reading the token file gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenFile {
    /// No file.
    Missing,
    /// A token.
    Token(Token),
    /// A file the daemon refuses, with the code and message to report.
    Refused(Code, String),
}

/// Reads the token file (rule 3): `shrike:shrike` 0600; a file readable by
/// group or others, or unreadable, is refused. The first line counts,
/// trailing whitespace removed.
pub fn read_token(path: &Path) -> TokenFile {
    let fix = format!(
        "run `sudo chown shrike:shrike {p} && sudo chmod 0600 {p}`, then restart shriked",
        p = path.display()
    );
    let refused = |m: String| TokenFile::Refused(Code::TokenFilePermissions, m);
    let mut f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return TokenFile::Missing,
        Err(e) => {
            return refused(format!(
                "cannot read the enrolment token file {}: {e}; {fix}",
                path.display()
            ));
        }
    };
    let mode = match f.metadata() {
        Ok(m) => m.permissions().mode(),
        Err(e) => {
            return refused(format!(
                "cannot read the enrolment token file {}: {e}; {fix}",
                path.display()
            ));
        }
    };
    if mode & 0o077 != 0 {
        return refused(format!(
            "the enrolment token file {} is readable by group or others (mode {:04o}); {fix}",
            path.display(),
            mode & 0o7777
        ));
    }
    let mut bytes = Vec::new();
    if let Err(e) = Read::by_ref(&mut f)
        .take(MAX_TOKEN_FILE + 1)
        .read_to_end(&mut bytes)
    {
        return refused(format!(
            "cannot read the enrolment token file {}: {e}; {fix}",
            path.display()
        ));
    }
    let invalid = |why: &str| {
        TokenFile::Refused(
            Code::TokenInvalid,
            format!(
                "the enrolment token file {} {why}: create a new token on the control plane, write it there and restart shriked",
                path.display()
            ),
        )
    };
    if bytes.len() as u64 > MAX_TOKEN_FILE {
        return invalid(&format!("is over {MAX_TOKEN_FILE} bytes"));
    }
    let text = String::from_utf8_lossy(&bytes);
    let line = text.lines().next().unwrap_or("").trim_end();
    if line.is_empty() {
        return invalid("is empty");
    }
    if !line.bytes().all(|b| b.is_ascii_graphic()) {
        return invalid("holds characters an enrolment token never has");
    }
    TokenFile::Token(Token {
        value: line.to_owned(),
        sha256: sha256_hex(line),
    })
}

/// `pending` in `credential.json`: an enrolment under way. Its `Debug`
/// leaves the secret out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// The url enrolled with.
    pub url: String,
    /// The secret sent.
    pub secret: String,
    /// SHA-256 of the token sent.
    pub token_sha256: String,
}

/// `credential.json` (C10 "`shriked.yaml`: the control_plane block").
/// Unknown keys are ignored, so a newer daemon's file still reads. Its
/// `Debug` leaves the secrets out.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialFile {
    /// The url the active credential was issued for.
    #[serde(default)]
    pub url: Option<String>,
    /// The instance id.
    #[serde(default)]
    pub instance_id: Option<String>,
    /// The secret.
    #[serde(default)]
    pub secret: Option<String>,
    /// SHA-256 of the token it was enrolled with.
    #[serde(default)]
    pub token_sha256: Option<String>,
    /// When.
    #[serde(default)]
    pub enrolled_at: Option<String>,
    /// An enrolment under way.
    #[serde(default)]
    pub pending: Option<Pending>,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("url", &self.url)
            .field("token_sha256", &self.token_sha256)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for CredentialFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialFile")
            .field("url", &self.url)
            .field("instance_id", &self.instance_id)
            .field("token_sha256", &self.token_sha256)
            .field("enrolled_at", &self.enrolled_at)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

/// The active credential.
#[derive(Clone, PartialEq, Eq)]
pub struct Active {
    /// The url it was issued for.
    pub url: CpUrl,
    /// The instance id.
    pub instance_id: String,
    /// The secret. Never logged.
    pub secret: String,
    /// SHA-256 of the token it was enrolled with, if known.
    pub token_sha256: Option<String>,
}

impl std::fmt::Debug for Active {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Active")
            .field("url", &self.url.to_string())
            .field("instance_id", &self.instance_id)
            .finish_non_exhaustive()
    }
}

impl Active {
    /// `Authorization: Bearer <instance id>.<secret>`.
    pub fn bearer(&self) -> String {
        format!("Bearer {}.{}", self.instance_id, self.secret)
    }
}

impl CredentialFile {
    /// Checks the shape; an error makes the file corrupt (rule 13).
    fn check(&self) -> Result<(), String> {
        let actives = [&self.url, &self.instance_id, &self.secret];
        let set = actives.iter().filter(|v| v.is_some()).count();
        if set != 0 && set != 3 {
            return Err("url, instance_id and secret must be set together".into());
        }
        if let Some(u) = &self.url {
            CpUrl::parse(u).map_err(|e| format!("url: {e}"))?;
        }
        if self.instance_id.as_deref().is_some_and(|i| !is_ulid(i)) {
            return Err("instance_id is not a ULID".into());
        }
        if self.secret.as_deref().is_some_and(|s| !is_secret(s)) {
            return Err("secret is not 43 base64url characters".into());
        }
        if let Some(p) = &self.pending {
            CpUrl::parse(&p.url).map_err(|e| format!("pending.url: {e}"))?;
            if !is_secret(&p.secret) {
                return Err("pending.secret is not 43 base64url characters".into());
            }
        }
        Ok(())
    }

    /// The active credential, if any.
    pub fn active(&self) -> Option<Active> {
        Some(Active {
            url: CpUrl::parse(self.url.as_deref()?).ok()?,
            instance_id: self.instance_id.clone()?,
            secret: self.secret.clone()?,
            token_sha256: self.token_sha256.clone(),
        })
    }
}

/// What the daemon does at start (rules 5 and 6). Its `Debug` leaves the
/// secret out.
#[derive(Clone, PartialEq, Eq)]
pub enum Plan {
    /// Link with the active credential.
    Connect(Active),
    /// Enrol with `token` and `secret` (the pending one when retrying),
    /// keeping `keep`, the active credential for this origin, if any.
    Enrol {
        /// The token.
        token: Token,
        /// The secret to send.
        secret: String,
        /// Whether `secret` is new (then `pending` must be written).
        new_secret: bool,
        /// The active credential for this origin, kept if enrolment fails.
        keep: Option<Active>,
    },
    /// Nothing to link with: `enrol_failed`.
    Fail(Code, String),
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Plan::Connect(a) => f.debug_tuple("Connect").field(a).finish(),
            Plan::Enrol {
                token,
                new_secret,
                keep,
                ..
            } => f
                .debug_struct("Enrol")
                .field("token", token)
                .field("new_secret", new_secret)
                .field("keep", keep)
                .finish_non_exhaustive(),
            Plan::Fail(code, message) => f.debug_tuple("Fail").field(code).field(message).finish(),
        }
    }
}

/// Decides from the configured url, `credential.json` and the token file.
/// The second value is an error to report while linking anyway (a token
/// file refused while an active credential exists).
pub fn decide(
    url: &CpUrl,
    token_file: &Path,
    file: &CredentialFile,
    token: TokenFile,
) -> (Plan, Option<(Code, String)>) {
    let active = file.active().filter(|a| a.url.same_origin(url));
    match (token, active) {
        (TokenFile::Missing, Some(a)) => (Plan::Connect(a), None),
        (TokenFile::Missing, None) => (
            Plan::Fail(
                Code::TokenFileMissing,
                format!(
                    "no credential for {url} and no enrolment token file {}: create a token on the control plane, write it there (the snippet `shrike-cp token create` prints does) and restart shriked",
                    token_file.display()
                ),
            ),
            None,
        ),
        (TokenFile::Refused(code, msg), Some(a)) => (Plan::Connect(a), Some((code, msg))),
        (TokenFile::Refused(code, msg), None) => (Plan::Fail(code, msg), None),
        (TokenFile::Token(t), Some(a)) if a.token_sha256.as_deref() == Some(t.sha256.as_str()) => {
            (Plan::Connect(a), None)
        }
        (TokenFile::Token(token), keep) => {
            let retry = file.pending.as_ref().filter(|p| {
                p.token_sha256 == token.sha256
                    && CpUrl::parse(&p.url).is_ok_and(|u| u.same_origin(url))
            });
            let (secret, new_secret) = match retry {
                Some(p) => (p.secret.clone(), false),
                None => (new_secret(), true),
            };
            (
                Plan::Enrol {
                    token,
                    secret,
                    new_secret,
                    keep,
                },
                None,
            )
        }
    }
}

/// `state_dir/control-plane/`: mode 0700, files 0600, written through an
/// `fsync`ed temporary file and a rename.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Creates the directory if needed and sets its mode. The error names
    /// the directory and the commands that fix it; the caller keeps the
    /// daemon serving (C10 principle 1).
    pub fn open(state_dir: &Path) -> Result<Store, String> {
        let dir = state_dir.join("control-plane");
        let fix = format!(
            "it must be a directory owned by the user shriked runs as (mode 0700): run `sudo chown shrike:shrike {d} && sudo chmod 0700 {d}` (remove it first if it is not a directory), then restart shriked",
            d = dir.display()
        );
        state_fs::create_dir(&dir).map_err(|e| format!("{e}; {fix}"))?;
        state_fs::set_mode(&dir, 0o700)
            .map_err(|e| format!("cannot set the mode of {}: {e}; {fix}", dir.display()))?;
        Ok(Store { dir })
    }

    /// A store that could not be opened: never read or written, it only
    /// fills the link's context while the link stays off.
    pub fn unopened(state_dir: &Path) -> Store {
        Store {
            dir: state_dir.join("control-plane"),
        }
    }

    /// The directory.
    #[cfg(test)]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self) -> PathBuf {
        self.dir.join("credential.json")
    }

    /// Reads `credential.json`. A missing file is empty; an unparsable or
    /// unreadable one is logged at `error`, renamed
    /// `credential.json.corrupt` and read as empty (rule 13).
    pub fn load(&self) -> CredentialFile {
        let path = self.path();
        let read = match fs::read(&path) {
            Ok(b) => serde_json::from_slice::<CredentialFile>(&b)
                .map_err(|e| e.to_string())
                .and_then(|f| f.check().map(|()| f)),
            Err(e) if e.kind() == ErrorKind::NotFound => return CredentialFile::default(),
            Err(e) => Err(e.to_string()),
        };
        match read {
            Ok(f) => f,
            Err(error) => {
                let corrupt = self.dir.join("credential.json.corrupt");
                let renamed = fs::rename(&path, &corrupt).map_err(|e| e.to_string());
                tracing::error!(
                    file = %path.display(),
                    error = error.as_str(),
                    renamed_to = %corrupt.display(),
                    rename_error = renamed.err(),
                    "control plane credential file is corrupt: read as absent, so the daemon enrols again with the token file"
                );
                CredentialFile::default()
            }
        }
    }

    /// Writes `credential.json` atomically.
    pub fn save(&self, file: &CredentialFile) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
        self.write("credential.json", &json)
    }

    /// The path of `name` in the directory.
    pub fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Writes `name` atomically: an `fsync`ed temporary file, mode 0600,
    /// renamed. A leftover temporary file is removed first, so the new one
    /// is always created with mode 0600.
    pub fn write(&self, name: &str, json: &[u8]) -> Result<(), String> {
        let path = self.dir.join(name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        let write = || -> std::io::Result<()> {
            match fs::remove_file(&tmp) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(json)?;
            f.sync_all()?;
            fs::rename(&tmp, &path)?;
            fs::File::open(&self.dir)?.sync_all()
        };
        write().map_err(|e| format!("cannot write {}: {e}", path.display()))
    }
}

/// `credential.json` after a `201`: the pending enrolment becomes the
/// active credential.
pub fn enrolled(
    url: &CpUrl,
    instance_id: &str,
    secret: &str,
    token_sha256: &str,
) -> CredentialFile {
    CredentialFile {
        url: Some(url.to_string()),
        instance_id: Some(instance_id.to_owned()),
        secret: Some(secret.to_owned()),
        token_sha256: Some(token_sha256.to_owned()),
        enrolled_at: Some(crate::log::format_time(SystemTime::now())),
        pending: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "shriked-cred-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(path: &Path, text: &str, mode: u32) {
        let _ = fs::remove_file(path);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
        state_fs::set_mode(path, mode).unwrap();
    }

    const ID: &str = "01JF8Z3W5V9Q4H2N6M7K8P0R1S";

    #[test]
    fn secrets_and_hashes() {
        let s = new_secret();
        assert!(is_secret(&s), "{s}");
        assert_ne!(s, new_secret());
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_ulid(ID));
        assert!(!is_ulid("81JF8Z3W5V9Q4H2N6M7K8P0R1S"));
    }

    #[test]
    fn token_file_rules() {
        let d = dir();
        let p = d.join("token");
        assert_eq!(read_token(&p), TokenFile::Missing);
        write(&p, "shrk_enrol_abc  \nsecond line\n", 0o600);
        match read_token(&p) {
            TokenFile::Token(t) => {
                assert_eq!(t.value, "shrk_enrol_abc");
                assert_eq!(t.sha256, sha256_hex("shrk_enrol_abc"));
                assert!(!format!("{t:?}").contains("shrk_enrol_abc"));
            }
            other => panic!("{other:?}"),
        }
        write(&p, "shrk_enrol_abc\n", 0o640);
        match read_token(&p) {
            TokenFile::Refused(Code::TokenFilePermissions, m) => {
                assert!(m.contains("mode 0640") && m.contains("chmod 0600"), "{m}");
                assert!(!m.contains("shrk_enrol_abc"), "{m}");
            }
            other => panic!("{other:?}"),
        }
        write(&p, "\n\n", 0o600);
        assert!(
            matches!(read_token(&p), TokenFile::Refused(Code::TokenInvalid, m) if m.contains("empty"))
        );
        write(&p, &"x".repeat(513), 0o600);
        assert!(
            matches!(read_token(&p), TokenFile::Refused(Code::TokenInvalid, m) if m.contains("over 512"))
        );
        write(&p, "shrk enrol\n", 0o600);
        assert!(matches!(
            read_token(&p),
            TokenFile::Refused(Code::TokenInvalid, _)
        ));
        // A directory cannot be read as a file.
        let sub = d.join("sub");
        fs::create_dir(&sub).unwrap();
        state_fs::set_mode(&sub, 0o700).unwrap();
        assert!(matches!(
            read_token(&sub),
            TokenFile::Refused(Code::TokenFilePermissions, _)
        ));
    }

    fn token(v: &str) -> TokenFile {
        TokenFile::Token(Token {
            value: v.into(),
            sha256: sha256_hex(v),
        })
    }

    #[test]
    fn decide_follows_rules_5_and_6() {
        let url = CpUrl::parse("https://cp.example").unwrap();
        let tf = Path::new("/etc/shrike/enrolment-token");
        let empty = CredentialFile::default();
        // No credential, no token.
        let (p, _) = decide(&url, tf, &empty, TokenFile::Missing);
        assert!(
            matches!(p, Plan::Fail(Code::TokenFileMissing, ref m) if m.contains("/etc/shrike/enrolment-token"))
        );
        // A token: enrol with a new secret.
        let (p, _) = decide(&url, tf, &empty, token("shrk_enrol_a"));
        let Plan::Enrol {
            secret,
            new_secret: true,
            keep: None,
            ..
        } = p
        else {
            panic!("{p:?}")
        };
        // Pending with the same token and origin: the same secret again.
        let pending = CredentialFile {
            pending: Some(Pending {
                url: "https://CP.example:443".into(),
                secret: secret.clone(),
                token_sha256: sha256_hex("shrk_enrol_a"),
            }),
            ..CredentialFile::default()
        };
        let (p, _) = decide(&url, tf, &pending, token("shrk_enrol_a"));
        assert!(matches!(p, Plan::Enrol { secret: ref s, new_secret: false, .. } if *s == secret));
        // Another token: a new secret.
        let (p, _) = decide(&url, tf, &pending, token("shrk_enrol_b"));
        assert!(matches!(p, Plan::Enrol { secret: ref s, new_secret: true, .. } if *s != secret));
        // An active credential enrolled with this token: connect.
        let active = enrolled(&url, ID, &secret, &sha256_hex("shrk_enrol_a"));
        let (p, _) = decide(&url, tf, &active, token("shrk_enrol_a"));
        assert!(matches!(p, Plan::Connect(ref a) if a.instance_id == ID));
        let (p, _) = decide(&url, tf, &active, TokenFile::Missing);
        assert!(matches!(p, Plan::Connect(_)));
        // A new token re-enrols and keeps the credential meanwhile.
        let (p, _) = decide(&url, tf, &active, token("shrk_enrol_b"));
        assert!(matches!(
            p,
            Plan::Enrol {
                keep: Some(_),
                new_secret: true,
                ..
            }
        ));
        // A refused token file with a credential: connect, report it.
        let refused = TokenFile::Refused(Code::TokenFilePermissions, "mode".into());
        let (p, warn) = decide(&url, tf, &active, refused.clone());
        assert!(matches!(p, Plan::Connect(_)));
        assert_eq!(warn.unwrap().0, Code::TokenFilePermissions);
        let (p, _) = decide(&url, tf, &empty, refused);
        assert!(matches!(p, Plan::Fail(Code::TokenFilePermissions, _)));
        // Origin binding: the credential is not sent to another origin.
        let other = CpUrl::parse("https://cp.example:8443").unwrap();
        let (p, _) = decide(&other, tf, &active, TokenFile::Missing);
        assert!(matches!(p, Plan::Fail(Code::TokenFileMissing, _)));
        let (p, _) = decide(&other, tf, &active, token("shrk_enrol_a"));
        assert!(matches!(p, Plan::Enrol { keep: None, .. }));
        assert_eq!(
            active.active().unwrap().bearer(),
            format!("Bearer {ID}.{secret}")
        );
        // Debug never prints a secret.
        let (p, _) = decide(&url, tf, &pending, token("shrk_enrol_a"));
        let mut both = pending.clone();
        both.secret = active.secret.clone();
        for text in [
            format!("{p:?}"),
            format!("{both:?}"),
            format!("{pending:?}"),
        ] {
            assert!(!text.contains(&secret), "{text}");
        }
    }

    #[test]
    fn open_names_the_fix() {
        let d = dir();
        // A regular file where the directory belongs fails even for root.
        fs::write(d.join("control-plane"), "").unwrap();
        let e = Store::open(&d).unwrap_err();
        assert!(
            e.contains("control-plane")
                && e.contains("chown shrike:shrike")
                && e.contains("chmod 0700"),
            "{e}"
        );
    }

    #[test]
    fn store_writes_atomically_and_sets_corrupt_files_aside() {
        let d = dir();
        let store = Store::open(&d).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.dir()), 0o700);
        assert_eq!(store.load(), CredentialFile::default());
        let url = CpUrl::parse("https://cp.example").unwrap();
        let f = enrolled(&url, ID, &new_secret(), &sha256_hex("t"));
        store.save(&f).unwrap();
        assert_eq!(mode(&store.path()), 0o600);
        assert_eq!(store.load(), f);
        assert!(!store.dir().join("credential.json.tmp").exists());
        // A leftover temporary file with a wider mode does not pass it on.
        write(&store.dir().join("credential.json.tmp"), "old", 0o644);
        store.save(&f).unwrap();
        assert_eq!(mode(&store.path()), 0o600);
        assert_eq!(store.load(), f);
        // Unknown keys from a newer daemon are ignored.
        let mut v: serde_json::Value =
            serde_json::from_slice(&fs::read(store.path()).unwrap()).unwrap();
        v["later"] = 1.into();
        fs::write(store.path(), v.to_string()).unwrap();
        assert_eq!(store.load(), f);
        // Unparsable, or the wrong shape: set aside, read as absent.
        for bad in [
            "{not json",
            r#"{"url": "https://cp.example"}"#,
            r#"{"url":"https://cp.example","instance_id":"x","secret":"y"}"#,
        ] {
            fs::write(store.path(), bad).unwrap();
            assert_eq!(store.load(), CredentialFile::default(), "{bad}");
            assert!(!store.path().exists());
            assert_eq!(
                fs::read_to_string(store.dir().join("credential.json.corrupt")).unwrap(),
                bad
            );
        }
    }
}
