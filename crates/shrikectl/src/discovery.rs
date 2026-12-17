//! Finding the endpoint and the token with no flags (design section 2).
//!
//! | Setting | 1. Flag | 2. Environment | 3. `shriked.yaml` | 4. Default |
//! | --- | --- | --- | --- | --- |
//! | Endpoint | `--endpoint` | `SHRIKE_ENDPOINT` | `api.listen` (`api.tls`: https) | `http://127.0.0.1:7480` |
//! | Token | `--token-file` | `SHRIKE_TOKEN` | `api.token_file`; none if `api.auth: none` | `/etc/shrike/api-token` |
//!
//! With `--output redacted` the flags are usage errors and the environment
//! is not read: under the agent's sudoers drop-in, endpoint and token come
//! from `shriked.yaml` or the defaults only (ai-skill.md section 3).

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::problem::{ClientProblem, Failure};

/// Where the daemon's configuration is read from.
pub const CONFIG_PATH: &str = "/etc/shrike/shriked.yaml";
/// `api.listen` by default.
pub const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:7480";
/// `api.token_file` by default.
pub const DEFAULT_TOKEN_FILE: &str = "/etc/shrike/api-token";

/// The flags that bear on discovery.
#[derive(Debug, Default, Clone)]
pub struct Flags {
    /// `--endpoint`.
    pub endpoint: Option<String>,
    /// `--token-file`.
    pub token_file: Option<PathBuf>,
    /// `--output redacted`.
    pub redacted: bool,
}

/// Where the token comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    /// No token (`api.auth: none`).
    None,
    /// `SHRIKE_TOKEN`.
    Env,
    /// A token file.
    File(PathBuf),
}

/// What to talk to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The API's base URL, without a trailing `/`.
    pub endpoint: String,
    /// Where the token comes from.
    pub token: TokenSource,
}

/// The part of `shriked.yaml` that `shrikectl` reads. Other keys are
/// ignored: the daemon validates its own file.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiConfig {
    /// `api.listen`.
    pub listen: Option<String>,
    /// `api.token_file`.
    pub token_file: Option<PathBuf>,
    /// `api.auth`.
    pub auth: Option<String>,
    /// Whether `api.tls` is set.
    #[serde(default, deserialize_with = "present")]
    pub tls: bool,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Option::<serde::de::IgnoredAny>::deserialize(d)?.is_some())
}

#[derive(Deserialize)]
struct FileConfig {
    #[serde(default)]
    api: Option<ApiConfig>,
}

/// Reads `api.*` from `path`; `Ok(None)` when the file does not exist.
pub fn load_config(path: &Path) -> Result<Option<ApiConfig>, Failure> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Failure::client(
                ClientProblem::ConfigUnreadable,
                format!("cannot read {}: {}", path.display(), io_reason(&e)),
            ));
        }
    };
    parse_config(&text, path).map(Some)
}

fn parse_config(text: &str, path: &Path) -> Result<ApiConfig, Failure> {
    if text.trim().is_empty() {
        return Ok(ApiConfig::default());
    }
    let file: Option<FileConfig> = serde_saphyr::from_str(text).map_err(|e| {
        Failure::client(
            ClientProblem::ConfigUnreadable,
            format!("invalid config {}: {e}", path.display()),
        )
    })?;
    Ok(file.and_then(|f| f.api).unwrap_or_default())
}

/// Resolves endpoint and token source. `config` is called at most once,
/// and only when a setting is not given by flag or environment.
pub fn resolve(
    flags: &Flags,
    env: &dyn Fn(&str) -> Option<String>,
    config: &dyn Fn() -> Result<Option<ApiConfig>, Failure>,
) -> Result<Target, Failure> {
    if flags.redacted {
        for (given, name) in [
            (flags.endpoint.is_some(), "--endpoint"),
            (flags.token_file.is_some(), "--token-file"),
        ] {
            if given {
                return Err(Failure::usage(format!(
                    "{name} cannot be used with --output redacted; endpoint and token then come \
                     from {CONFIG_PATH} or the defaults"
                )));
            }
        }
    }
    let env = |name: &str| {
        if flags.redacted {
            None
        } else {
            env(name).filter(|v| !v.trim().is_empty())
        }
    };
    let mut loaded: Option<ApiConfig> = None;
    let mut file = || -> Result<ApiConfig, Failure> {
        if loaded.is_none() {
            loaded = Some(config()?.unwrap_or_default());
        }
        Ok(loaded.clone().unwrap_or_default())
    };

    let endpoint = if let Some(e) = &flags.endpoint {
        check_url(e, "--endpoint")?
    } else if let Some(e) = env("SHRIKE_ENDPOINT") {
        check_url(&e, "SHRIKE_ENDPOINT")?
    } else {
        let api = file()?;
        match &api.listen {
            Some(listen) => endpoint_of(listen, api.tls)?,
            None if api.tls => DEFAULT_ENDPOINT.replacen("http:", "https:", 1),
            None => DEFAULT_ENDPOINT.to_owned(),
        }
    };

    let token = if let Some(p) = &flags.token_file {
        TokenSource::File(p.clone())
    } else if env("SHRIKE_TOKEN").is_some() {
        TokenSource::Env
    } else {
        let api = file()?;
        match api.auth.as_deref() {
            Some("none") => TokenSource::None,
            None | Some("token") => TokenSource::File(
                api.token_file
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_TOKEN_FILE)),
            ),
            Some(other) => {
                return Err(Failure::client(
                    ClientProblem::ConfigUnreadable,
                    format!("invalid config {CONFIG_PATH}: api.auth {other} must be token or none"),
                ));
            }
        }
    };
    Ok(Target { endpoint, token })
}

fn check_url(url: &str, from: &str) -> Result<String, Failure> {
    if url.starts_with("http://") || url.starts_with("https://") {
        Ok(url.trim_end_matches('/').to_owned())
    } else {
        Err(Failure::usage(format!(
            "invalid {from} {url}: give a URL such as {DEFAULT_ENDPOINT}"
        )))
    }
}

/// The URL of `api.listen`. A wildcard address is reached on loopback.
fn endpoint_of(listen: &str, tls: bool) -> Result<String, Failure> {
    let mut addr: SocketAddr = listen.parse().map_err(|_| {
        Failure::client(
            ClientProblem::ConfigUnreadable,
            format!("invalid config {CONFIG_PATH}: api.listen {listen} is not an address and port"),
        )
    })?;
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr {
            SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    let scheme = if tls { "https" } else { "http" };
    Ok(format!("{scheme}://{addr}"))
}

/// Reads the token. Never prints it.
pub fn load_token(
    source: &TokenSource,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<String>, Failure> {
    match source {
        TokenSource::None => Ok(None),
        TokenSource::Env => Ok(env("SHRIKE_TOKEN").map(|t| t.trim().to_owned())),
        TokenSource::File(path) => {
            let fail = |why: String| {
                Failure::client(
                    ClientProblem::TokenUnreadable,
                    format!("cannot read the API token {}: {why}", path.display()),
                )
            };
            let text = std::fs::read_to_string(path).map_err(|e| fail(io_reason(&e)))?;
            let token = text.trim();
            if token.is_empty() {
                return Err(fail("the file is empty".into()));
            }
            Ok(Some(token.to_owned()))
        }
    }
}

fn io_reason(e: &std::io::Error) -> String {
    match e.kind() {
        ErrorKind::PermissionDenied => "permission denied; run with sudo".into(),
        ErrorKind::NotFound => {
            "no such file; shriked writes it on its first start (systemctl status shriked)".into()
        }
        _ => e.to_string().to_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashMap;

    struct Case {
        flags: Flags,
        env: HashMap<&'static str, &'static str>,
        config: Option<&'static str>,
    }

    impl Case {
        fn new() -> Self {
            Case {
                flags: Flags::default(),
                env: HashMap::new(),
                config: None,
            }
        }

        fn run(&self) -> (Result<Target, Failure>, usize) {
            let reads = Cell::new(0);
            let env = |n: &str| self.env.get(n).map(|v| v.to_string());
            let config = || {
                reads.set(reads.get() + 1);
                Ok(self
                    .config
                    .map(|t| parse_config(t, Path::new(CONFIG_PATH)).unwrap()))
            };
            let r = resolve(&self.flags, &env, &config);
            (r, reads.get())
        }

        fn target(&self) -> Target {
            self.run().0.unwrap()
        }
    }

    const CONFIG: &str =
        "instance: {name: web}\napi:\n  listen: 127.0.0.1:9000\n  token_file: /srv/token\n";

    #[test]
    fn defaults_without_flags_env_or_file() {
        let t = Case::new().target();
        assert_eq!(t.endpoint, "http://127.0.0.1:7480");
        assert_eq!(t.token, TokenSource::File("/etc/shrike/api-token".into()));
    }

    #[test]
    fn file_beats_defaults() {
        let mut c = Case::new();
        c.config = Some(CONFIG);
        let t = c.target();
        assert_eq!(t.endpoint, "http://127.0.0.1:9000");
        assert_eq!(t.token, TokenSource::File("/srv/token".into()));
    }

    #[test]
    fn env_beats_file_and_flag_beats_env() {
        let mut c = Case::new();
        c.config = Some(CONFIG);
        c.env.insert("SHRIKE_ENDPOINT", "http://10.0.0.1:1/");
        c.env.insert("SHRIKE_TOKEN", "secret");
        let (t, reads) = c.run();
        let t = t.unwrap();
        assert_eq!(t.endpoint, "http://10.0.0.1:1");
        assert_eq!(t.token, TokenSource::Env);
        assert_eq!(reads, 0, "the file is not read when it is not needed");

        c.flags.endpoint = Some("http://10.0.0.2:2".into());
        c.flags.token_file = Some("/tmp/t".into());
        let t = c.target();
        assert_eq!(t.endpoint, "http://10.0.0.2:2");
        assert_eq!(t.token, TokenSource::File("/tmp/t".into()));
    }

    #[test]
    fn each_setting_falls_back_on_its_own() {
        let mut c = Case::new();
        c.config = Some(CONFIG);
        c.env.insert("SHRIKE_ENDPOINT", "http://10.0.0.1:1");
        let (t, reads) = c.run();
        let t = t.unwrap();
        assert_eq!(t.endpoint, "http://10.0.0.1:1");
        assert_eq!(t.token, TokenSource::File("/srv/token".into()));
        assert_eq!(reads, 1);
    }

    #[test]
    fn empty_env_values_count_as_unset() {
        let mut c = Case::new();
        c.env.insert("SHRIKE_ENDPOINT", "");
        c.env.insert("SHRIKE_TOKEN", "");
        assert_eq!(c.target(), Case::new().target());
        c.env.insert("SHRIKE_TOKEN", " \n");
        assert_eq!(c.target(), Case::new().target());
    }

    #[test]
    fn auth_none_means_no_token_and_tls_means_https() {
        let mut c = Case::new();
        c.config =
            Some("api: {listen: '0.0.0.0:7481', auth: none, tls: {cert_file: /c, key_file: /k}}\n");
        let t = c.target();
        assert_eq!(t.endpoint, "https://127.0.0.1:7481");
        assert_eq!(t.token, TokenSource::None);
        c.config = Some("api: {listen: '[::]:7480', tls: null}\n");
        assert_eq!(c.target().endpoint, "http://[::1]:7480");
    }

    #[test]
    fn redacted_refuses_flags_and_ignores_env() {
        let mut c = Case::new();
        c.flags.redacted = true;
        c.flags.endpoint = Some("http://evil:1".into());
        let f = c.run().0.unwrap_err();
        assert_eq!(f.exit, crate::EXIT_USAGE);
        assert!(
            f.message
                .starts_with("--endpoint cannot be used with --output redacted")
        );

        c.flags.endpoint = None;
        c.flags.token_file = Some("/etc/shadow".into());
        let f = c.run().0.unwrap_err();
        assert_eq!(f.exit, crate::EXIT_USAGE);
        assert!(f.message.starts_with("--token-file cannot"));

        c.flags.token_file = None;
        c.config = Some(CONFIG);
        c.env.insert("SHRIKE_ENDPOINT", "http://evil:1");
        c.env.insert("SHRIKE_TOKEN", "x");
        let t = c.target();
        assert_eq!(t.endpoint, "http://127.0.0.1:9000");
        assert_eq!(t.token, TokenSource::File("/srv/token".into()));
    }

    #[test]
    fn bad_values_are_errors() {
        let mut c = Case::new();
        c.flags.endpoint = Some("127.0.0.1:7480".into());
        assert_eq!(c.run().0.unwrap_err().exit, crate::EXIT_USAGE);

        let mut c = Case::new();
        c.config = Some("api: {listen: localhost}\n");
        let f = c.run().0.unwrap_err();
        assert_eq!(f.problem["type"], "urn:shrike:problem:config-unreadable");

        let mut c = Case::new();
        c.config = Some("api: {auth: basic}\n");
        assert_eq!(c.run().0.unwrap_err().exit, crate::EXIT_ERROR);
    }

    #[test]
    fn config_file_edge_cases() {
        let p = Path::new("/x.yaml");
        assert_eq!(parse_config("", p).unwrap(), ApiConfig::default());
        assert_eq!(
            parse_config("log: {level: debug}\n", p).unwrap(),
            ApiConfig::default()
        );
        assert!(parse_config("api: [", p).is_err());
        assert_eq!(
            load_config(Path::new("/nonexistent/shriked.yaml")).unwrap(),
            None
        );
    }

    #[test]
    fn token_file_is_read_and_trimmed_and_errors_say_what_to_do() {
        let dir = std::env::temp_dir().join(format!("shrikectl-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        std::fs::write(&path, "abc\n").unwrap();
        let env = |_: &str| None;
        assert_eq!(
            load_token(&TokenSource::File(path.clone()), &env).unwrap(),
            Some("abc".into())
        );
        std::fs::write(&path, "\n").unwrap();
        let f = load_token(&TokenSource::File(path.clone()), &env).unwrap_err();
        assert!(f.message.ends_with("the file is empty"), "{}", f.message);
        let missing = dir.join("missing");
        let f = load_token(&TokenSource::File(missing), &env).unwrap_err();
        assert_eq!(f.problem["type"], "urn:shrike:problem:token-unreadable");
        assert!(f.message.contains("no such file"), "{}", f.message);
        let env = |n: &str| (n == "SHRIKE_TOKEN").then(|| "t ".to_owned());
        assert_eq!(
            load_token(&TokenSource::Env, &env).unwrap(),
            Some("t".into())
        );
        assert_eq!(load_token(&TokenSource::None, &env).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn permission_denied_says_run_with_sudo() {
        let e = std::io::Error::from(ErrorKind::PermissionDenied);
        assert_eq!(io_reason(&e), "permission denied; run with sudo");
    }
}
