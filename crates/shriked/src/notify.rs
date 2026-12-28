//! systemd readiness notification (spec 6.1, `Type=notify`).
//!
//! systemd passes the notification socket in `NOTIFY_SOCKET`. This is the
//! one environment variable the daemon reads; it is part of the service
//! manager's protocol, not configuration. Without it (not run by systemd)
//! nothing is sent.

use std::os::unix::net::UnixDatagram;

use crate::manager::{WriteError, WriteResult};

/// Sends `state` (such as `READY=1`) to systemd, if it is listening.
pub fn notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };
    let bytes = path.as_encoded_bytes();
    let sent = if let Some(name) = bytes.strip_prefix(b"@") {
        send_abstract(&sock, name, state)
    } else {
        sock.send_to(state.as_bytes(), &path).is_ok()
    };
    if !sent {
        tracing::warn!(state, "cannot notify systemd");
    }
}

#[cfg(target_os = "linux")]
fn send_abstract(sock: &UnixDatagram, name: &[u8], state: &str) -> bool {
    use std::os::linux::net::SocketAddrExt;
    std::os::unix::net::SocketAddr::from_abstract_name(name)
        .and_then(|addr| sock.send_to_addr(state.as_bytes(), &addr))
        .is_ok()
}

#[cfg(not(target_os = "linux"))]
fn send_abstract(_: &UnixDatagram, _: &[u8], _: &str) -> bool {
    false
}

/// The systemd status line after a reload, by `SIGHUP` or the admin API
/// (#60 T5-1, #172), so that `systemctl status` shows why a reload was
/// refused: `reload rejected:` and the first error, on one line of at most
/// 256 bytes. After a reload that succeeded it is empty, which clears an
/// earlier one.
pub fn reload_status(result: &Result<WriteResult, WriteError>) -> String {
    let error = match result {
        Ok(_) => return "STATUS=".into(),
        Err(WriteError::Invalid(errors)) => match errors.first() {
            Some(e) => e.to_string(),
            None => WriteError::Invalid(Vec::new()).to_string(),
        },
        Err(e) => e.to_string(),
    };
    let mut line = format!(
        "STATUS=reload rejected: {}",
        error.replace(['\n', '\r'], " ")
    );
    if line.len() > 256 {
        let mut end = 253;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
        line.push_str("...");
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::ValidationError;

    #[test]
    fn reload_status_names_the_first_error_and_clears() {
        let ok = Ok(WriteResult {
            revision: 2,
            dry_run: false,
            changes: Vec::new(),
            skipped: Vec::new(),
        });
        assert_eq!(reload_status(&ok), "STATUS=");
        let error = |message: &str| ValidationError {
            kind: None,
            name: None,
            path: "/policy".into(),
            message: message.into(),
            file: Some("/etc/shrike/resources/a.yaml".into()),
            line: Some(3),
        };
        let invalid = Err(WriteError::Invalid(vec![error("first"), error("second")]));
        assert_eq!(
            reload_status(&invalid),
            "STATUS=reload rejected: /etc/shrike/resources/a.yaml line 3: /policy: first"
        );
        let long = Err(WriteError::Invalid(vec![error(&"\u{e9}".repeat(300))]));
        let s = reload_status(&long);
        assert!(s.len() <= 256 && s.ends_with("..."), "{s}");
        let internal = Err(WriteError::Internal("disk full\nreally".into()));
        assert_eq!(
            reload_status(&internal),
            "STATUS=reload rejected: disk full really"
        );
    }
}
