//! Files the daemon creates are never world-accessible (spec 12.1): state
//! directories are mode 0700, state files 0600, the socket 0660. Modes are
//! set explicitly rather than through the umask, which would need `unsafe`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Creates `dir` and its missing parents with mode 0700. An existing
/// directory is left as it is.
pub fn create_dir(dir: &Path) -> Result<(), String> {
    create_dir_mode(dir, 0o700)
}

/// Creates `dir` and its missing parents with `mode`.
pub fn create_dir_mode(dir: &Path, mode: u32) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
        .map_err(|e| format!("cannot create directory {}: {e}", dir.display()))
}

/// Creates (or truncates) `path` with mode 0600.
pub fn create_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

/// Sets the mode of `path`.
pub fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}
