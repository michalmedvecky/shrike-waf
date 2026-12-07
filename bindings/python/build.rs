//! Lets the extension module leave the interpreter's symbols unresolved
//! until Python loads it (`-undefined dynamic_lookup` on macOS; nothing on
//! Linux). maturin does the same when it builds a wheel.

fn main() {
    pyo3_build_config::add_extension_module_link_args();
}
