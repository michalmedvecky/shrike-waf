//! `ngx_http_shrike_module`: the nginx connector for Shrike (spec section 8).
//!
//! The module forwards each main request to `shriked` over the connector
//! protocol (spec 5, `shrike-proto`) and applies the verdict. It holds no
//! security logic. It fails open: when the daemon is slow, down or
//! misbehaving, requests get the location's fail mode without waiting past
//! `shrike_timeout`.
//!
//! - [`conf`]: directives and configuration (spec 8.2).
//! - [`conn`]: the connections from a worker to the daemon, on nginx's event
//!   loop (spec 5.1, 5.4, 8.4).
//! - [`request`]: the access phase handler, body forwarding, the block page
//!   and the `$shrike_*` variables (spec 8.3).
//!
//! Everything runs on the worker's single thread. No call blocks: daemon I/O
//! is non-blocking on nginx's event loop, timers are nginx timers. The one
//! exception is reading back a body nginx had already buffered to a file
//! before the module asked for it: a `pread` of at most 1 MiB, normally from
//! the page cache, as nginx's own static file reads without aio.

pub mod conf;
pub mod conn;
pub mod request;
pub mod util;

use core::ffi::c_void;
use core::ptr;

use ngx::ffi::{NGX_HTTP_MODULE, ngx_cycle_t, ngx_http_module_t, ngx_int_t, ngx_module_t};

static MODULE_CTX: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: Some(request::preconfiguration),
    postconfiguration: Some(request::postconfiguration),
    create_main_conf: Some(conf::create_main_conf),
    init_main_conf: Some(conf::init_main_conf),
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: Some(conf::create_loc_conf),
    merge_loc_conf: Some(conf::merge_loc_conf),
};

// The `ngx_modules` table nginx looks up in a dynamic module built outside
// of its build system.
mod exports {
    #![allow(missing_docs)]
    use super::ngx_http_shrike_module;
    ngx::ngx_modules!(ngx_http_shrike_module);
}

/// The module, as nginx sees it.
#[used]
#[allow(non_upper_case_globals)]
pub static mut ngx_http_shrike_module: ngx_module_t = ngx_module_t {
    ctx: &raw const MODULE_CTX as *mut c_void,
    commands: unsafe { &raw mut conf::COMMANDS[0] },
    type_: NGX_HTTP_MODULE as _,
    init_process: Some(init_process),
    exit_process: Some(exit_process),
    ..ngx_module_t::default()
};

/// The module, by reference.
#[allow(clippy::deref_addrof)]
pub(crate) fn module() -> &'static ngx_module_t {
    // SAFETY: nginx writes the module's index fields once, while loading
    // the configuration in the master; workers only read them.
    unsafe { &*(&raw const ngx_http_shrike_module) }
}

/// Worker start: open the connections to the daemon, if any location
/// enables inspection.
unsafe extern "C" fn init_process(cycle: *mut ngx_cycle_t) -> ngx_int_t {
    unsafe {
        if let Some(mcf) = conf::main_conf_of_cycle(cycle)
            && mcf.used != 0
        {
            conn::Worker::start(cycle, mcf);
        }
    }
    ngx::ffi::NGX_OK as ngx_int_t
}

/// Worker exit: close the connections to the daemon.
unsafe extern "C" fn exit_process(_cycle: *mut ngx_cycle_t) {
    unsafe { conn::Worker::stop() };
}

/// A null pointer of the type nginx uses for "no error" in directive
/// handlers (`NGX_CONF_OK`).
pub(crate) const CONF_OK: *mut core::ffi::c_char = ptr::null_mut();
