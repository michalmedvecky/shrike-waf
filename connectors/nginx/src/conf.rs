//! Directives and configuration (spec 8.2).
//!
//! | Directive | Context | Default |
//! | --- | --- | --- |
//! | `shrike on \| off` | http, server, location | `off` |
//! | `shrike_site <name>` | http, server, location | `default` |
//! | `shrike_socket <address>` | http | `unix:/run/shrike/shriked.sock` |
//! | `shrike_fail_mode open \| closed` | http, server, location | `open` |
//! | `shrike_timeout <time>` | http, server, location | `50ms` |
//! | `shrike_connections <n>` | http | `1` |
//!
//! `shrike_fail_mode` is named after the `fail_mode` field of Site resources
//! (conventions page, issue #41).

use core::ffi::{c_char, c_void};
use core::mem::{offset_of, size_of};
use core::ptr;

use ngx::ffi::{
    NGX_CONF_FLAG, NGX_CONF_TAKE1, NGX_HTTP_LOC_CONF, NGX_HTTP_LOC_CONF_OFFSET, NGX_HTTP_MAIN_CONF,
    NGX_HTTP_MAIN_CONF_OFFSET, NGX_HTTP_SRV_CONF, NGX_LOG_EMERG, NGX_OK, ngx_command_t,
    ngx_conf_set_flag_slot, ngx_conf_set_msec_slot, ngx_conf_set_num_slot, ngx_conf_t, ngx_cycle_t,
    ngx_flag_t, ngx_http_conf_ctx_t, ngx_http_module, ngx_http_request_t, ngx_int_t, ngx_msec_t,
    ngx_parse_url, ngx_pcalloc, ngx_str_t, ngx_uint_t, ngx_url_t, sockaddr, socklen_t,
};
use ngx::{ngx_conf_log_error, ngx_string};

use crate::{CONF_OK, module, util};

const UNSET: ngx_flag_t = -1;
const UNSET_UINT: ngx_uint_t = ngx_uint_t::MAX;
const UNSET_MSEC: ngx_msec_t = ngx_msec_t::MAX;
const CONF_ERROR: *mut c_char = ngx::core::NGX_CONF_ERROR;

/// Default `shrike_socket` (spec 5.1).
pub const DEFAULT_SOCKET: &str = "unix:/run/shrike/shriked.sock";
/// Default `shrike_timeout` in milliseconds (spec 8.2).
pub const DEFAULT_TIMEOUT_MS: ngx_msec_t = 50;
/// Default `shrike_site` (spec 8.2).
pub const DEFAULT_SITE: &str = "default";
/// Most `shrike_connections` a worker may open. A guard against typos; the
/// daemon accepts 256 connections in all (C2), shared by every worker.
pub const MAX_CONNECTIONS: ngx_int_t = 16;

/// `shrike_fail_mode open`.
pub const FAIL_OPEN: ngx_uint_t = 0;
/// `shrike_fail_mode closed`.
pub const FAIL_CLOSED: ngx_uint_t = 1;

/// http-level configuration.
#[repr(C)]
pub struct MainConf {
    /// `shrike_connections`.
    pub connections: ngx_int_t,
    /// 1 if any `shrike on` appears in the configuration.
    pub used: ngx_flag_t,
    /// `shrike_socket`, resolved; allocated in the configuration pool.
    pub sockaddr: *mut sockaddr,
    /// Length of `sockaddr`.
    pub socklen: socklen_t,
    /// `shrike_socket` as written, for logs.
    pub socket_name: ngx_str_t,
}

/// http, server and location configuration.
#[repr(C)]
pub struct LocConf {
    /// `shrike`.
    pub enable: ngx_flag_t,
    /// `shrike_fail_mode`: [`FAIL_OPEN`] or [`FAIL_CLOSED`].
    pub fail_mode: ngx_uint_t,
    /// `shrike_timeout` in milliseconds.
    pub timeout: ngx_msec_t,
    /// `shrike_site`; `data` is null while unset.
    pub site: ngx_str_t,
}

const ANY_LEVEL: ngx_uint_t = (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF) as _;

/// The directives, terminated by an empty command.
pub(crate) static mut COMMANDS: [ngx_command_t; 7] = [
    ngx_command_t {
        name: ngx_string!("shrike"),
        type_: ANY_LEVEL | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(set_enable),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocConf, enable),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("shrike_site"),
        type_: ANY_LEVEL | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_site),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("shrike_socket"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(set_socket),
        conf: NGX_HTTP_MAIN_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("shrike_fail_mode"),
        type_: ANY_LEVEL | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_fail_mode),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("shrike_timeout"),
        type_: ANY_LEVEL | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_msec_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocConf, timeout),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("shrike_connections"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(ngx_conf_set_num_slot),
        conf: NGX_HTTP_MAIN_CONF_OFFSET,
        offset: offset_of!(MainConf, connections),
        post: ptr::null_mut(),
    },
    ngx_command_t::empty(),
];

/// The arguments of the directive being parsed; index 0 is its name.
unsafe fn args<'a>(cf: *mut ngx_conf_t) -> &'a [ngx_str_t] {
    unsafe {
        let a = (*cf).args;
        core::slice::from_raw_parts((*a).elts as *const ngx_str_t, (*a).nelts)
    }
}

/// The module's http main configuration while parsing.
unsafe fn main_conf_of_cf<'a>(cf: *mut ngx_conf_t) -> Option<&'a mut MainConf> {
    unsafe {
        let ctx = (*cf).ctx as *mut ngx_http_conf_ctx_t;
        if ctx.is_null() || (*ctx).main_conf.is_null() {
            return None;
        }
        let mcf = *(*ctx).main_conf.add(module().ctx_index) as *mut MainConf;
        mcf.as_mut()
    }
}

/// The module's http main configuration in a running cycle, if the
/// configuration has an http block.
pub unsafe fn main_conf_of_cycle<'a>(cycle: *mut ngx_cycle_t) -> Option<&'a MainConf> {
    unsafe {
        let http_index = ngx_http_module.index;
        let ctxs = (*cycle).conf_ctx;
        if ctxs.is_null() {
            return None;
        }
        let http = *ctxs.add(http_index) as *mut ngx_http_conf_ctx_t;
        if http.is_null() || (*http).main_conf.is_null() {
            return None;
        }
        let mcf = *(*http).main_conf.add(module().ctx_index) as *const MainConf;
        mcf.as_ref()
    }
}

/// The location configuration a request runs under.
pub unsafe fn loc_conf<'a>(r: *mut ngx_http_request_t) -> &'a LocConf {
    unsafe { &*(*(*r).loc_conf.add(module().ctx_index) as *const LocConf) }
}

pub(crate) unsafe extern "C" fn create_main_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    unsafe {
        let mcf = ngx_pcalloc((*cf).pool, size_of::<MainConf>()) as *mut MainConf;
        if let Some(m) = mcf.as_mut() {
            m.connections = UNSET as ngx_int_t;
        }
        mcf as *mut c_void
    }
}

pub(crate) unsafe extern "C" fn init_main_conf(
    cf: *mut ngx_conf_t,
    conf: *mut c_void,
) -> *mut c_char {
    unsafe {
        let mcf = &mut *(conf as *mut MainConf);
        if mcf.connections == UNSET as ngx_int_t {
            mcf.connections = 1;
        }
        if !(1..=MAX_CONNECTIONS).contains(&mcf.connections) {
            ngx_conf_log_error!(
                NGX_LOG_EMERG,
                cf,
                "invalid shrike_connections {}: use a number from 1 to {}",
                mcf.connections,
                MAX_CONNECTIONS
            );
            return CONF_ERROR;
        }
        if mcf.sockaddr.is_null() {
            let default = ngx_string!("unix:/run/shrike/shriked.sock");
            if let Err(rv) = parse_socket(cf, mcf, default) {
                return rv;
            }
        }
        CONF_OK
    }
}

pub(crate) unsafe extern "C" fn create_loc_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    unsafe {
        let lcf = ngx_pcalloc((*cf).pool, size_of::<LocConf>()) as *mut LocConf;
        if let Some(l) = lcf.as_mut() {
            l.enable = UNSET;
            l.fail_mode = UNSET_UINT;
            l.timeout = UNSET_MSEC;
            // site: zeroed, data null means unset.
        }
        lcf as *mut c_void
    }
}

pub(crate) unsafe extern "C" fn merge_loc_conf(
    cf: *mut ngx_conf_t,
    parent: *mut c_void,
    child: *mut c_void,
) -> *mut c_char {
    unsafe {
        let prev = &*(parent as *const LocConf);
        let conf = &mut *(child as *mut LocConf);
        if conf.enable == UNSET {
            conf.enable = if prev.enable == UNSET { 0 } else { prev.enable };
        }
        if conf.fail_mode == UNSET_UINT {
            conf.fail_mode = if prev.fail_mode == UNSET_UINT {
                FAIL_OPEN
            } else {
                prev.fail_mode
            };
        }
        if conf.timeout == UNSET_MSEC {
            conf.timeout = if prev.timeout == UNSET_MSEC {
                DEFAULT_TIMEOUT_MS
            } else {
                prev.timeout
            };
        }
        if conf.site.data.is_null() {
            conf.site = if prev.site.data.is_null() {
                ngx_string!("default")
            } else {
                prev.site
            };
        }
        if conf.timeout == 0 {
            ngx_conf_log_error!(
                NGX_LOG_EMERG,
                cf,
                "invalid shrike_timeout 0: use a time greater than 0, such as 50ms"
            );
            return CONF_ERROR;
        }
        CONF_OK
    }
}

/// `shrike on|off`: also records in the main configuration that the
/// module is used, so that workers connect to the daemon only then.
unsafe extern "C" fn set_enable(
    cf: *mut ngx_conf_t,
    cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    unsafe {
        let rv = ngx_conf_set_flag_slot(cf, cmd, conf);
        if rv != CONF_OK {
            return rv;
        }
        if (*(conf as *const LocConf)).enable == 1
            && let Some(mcf) = main_conf_of_cf(cf)
        {
            mcf.used = 1;
        }
        CONF_OK
    }
}

/// `shrike_site <name>`: an RFC 1123 label, rejected otherwise.
/// `shrike_fail_mode open | closed`, with a message that names the values
/// (nginx's enum slot only says "invalid value").
unsafe extern "C" fn set_fail_mode(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    unsafe {
        let lcf = &mut *(conf as *mut LocConf);
        if lcf.fail_mode != UNSET_UINT {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let Some(value) = args(cf).get(1).copied() else {
            return CONF_ERROR;
        };
        lcf.fail_mode = match value.as_bytes() {
            b"open" => FAIL_OPEN,
            b"closed" => FAIL_CLOSED,
            other => {
                ngx_conf_log_error!(
                    NGX_LOG_EMERG,
                    cf,
                    "invalid shrike_fail_mode \"{}\": use open or closed",
                    other.escape_ascii()
                );
                return CONF_ERROR;
            }
        };
        CONF_OK
    }
}

unsafe extern "C" fn set_site(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    unsafe {
        let lcf = &mut *(conf as *mut LocConf);
        if !lcf.site.data.is_null() {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let Some(value) = args(cf).get(1).copied() else {
            return CONF_ERROR;
        };
        if !util::valid_site(value.as_bytes()) {
            ngx_conf_log_error!(
                NGX_LOG_EMERG,
                cf,
                "invalid shrike_site \"{}\": use lowercase letters, digits and hyphens, \
                 1 to 63 characters, starting and ending with a letter or digit",
                value.as_bytes().escape_ascii()
            );
            return CONF_ERROR;
        }
        lcf.site = value;
        CONF_OK
    }
}

/// `shrike_socket unix:/path` or `shrike_socket 127.0.0.1:port`.
unsafe extern "C" fn set_socket(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    unsafe {
        let mcf = &mut *(conf as *mut MainConf);
        if !mcf.sockaddr.is_null() {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let Some(value) = args(cf).get(1).copied() else {
            return CONF_ERROR;
        };
        match parse_socket(cf, mcf, value) {
            Ok(()) => CONF_OK,
            Err(rv) => rv,
        }
    }
}

unsafe fn parse_socket(
    cf: *mut ngx_conf_t,
    mcf: &mut MainConf,
    value: ngx_str_t,
) -> Result<(), *mut c_char> {
    unsafe {
        let mut u: ngx_url_t = core::mem::zeroed();
        u.url = value;
        u.set_no_resolve(0);
        if ngx_parse_url((*cf).pool, &mut u) != NGX_OK as ngx_int_t || u.naddrs == 0 {
            let reason = if u.err.is_null() {
                "no address".into()
            } else {
                core::ffi::CStr::from_ptr(u.err).to_string_lossy()
            };
            ngx_conf_log_error!(
                NGX_LOG_EMERG,
                cf,
                "invalid shrike_socket \"{}\": {}; use unix:/path/to/socket or 127.0.0.1:port",
                value.as_bytes().escape_ascii(),
                reason
            );
            return Err(CONF_ERROR);
        }
        let addr = &*u.addrs;
        mcf.sockaddr = addr.sockaddr;
        mcf.socklen = addr.socklen;
        mcf.socket_name = value;
        Ok(())
    }
}
