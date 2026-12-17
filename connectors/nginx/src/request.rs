//! The request side (spec 8.3): the access phase handler, body forwarding,
//! applying verdicts and fail modes, the block page and the variables.
//!
//! A request's context ([`Ctx`]) lives in the request's pool. A pool
//! cleanup forgets its stream (sending ABORT if the verdict is still
//! pending) and stops its timer, so neither outlives the request. The same
//! cleanup is how the context is found again after an internal redirect,
//! which clears nginx's per-module contexts: a redirected request is not
//! inspected again, and the variables still show the outcome in the log.
//!
//! # Request bodies
//!
//! On NEED_BODY the module starts nginx's body reader, which buffers the
//! body for the upstream as usual (memory, then a temporary file). A request
//! body filter copies the first `limit` bytes as they arrive, and the module
//! sends them to the daemon as soon as it has them, or the whole body if it
//! is shorter: the verdict does not wait for the rest of the upload. A BLOCK
//! or fail mode `closed` decided while the upload goes on is answered at
//! once (the connection is then closed, as nginx does for an early error).
//! An ALLOW or fail mode `open` lets the request continue once nginx has the
//! whole body, so the upstream still gets it unchanged.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

use ngx::ffi::{
    AF_INET, AF_INET6, NGX_AGAIN, NGX_DECLINED, NGX_DONE, NGX_ERROR, NGX_HTTP_SERVICE_UNAVAILABLE,
    NGX_HTTP_SPECIAL_RESPONSE, NGX_HTTP_VAR_NOCACHEABLE, NGX_OK, getpeername, ngx_add_timer,
    ngx_array_push, ngx_buf_t, ngx_chain_t, ngx_conf_t, ngx_connection_t, ngx_del_timer,
    ngx_event_t, ngx_http_add_variable, ngx_http_conf_ctx_t, ngx_http_core_loc_conf_t,
    ngx_http_core_main_conf_t, ngx_http_core_module, ngx_http_core_run_phases,
    ngx_http_discard_request_body, ngx_http_err_page_t, ngx_http_finalize_request,
    ngx_http_handler_pt, ngx_http_output_filter, ngx_http_read_client_request_body,
    ngx_http_request_empty_handler, ngx_http_request_t, ngx_http_run_posted_requests,
    ngx_http_send_header, ngx_http_test_reading, ngx_http_variable_value_t, ngx_int_t, ngx_msec_t,
    ngx_pcalloc, ngx_pool_cleanup_add, ngx_read_file, ngx_str_t, ngx_table_elt_t, sockaddr,
    sockaddr_in, sockaddr_in6, sockaddr_storage, socklen_t,
};
use ngx::ngx_string;
use shrike_proto::{Address, Frame, Headers, HttpVersion, Payload, ReqHeaders, ReqHeadersEncoder};

use crate::conf::{self, FAIL_CLOSED, LocConf};
use crate::conn::{self, BODY_CAP, VerdictData, pool_copy, worker};
use crate::{module, util};

/// Why a request got the fail mode. Shown in `$shrike_reason`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FailReason {
    /// No verdict within `shrike_timeout`.
    Timeout,
    /// No ready connection to the daemon.
    Unavailable,
    /// The daemon answered OVERLOADED, or a connection is at its stream or
    /// buffer limit.
    Overloaded,
    /// The daemon answered ERROR for the stream, or the request could not be
    /// encoded.
    Error,
}

impl FailReason {
    fn name(self) -> &'static [u8] {
        match self {
            Self::Timeout => b"timeout",
            Self::Unavailable => b"unavailable",
            Self::Overloaded => b"overloaded",
            Self::Error => b"error",
        }
    }
}

/// What happens to a request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// No decision yet.
    None,
    /// ALLOW.
    Allow,
    /// BLOCK with this status.
    Block(u16),
    /// The fail mode `open` was applied.
    FailOpen,
    /// The fail mode `closed` was applied: 503.
    FailClosed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum St {
    /// REQ_HEADERS sent, waiting for the verdict.
    Waiting,
    /// NEED_BODY received; collecting the first `body_limit` bytes.
    ReadingBody,
    /// The body (up to the limit) was sent, waiting for the final verdict;
    /// nginx may still be reading the rest (`reading`).
    WaitingBody,
    /// Decided, not yet applied by the access handler.
    Decided,
    /// Applied.
    Applied,
}

/// The per-request context, in the request's pool.
pub struct Ctx {
    r: *mut ngx_http_request_t,
    timer: ngx_event_t,
    st: St,
    /// The connection the stream is on, its generation, and the stream id
    /// (0 when there is no open stream).
    pub(crate) conn: usize,
    pub(crate) generation: u64,
    pub(crate) stream: u64,
    fail_closed: bool,
    timeout: ngx_msec_t,
    outcome: Outcome,
    id: Option<[u8; 16]>,
    score: Option<u8>,
    reason: ngx_str_t,
    body_limit: usize,
    /// The first `body_limit` bytes of the body, in the request's pool.
    body_buf: *mut u8,
    body_len: usize,
    /// The body filter has seen the body.
    body_seen: bool,
    /// nginx's body reader is still reading the body.
    reading: bool,
}

/// The next request body filter.
static mut NEXT_BODY_FILTER: ngx::ffi::ngx_http_request_body_filter_pt = None;

const VAR_ACTION: usize = 0;
const VAR_ID: usize = 1;
const VAR_SCORE: usize = 2;
const VAR_REASON: usize = 3;

pub(crate) unsafe extern "C" fn preconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
    let vars = [
        (ngx_string!("shrike_action"), VAR_ACTION),
        (ngx_string!("shrike_id"), VAR_ID),
        (ngx_string!("shrike_score"), VAR_SCORE),
        (ngx_string!("shrike_reason"), VAR_REASON),
    ];
    for (mut name, data) in vars {
        unsafe {
            let v = ngx_http_add_variable(cf, &mut name, NGX_HTTP_VAR_NOCACHEABLE as _);
            if v.is_null() {
                return NGX_ERROR as ngx_int_t;
            }
            (*v).get_handler = Some(variable);
            (*v).data = data;
        }
    }
    NGX_OK as ngx_int_t
}

pub(crate) unsafe extern "C" fn postconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
    unsafe {
        let ctx = (*cf).ctx as *mut ngx_http_conf_ctx_t;
        let cmcf =
            *(*ctx).main_conf.add(ngx_http_core_module.ctx_index) as *mut ngx_http_core_main_conf_t;
        let h = ngx_array_push(
            &mut (*cmcf).phases[ngx::ffi::ngx_http_phases_NGX_HTTP_ACCESS_PHASE as usize].handlers,
        ) as *mut ngx_http_handler_pt;
        if h.is_null() {
            return NGX_ERROR as ngx_int_t;
        }
        *h = Some(access_handler);
        NEXT_BODY_FILTER = ngx::ffi::ngx_http_top_request_body_filter;
        ngx::ffi::ngx_http_top_request_body_filter = Some(body_filter);
    }
    NGX_OK as ngx_int_t
}

/// Finds the request's context; the flag says it was found through the
/// pool cleanup, that is after an internal redirect. nginx's realip module
/// does the same (`ngx_http_realip_get_module_ctx`): keep it.
unsafe fn find_ctx(r: *mut ngx_http_request_t) -> Option<(*mut Ctx, bool)> {
    unsafe {
        let idx = module().ctx_index;
        let slot = (*r).ctx.add(idx);
        let ctx = *slot as *mut Ctx;
        if !ctx.is_null() {
            return Some((ctx, false));
        }
        let mut cl = (*(*r).pool).cleanup;
        while !cl.is_null() {
            if (*cl).handler.map(|h| h as *const () as usize) == Some(cleanup as *const () as usize)
            {
                let ctx = (*cl).data as *mut Ctx;
                *slot = ctx as *mut c_void;
                return Some((ctx, true));
            }
            cl = (*cl).next;
        }
        None
    }
}

unsafe extern "C" fn access_handler(r: *mut ngx_http_request_t) -> ngx_int_t {
    unsafe {
        // Main requests only (spec 8.3 item 1).
        if r != (*r).main {
            return NGX_DECLINED as ngx_int_t;
        }
        let lcf = conf::loc_conf(r);
        if lcf.enable != 1 {
            return NGX_DECLINED as ngx_int_t;
        }
        match find_ctx(r) {
            // Inspected before an internal redirect: not again.
            Some((_, true)) => NGX_DECLINED as ngx_int_t,
            Some((ctx, false)) => match (*ctx).st {
                St::Decided => {
                    (*ctx).st = St::Applied;
                    apply(r, ctx)
                }
                St::Applied => NGX_DECLINED as ngx_int_t,
                St::Waiting | St::ReadingBody | St::WaitingBody => NGX_AGAIN as ngx_int_t,
            },
            None => start(r, lcf),
        }
    }
}

/// Starts inspecting a request: sends REQ_HEADERS and suspends it.
unsafe fn start(r: *mut ngx_http_request_t, lcf: &LocConf) -> ngx_int_t {
    unsafe {
        let ctx = ngx_pcalloc((*r).pool, size_of::<Ctx>()) as *mut Ctx;
        let cl = ngx_pool_cleanup_add((*r).pool, 0);
        if ctx.is_null() || cl.is_null() {
            // Out of memory: fail open, nginx will report the shortage.
            return NGX_DECLINED as ngx_int_t;
        }
        let c = (*r).connection;
        ptr::write(
            ctx,
            Ctx {
                r,
                timer: core::mem::zeroed(),
                st: St::Waiting,
                conn: 0,
                generation: 0,
                stream: 0,
                fail_closed: lcf.fail_mode == FAIL_CLOSED,
                timeout: lcf.timeout,
                outcome: Outcome::None,
                id: None,
                score: None,
                reason: ngx_str_t {
                    len: 0,
                    data: ptr::null_mut(),
                },
                body_limit: 0,
                body_buf: ptr::null_mut(),
                body_len: 0,
                body_seen: false,
                reading: false,
            },
        );
        (*ctx).timer.data = ctx as *mut c_void;
        (*ctx).timer.log = (*c).log;
        (*ctx).timer.handler = Some(timer_handler);
        (*cl).handler = Some(cleanup);
        (*cl).data = ctx as *mut c_void;
        *(*r).ctx.add(module().ctx_index) = ctx as *mut c_void;

        let submitted = match worker() {
            Some(w) => {
                let site = lcf.site.as_bytes();
                let (bound, req) = describe(r, site);
                w.submit(ctx, bound, |buf, stream| encode(r, &req, buf, stream))
            }
            None => Err(FailReason::Unavailable),
        };
        match submitted {
            Ok(()) => {
                ngx_add_timer(&mut (*ctx).timer, (*ctx).timeout);
                // Notice a client that goes away (spec 8.3 item 7), and do
                // not run the phases again until the verdict is in.
                (*r).read_event_handler = Some(ngx_http_test_reading);
                (*r).write_event_handler = Some(ngx_http_request_empty_handler);
                NGX_AGAIN as ngx_int_t
            }
            Err(reason) => {
                set_fail(ctx, reason);
                (*ctx).st = St::Applied;
                apply(r, ctx)
            }
        }
    }
}

/// Applies a decided outcome from the access handler.
unsafe fn apply(r: *mut ngx_http_request_t, ctx: *mut Ctx) -> ngx_int_t {
    unsafe {
        match (*ctx).outcome {
            Outcome::Allow | Outcome::FailOpen | Outcome::None => NGX_DECLINED as ngx_int_t,
            Outcome::FailClosed => {
                ngx_http_finalize_request(r, NGX_HTTP_SERVICE_UNAVAILABLE as ngx_int_t);
                NGX_DONE as ngx_int_t
            }
            Outcome::Block(status) => block(r, ctx, status),
        }
    }
}

/// Finishes a blocked request: the operator's `error_page` for the status
/// if there is one, otherwise the built-in page with the transaction id
/// (spec 8.3 item 4). The request is finished here, so that other access
/// modules under `satisfy any` cannot let it through.
unsafe fn block(r: *mut ngx_http_request_t, ctx: *mut Ctx, status: u16) -> ngx_int_t {
    unsafe {
        let status_i = status as ngx_int_t;
        if has_error_page(r, status) {
            ngx_http_finalize_request(r, status_i);
            return NGX_DONE as ngx_int_t;
        }
        let rc = ngx_http_discard_request_body(r);
        if rc != NGX_OK as ngx_int_t {
            ngx_http_finalize_request(r, rc);
            return NGX_DONE as ngx_int_t;
        }
        let page = block_page(status, (*ctx).id.as_ref());
        let Some(body) = pool_copy((*r).pool, &page) else {
            ngx_http_finalize_request(r, NGX_ERROR as ngx_int_t);
            return NGX_DONE as ngx_int_t;
        };
        let ho = &mut (*r).headers_out;
        ho.status = status as usize;
        ho.content_length_n = body.len as i64;
        ho.content_type = ngx_string!("text/html");
        ho.content_type_len = ho.content_type.len;
        ho.content_type_lowcase = ptr::null_mut();
        let rc = ngx_http_send_header(r);
        if rc == NGX_ERROR as ngx_int_t || rc > NGX_OK as ngx_int_t || (*r).header_only() != 0 {
            ngx_http_finalize_request(r, rc);
            return NGX_DONE as ngx_int_t;
        }
        let b = ngx_pcalloc((*r).pool, size_of::<ngx_buf_t>()) as *mut ngx_buf_t;
        if b.is_null() {
            ngx_http_finalize_request(r, NGX_ERROR as ngx_int_t);
            return NGX_DONE as ngx_int_t;
        }
        (*b).pos = body.data;
        (*b).last = body.data.add(body.len);
        (*b).set_memory(1);
        (*b).set_last_buf(1);
        (*b).set_last_in_chain(1);
        let mut out = ngx_chain_t {
            buf: b,
            next: ptr::null_mut(),
        };
        let rc = ngx_http_output_filter(r, &mut out);
        ngx_http_finalize_request(r, rc);
        NGX_DONE as ngx_int_t
    }
}

/// The built-in block page.
fn block_page(status: u16, id: Option<&[u8; 16]>) -> Vec<u8> {
    let mut p = Vec::with_capacity(512);
    p.extend_from_slice(b"<html>\n<head><title>Request blocked</title></head>\n<body>\n");
    p.extend_from_slice(b"<center><h1>Request blocked</h1></center>\n<center>Status ");
    p.extend_from_slice(status.to_string().as_bytes());
    if let Some(id) = id {
        p.extend_from_slice(b", transaction id ");
        p.extend_from_slice(&util::ulid_text(id));
    }
    p.extend_from_slice(b"</center>\n");
    if id.is_some() {
        p.extend_from_slice(
            b"<center>If you think this is a mistake, contact the operator of this site \
              and quote the transaction id.</center>\n",
        );
    }
    p.extend_from_slice(b"</body>\n</html>\n");
    p
}

/// Whether the location has an `error_page` for `status`.
unsafe fn has_error_page(r: *mut ngx_http_request_t, status: u16) -> bool {
    unsafe {
        let clcf =
            *(*r).loc_conf.add(ngx_http_core_module.ctx_index) as *mut ngx_http_core_loc_conf_t;
        let pages = (*clcf).error_pages;
        if pages.is_null() {
            return false;
        }
        let pages = core::slice::from_raw_parts(
            (*pages).elts as *const ngx_http_err_page_t,
            (*pages).nelts,
        );
        pages.iter().any(|p| p.status == status as ngx_int_t)
    }
}

/// Records the fail mode for `reason` in the context.
unsafe fn set_fail(ctx: *mut Ctx, reason: FailReason) {
    unsafe {
        (*ctx).outcome = if (*ctx).fail_closed {
            Outcome::FailClosed
        } else {
            Outcome::FailOpen
        };
        let name = reason.name();
        (*ctx).reason = ngx_str_t {
            len: name.len(),
            data: name.as_ptr().cast_mut(),
        };
    }
    if let Some(w) = worker() {
        w.count(reason);
    }
}

/// Records a final verdict in the context (called by the connection while
/// it handles the frame).
pub(crate) unsafe fn store_verdict(ctx: *mut Ctx, v: &VerdictData, reason: &[u8]) {
    unsafe {
        (*ctx).outcome = conn::outcome_of(v.kind);
        (*ctx).id = Some(v.id);
        (*ctx).score = Some(v.score);
        if let Some(s) = pool_copy((*(*ctx).r).pool, reason) {
            (*ctx).reason = s;
        }
    }
}

/// Runs the request's phases again, after its outcome is decided.
unsafe fn resume(r: *mut ngx_http_request_t) {
    unsafe {
        (*r).write_event_handler = Some(ngx_http_core_run_phases);
        ngx_http_core_run_phases(r);
    }
}

/// Resumes a waiting request from an event that is not the request's own
/// (a daemon frame, a timer), then runs the requests nginx posted meanwhile.
unsafe fn resume_from_event(ctx: *mut Ctx) {
    unsafe {
        let r = (*ctx).r;
        let c: *mut ngx_connection_t = (*r).connection;
        if (*ctx).timer.timer_set() != 0 {
            ngx_del_timer(&mut (*ctx).timer);
        }
        (*ctx).st = St::Decided;
        if (*ctx).reading {
            match (*ctx).outcome {
                // The upstream needs the whole body: the body handler
                // resumes the request once nginx has read it.
                Outcome::Allow | Outcome::FailOpen | Outcome::None => return,
                // Answer now. The rest of the upload is not read; nginx's
                // lingering close drains it and the connection is closed.
                Outcome::Block(_) | Outcome::FailClosed => {
                    (*ctx).reading = false;
                    (*r).set_keepalive(0);
                    (*r).set_lingering_close(1);
                    (*r).read_event_handler = Some(ngx::ffi::ngx_http_block_reading);
                }
            }
        }
        resume(r);
        ngx_http_run_posted_requests(c);
    }
}

/// A final verdict arrived (stored by [`store_verdict`]).
pub(crate) unsafe fn on_verdict(ctx: *mut Ctx) {
    unsafe {
        match (*ctx).st {
            St::Waiting | St::ReadingBody | St::WaitingBody => resume_from_event(ctx),
            St::Decided | St::Applied => {}
        }
    }
}

/// The stream failed: apply the fail mode (spec 8.4).
pub(crate) unsafe fn on_fail(ctx: *mut Ctx, reason: FailReason) {
    unsafe {
        match (*ctx).st {
            St::Waiting | St::ReadingBody | St::WaitingBody => {
                set_fail(ctx, reason);
                resume_from_event(ctx);
            }
            St::Decided | St::Applied => {}
        }
    }
}

/// NEED_BODY: read the body through nginx's body reader, then send up to
/// `limit` bytes (spec 8.3 item 3).
pub(crate) unsafe fn on_need_body(ctx: *mut Ctx, limit: usize) {
    unsafe {
        if (*ctx).st != St::Waiting {
            // NEED_BODY only answers REQ_HEADERS (spec 5.3).
            if let Some(w) = worker() {
                w.detach(ctx, true);
            }
            on_fail(ctx, FailReason::Error);
            return;
        }
        let r = (*ctx).r;
        let c = (*r).connection;
        if limit == 0 || is_grpc(r) {
            // gRPC is inspected on headers only (spec 8.5): nginx streams
            // grpc_pass bodies, and a streaming call that waits for answers
            // before it ends its body would stall here. A limit of 0 needs
            // no body either. Send an empty last REQ_BODY, flagged truncated
            // if a body exists, and keep waiting for the verdict.
            let hi = &(*r).headers_in;
            let has_body = hi.chunked() != 0 || hi.content_length_n > 0;
            let sent = match worker() {
                Some(w) => w.send_body(ctx, &[], has_body),
                None => Err(FailReason::Unavailable),
            };
            match sent {
                Ok(()) => (*ctx).st = St::WaitingBody,
                Err(reason) => {
                    if let Some(w) = worker() {
                        w.detach(ctx, true);
                    }
                    on_fail(ctx, reason);
                }
            }
            return;
        }
        if (*ctx).timer.timer_set() != 0 {
            // Reading the client body is not the daemon's time.
            ngx_del_timer(&mut (*ctx).timer);
        }
        let limit = limit.min(BODY_CAP);
        let buf = ngx::ffi::ngx_pnalloc((*r).pool, limit) as *mut u8;
        if buf.is_null() {
            if let Some(w) = worker() {
                w.detach(ctx, true);
            }
            on_fail(ctx, FailReason::Error);
            return;
        }
        (*ctx).st = St::ReadingBody;
        (*ctx).body_limit = limit;
        (*ctx).body_buf = buf;
        (*ctx).reading = true;
        let rc = ngx_http_read_client_request_body(r, Some(body_handler));
        if rc >= NGX_HTTP_SPECIAL_RESPONSE as ngx_int_t {
            // A bad or too large body: nginx answers it; nothing to inspect.
            if let Some(w) = worker() {
                w.detach(ctx, true);
            }
            (*ctx).st = St::Applied;
            (*ctx).reading = false;
            ngx_http_finalize_request(r, rc);
        } else {
            // The body reader holds its own reference to the request.
            ngx_http_finalize_request(r, NGX_DONE as ngx_int_t);
        }
        ngx_http_run_posted_requests(c);
    }
}

/// Whether the request is a gRPC call: `content-type: application/grpc`,
/// `application/grpc+proto`, `application/grpc-web` and so on.
unsafe fn is_grpc(r: *mut ngx_http_request_t) -> bool {
    unsafe {
        let ct = (*r).headers_in.content_type;
        if ct.is_null() {
            return false;
        }
        let v = (*ct).value.as_bytes();
        let prefix = b"application/grpc";
        v.get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    }
}

/// Request body filter: copies the first `body_limit` bytes of an
/// inspected request's body as nginx reads them, and sends them to the
/// daemon as soon as it has them all (or the whole, shorter body).
unsafe extern "C" fn body_filter(r: *mut ngx_http_request_t, chain: *mut ngx_chain_t) -> ngx_int_t {
    unsafe {
        if r == (*r).main {
            // The context slot only: a request whose body is being read has
            // not been redirected.
            let ctx = *(*r).ctx.add(module().ctx_index) as *mut Ctx;
            if !ctx.is_null() && (*ctx).st == St::ReadingBody {
                collect_chain(ctx, chain);
            }
        }
        match NEXT_BODY_FILTER {
            Some(next) => next(r, chain),
            None => NGX_OK as ngx_int_t,
        }
    }
}

unsafe fn collect_chain(ctx: *mut Ctx, chain: *mut ngx_chain_t) {
    unsafe {
        (*ctx).body_seen = true;
        let mut more = false;
        let mut last = false;
        let mut cl = chain;
        while !cl.is_null() {
            let b = (*cl).buf;
            cl = (*cl).next;
            if b.is_null() {
                continue;
            }
            if (*b).last_buf() != 0 {
                last = true;
            }
            // Bodies reach the filters in memory, decoded from the network.
            if (*b).temporary() == 0 && (*b).memory() == 0 {
                continue;
            }
            let size = (*b).last.offset_from((*b).pos).max(0) as usize;
            let room = (*ctx).body_limit - (*ctx).body_len;
            let take = size.min(room);
            if take > 0 {
                ptr::copy_nonoverlapping((*b).pos, (*ctx).body_buf.add((*ctx).body_len), take);
                (*ctx).body_len += take;
            }
            if size > take {
                more = true;
            }
        }
        let full = (*ctx).body_len >= (*ctx).body_limit;
        if !full && !last {
            return;
        }
        // Truncated if more of the body follows: known from Content-Length;
        // for a chunked body, unless its end was seen.
        let hi = &(*(*ctx).r).headers_in;
        let truncated = if hi.chunked() == 0 && hi.content_length_n >= 0 {
            hi.content_length_n as u64 > (*ctx).body_len as u64
        } else {
            more || !last
        };
        send_collected(ctx, truncated, true);
    }
}

/// Sends the collected body. Inside nginx's body reader (`deferred`) a
/// failure cannot finish the request on the spot: it is posted instead.
unsafe fn send_collected(ctx: *mut Ctx, truncated: bool, deferred: bool) {
    unsafe {
        let data = core::slice::from_raw_parts((*ctx).body_buf, (*ctx).body_len);
        let sent = match worker() {
            Some(w) => w.send_body(ctx, data, truncated),
            None => Err(FailReason::Unavailable),
        };
        match sent {
            Ok(()) => {
                (*ctx).st = St::WaitingBody;
                ngx_add_timer(&mut (*ctx).timer, (*ctx).timeout);
            }
            Err(reason) => {
                if let Some(w) = worker() {
                    w.detach(ctx, true);
                }
                set_fail(ctx, reason);
                (*ctx).st = St::WaitingBody;
                if deferred {
                    // The timer handler sees the outcome and resumes.
                    ngx::ffi::ngx_post_event(
                        &mut (*ctx).timer,
                        &raw mut ngx::ffi::ngx_posted_events,
                    );
                } else {
                    resume_from_event(ctx);
                }
            }
        }
    }
}

/// nginx has read the client body.
unsafe extern "C" fn body_handler(r: *mut ngx_http_request_t) {
    unsafe {
        let Some((ctx, false)) = find_ctx(r) else {
            return;
        };
        (*ctx).reading = false;
        match (*ctx).st {
            St::Decided => resume(r),
            St::ReadingBody | St::WaitingBody => {
                // Wait for the verdict; notice a client that goes away.
                (*r).read_event_handler = Some(ngx_http_test_reading);
                (*r).write_event_handler = Some(ngx_http_request_empty_handler);
                if (*ctx).st == St::ReadingBody {
                    // The filter did not send it: the body was empty, or
                    // nginx had read it before.
                    let truncated = if (*ctx).body_seen {
                        false
                    } else {
                        let (data, truncated) = collect_body(r, (*ctx).body_limit);
                        ptr::copy_nonoverlapping(data.as_ptr(), (*ctx).body_buf, data.len());
                        (*ctx).body_len = data.len();
                        truncated
                    };
                    send_collected(ctx, truncated, false);
                }
            }
            St::Waiting | St::Applied => {}
        }
    }
}

/// The first `limit` bytes of the body nginx read, and whether more exist.
/// Bytes nginx buffered to a temporary file are read back from it with
/// `ngx_read_file`: a plain, blocking `pread` of at most `limit` (1 MiB)
/// bytes, normally served from the page cache, as nginx's own static file
/// reads without aio.
unsafe fn collect_body(r: *mut ngx_http_request_t, limit: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut total: usize = 0;
    unsafe {
        let rb = (*r).request_body;
        if rb.is_null() {
            return (out, false);
        }
        let mut cl = (*rb).bufs;
        while !cl.is_null() {
            let b = (*cl).buf;
            cl = (*cl).next;
            if b.is_null() {
                continue;
            }
            let in_memory = (*b).temporary() != 0 || (*b).memory() != 0 || (*b).mmap() != 0;
            let size = if in_memory {
                (*b).last.offset_from((*b).pos).max(0) as usize
            } else if (*b).in_file() != 0 {
                ((*b).file_last - (*b).file_pos).max(0) as usize
            } else {
                0
            };
            total = total.saturating_add(size);
            let room = limit.saturating_sub(out.len());
            let take = size.min(room);
            if take == 0 {
                continue;
            }
            if in_memory {
                out.extend_from_slice(core::slice::from_raw_parts((*b).pos, take));
            } else {
                let at = out.len();
                out.resize(at + take, 0);
                let n = ngx_read_file((*b).file, out.as_mut_ptr().add(at), take, (*b).file_pos);
                if n < 0 {
                    out.truncate(at);
                    // Send what we have, flagged as truncated.
                    return (out, true);
                }
                out.truncate(at + n as usize);
            }
        }
    }
    let truncated = total > out.len();
    (out, truncated)
}

unsafe extern "C" fn timer_handler(ev: *mut ngx_event_t) {
    unsafe {
        let ctx = (*ev).data as *mut Ctx;
        if ctx.is_null() {
            return;
        }
        match (*ctx).st {
            St::Waiting | St::WaitingBody => {
                if (*ctx).outcome == Outcome::None {
                    // No verdict within shrike_timeout (spec 8.4).
                    if let Some(w) = worker() {
                        w.detach(ctx, true);
                    }
                    set_fail(ctx, FailReason::Timeout);
                }
                // Otherwise posted by send_collected with the outcome set.
                resume_from_event(ctx);
            }
            St::ReadingBody | St::Decided | St::Applied => {}
        }
    }
}

/// The request is being freed.
unsafe extern "C" fn cleanup(data: *mut c_void) {
    unsafe {
        let ctx = data as *mut Ctx;
        if ctx.is_null() {
            return;
        }
        if (*ctx).timer.timer_set() != 0 {
            ngx_del_timer(&mut (*ctx).timer);
        }
        if (*ctx).timer.posted() != 0 {
            ngx::ffi::ngx_delete_posted_event(&mut (*ctx).timer);
        }
        if (*ctx).stream != 0 {
            // Still pending: the client went away (spec 8.3 item 7).
            if let Some(w) = worker() {
                w.detach(ctx, true);
            }
        }
    }
}

/// Fields of REQ_HEADERS that need nginx's request, with an upper bound of
/// the frame's length.
struct Described<'a> {
    req: ReqHeaders<'a>,
    add_host: Option<&'a [u8]>,
}

unsafe fn describe<'a>(r: *mut ngx_http_request_t, site: &'a [u8]) -> (usize, Described<'a>) {
    unsafe {
        let c = (*r).connection;
        let hi = &(*r).headers_in;
        let chunked = hi.chunked() != 0;
        let content_length = u64::try_from(hi.content_length_n).ok();
        let no_body = !chunked && content_length.unwrap_or(0) == 0;
        let client = sockaddr_to_address((*c).sockaddr);
        // No fallback to the client address: on a Unix-socket listener,
        // an unconnected UDP socket (HTTP/3) or a failed getpeername the
        // peer is "no address" (C2 rule 10), never the real-IP address.
        let peer = socket_peer(c);
        let server_port = sockaddr_to_address((*c).local_sockaddr).map_or(0, |a| a.port());
        let http_version = match (*r).http_version {
            9 | 1000 => HttpVersion::Http10,
            2000 => HttpVersion::Http2,
            3000 => HttpVersion::Http3,
            _ => HttpVersion::Http11,
        };
        let method = (*r).method_name.as_bytes();
        let target = (*r).unparsed_uri.as_bytes();
        // HTTP/2 and HTTP/3 carry the host in :authority; send it as `host`
        // when the client sent no host header (C2 open question 1).
        let add_host = if hi.host.is_null() && hi.server.len > 0 {
            Some(hi.server.as_bytes())
        } else {
            None
        };
        let req = ReqHeaders {
            no_body,
            tls: !(*c).ssl.is_null(),
            site,
            peer,
            client,
            server_port,
            http_version,
            method,
            target,
            content_length,
            headers: Headers::default(),
        };
        // The frame without headers, measured by shrike-proto itself, so a
        // field added to C2 cannot make the bound too small; then each
        // header as C2 encodes it (u16 name length, name, u32 value length,
        // value). Too long a frame is refused by the encoder anyway.
        let fixed = Frame {
            stream_id: 1, // any valid id: the length does not depend on it
            payload: Payload::ReqHeaders(req),
        }
        .encoded_len()
        .unwrap_or(usize::MAX);
        let mut bound = fixed;
        let field = |name: &[u8], value: &[u8]| 2 + name.len() + 4 + value.len();
        for_each_header(r, |name, value| {
            bound = bound.saturating_add(field(name, value));
        });
        if let Some(h) = add_host {
            bound = bound.saturating_add(field(b"host", h));
        }
        (bound, Described { req, add_host })
    }
}

unsafe fn encode(
    r: *mut ngx_http_request_t,
    d: &Described<'_>,
    buf: &mut [u8],
    stream: u64,
) -> Option<usize> {
    let mut enc = ReqHeadersEncoder::new(buf, stream, &d.req).ok()?;
    let mut ok = true;
    unsafe {
        for_each_header(r, |name, value| {
            if ok && enc.push(name, value).is_err() {
                ok = false;
            }
        });
    }
    if let Some(h) = d.add_host {
        ok = ok && enc.push(b"host", h).is_ok();
    }
    // A request whose headers do not fit in one frame (over 1 MiB) is not
    // sent half: the caller applies the fail mode.
    ok.then(|| enc.finish())
}

/// Calls `f` with each request header nginx holds, in received order.
unsafe fn for_each_header(r: *mut ngx_http_request_t, mut f: impl FnMut(&[u8], &[u8])) {
    unsafe {
        let mut part = &raw const (*r).headers_in.headers.part;
        while !part.is_null() {
            let elts = (*part).elts as *const ngx_table_elt_t;
            for i in 0..(*part).nelts {
                let h = &*elts.add(i);
                // Every element, whatever its hash: the proxy module forwards
                // them all, so the daemon must see them all (C2 rule 4). A
                // request header gets hash 0 for a name of invalid
                // characters under `ignore_invalid_headers off`, or for a
                // name crafted to hash to 0.
                f(h.key.as_bytes(), h.value.as_bytes());
            }
            part = (*part).next;
        }
    }
}

/// The socket's own peer address: the one before real-IP processing
/// replaced `c->sockaddr` (spec 8.3 item 6).
unsafe fn socket_peer(c: *mut ngx_connection_t) -> Address {
    unsafe {
        if (*c).fd < 0 {
            return None;
        }
        let mut ss: sockaddr_storage = core::mem::zeroed();
        let mut len = size_of::<sockaddr_storage>() as socklen_t;
        let arg = ngx::ffi::__SOCKADDR_ARG {
            __sockaddr__: (&raw mut ss).cast::<sockaddr>(),
        };
        if getpeername((*c).fd, arg, &mut len) != 0 {
            return None;
        }
        sockaddr_to_address((&raw const ss).cast())
    }
}

unsafe fn sockaddr_to_address(sa: *const sockaddr) -> Address {
    unsafe {
        if sa.is_null() {
            return None;
        }
        match u32::from((*sa).sa_family) {
            AF_INET => {
                let sin = sa as *const sockaddr_in;
                Some(util::v4(
                    (*sin).sin_addr.s_addr.to_ne_bytes(),
                    (*sin).sin_port,
                ))
            }
            AF_INET6 => {
                let sin6 = sa as *const sockaddr_in6;
                Some(util::v6(
                    (*sin6).sin6_addr.__in6_u.__u6_addr8,
                    (*sin6).sin6_port,
                ))
            }
            _ => None,
        }
    }
}

/// `$shrike_action`, `$shrike_id`, `$shrike_score`, `$shrike_reason`.
unsafe extern "C" fn variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    data: usize,
) -> ngx_int_t {
    unsafe {
        let set = |v: *mut ngx_http_variable_value_t, s: Option<ngx_str_t>| match s {
            Some(s) if !s.data.is_null() || s.len == 0 => {
                (*v).set_len(s.len as u32);
                (*v).set_valid(1);
                (*v).set_no_cacheable(1);
                (*v).set_not_found(0);
                (*v).data = s.data;
            }
            _ => {
                (*v).set_not_found(1);
            }
        };
        let Some((ctx, _)) = find_ctx((*r).main) else {
            set(v, None);
            return NGX_OK as ngx_int_t;
        };
        let pool = (*r).pool;
        let value = match data {
            VAR_ACTION => {
                let name: &'static [u8] = match (*ctx).outcome {
                    Outcome::None => b"",
                    Outcome::Allow => b"allow",
                    Outcome::Block(_) => b"block",
                    Outcome::FailOpen => b"fail_open",
                    Outcome::FailClosed => b"fail_closed",
                };
                (!name.is_empty()).then(|| ngx_str_t {
                    len: name.len(),
                    data: name.as_ptr().cast_mut(),
                })
            }
            VAR_ID => (*ctx)
                .id
                .and_then(|id| pool_copy(pool, &util::ulid_text(&id))),
            VAR_SCORE => (*ctx).score.and_then(|s| {
                let mut b = [0u8; 3];
                pool_copy(pool, util::decimal(s, &mut b))
            }),
            VAR_REASON => ((*ctx).reason.len > 0).then_some((*ctx).reason),
            _ => None,
        };
        set(v, value);
        NGX_OK as ngx_int_t
    }
}
