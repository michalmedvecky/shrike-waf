//! Connections from one nginx worker to `shriked` (spec 5.1, 5.4, 8.4).
//!
//! Each worker opens `shrike_connections` persistent connections. They run on
//! nginx's event loop: non-blocking sockets, nginx read and write events,
//! nginx timers. A connection is in one of four states:
//!
//! - `Idle`: not connected; a reconnect timer runs with exponential backoff
//!   from 100 ms to 1 s (spec 8.4).
//! - `Connecting`: a non-blocking connect is in progress.
//! - `Handshake`: HELLO sent, waiting for HELLO_ACK.
//! - `Ready`: streams may be opened.
//!
//! Requests only use `Ready` connections; when there is none, they get the
//! fail mode at once, without waiting (spec 8.4).
//!
//! # Re-entrancy
//!
//! Resuming a request runs nginx code that may call back into this module
//! (the access handler of another request, a request's pool cleanup). The
//! state of a connection is therefore in a `RefCell` that is never held while
//! nginx request code runs: frames are handled under the borrow, and the
//! requests they decide are resumed after it is released.
//!
//! # Memory bounds
//!
//! The receive buffer of a connection holds at most one frame
//! (16 bytes + 1 MiB, C2) plus one read. The send buffer is capped at
//! [`WBUF_CAP`]: a stream that does not fit gets the fail mode (counted as
//! overloaded). The body sent per stream is capped at [`BODY_CAP`].

use core::cell::{Cell, RefCell, UnsafeCell};
use core::ffi::c_void;
use core::ptr;
use std::collections::HashMap;

use ngx::ffi::{
    NGX_AGAIN, NGX_ERROR, NGX_LOG_ERR, NGX_LOG_INFO, NGX_LOG_WARN, NGX_OK, SO_ERROR, SOL_SOCKET,
    getsockopt, ngx_add_timer, ngx_close_connection, ngx_connection_t, ngx_cycle_t, ngx_del_timer,
    ngx_delete_posted_event, ngx_event_connect_peer, ngx_event_get_peer, ngx_event_t, ngx_exiting,
    ngx_handle_read_event, ngx_handle_write_event, ngx_int_t, ngx_log_t, ngx_msec_t,
    ngx_peer_connection_t, ngx_pid, ngx_pnalloc, ngx_post_event, ngx_posted_events, ngx_quit,
    ngx_str_t, ngx_terminate, ngx_time, sockaddr, socklen_t,
};
use ngx::ngx_log_error;
use shrike_proto::{
    Action, Decoded, ErrorCode, Frame, FrameHeader, Hello, MAX_BODY_LEN, MAX_FRAME_LEN,
    PROTOCOL_VERSION, Payload, decode, flags, frame_type,
};

use crate::conf::MainConf;
use crate::request::{self, Ctx, FailReason, Outcome};
use crate::util;

/// Most bytes a connection's send buffer holds (frames not yet written).
pub const WBUF_CAP: usize = 4 << 20;
/// Most body bytes sent for one stream, whatever body limit the daemon
/// asks for.
pub const BODY_CAP: usize = 1 << 20;
/// How long a connect and the HELLO / HELLO_ACK exchange may take.
const HANDSHAKE_TIMEOUT_MS: ngx_msec_t = 5000;
/// How long the rest of a frame may take once its first byte arrived (C2).
const PARTIAL_FRAME_TIMEOUT_MS: ngx_msec_t = 5000;
/// Fail-mode counts are logged at most this often per worker, at `error`
/// like the other lines that say inspection is off (nginx's default
/// `error_log` level, X7 M2).
const STATS_LOG_INTERVAL_S: i64 = 10;
/// Receive buffer kept between frames; larger buffers are shrunk back.
const RBUF_KEEP: usize = 16 << 10;

/// The connector kind sent in HELLO.
const CONNECTOR_KIND: &[u8] = b"nginx";

static mut WORKER: *mut Worker = ptr::null_mut();

/// The state of one worker: its connections to the daemon.
pub struct Worker {
    conns: Box<[Conn]>,
    rr: Cell<usize>,
    sockaddr: *mut sockaddr,
    socklen: socklen_t,
    name: UnsafeCell<ngx_str_t>,
    log: *mut ngx_log_t,
    /// The worker's log, passing only `alert` and `emerg`: given to
    /// connections until they are ready, so that nginx's own line for every
    /// failed connect attempt (`crit` for a missing socket) does not flood
    /// the log while the daemon is away. The module logs one line per
    /// outage instead.
    quiet_log: UnsafeCell<ngx_log_t>,
    stats: RefCell<Stats>,
}

/// One connection to the daemon.
pub struct Conn {
    idx: usize,
    inner: RefCell<Inner>,
    /// Streams to forget, recorded when `inner` was busy (never expected;
    /// a safety net so that a freed request is never left in `streams`).
    orphans: RefCell<Vec<(u64, u64)>>,
    reconnect_ev: UnsafeCell<ngx_event_t>,
    handshake_ev: UnsafeCell<ngx_event_t>,
    frame_ev: UnsafeCell<ngx_event_t>,
    close_ev: UnsafeCell<ngx_event_t>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Idle,
    Connecting,
    Handshake,
    Ready,
}

struct Inner {
    state: State,
    c: *mut ngx_connection_t,
    /// Incremented on every close, so that a request never touches a later
    /// connection with an old stream id.
    generation: u64,
    next_stream: u64,
    max_streams: usize,
    streams: HashMap<u64, *mut Ctx>,
    rbuf: Vec<u8>,
    rpos: usize,
    wbuf: Vec<u8>,
    wpos: usize,
    backoff: ngx_msec_t,
    /// The daemon answered SHUTTING_DOWN: open no new streams here, and
    /// reconnect once the streams in flight are done.
    draining: bool,
    /// Frames decoded so far, to restart the partial-frame timer when a new
    /// frame begins.
    frames: u64,
    frames_at_partial: u64,
    /// Why the connection is being closed, for the log line.
    close_reason: &'static str,
    /// When connecting started to fail (nginx's cached time, seconds), 0
    /// while the daemon is reachable: the failure is logged once.
    down_since: i64,
}

#[derive(Default)]
struct Stats {
    /// When the counts started: the worker's start or the last summary line
    /// (nginx's cached time, seconds).
    since: i64,
    timeout: u64,
    unavailable: u64,
    overloaded: u64,
    error: u64,
}

/// What handling buffered frames produced, to act on without the borrow.
enum Event {
    /// Nothing more to do now (the socket would block).
    Idle,
    /// The connection closed: these requests get the fail mode.
    Closed(Vec<*mut Ctx>, FailReason),
    /// A final verdict (stored in the context) for this request.
    Final(*mut Ctx),
    /// The daemon asked for the body.
    NeedBody(*mut Ctx, usize),
    /// A stream failed (ERROR, or a frame out of place).
    Failed(*mut Ctx, FailReason),
    /// A frame was handled; look for the next one.
    Continue,
}

/// The worker's state, if it has one.
pub fn worker() -> Option<&'static Worker> {
    // SAFETY: set once in `Worker::start` on the worker's only thread.
    unsafe { WORKER.as_ref() }
}

fn exiting() -> bool {
    // SAFETY: plain reads of nginx's process flags.
    unsafe { ngx_exiting != 0 || ngx_quit != 0 || ngx_terminate != 0 }
}

unsafe fn init_event(
    ev: *mut ngx_event_t,
    data: *mut c_void,
    log: *mut ngx_log_t,
    handler: unsafe extern "C" fn(*mut ngx_event_t),
) {
    unsafe {
        (*ev).data = data;
        (*ev).log = log;
        (*ev).handler = Some(handler);
        // Connection timers must not keep a worker alive during a graceful
        // shutdown; request timers do, which bounds them by shrike_timeout.
        (*ev).set_cancelable(1);
    }
}

impl Worker {
    /// Creates the worker's state and starts connecting.
    pub unsafe fn start(cycle: *mut ngx_cycle_t, mcf: &MainConf) {
        unsafe {
            let log = (*cycle).log;
            let n = usize::try_from(mcf.connections).unwrap_or(1).max(1);
            let conns: Box<[Conn]> = (0..n)
                .map(|idx| Conn {
                    idx,
                    inner: RefCell::new(Inner {
                        state: State::Idle,
                        c: ptr::null_mut(),
                        generation: 1,
                        next_stream: 1,
                        max_streams: 1,
                        streams: HashMap::new(),
                        rbuf: Vec::new(),
                        rpos: 0,
                        wbuf: Vec::new(),
                        wpos: 0,
                        backoff: 0,
                        draining: false,
                        frames: 0,
                        frames_at_partial: 0,
                        close_reason: "",
                        down_since: 0,
                    }),
                    orphans: RefCell::new(Vec::new()),
                    reconnect_ev: UnsafeCell::new(core::mem::zeroed()),
                    handshake_ev: UnsafeCell::new(core::mem::zeroed()),
                    frame_ev: UnsafeCell::new(core::mem::zeroed()),
                    close_ev: UnsafeCell::new(core::mem::zeroed()),
                })
                .collect();
            let w = Box::into_raw(Box::new(Worker {
                conns,
                rr: Cell::new(0),
                sockaddr: mcf.sockaddr,
                socklen: mcf.socklen,
                name: UnsafeCell::new(mcf.socket_name),
                log,
                quiet_log: UnsafeCell::new(ngx_log_t {
                    log_level: ngx::ffi::NGX_LOG_ALERT as ngx::ffi::ngx_uint_t,
                    ..*log
                }),
                stats: RefCell::new(Stats {
                    since: ngx_time(),
                    ..Stats::default()
                }),
            }));
            WORKER = w;
            for conn in (*w).conns.iter() {
                let data = conn as *const Conn as *mut c_void;
                init_event(conn.reconnect_ev.get(), data, log, reconnect_handler);
                init_event(
                    conn.handshake_ev.get(),
                    data,
                    log,
                    handshake_timeout_handler,
                );
                init_event(conn.frame_ev.get(), data, log, frame_timeout_handler);
                init_event(conn.close_ev.get(), data, log, close_event_handler);
                conn.connect();
            }
        }
    }

    /// Closes every connection and frees the worker's state at worker exit
    /// (nginx alerts about sockets left open by an exiting worker).
    pub unsafe fn stop() {
        let Some(w) = worker() else { return };
        unsafe { w.close_all() };
        // SAFETY: nothing runs on this worker after exit_process; the
        // pointer came from Box::into_raw in `start`.
        unsafe {
            let raw = WORKER;
            WORKER = ptr::null_mut();
            drop(Box::from_raw(raw));
        }
    }

    unsafe fn close_all(&self) {
        let w = self;
        for conn in w.conns.iter() {
            unsafe {
                for ev in [
                    conn.reconnect_ev.get(),
                    conn.handshake_ev.get(),
                    conn.frame_ev.get(),
                ] {
                    if (*ev).timer_set() != 0 {
                        ngx_del_timer(ev);
                    }
                }
                let cev = conn.close_ev.get();
                if (*cev).posted() != 0 {
                    ngx_delete_posted_event(cev);
                }
                if let Ok(mut g) = conn.inner.try_borrow_mut() {
                    if !g.c.is_null() {
                        ngx_close_connection(g.c);
                        g.c = ptr::null_mut();
                    }
                    g.state = State::Idle;
                    g.streams.clear();
                }
            }
        }
    }

    /// Counts a request that got the fail mode (spec 8.4: "and count it").
    /// The first such request at least [`STATS_LOG_INTERVAL_S`] seconds
    /// after the counts started logs them and starts new counts. The line
    /// names the time the counts started rather than a length, because
    /// after a quiet spell the counted time is longer than the interval.
    pub fn count(&self, reason: FailReason) {
        let Ok(mut s) = self.stats.try_borrow_mut() else {
            return;
        };
        match reason {
            FailReason::Timeout => s.timeout += 1,
            FailReason::Unavailable => s.unavailable += 1,
            FailReason::Overloaded => s.overloaded += 1,
            FailReason::Error => s.error += 1,
        }
        // SAFETY: reads nginx's cached time.
        let now = ngx_time();
        if now - s.since >= STATS_LOG_INTERVAL_S {
            let total = s.timeout + s.unavailable + s.overloaded + s.error;
            ngx_log_error!(
                NGX_LOG_ERR,
                self.log,
                "shrike: fail mode applied to {} requests since {} (daemon at {}): {} timeout, \
                 {} unavailable, {} overloaded, {} error",
                total,
                util::Rfc3339(s.since),
                self.name().escape_ascii(),
                s.timeout,
                s.unavailable,
                s.overloaded,
                s.error
            );
            *s = Stats {
                since: now,
                ..Stats::default()
            };
        }
    }

    fn name(&self) -> &[u8] {
        // SAFETY: the name points into the configuration pool, which lives
        // as long as the worker.
        unsafe { (*self.name.get()).as_bytes() }
    }

    /// Opens a stream for a request: encodes REQ_HEADERS with `encode` on a
    /// ready connection and registers `ctx` for its verdict.
    ///
    /// `encode` writes the frame for the given stream id into the buffer and
    /// returns its length; `bound` is an upper bound of that length.
    pub unsafe fn submit(
        &self,
        ctx: *mut Ctx,
        bound: usize,
        encode: impl FnOnce(&mut [u8], u64) -> Option<usize>,
    ) -> Result<(), FailReason> {
        let n = self.conns.len();
        let start = self.rr.get();
        let mut reason = FailReason::Unavailable;
        for i in 0..n {
            let idx = (start + i) % n;
            let Some(conn) = self.conns.get(idx) else {
                continue;
            };
            let Some(mut g) = conn.lock() else { continue };
            if g.state != State::Ready || g.draining {
                continue;
            }
            if g.streams.len() >= g.max_streams {
                reason = FailReason::Overloaded;
                continue;
            }
            if g.wbuf.len() - g.wpos + bound > WBUF_CAP {
                reason = FailReason::Overloaded;
                continue;
            }
            let stream = g.next_stream;
            let at = g.wbuf.len();
            g.wbuf.resize(at + bound, 0);
            let Some(len) = g.wbuf.get_mut(at..).and_then(|buf| encode(buf, stream)) else {
                g.wbuf.truncate(at);
                return Err(FailReason::Error);
            };
            g.wbuf.truncate(at + len);
            g.next_stream += 1;
            g.streams.insert(stream, ctx);
            // SAFETY: ctx is a live request context owned by the caller.
            unsafe {
                (*ctx).conn = idx;
                (*ctx).generation = g.generation;
                (*ctx).stream = stream;
            }
            self.rr.set((idx + 1) % n);
            if !g.flush() {
                drop(g);
                // SAFETY: posts this connection's close event.
                unsafe { conn.post_close() };
            }
            return Ok(());
        }
        Err(reason)
    }

    /// Sends the body for a request whose daemon asked for it: `data` in
    /// REQ_BODY frames of at most 64 KiB, the last flagged.
    pub unsafe fn send_body(
        &self,
        ctx: *mut Ctx,
        data: &[u8],
        truncated: bool,
    ) -> Result<(), FailReason> {
        // SAFETY: ctx is a live request context.
        let (idx, generation, stream) = unsafe { ((*ctx).conn, (*ctx).generation, (*ctx).stream) };
        let conn = self.conns.get(idx).ok_or(FailReason::Unavailable)?;
        let mut g = conn.lock().ok_or(FailReason::Unavailable)?;
        if g.generation != generation || g.state != State::Ready || stream == 0 {
            return Err(FailReason::Unavailable);
        }
        let frames = data.len() / MAX_BODY_LEN + 1;
        let need = data.len() + frames * shrike_proto::HEADER_LEN;
        if g.wbuf.len() - g.wpos + need > WBUF_CAP {
            return Err(FailReason::Overloaded);
        }
        g.wbuf.reserve(need);
        let mut chunks = data.chunks(MAX_BODY_LEN).peekable();
        if chunks.peek().is_none() {
            g.push_body_frame(stream, &[], true, truncated);
        }
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            g.push_body_frame(stream, chunk, last, truncated);
        }
        if !g.flush() {
            drop(g);
            // SAFETY: posts this connection's close event.
            unsafe { conn.post_close() };
        }
        Ok(())
    }

    /// Forgets a request's stream, and tells the daemon with ABORT if
    /// `abort` (spec 5.4 step 5, 8.3 item 7, 8.4).
    pub unsafe fn detach(&self, ctx: *mut Ctx, abort: bool) {
        // SAFETY: ctx is a live request context.
        let (idx, generation, stream) = unsafe { ((*ctx).conn, (*ctx).generation, (*ctx).stream) };
        if stream == 0 {
            return;
        }
        // SAFETY: as above.
        unsafe { (*ctx).stream = 0 };
        let Some(conn) = self.conns.get(idx) else {
            return;
        };
        let Some(mut g) = conn.lock() else {
            // Never expected: record it so the stream is dropped as soon as
            // the connection is free again.
            if let Ok(mut o) = conn.orphans.try_borrow_mut() {
                o.push((generation, stream));
            }
            return;
        };
        if g.generation != generation {
            return;
        }
        g.streams.remove(&stream);
        if abort && g.state == State::Ready {
            let hdr = FrameHeader {
                payload_len: 0,
                ty: frame_type::ABORT,
                flags: 0,
                stream_id: stream,
            };
            g.wbuf.extend_from_slice(&hdr.encode());
            if !g.flush() {
                drop(g);
                // SAFETY: posts this connection's close event.
                unsafe { conn.post_close() };
                return;
            }
        }
        g.check_drained(conn);
    }
}

impl Conn {
    /// Borrows the connection state, first dropping any orphaned streams.
    fn lock(&self) -> Option<core::cell::RefMut<'_, Inner>> {
        let mut g = self.inner.try_borrow_mut().ok()?;
        if let Ok(mut o) = self.orphans.try_borrow_mut() {
            for (generation, stream) in o.drain(..) {
                if generation == g.generation {
                    g.streams.remove(&stream);
                }
            }
        }
        Some(g)
    }

    fn worker(&self) -> &'static Worker {
        // A connection only exists inside a started worker.
        worker().unwrap_or_else(|| std::process::abort())
    }

    /// Starts a non-blocking connect.
    unsafe fn connect(&self) {
        if exiting() {
            return;
        }
        let w = self.worker();
        let Some(mut g) = self.lock() else { return };
        if g.state != State::Idle {
            return;
        }
        unsafe {
            let mut pc: ngx_peer_connection_t = core::mem::zeroed();
            pc.sockaddr = w.sockaddr;
            pc.socklen = w.socklen;
            pc.name = w.name.get();
            pc.get = Some(ngx_event_get_peer);
            pc.log = w.quiet_log.get();
            pc.set_log_error(ngx::ffi::ngx_connection_log_error_e_NGX_ERROR_ERR);
            let rc = ngx_event_connect_peer(&mut pc);
            if rc != NGX_OK as ngx_int_t && rc != NGX_AGAIN as ngx_int_t {
                let err = std::io::Error::last_os_error();
                g.connect_failed(self, w, &err);
                g.close_reason = "connect failed";
                g.schedule_reconnect(self, w);
                return;
            }
            let c = pc.connection;
            (*c).data = self as *const Conn as *mut c_void;
            (*(*c).read).handler = Some(read_handler);
            (*(*c).write).handler = Some(write_handler);
            g.c = c;
            g.state = State::Connecting;
            ngx_add_timer(self.handshake_ev.get(), HANDSHAKE_TIMEOUT_MS);
            if rc == NGX_OK as ngx_int_t {
                g.on_connected();
                if !g.flush() {
                    g.close_reason = "write failed";
                    let _ = g.close(self, w);
                }
            }
        }
    }

    /// Posts the close event, for a failed write in a request's context:
    /// closing there would resume other requests from inside that one.
    unsafe fn post_close(&self) {
        let ev = self.close_ev.get();
        unsafe {
            if (*ev).posted() == 0 {
                ngx_post_event(ev, &raw mut ngx_posted_events);
            }
        }
    }

    /// Reads and handles frames until the socket would block.
    unsafe fn on_read(&self) {
        let w = self.worker();
        let generation = match self.lock() {
            Some(g) => g.generation,
            None => return,
        };
        loop {
            let ev = match self.lock() {
                Some(mut g) if g.generation == generation => g.next_event(self, w),
                _ => return,
            };
            match ev {
                Event::Idle => return,
                Event::Continue => {}
                Event::Closed(ctxs, reason) => {
                    unsafe { fail_all(ctxs, reason) };
                    return;
                }
                Event::Final(ctx) => unsafe { request::on_verdict(ctx) },
                Event::NeedBody(ctx, limit) => unsafe { request::on_need_body(ctx, limit) },
                Event::Failed(ctx, reason) => unsafe { request::on_fail(ctx, reason) },
            }
        }
    }

    unsafe fn on_write(&self) {
        let w = self.worker();
        let Some(mut g) = self.lock() else { return };
        let ok = match g.state {
            State::Idle => return,
            State::Connecting => unsafe {
                let mut err: i32 = 0;
                let mut len = core::mem::size_of::<i32>() as socklen_t;
                let rc = getsockopt(
                    (*g.c).fd,
                    SOL_SOCKET as i32,
                    SO_ERROR as i32,
                    (&raw mut err).cast(),
                    &mut len,
                );
                if rc == -1 || err != 0 {
                    let e = if rc == -1 {
                        std::io::Error::last_os_error()
                    } else {
                        std::io::Error::from_raw_os_error(err)
                    };
                    g.connect_failed(self, w, &e);
                    g.close_reason = "connect failed";
                    false
                } else {
                    g.on_connected();
                    g.flush()
                }
            },
            State::Handshake | State::Ready => g.flush(),
        };
        if !ok {
            if g.close_reason.is_empty() {
                g.close_reason = "write failed";
            }
            let (ctxs, reason) = g.close(self, w);
            drop(g);
            unsafe { fail_all(ctxs, reason) };
        }
    }

    unsafe fn on_timeout(&self, reason: &'static str) {
        let w = self.worker();
        let Some(mut g) = self.lock() else { return };
        if g.state == State::Idle {
            return;
        }
        g.close_reason = reason;
        let (ctxs, fr) = g.close(self, w);
        drop(g);
        unsafe { fail_all(ctxs, fr) };
    }
}

impl Inner {
    /// Logs a failed connect, once per outage, at `error`: inspection is off
    /// until the daemon is back (X7 M2).
    fn connect_failed(&mut self, conn: &Conn, w: &Worker, err: &std::io::Error) {
        if self.down_since != 0 {
            return;
        }
        self.down_since = ngx_time().max(1);
        ngx_log_error!(
            NGX_LOG_ERR,
            w.log,
            "shrike: connection {} cannot connect to the daemon at {}: {}; requests get the \
             fail mode until it is reachable (is shriked running? see shrike_socket)",
            conn.idx,
            w.name().escape_ascii(),
            err
        );
    }

    /// Queues HELLO once the socket is connected.
    fn on_connected(&mut self) {
        let server_version = ngx::ffi::NGINX_VERSION.to_bytes();
        let hello = Frame {
            stream_id: 0,
            payload: Payload::Hello(Hello {
                version: PROTOCOL_VERSION,
                connector_kind: CONNECTOR_KIND,
                connector_version: env!("CARGO_PKG_VERSION").as_bytes(),
                server_version,
                // SAFETY: plain read of nginx's process id.
                pid: u32::try_from(unsafe { ngx_pid }).unwrap_or(0),
            }),
        };
        if let Ok(len) = hello.encoded_len() {
            let at = self.wbuf.len();
            self.wbuf.resize(at + len, 0);
            if let Some(buf) = self.wbuf.get_mut(at..)
                && hello.encode(buf).is_err()
            {
                self.wbuf.truncate(at);
            }
        }
        self.state = State::Handshake;
    }

    fn push_body_frame(&mut self, stream: u64, chunk: &[u8], last: bool, truncated: bool) {
        let mut f = 0;
        if last {
            f |= flags::LAST;
            if truncated {
                f |= flags::TRUNCATED;
            }
        }
        let hdr = FrameHeader {
            payload_len: u32::try_from(chunk.len()).unwrap_or(0),
            ty: frame_type::REQ_BODY,
            flags: f,
            stream_id: stream,
        };
        self.wbuf.extend_from_slice(&hdr.encode());
        self.wbuf.extend_from_slice(chunk);
    }

    /// Writes as much of the send buffer as the socket takes. Returns false
    /// on a write error.
    fn flush(&mut self) -> bool {
        if self.c.is_null() {
            return false;
        }
        // Before HELLO_ACK only HELLO may be on the wire; frames queued for
        // streams wait (none are queued: streams need a ready connection).
        while self.wpos < self.wbuf.len() {
            let Some(pending) = self.wbuf.get(self.wpos..) else {
                break;
            };
            // SAFETY: c is this connection's open nginx connection.
            let n = unsafe {
                match (*self.c).send {
                    Some(send) => send(self.c, pending.as_ptr().cast_mut(), pending.len()),
                    None => NGX_ERROR as isize,
                }
            };
            if n > 0 {
                self.wpos += n as usize;
            } else if n == NGX_AGAIN as isize {
                // SAFETY: as above.
                unsafe {
                    if ngx_handle_write_event((*self.c).write, 0) != NGX_OK as ngx_int_t {
                        return false;
                    }
                }
                break;
            } else {
                return false;
            }
        }
        if self.wpos == self.wbuf.len() {
            self.wbuf.clear();
            self.wpos = 0;
            if self.wbuf.capacity() > 4 * RBUF_KEEP {
                self.wbuf.shrink_to(RBUF_KEEP);
            }
        }
        true
    }

    /// Closes the socket, takes the streams in flight, and schedules a
    /// reconnect. The caller applies the fail mode to the returned requests
    /// once it has released the borrow.
    fn close(&mut self, conn: &Conn, w: &Worker) -> (Vec<*mut Ctx>, FailReason) {
        let was = self.state;
        unsafe {
            if !self.c.is_null() {
                ngx_close_connection(self.c);
                self.c = ptr::null_mut();
            }
            for ev in [conn.handshake_ev.get(), conn.frame_ev.get()] {
                if (*ev).timer_set() != 0 {
                    ngx_del_timer(ev);
                }
            }
            let cev = conn.close_ev.get();
            if (*cev).posted() != 0 {
                ngx_delete_posted_event(cev);
            }
        }
        self.state = State::Idle;
        self.generation = self.generation.wrapping_add(1);
        self.next_stream = 1;
        self.rbuf = Vec::new();
        self.rpos = 0;
        self.wbuf = Vec::new();
        self.wpos = 0;
        let ctxs: Vec<*mut Ctx> = self.streams.drain().map(|(_, ctx)| ctx).collect();
        let drained = self.draining;
        self.draining = false;
        if drained {
            // A graceful daemon stop: reconnect promptly to its successor.
            self.backoff = 0;
        }
        if was == State::Ready || was == State::Handshake {
            ngx_log_error!(
                NGX_LOG_WARN,
                w.log,
                "shrike: connection {} to the daemon at {} closed ({}); {} requests in flight \
                 get the fail mode; reconnecting",
                conn.idx,
                w.name().escape_ascii(),
                self.close_reason,
                ctxs.len()
            );
        }
        self.close_reason = "";
        self.schedule_reconnect(conn, w);
        (ctxs, FailReason::Unavailable)
    }

    fn schedule_reconnect(&mut self, conn: &Conn, _w: &Worker) {
        self.state = State::Idle;
        if exiting() {
            return;
        }
        self.backoff = util::next_backoff(self.backoff);
        // SAFETY: the reconnect event belongs to this connection.
        unsafe { ngx_add_timer(conn.reconnect_ev.get(), self.backoff) };
    }

    /// Once a draining connection has no streams left, close it so that the
    /// worker reconnects to the daemon's successor.
    fn check_drained(&mut self, conn: &Conn) {
        if self.draining && self.streams.is_empty() && self.state == State::Ready {
            // Close from a posted event: this may run in a request's context.
            // SAFETY: posts this connection's close event.
            unsafe { conn.post_close() };
        }
    }

    /// Handles the next buffered frame, reading from the socket as needed.
    fn next_event(&mut self, conn: &Conn, w: &Worker) -> Event {
        loop {
            let unread = self.rbuf.get(self.rpos..).unwrap_or(&[]);
            let decoded = decode(unread);
            match decoded {
                Ok(Decoded::Complete { frame, len }) => {
                    let base = unread.as_ptr() as usize;
                    let input = frame_owned(&frame, base, self.rpos);
                    self.rpos += len;
                    self.frames += 1;
                    let ev = self.on_frame(input, conn, w);
                    if !matches!(ev, Event::Continue) || self.rpos >= self.rbuf.len() {
                        self.after_frames(conn);
                    }
                    return ev;
                }
                Ok(Decoded::Incomplete { needed }) => match self.fill(needed) {
                    Fill::Data => continue,
                    Fill::WouldBlock => {
                        self.after_frames(conn);
                        return Event::Idle;
                    }
                    Fill::Closed(reason) => {
                        self.close_reason = reason;
                        let (ctxs, r) = self.close(conn, w);
                        return Event::Closed(ctxs, r);
                    }
                },
                Err(e) => {
                    ngx_log_error!(
                        NGX_LOG_WARN,
                        w.log,
                        "shrike: malformed frame from the daemon at {}: {}",
                        w.name().escape_ascii(),
                        e.name()
                    );
                    self.close_reason = "malformed frame";
                    let (ctxs, r) = self.close(conn, w);
                    return Event::Closed(ctxs, r);
                }
            }
        }
    }

    /// Compacts and shrinks the receive buffer and runs the partial-frame
    /// timer (C2: the rest of a frame must arrive within 5 s).
    fn after_frames(&mut self, conn: &Conn) {
        if self.rpos >= self.rbuf.len() {
            self.rbuf.clear();
            self.rpos = 0;
            if self.rbuf.capacity() > 4 * RBUF_KEEP {
                self.rbuf.shrink_to(RBUF_KEEP);
            }
        }
        let ev = conn.frame_ev.get();
        // SAFETY: the frame timer belongs to this connection.
        unsafe {
            if self.rpos < self.rbuf.len() {
                if (*ev).timer_set() == 0 || self.frames != self.frames_at_partial {
                    self.frames_at_partial = self.frames;
                    ngx_add_timer(ev, PARTIAL_FRAME_TIMEOUT_MS);
                }
            } else if (*ev).timer_set() != 0 {
                ngx_del_timer(ev);
            }
        }
    }

    /// Reads at least once from the socket into the receive buffer.
    fn fill(&mut self, needed: usize) -> Fill {
        if self.c.is_null() {
            return Fill::Closed("not connected");
        }
        if self.rpos > 0 {
            self.rbuf.drain(..self.rpos);
            self.rpos = 0;
        }
        // Room for the rest of this frame (never more than one whole frame)
        // and a little more, so small frames are read in batches.
        let want = needed.clamp(4096, MAX_FRAME_LEN);
        if self.rbuf.capacity() - self.rbuf.len() < want {
            self.rbuf.reserve(want.max(RBUF_KEEP));
        }
        let spare = self.rbuf.spare_capacity_mut();
        // SAFETY: c is open; recv writes at most spare.len() bytes into the
        // spare capacity, which are then initialised.
        let n = unsafe {
            match (*self.c).recv {
                Some(recv) => recv(self.c, spare.as_mut_ptr().cast(), spare.len()),
                None => NGX_ERROR as isize,
            }
        };
        if n > 0 {
            // SAFETY: recv initialised n bytes of the spare capacity.
            unsafe { self.rbuf.set_len(self.rbuf.len() + n as usize) };
            Fill::Data
        } else if n == 0 {
            Fill::Closed("closed by the daemon")
        } else if n == NGX_AGAIN as isize {
            // SAFETY: as above.
            if unsafe { ngx_handle_read_event((*self.c).read, 0) } != NGX_OK as ngx_int_t {
                return Fill::Closed("event error");
            }
            Fill::WouldBlock
        } else {
            Fill::Closed("read failed")
        }
    }

    fn on_frame(&mut self, f: In, conn: &Conn, w: &Worker) -> Event {
        match (self.state, f) {
            (_, In::Ignore) => Event::Continue,
            (_, In::Ping(stream, data)) => {
                let pong = Frame {
                    stream_id: stream,
                    payload: Payload::Pong(data),
                };
                let mut buf = [0u8; shrike_proto::HEADER_LEN + 8];
                if let Ok(len) = pong.encode(&mut buf) {
                    self.wbuf.extend_from_slice(buf.get(..len).unwrap_or(&[]));
                }
                if self.flush() {
                    Event::Continue
                } else {
                    self.close_reason = "write failed";
                    let (ctxs, r) = self.close(conn, w);
                    Event::Closed(ctxs, r)
                }
            }
            (
                State::Handshake,
                In::HelloAck {
                    version,
                    max_streams,
                },
            ) => {
                if version == 0 || version > PROTOCOL_VERSION {
                    self.close_reason = "unsupported protocol version in HELLO_ACK";
                    let (ctxs, r) = self.close(conn, w);
                    return Event::Closed(ctxs, r);
                }
                self.state = State::Ready;
                self.max_streams = usize::try_from(max_streams).unwrap_or(usize::MAX).max(1);
                self.backoff = 0;
                // SAFETY: the handshake timer belongs to this connection.
                unsafe {
                    let ev = conn.handshake_ev.get();
                    if (*ev).timer_set() != 0 {
                        ngx_del_timer(ev);
                    }
                }
                // SAFETY: the connection is open; reads nginx's cached time.
                let now = unsafe {
                    // From now on nginx's own messages about it are wanted.
                    (*self.c).log = w.log;
                    (*(*self.c).read).log = w.log;
                    (*(*self.c).write).log = w.log;
                    ngx_time()
                };
                if self.down_since != 0 {
                    // At `error`, like the outage line it ends.
                    ngx_log_error!(
                        NGX_LOG_ERR,
                        w.log,
                        "shrike: connection {} to the daemon at {} ready (max streams {}) after \
                         {}s unreachable",
                        conn.idx,
                        w.name().escape_ascii(),
                        self.max_streams,
                        now - self.down_since
                    );
                    self.down_since = 0;
                } else {
                    ngx_log_error!(
                        NGX_LOG_INFO,
                        w.log,
                        "shrike: connection {} to the daemon at {} ready (max streams {})",
                        conn.idx,
                        w.name().escape_ascii(),
                        self.max_streams
                    );
                }
                Event::Continue
            }
            (State::Ready, In::Verdict { stream, verdict }) => {
                let Some(&ctx) = self.streams.get(&stream) else {
                    // A verdict for a stream already aborted or timed out.
                    return Event::Continue;
                };
                if let VerdictKind::NeedBody(limit) = verdict.kind {
                    return Event::NeedBody(ctx, limit.min(BODY_CAP));
                }
                self.streams.remove(&stream);
                let (at, len) = verdict.reason;
                let reason = self.rbuf.get(at..at + len).unwrap_or(&[]);
                // SAFETY: ctx is registered, so its request is alive.
                unsafe {
                    (*ctx).stream = 0;
                    request::store_verdict(ctx, &verdict, reason);
                }
                self.check_drained(conn);
                Event::Final(ctx)
            }
            (State::Ready, In::StreamError { stream, code }) => {
                let reason = if code == ErrorCode::OVERLOADED {
                    FailReason::Overloaded
                } else if code == ErrorCode::SHUTTING_DOWN {
                    self.draining = true;
                    FailReason::Unavailable
                } else {
                    FailReason::Error
                };
                let Some(ctx) = self.streams.remove(&stream) else {
                    self.check_drained(conn);
                    return Event::Continue;
                };
                // SAFETY: as above.
                unsafe { (*ctx).stream = 0 };
                self.check_drained(conn);
                Event::Failed(ctx, reason)
            }
            (_, In::FatalError(code)) => {
                self.close_reason = match code.name() {
                    Some("UNSUPPORTED_VERSION") => "the daemon does not support protocol version 1",
                    Some("SHUTTING_DOWN") => "the daemon is shutting down",
                    _ => "ERROR from the daemon",
                };
                let (ctxs, r) = self.close(conn, w);
                Event::Closed(ctxs, r)
            }
            _ => {
                self.close_reason = "unexpected frame from the daemon";
                let (ctxs, r) = self.close(conn, w);
                Event::Closed(ctxs, r)
            }
        }
    }
}

enum Fill {
    Data,
    WouldBlock,
    Closed(&'static str),
}

/// A verdict's content, copied out of the receive buffer.
pub struct VerdictData {
    /// The action as the connector applies it.
    pub kind: VerdictKind,
    /// Transaction id.
    pub id: [u8; 16],
    /// Score, 0 to 100.
    pub score: u8,
    /// Where the reason bytes are in the receive buffer: offset and length.
    pub reason: (usize, usize),
}

/// What a connector does with a VERDICT.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerdictKind {
    /// ALLOW.
    Allow,
    /// BLOCK with this status (already checked, C2 rule 17), also for
    /// actions the connector does not implement (spec 5.3).
    Block(u16),
    /// NEED_BODY with this body limit.
    NeedBody(usize),
}

/// Frames from the daemon, reduced to what the connector acts on.
enum In {
    HelloAck { version: u16, max_streams: u32 },
    Verdict { stream: u64, verdict: VerdictData },
    StreamError { stream: u64, code: ErrorCode },
    FatalError(ErrorCode),
    Ping(u64, [u8; 8]),
    Ignore,
    Unexpected,
}

/// `base` is the address of the unread bytes the frame was decoded from,
/// which start at `rpos` in the receive buffer.
fn frame_owned(f: &Frame<'_>, base: usize, rpos: usize) -> In {
    match f.payload {
        Payload::HelloAck(a) => In::HelloAck {
            version: a.version,
            max_streams: a.max_streams,
        },
        Payload::Verdict(v) => {
            let kind = match v.action {
                Action::Allow => VerdictKind::Allow,
                Action::NeedBody => VerdictKind::NeedBody(v.body_limit as usize),
                // BLOCK, and every action this connector does not implement
                // (DECEIVE until spec 15.9, unknown values), block (spec 5.3).
                Action::Block | Action::Deceive | Action::Unknown(_) => {
                    VerdictKind::Block(v.block_status())
                }
            };
            In::Verdict {
                stream: f.stream_id,
                verdict: VerdictData {
                    kind,
                    id: v.id,
                    score: v.score,
                    reason: (
                        rpos + (v.reason.as_ptr() as usize).saturating_sub(base),
                        v.reason.len(),
                    ),
                },
            }
        }
        Payload::Error(e) if f.stream_id == 0 => In::FatalError(e.code),
        Payload::Error(e) => In::StreamError {
            stream: f.stream_id,
            code: e.code,
        },
        Payload::Ping(d) => In::Ping(f.stream_id, d),
        Payload::Pong(_) | Payload::Extension { .. } => In::Ignore,
        Payload::Hello(_) | Payload::ReqHeaders(_) | Payload::ReqBody(_) | Payload::Abort => {
            In::Unexpected
        }
    }
}

/// Applies the fail mode to the requests of a closed connection.
unsafe fn fail_all(ctxs: Vec<*mut Ctx>, reason: FailReason) {
    for ctx in ctxs {
        // SAFETY: each ctx was registered, so its request is alive; the
        // stream id is cleared first so the request does not send ABORT.
        unsafe {
            (*ctx).stream = 0;
            request::on_fail(ctx, reason);
        }
    }
}

unsafe fn conn_of_connection_event(ev: *mut ngx_event_t) -> Option<&'static Conn> {
    unsafe {
        let c = (*ev).data as *mut ngx_connection_t;
        if c.is_null() {
            return None;
        }
        ((*c).data as *const Conn).as_ref()
    }
}

unsafe fn conn_of_own_event(ev: *mut ngx_event_t) -> Option<&'static Conn> {
    unsafe { ((*ev).data as *const Conn).as_ref() }
}

unsafe extern "C" fn read_handler(ev: *mut ngx_event_t) {
    unsafe {
        if let Some(conn) = conn_of_connection_event(ev) {
            conn.on_read();
        }
    }
}

unsafe extern "C" fn write_handler(ev: *mut ngx_event_t) {
    unsafe {
        if let Some(conn) = conn_of_connection_event(ev) {
            conn.on_write();
        }
    }
}

unsafe extern "C" fn reconnect_handler(ev: *mut ngx_event_t) {
    unsafe {
        if let Some(conn) = conn_of_own_event(ev) {
            conn.connect();
        }
    }
}

unsafe extern "C" fn handshake_timeout_handler(ev: *mut ngx_event_t) {
    unsafe {
        if let Some(conn) = conn_of_own_event(ev) {
            conn.on_timeout("no HELLO_ACK within 5s");
        }
    }
}

unsafe extern "C" fn frame_timeout_handler(ev: *mut ngx_event_t) {
    unsafe {
        if let Some(conn) = conn_of_own_event(ev) {
            conn.on_timeout("partial frame not completed within 5s");
        }
    }
}

unsafe extern "C" fn close_event_handler(ev: *mut ngx_event_t) {
    unsafe {
        if let Some(conn) = conn_of_own_event(ev) {
            let w = conn.worker();
            let Some(mut g) = conn.lock() else { return };
            if g.state == State::Idle {
                return;
            }
            if g.close_reason.is_empty() {
                g.close_reason = if g.draining {
                    "the daemon is shutting down"
                } else {
                    "write failed"
                };
            }
            let (ctxs, reason) = g.close(conn, w);
            drop(g);
            fail_all(ctxs, reason);
        }
    }
}

/// Copies `src` into the pool of a request; `None` if the pool is out of
/// memory.
pub unsafe fn pool_copy(pool: *mut ngx::ffi::ngx_pool_t, src: &[u8]) -> Option<ngx_str_t> {
    if src.is_empty() {
        return Some(ngx_str_t {
            len: 0,
            data: ptr::null_mut(),
        });
    }
    unsafe {
        let p = ngx_pnalloc(pool, src.len()) as *mut u8;
        if p.is_null() {
            return None;
        }
        ptr::copy_nonoverlapping(src.as_ptr(), p, src.len());
        Some(ngx_str_t {
            len: src.len(),
            data: p,
        })
    }
}

/// The outcome a request gets from a verdict.
pub fn outcome_of(kind: VerdictKind) -> Outcome {
    match kind {
        VerdictKind::Allow | VerdictKind::NeedBody(_) => Outcome::Allow,
        VerdictKind::Block(status) => Outcome::Block(status),
    }
}
