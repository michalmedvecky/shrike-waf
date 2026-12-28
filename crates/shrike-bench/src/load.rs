//! The open-loop load generator.
//!
//! Request `n` (counted from 0 across all threads) is due at
//! `start + n / rate`, whatever happened to the requests before it. Due
//! requests wait in a queue for a free keepalive connection; latency is
//! measured from the time a request was due, not from the time it was
//! sent, so a stall shows up in the latency of every request it delayed
//! (no coordinated omission). The time from send to response is recorded
//! too (`service`), to tell queueing in the generator from slowness of the
//! server.
//!
//! Each thread owns a share of the connections and every `threads`-th
//! request. It waits for socket events with a zero timeout when the next
//! request is due within 2 ms (`epoll_wait` has millisecond resolution), so
//! sends leave on time at the cost of one busy core per thread.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::net::TcpStream;
use mio::{Events, Interest, Poll, Token};

use crate::hist::Histogram;
use crate::http;

/// What to send, how fast and for how long.
#[derive(Clone, Debug)]
pub struct LoadOpts {
    /// Address of the server.
    pub target: SocketAddr,
    /// `Host` header.
    pub host: String,
    /// Request path.
    pub path: String,
    /// Body size; 0 sends GET, more sends POST. Ignored with `requests`.
    pub body_bytes: usize,
    /// A request set to replay (P4, P5): request `n` sends
    /// `requests[n % len]`. `None` sends the one request of `path` and
    /// `body_bytes`.
    pub requests: Option<Arc<[Vec<u8>]>>,
    /// Requests per second.
    pub rate: u64,
    /// Requests due in this first part are sent but not measured.
    pub warmup: Duration,
    /// Measured part.
    pub duration: Duration,
    /// Keepalive connections in all.
    pub connections: usize,
    /// Generator threads.
    pub threads: usize,
    /// A request without a response after this long is an error.
    pub timeout: Duration,
}

/// Request outcomes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// Requests that were due.
    pub due: u64,
    /// Responses with a 2xx status within the timeout of the due time.
    pub ok: u64,
    /// Of `ok`, those that arrived before the last request was due: the
    /// rate the server kept up with inside the window.
    pub ok_in_window: u64,
    /// Responses with any other status.
    pub bad_status: u64,
    /// Connection errors, resets and unparsable responses.
    pub io_errors: u64,
    /// No response within the timeout, counted from the due time (a
    /// response that comes later is a timeout too) or from the send time.
    pub timeouts: u64,
    /// Due but never sent: no connection was free before the run ended.
    pub unsent: u64,
}

impl Tally {
    /// Every request that did not get a 2xx response.
    pub fn errors(&self) -> u64 {
        self.bad_status + self.io_errors + self.timeouts + self.unsent
    }

    fn add(&mut self, o: &Tally) {
        self.due += o.due;
        self.ok += o.ok;
        self.ok_in_window += o.ok_in_window;
        self.bad_status += o.bad_status;
        self.io_errors += o.io_errors;
        self.timeouts += o.timeouts;
        self.unsent += o.unsent;
    }
}

/// The result of a run.
pub struct LoadResult {
    /// Latency from the due time, measured part, 2xx only.
    pub latency: Histogram,
    /// Latency from the send time, measured part, 2xx only.
    pub service: Histogram,
    /// Outcomes of the measured part.
    pub measured: Tally,
    /// Outcomes of the whole run, warmup included.
    pub total: Tally,
    /// Most requests waiting for a connection at one time, in any thread.
    pub max_queue: usize,
    /// Status codes other than 2xx, with counts (whole run).
    pub statuses: Vec<(u16, u64)>,
    /// Time from the first due time to the last response.
    pub elapsed: Duration,
}

/// Runs the load and returns what was measured.
pub fn run(opts: &LoadOpts) -> io::Result<LoadResult> {
    if opts.rate == 0 || opts.threads == 0 || opts.connections < opts.threads {
        return Err(io::Error::other(
            "rate and threads must be positive, and connections at least threads",
        ));
    }
    let requests: Arc<[Vec<u8>]> = match &opts.requests {
        Some(r) if !r.is_empty() => r.clone(),
        Some(_) => return Err(io::Error::other("the request set is empty")),
        None => vec![http::request(&opts.host, &opts.path, opts.body_bytes)].into(),
    };
    // Connect everything first, then start the clock.
    let mut per_thread = Vec::new();
    for k in 0..opts.threads {
        let n = opts.connections / opts.threads + usize::from(k < opts.connections % opts.threads);
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(connect(opts.target)?);
        }
        per_thread.push(v);
    }
    let start = Instant::now() + Duration::from_millis(50);
    let handles: Vec<_> = per_thread
        .into_iter()
        .enumerate()
        .map(|(k, conns)| {
            let opts = opts.clone();
            let requests = requests.clone();
            std::thread::Builder::new()
                .name(format!("load-{k}"))
                .spawn(move || Worker::new(k, &opts, conns, requests, start)?.run())
        })
        .collect::<io::Result<_>>()?;
    let mut r = LoadResult {
        latency: Histogram::default(),
        service: Histogram::default(),
        measured: Tally::default(),
        total: Tally::default(),
        max_queue: 0,
        statuses: Vec::new(),
        elapsed: Duration::ZERO,
    };
    for h in handles {
        let w = h
            .join()
            .map_err(|_| io::Error::other("load thread panicked"))??;
        r.latency.merge(&w.latency);
        r.service.merge(&w.service);
        r.measured.add(&w.measured);
        r.total.add(&w.total);
        r.max_queue = r.max_queue.max(w.max_queue);
        for (s, c) in w.statuses {
            match r.statuses.iter_mut().find(|(x, _)| *x == s) {
                Some(e) => e.1 += c,
                None => r.statuses.push((s, c)),
            }
        }
        r.elapsed = r.elapsed.max(w.finished.saturating_duration_since(start));
    }
    r.statuses.sort_unstable();
    Ok(r)
}

fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let s = StdStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_nodelay(true)?;
    s.set_nonblocking(true)?;
    Ok(TcpStream::from_std(s))
}

struct InFlight {
    due: Instant,
    sent: Instant,
    /// Index into the request set.
    request: usize,
}

struct Conn {
    stream: Option<TcpStream>,
    flight: Option<InFlight>,
    written: usize,
    rbuf: Vec<u8>,
    /// When a lost connection may be opened again.
    retry_at: Instant,
}

struct Worker {
    threads: u64,
    rate: u64,
    start: Instant,
    measure_from: Instant,
    end: Instant,
    timeout: Duration,
    target: SocketAddr,
    requests: Arc<[Vec<u8>]>,
    poll: Poll,
    conns: Vec<Conn>,
    idle: Vec<usize>,
    /// Due requests waiting for a connection: due time and request number.
    queue: VecDeque<(Instant, u64)>,
    next: u64,
    latency: Histogram,
    service: Histogram,
    measured: Tally,
    total: Tally,
    max_queue: usize,
    statuses: Vec<(u16, u64)>,
    finished: Instant,
}

enum Outcome {
    Ok,
    Status(u16),
    Io,
    Timeout,
}

impl Worker {
    fn new(
        k: usize,
        opts: &LoadOpts,
        streams: Vec<TcpStream>,
        requests: Arc<[Vec<u8>]>,
        start: Instant,
    ) -> io::Result<Worker> {
        let poll = Poll::new()?;
        let mut conns = Vec::with_capacity(streams.len());
        for (i, mut s) in streams.into_iter().enumerate() {
            poll.registry()
                .register(&mut s, Token(i), Interest::READABLE | Interest::WRITABLE)?;
            conns.push(Conn {
                stream: Some(s),
                flight: None,
                written: 0,
                rbuf: Vec::with_capacity(4096),
                retry_at: start,
            });
        }
        Ok(Worker {
            threads: opts.threads as u64,
            rate: opts.rate,
            start,
            measure_from: start + opts.warmup,
            end: start + opts.warmup + opts.duration,
            timeout: opts.timeout,
            target: opts.target,
            requests,
            poll,
            idle: (0..conns.len()).rev().collect(),
            conns,
            queue: VecDeque::new(),
            next: k as u64,
            latency: Histogram::default(),
            service: Histogram::default(),
            measured: Tally::default(),
            total: Tally::default(),
            max_queue: 0,
            statuses: Vec::new(),
            finished: start,
        })
    }

    fn due(&self, n: u64) -> Instant {
        let ns = u128::from(n) * 1_000_000_000 / u128::from(self.rate);
        self.start + Duration::from_nanos(ns as u64)
    }

    fn tally(&mut self, due: Instant) -> (&mut Tally, Option<&mut Tally>) {
        let m = (due >= self.measure_from).then_some(&mut self.measured);
        (&mut self.total, m)
    }

    fn run(mut self) -> io::Result<Worker> {
        let mut events = Events::with_capacity(1024);
        let mut next_due = self.due(self.next);
        let mut last_sweep = Instant::now();
        loop {
            let now = Instant::now();
            while next_due <= now && next_due < self.end {
                self.queue.push_back((next_due, self.next));
                let (t, m) = self.tally(next_due);
                t.due += 1;
                if let Some(m) = m {
                    m.due += 1;
                }
                self.next += self.threads;
                next_due = self.due(self.next);
            }
            self.max_queue = self.max_queue.max(self.queue.len());
            while !self.queue.is_empty() {
                let Some(ci) = self.idle.pop() else { break };
                let (due, n) = self.queue.pop_front().expect("not empty");
                let request = (n % self.requests.len() as u64) as usize;
                self.send(ci, due, request, now);
            }
            if now.duration_since(last_sweep) >= Duration::from_millis(10) {
                last_sweep = now;
                self.sweep(now);
            }
            let scheduling = next_due < self.end;
            let busy = self.conns.iter().any(|c| c.flight.is_some());
            if !scheduling && !busy && (self.queue.is_empty() || self.all_lost()) {
                break;
            }
            if !scheduling && now >= self.end + self.timeout + Duration::from_secs(1) {
                break;
            }
            let wait = if scheduling {
                let gap = next_due.saturating_duration_since(now);
                gap.checked_sub(Duration::from_millis(2))
                    .map(|g| g + Duration::from_millis(1))
                    .unwrap_or(Duration::ZERO)
            } else {
                Duration::from_millis(1)
            };
            self.poll.poll(&mut events, Some(wait))?;
            for ev in events.iter() {
                let ci = ev.token().0;
                if ev.is_writable() {
                    self.write(ci);
                }
                if ev.is_readable() || ev.is_read_closed() || ev.is_error() {
                    self.read(ci);
                }
            }
        }
        // Whatever is left was never answered or never sent.
        for ci in 0..self.conns.len() {
            if let Some(f) = self.conns[ci].flight.take() {
                self.count(f.due, f.sent, Instant::now(), Outcome::Timeout);
            }
        }
        while let Some((due, _)) = self.queue.pop_front() {
            let (t, m) = self.tally(due);
            t.unsent += 1;
            if let Some(m) = m {
                m.unsent += 1;
            }
        }
        Ok(self)
    }

    fn all_lost(&self) -> bool {
        self.conns.iter().all(|c| c.stream.is_none())
    }

    fn send(&mut self, ci: usize, due: Instant, request: usize, now: Instant) {
        let c = &mut self.conns[ci];
        c.flight = Some(InFlight {
            due,
            sent: now,
            request,
        });
        c.written = 0;
        c.rbuf.clear();
        self.write(ci);
    }

    fn write(&mut self, ci: usize) {
        let c = &mut self.conns[ci];
        let (Some(s), Some(f)) = (c.stream.as_mut(), c.flight.as_ref()) else {
            return;
        };
        let request = &self.requests[f.request];
        while c.written < request.len() {
            match s.write(&request[c.written..]) {
                Ok(0) => return self.fail(ci, Outcome::Io),
                Ok(n) => c.written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return self.fail(ci, Outcome::Io),
            }
        }
    }

    fn read(&mut self, ci: usize) {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let c = &mut self.conns[ci];
            let Some(s) = c.stream.as_mut() else { return };
            match s.read(&mut chunk) {
                Ok(0) => return self.fail(ci, Outcome::Io),
                Ok(n) => {
                    if c.flight.is_none() {
                        // Bytes nobody asked for.
                        return self.fail(ci, Outcome::Io);
                    }
                    c.rbuf.extend_from_slice(&chunk[..n]);
                    match http::parse_response(&c.rbuf) {
                        Ok(None) => {}
                        Ok(Some(r))
                            if r.len == c.rbuf.len()
                                && c.flight.as_ref().is_some_and(|f| {
                                    c.written == self.requests[f.request].len()
                                }) =>
                        {
                            let f = c.flight.take().expect("checked");
                            let now = Instant::now();
                            let outcome = if (200..300).contains(&r.status) {
                                Outcome::Ok
                            } else {
                                Outcome::Status(r.status)
                            };
                            self.count(f.due, f.sent, now, outcome);
                            if r.close {
                                self.drop_conn(ci, now);
                            } else {
                                self.idle.push(ci);
                            }
                            return;
                        }
                        // Extra bytes after the response, or a response
                        // before the request was sent.
                        Ok(Some(_)) | Err(_) => return self.fail(ci, Outcome::Io),
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return self.fail(ci, Outcome::Io),
            }
        }
    }

    /// Fails the request on connection `ci`, if any, and drops it.
    fn fail(&mut self, ci: usize, outcome: Outcome) {
        let now = Instant::now();
        if let Some(f) = self.conns[ci].flight.take() {
            self.count(f.due, f.sent, now, outcome);
        }
        self.drop_conn(ci, now);
    }

    fn drop_conn(&mut self, ci: usize, now: Instant) {
        let c = &mut self.conns[ci];
        if let Some(mut s) = c.stream.take() {
            let _ = self.poll.registry().deregister(&mut s);
        }
        c.retry_at = now;
        self.idle.retain(|&i| i != ci);
    }

    /// Times out stuck requests and reopens lost connections.
    fn sweep(&mut self, now: Instant) {
        for ci in 0..self.conns.len() {
            let c = &self.conns[ci];
            if c.flight
                .as_ref()
                .is_some_and(|f| now - f.sent >= self.timeout)
            {
                self.fail(ci, Outcome::Timeout);
            }
            let c = &self.conns[ci];
            if c.stream.is_none() && now >= c.retry_at {
                let registry = self.poll.registry();
                let opened = connect(self.target).and_then(|mut s| {
                    registry.register(
                        &mut s,
                        Token(ci),
                        Interest::READABLE | Interest::WRITABLE,
                    )?;
                    Ok(s)
                });
                let c = &mut self.conns[ci];
                match opened {
                    Ok(s) => {
                        c.stream = Some(s);
                        c.rbuf.clear();
                        self.idle.push(ci);
                    }
                    Err(_) => c.retry_at = now + Duration::from_millis(100),
                }
            }
        }
    }

    fn count(&mut self, due: Instant, sent: Instant, now: Instant, outcome: Outcome) {
        self.finished = self.finished.max(now);
        // A server that falls behind the rate answers each request quickly
        // once it is sent, while the backlog waits in the generator: a
        // response later than the timeout after its due time is an error.
        let outcome = match outcome {
            Outcome::Ok if now - due > self.timeout => Outcome::Timeout,
            o => o,
        };
        let in_window = now <= self.end;
        let measured = due >= self.measure_from;
        if let Outcome::Ok = outcome
            && measured
        {
            self.latency.record(nanos(now - due));
            self.service.record(nanos(now - sent));
        }
        if let Outcome::Status(s) = outcome {
            match self.statuses.iter_mut().find(|(x, _)| *x == s) {
                Some(e) => e.1 += 1,
                None => self.statuses.push((s, 1)),
            }
        }
        let (t, m) = self.tally(due);
        for t in std::iter::once(t).chain(m) {
            match outcome {
                Outcome::Ok => {
                    t.ok += 1;
                    t.ok_in_window += u64::from(in_window);
                }
                Outcome::Status(_) => t.bad_status += 1,
                Outcome::Io => t.io_errors += 1,
                Outcome::Timeout => t.timeouts += 1,
            }
        }
    }
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn opts(target: SocketAddr) -> LoadOpts {
        LoadOpts {
            target,
            host: "bench".into(),
            path: "/".into(),
            body_bytes: 0,
            requests: None,
            rate: 2000,
            warmup: Duration::from_millis(100),
            duration: Duration::from_millis(400),
            connections: 4,
            threads: 2,
            timeout: Duration::from_millis(500),
        }
    }

    fn upstream() -> (SocketAddr, Arc<AtomicU64>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let served = Arc::new(AtomicU64::new(0));
        let s = served.clone();
        std::thread::spawn(move || crate::upstream::serve_on(l, 3, s));
        (addr, served)
    }

    #[test]
    fn sends_at_the_rate_against_the_stub() {
        let (addr, served) = upstream();
        for body in [0, 4096] {
            let before = served.load(Ordering::Relaxed);
            let r = run(&LoadOpts {
                body_bytes: body,
                ..opts(addr)
            })
            .unwrap();
            assert_eq!(r.total.due, 1000, "0.5 s at 2000/s");
            assert_eq!(r.measured.due, 800);
            assert_eq!(r.total.errors(), 0, "{:?}", r.total);
            assert_eq!(r.total.ok, 1000);
            assert!(r.measured.ok_in_window >= 790, "{:?}", r.measured);
            assert_eq!(r.latency.len(), 800);
            assert_eq!(served.load(Ordering::Relaxed) - before, 1000);
            assert!(r.latency.quantile(0.5) >= r.service.quantile(0.5));
        }
    }

    /// A request set is replayed in order, round robin: request `n` sends
    /// entry `n % len`, across all threads, each one whole.
    #[test]
    fn replays_a_request_set_round_robin() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let log = log.clone();
                std::thread::spawn(move || {
                    let resp = http::response(0);
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        while let Some(r) = http::parse_request(&buf).unwrap() {
                            let line = buf.split(|&b| b == b'\r').next().unwrap();
                            log.lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(line).into_owned());
                            buf.drain(..r.len);
                            s.write_all(&resp).unwrap();
                        }
                        match s.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                });
            }
        });
        let set = crate::replay::parse(
            concat!(
                r#"{"method":"GET","target":"/a","headers":[]}"#,
                "\n",
                r#"{"method":"POST","target":"/b","headers":[],"body":"x=1","body_state":"complete"}"#,
                "\n",
                r#"{"method":"GET","target":"/c","headers":[]}"#,
            ),
            "bench",
        )
        .unwrap();
        let r = run(&LoadOpts {
            requests: Some(set.requests.into()),
            rate: 1000,
            ..opts(addr)
        })
        .unwrap();
        assert_eq!(r.total.due, 500);
        assert_eq!(r.total.errors(), 0, "{:?}", r.total);
        let mut seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 500);
        seen.sort();
        let count = |line: &str| seen.iter().filter(|l| *l == line).count();
        assert_eq!(count("GET /a HTTP/1.1"), 167);
        assert_eq!(count("POST /b HTTP/1.1"), 167);
        assert_eq!(count("GET /c HTTP/1.1"), 166);
    }

    /// A server that stalls makes every request behind it late: the
    /// latency is counted from the due time.
    #[test]
    fn a_stall_counts_against_every_delayed_request() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let resp = http::response(0);
            let mut buf = vec![0u8; 4096];
            let mut first = true;
            loop {
                let mut have = 0;
                let len = loop {
                    let n = s.read(&mut buf[have..]).unwrap();
                    if n == 0 {
                        return;
                    }
                    have += n;
                    if let Some(r) = http::parse_request(&buf[..have]).unwrap() {
                        break r.len;
                    }
                };
                assert_eq!(len, have);
                if first {
                    std::thread::sleep(Duration::from_millis(200));
                    first = false;
                }
                s.write_all(&resp).unwrap();
            }
        });
        let r = run(&LoadOpts {
            rate: 1000,
            warmup: Duration::ZERO,
            duration: Duration::from_millis(400),
            connections: 1,
            threads: 1,
            ..opts(addr)
        })
        .unwrap();
        assert_eq!(r.measured.errors(), 0, "{:?}", r.measured);
        assert_eq!(r.latency.len(), 400);
        // About 200 of the 400 requests were due during the stall and waited
        // from 200 ms down to nothing; a closed-loop tool would see one slow
        // request.
        assert!(
            r.latency.quantile(0.75) > 50_000_000,
            "{}",
            r.latency.quantile(0.75)
        );
        assert!(
            r.service.quantile(0.5) < 10_000_000,
            "{}",
            r.service.quantile(0.5)
        );
        assert!(r.max_queue > 150);
    }

    /// A server slower than the rate builds a backlog in the generator:
    /// requests answered later than the timeout after their due time are
    /// errors, even though each was answered quickly once sent.
    #[test]
    fn falling_behind_the_rate_is_an_error() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let resp = http::response(0);
            let mut buf = vec![0u8; 4096];
            loop {
                let mut have = 0;
                loop {
                    let n = s.read(&mut buf[have..]).unwrap();
                    if n == 0 {
                        return;
                    }
                    have += n;
                    if http::parse_request(&buf[..have]).unwrap().is_some() {
                        break;
                    }
                }
                // At most 500 responses per second.
                std::thread::sleep(Duration::from_millis(2));
                s.write_all(&resp).unwrap();
            }
        });
        let r = run(&LoadOpts {
            rate: 1000,
            warmup: Duration::ZERO,
            duration: Duration::from_millis(500),
            connections: 1,
            threads: 1,
            timeout: Duration::from_millis(100),
            ..opts(addr)
        })
        .unwrap();
        assert!(r.measured.timeouts > 100, "{:?}", r.measured);
        assert!(r.measured.ok_in_window < 300, "{:?}", r.measured);
        assert!(r.service.quantile(0.5) < 10_000_000);
    }

    #[test]
    fn error_statuses_and_closed_connections_are_errors() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for (i, s) in l.incoming().enumerate() {
                let mut s = s.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                if i % 2 == 0 {
                    let _ = s.write_all(
                        b"HTTP/1.1 503 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });
        let r = run(&LoadOpts {
            rate: 200,
            ..opts(addr)
        })
        .unwrap();
        assert_eq!(r.total.ok, 0);
        assert!(r.total.bad_status > 0);
        assert!(r.total.io_errors > 0);
        assert_eq!(r.total.errors(), r.total.due);
        assert_eq!(r.statuses[0].0, 503);
    }
}
