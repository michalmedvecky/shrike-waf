//! The stub upstream: answers every request with the same small response.
//!
//! One thread per connection with blocking I/O. nginx keeps a bounded pool
//! of keepalive connections to it, so the thread count stays small, and a
//! blocked thread costs nothing while it waits.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::http;

/// Serves until the process is killed.
pub fn serve(listen: SocketAddr, response_bytes: usize) -> io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    serve_on(listener, response_bytes, Arc::new(AtomicU64::new(0)))
}

/// Serves on `listener`, counting answered requests in `served`.
pub fn serve_on(
    listener: TcpListener,
    response_bytes: usize,
    served: Arc<AtomicU64>,
) -> io::Result<()> {
    let response: Arc<[u8]> = http::response(response_bytes).into();
    eprintln!(
        "shrike-bench upstream listening on {}",
        listener.local_addr()?
    );
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            // Out of file descriptors and the like: keep serving the
            // connections that exist.
            Err(e) => {
                eprintln!("upstream: accept: {e}");
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
        };
        let response = response.clone();
        let served = served.clone();
        std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                if let Err(e) = connection(stream, &response, &served)
                    && e.kind() != io::ErrorKind::ConnectionReset
                {
                    eprintln!("upstream: connection: {e}");
                }
            })?;
    }
    Ok(())
}

fn connection(mut s: TcpStream, response: &[u8], served: &AtomicU64) -> io::Result<()> {
    s.set_nodelay(true)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut have = 0;
    loop {
        if have == buf.len() {
            return Err(io::Error::other("request larger than the buffer"));
        }
        let n = s.read(&mut buf[have..])?;
        if n == 0 {
            return Ok(());
        }
        have += n;
        let mut at = 0;
        loop {
            match http::parse_request(&buf[at..have]) {
                Ok(Some(r)) => {
                    s.write_all(response)?;
                    served.fetch_add(1, Ordering::Relaxed);
                    at += r.len;
                    if r.close {
                        return Ok(());
                    }
                }
                Ok(None) => break,
                Err(e) => return Err(io::Error::other(e.0)),
            }
        }
        buf.copy_within(at..have, 0);
        have -= at;
    }
}
