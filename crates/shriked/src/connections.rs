//! The connected connectors, for `GET /v1/status` (C3 `Connector`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

/// One connector connection as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorInfo {
    /// The listener: `unix` or `tcp`.
    pub kind: &'static str,
    /// The connector's process id from `HELLO`, for `unix`.
    pub pid: Option<u32>,
    /// The connector's address, for `tcp`.
    pub address: Option<SocketAddr>,
    /// When the connection was accepted.
    pub connected_at: SystemTime,
    /// Streams waiting for a verdict on this connection.
    pub streams_in_flight: usize,
}

type InFlight = Box<dyn Fn() -> usize + Send + Sync>;

struct Entry {
    kind: &'static str,
    pid: Option<u32>,
    address: Option<SocketAddr>,
    connected_at: SystemTime,
    in_flight: InFlight,
}

/// Connections that completed `HELLO`.
#[derive(Default)]
pub struct Connections {
    next: AtomicU64,
    map: Mutex<BTreeMap<u64, Entry>>,
}

impl std::fmt::Debug for Connections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connections")
            .field("open", &self.lock().len())
            .finish()
    }
}

/// Removes its connection from the list when dropped.
pub(crate) struct Registered {
    id: u64,
    list: Arc<Connections>,
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.list.lock().remove(&self.id);
    }
}

impl Connections {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Entry>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds a connection; it stays listed until the guard is dropped.
    pub(crate) fn register(
        self: &Arc<Self>,
        kind: &'static str,
        pid: Option<u32>,
        address: Option<SocketAddr>,
        connected_at: SystemTime,
        in_flight: InFlight,
    ) -> Registered {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.lock().insert(
            id,
            Entry {
                kind,
                pid,
                address,
                connected_at,
                in_flight,
            },
        );
        Registered {
            id,
            list: Arc::clone(self),
        }
    }

    /// The connections, oldest first.
    pub fn list(&self) -> Vec<ConnectorInfo> {
        self.lock()
            .values()
            .map(|e| ConnectorInfo {
                kind: e.kind,
                pid: e.pid,
                address: e.address,
                connected_at: e.connected_at,
                streams_in_flight: (e.in_flight)(),
            })
            .collect()
    }
}
