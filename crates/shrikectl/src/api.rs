//! The admin API client, keeping each response's raw body so that
//! `--output json` prints the API's JSON unchanged.

use std::cell::RefCell;

use shrike_admin_client::{Client, HttpTransport, RawResponse, Request, Response, Transport};

use crate::discovery::Target;
use crate::problem::Failure;

/// [`HttpTransport`] that remembers the last response body.
#[derive(Debug)]
pub struct Recording {
    inner: HttpTransport,
    last: RefCell<Vec<u8>>,
}

impl Transport for Recording {
    fn send(&self, request: Request) -> Result<RawResponse, String> {
        let raw = self.inner.send(request)?;
        self.last.replace(raw.body.clone());
        Ok(raw)
    }
}

/// A connected client and what it talks to.
pub struct Api {
    client: Client<Recording>,
    /// Endpoint and token source, for messages.
    pub target: Target,
}

/// A decoded body and its bytes as received.
pub struct Body<T> {
    /// The decoded body.
    pub value: T,
    /// The bytes as received.
    pub raw: Vec<u8>,
}

impl Api {
    /// A client for `target`, sending `token` if there is one.
    pub fn connect(target: Target, token: Option<&str>) -> Self {
        let client = Client::with_transport(Recording {
            inner: HttpTransport::new(&target.endpoint, token),
            last: RefCell::new(Vec::new()),
        });
        Api { client, target }
    }

    /// Calls one generated method and maps its error.
    pub fn call<T>(
        &self,
        f: impl FnOnce(&Client<Recording>) -> Result<Response<T>, shrike_admin_client::Error>,
    ) -> Result<Body<T>, Failure> {
        let r = f(&self.client).map_err(|e| Failure::from_api(e, &self.target))?;
        Ok(Body {
            value: r.body,
            raw: self.client.transport().last.take(),
        })
    }
}
