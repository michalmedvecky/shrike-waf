//! The admin API client, keeping each response's raw body so that
//! `--output json` prints the API's JSON unchanged.

use std::cell::RefCell;

use shrike_admin_client::{
    Client, Error, HttpTransport, RawResponse, Request, Response, Transport,
};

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
    /// The `ETag` header, for a following `If-Match`.
    pub etag: Option<String>,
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
            etag: r.etag,
        })
    }

    /// Sends a JSON body as is, for `apply -f`: the generated
    /// `ApplyRequest` would drop unknown keys and fill defaults before the
    /// daemon sees the file, and the daemon's own validation (unknown keys,
    /// file lines) is the one the operator must get. The response is
    /// decoded as `T`, the operation's success schema.
    pub fn send_json<T: serde::de::DeserializeOwned>(
        &self,
        method: &'static str,
        path: String,
        body: &serde_json::Value,
    ) -> Result<Body<T>, Failure> {
        let request = Request {
            method,
            path,
            headers: Vec::new(),
            body: Some(("application/json", body.to_string().into_bytes())),
        };
        let raw = self
            .client
            .transport()
            .send(request)
            .map_err(|e| Failure::from_api(Error::Transport(e), &self.target))?;
        self.client.transport().last.take();
        if !(200..300).contains(&raw.status) {
            let e = Error::Api {
                status: raw.status,
                problem: None,
                body: raw.body,
            };
            return Err(Failure::from_api(e, &self.target));
        }
        let value = serde_json::from_slice(&raw.body).map_err(|e| {
            Failure::from_api(
                Error::Decode {
                    status: raw.status,
                    message: e.to_string(),
                },
                &self.target,
            )
        })?;
        Ok(Body {
            value,
            raw: raw.body,
            etag: raw.etag,
        })
    }
}
