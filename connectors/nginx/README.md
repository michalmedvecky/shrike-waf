# ngx_http_shrike_module

The nginx connector: a dynamic module that sends each request to `shriked`
and applies the verdict. It fails open.

Owner: team 1. Specified in section 8 of the
[spec](../../dev-docs/spec/spec.md); behaviour notes and known limits in
[dev-docs/nginx-connector.md](../../dev-docs/nginx-connector.md); why Rust
in [decision 0008](../../dev-docs/decisions/0008-nginx-connector-on-rust-bindings.md).

## Layout

| File | Contents |
| --- | --- |
| `src/lib.rs` | Module table, worker start and stop. |
| `src/conf.rs` | Directives and their configuration (spec 8.2). |
| `src/conn.rs` | Connections from a worker to the daemon on nginx's event loop (spec 5, 8.4). |
| `src/request.rs` | Access-phase handler, body forwarding, block page, variables (spec 8.3). |
| `src/util.rs` | Helpers without nginx types; tested from `tests/e2e`. |

This crate is its own Cargo workspace (excluded from the root one): it can
only be built against a configured nginx source tree, and its dependencies
(`ngx`, bindgen) must not reach the daemon's workspace.

## Build

Linux, with a C toolchain, libclang, and the headers nginx's `configure`
needs (pcre2, zlib, openssl). The module must be built against the exact
nginx version it is loaded into, configured with flags that give the same
module signature.

```sh
scripts/check nginx       # configures nginx 1.24.0 in target/nginx, builds
                          # the module, runs tests/e2e against /usr/sbin/nginx
scripts/check nginx-asan  # nginx and the module under AddressSanitizer
```

By hand:

```sh
# in an nginx-1.24.0 source tree
./configure --with-compat --with-threads --with-http_ssl_module \
    --with-http_v2_module --with-http_realip_module
# in this directory
NGINX_BUILD_DIR=/path/to/nginx-1.24.0/objs cargo build --release --locked
# -> target/release/libngx_http_shrike_module.so
```

## Use

The package loads the module (a `load_module` snippet in
`/etc/nginx/modules-enabled/`, spec 13.1), so the configuration is one
line in the `http` block:

```nginx
http {
    shrike on;
    # optional: shrike_socket, shrike_site, shrike_fail_mode,
    # shrike_timeout, shrike_connections
}
```

A module built by hand is loaded with
`load_module /path/to/libngx_http_shrike_module.so;` at the top of
`nginx.conf`.

The `$shrike_action`, `$shrike_id`, `$shrike_score` and `$shrike_reason`
variables can go into a `log_format`.
