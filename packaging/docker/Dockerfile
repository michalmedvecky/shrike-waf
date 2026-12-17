# syntax=docker/dockerfile:1
# The build environment of the Debian packages for one distribution release
# (dev-docs/packaging.md). scripts/package-deb-docker builds it and runs
# scripts/package-deb in it, so that each release's packages are built on
# that release, with its C library and its nginx's build flags.
#
#   BASE            debian:bookworm, debian:trixie or ubuntu:noble
#   RUST_TOOLCHAIN  the channel of rust-toolchain.toml
ARG BASE=debian:bookworm
FROM ${BASE}
ARG RUST_TOOLCHAIN

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential dpkg-dev binutils clang libclang-dev libpcre2-dev zlib1g-dev \
        libssl-dev curl ca-certificates xz-utils \
    && rm -rf /var/lib/apt/lists/*

# The pinned toolchain, readable by any user the build runs as, installed
# with rustup-init of a pinned rustup release, checked against its SHA-256
# (from static.rust-lang.org/rustup/archive/<version>/<target>/rustup-init.sha256).
# A proxy's CA, if the builder needs one, comes in as the build secret `ca`
# and is not kept in the image.
ENV RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH
ARG RUSTUP_VERSION=1.29.3
RUN --mount=type=secret,id=ca,required=false \
    test -n "$RUST_TOOLCHAIN" \
    && if [ -s /run/secrets/ca ]; then export CURL_CA_BUNDLE=/run/secrets/ca SSL_CERT_FILE=/run/secrets/ca; fi \
    && case "$(uname -m)" in \
        x86_64) sha=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;; \
        aarch64) sha=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;; \
        *) echo "no rustup-init digest for $(uname -m)" >&2; exit 1 ;; \
    esac \
    && curl --proto '=https' --tlsv1.2 -fsSL -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$(uname -m)-unknown-linux-gnu/rustup-init" \
    && echo "$sha  /tmp/rustup-init" | sha256sum -c --quiet \
    && chmod +x /tmp/rustup-init \
    && CARGO_HOME=/usr/local/cargo /tmp/rustup-init -y --no-modify-path --profile minimal \
        --default-toolchain "$RUST_TOOLCHAIN" \
    && rm /tmp/rustup-init \
    && chmod -R a+rX /usr/local/rustup /usr/local/cargo \
    && rustc --version
# The toolchain without rustfmt and clippy, which a package build does not
# use: RUSTUP_TOOLCHAIN overrides rust-toolchain.toml, whose components
# rustup would otherwise download into the read-only toolchain at every run.
ENV RUSTUP_TOOLCHAIN=$RUST_TOOLCHAIN
