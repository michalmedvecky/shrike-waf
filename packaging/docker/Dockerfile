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

# The pinned toolchain, readable by any user the build runs as. A proxy's
# CA, if the builder needs one, comes in as the build secret `ca` and is
# not kept in the image.
ENV RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH
RUN --mount=type=secret,id=ca,required=false \
    test -n "$RUST_TOOLCHAIN" \
    && if [ -s /run/secrets/ca ]; then export CURL_CA_BUNDLE=/run/secrets/ca SSL_CERT_FILE=/run/secrets/ca; fi \
    && curl --proto '=https' --tlsv1.2 -fsSL -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init" \
    && chmod +x /tmp/rustup-init \
    && CARGO_HOME=/usr/local/cargo /tmp/rustup-init -y --no-modify-path --profile minimal \
        --default-toolchain "$RUST_TOOLCHAIN" --component rustfmt,clippy \
    && rm /tmp/rustup-init \
    && chmod -R a+rX /usr/local/rustup /usr/local/cargo \
    && rustc --version
