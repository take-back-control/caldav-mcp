# syntax=docker/dockerfile:1.7

# Multi-stage build → distroless runtime. Final image ~20-25 MiB.
# The token verifier compiles AWS-LC from source with the image's C compiler.

ARG RUST_VERSION=1.93
# Digest pinned to rust:1.93-bookworm (OCI index).
FROM rust:${RUST_VERSION}-bookworm@sha256:7c4ae649a84014c467d79319bbf17ce2632ae8b8be123ac2fb2ea5be46823f31 AS builder

ARG BUILD_REVISION=unknown
ENV CALDAV_MCP_BUILD_REVISION=${BUILD_REVISION}

WORKDIR /build

# Cache dependencies separately from source: copy manifest first, build a
# stub, then copy real source. `cargo build` only re-runs the slow dependency
# compile if Cargo.toml / Cargo.lock change.
COPY Cargo.toml Cargo.lock* ./
RUN mkdir src && \
    echo 'fn main() { println!("dep stub"); }' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src target/release/deps/caldav_mcp* target/release/caldav-mcp*

COPY src ./src
COPY ui ./ui
RUN cargo build --release --locked

# Distroless runtime: no shell, no apt. The `cc` variant supplies glibc and
# libgcc for the Rust binary. TLS roots for Logto (JWKS) and Stalwart (CalDAV)
# are compiled in via webpki-roots (reqwest `rustls-tls`), not read from the
# image's CA store.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

# CI always passes the version. This default is a deliberate
# placeholder: a stale real version would silently mislabel local builds.
ARG BUILD_VERSION=0.0.0-dev
ARG BUILD_REVISION=unknown
ARG BUILD_CREATED=unknown
LABEL org.opencontainers.image.title="caldav-mcp" \
      org.opencontainers.image.description="Streamable-HTTP MCP server for Stalwart CalDAV" \
      org.opencontainers.image.url="https://github.com/take-back-control/caldav-mcp" \
      org.opencontainers.image.source="https://github.com/take-back-control/caldav-mcp" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${BUILD_VERSION}" \
      org.opencontainers.image.revision="${BUILD_REVISION}" \
      org.opencontainers.image.created="${BUILD_CREATED}"

WORKDIR /app
COPY --from=builder /build/target/release/caldav-mcp /app/caldav-mcp

# With a memory pool per thread, glibc keeps what large answers needed several
# times over: four searches in large calendars at once took 386 MB instead of 131.
ENV MALLOC_ARENA_MAX=1

# Non-root by default (distroless `nonroot`, UID 65532).
USER nonroot:nonroot

EXPOSE 3000
ENTRYPOINT ["/app/caldav-mcp"]
