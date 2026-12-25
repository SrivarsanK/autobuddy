# syntax=docker/dockerfile:1

FROM rust:1.97-slim-bookworm AS builder

WORKDIR /usr/src/autobuddy

# Cache dependencies before copying source files.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && printf 'fn main() {}\n' > src/main.rs && printf '' > src/lib.rs
RUN cargo build --release --locked
RUN rm -rf src

COPY src ./src
RUN touch src/lib.rs src/main.rs && cargo build --release --locked

# Prepare writable config directory owned by distroless nonroot (65532:65532).
COPY autobuddy.toml /tmp/etc-autobuddy/autobuddy.toml
RUN chmod 0755 /tmp/etc-autobuddy && chmod 0644 /tmp/etc-autobuddy/autobuddy.toml

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /usr/src/autobuddy/target/release/autobuddy /usr/local/bin/autobuddy
COPY --from=builder --chown=nonroot:nonroot /tmp/etc-autobuddy /etc/autobuddy

WORKDIR /etc/autobuddy
USER nonroot:nonroot

HEALTHCHECK --interval=60s --timeout=10s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/autobuddy", "validate", "--config", "/etc/autobuddy/autobuddy.toml"]

ENTRYPOINT ["/usr/local/bin/autobuddy"]
CMD ["run", "--config", "/etc/autobuddy/autobuddy.toml"]
