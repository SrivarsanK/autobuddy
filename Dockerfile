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

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /usr/src/autobuddy/target/release/autobuddy /usr/local/bin/autobuddy
COPY autobuddy.toml /etc/autobuddy/autobuddy.toml

WORKDIR /etc/autobuddy
USER nonroot:nonroot

HEALTHCHECK --interval=60s --timeout=10s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/autobuddy", "validate", "--config", "/etc/autobuddy/autobuddy.toml"]

ENTRYPOINT ["/usr/local/bin/autobuddy"]
CMD ["run", "--config", "/etc/autobuddy/autobuddy.toml"]
