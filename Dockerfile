FROM rust:1.95-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release -j 4 && cp target/release/apple-oauth-bridge /bridge

FROM debian:bookworm-slim
COPY --from=build /bridge /usr/local/bin/apple-oauth-bridge
ENV LISTEN_ADDR=0.0.0.0:8080
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/apple-oauth-bridge"]
