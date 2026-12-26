FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release -p vaulte-guard

FROM debian:bookworm-slim
RUN useradd --uid 65531 --create-home --shell /usr/sbin/nologin guard \
    && mkdir -p /events \
    && chown 65531:65531 /events
COPY --from=build /src/target/release/vaulte-guard /usr/local/bin/vaulte-guard
USER 65531:65531
EXPOSE 53 3128
ENTRYPOINT ["/usr/local/bin/vaulte-guard"]
