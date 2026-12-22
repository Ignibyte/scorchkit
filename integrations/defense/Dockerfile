FROM rust:1.96.0-slim-bookworm@sha256:4732ca96fd086cb9be682050c3f0176288eebaac2b80aa2bcefccfaf198e1950 AS compile
WORKDIR /src
COPY crates/ crates/
COPY src/ src/
COPY integrations/defense/ integrations/defense/
WORKDIR /src/integrations/defense
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --locked --release -j 3

FROM kalilinux/kali-last-release@sha256:0021481892fb74bf218266704ad71a395444845f22d86a67cc4cb0c96d0e25eb
COPY --from=compile /src/integrations/defense/target/release/scorchkit-worker /usr/local/bin/scorchkit-worker
RUN ln -s scorchkit-worker /usr/local/bin/scorchkit-defense
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/scorchkit-worker"]
