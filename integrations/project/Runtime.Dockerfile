FROM rust:1.96.0-slim-bookworm@sha256:4732ca96fd086cb9be682050c3f0176288eebaac2b80aa2bcefccfaf198e1950 AS compile
WORKDIR /src
COPY crates/ crates/
COPY src/ src/
COPY .agents/skills/ .agents/skills/
COPY integrations/defense/src/measurement.rs integrations/defense/src/measurement.rs
COPY integrations/project/runtime/ integrations/project/runtime/
WORKDIR /src/integrations/project/runtime
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --locked --release -j 3 && cp target/release/scorchkit-runtime /tmp/scorchkit-runtime
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
COPY --from=compile /tmp/scorchkit-runtime /usr/local/bin/scorchkit-runtime
RUN ln -s scorchkit-runtime /usr/local/bin/scorchkit
USER 65534:65534
ENTRYPOINT ["scorchkit-runtime"]
CMD ["serve"]
