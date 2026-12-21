FROM rust:1.96.0-slim-bookworm@sha256:4732ca96fd086cb9be682050c3f0176288eebaac2b80aa2bcefccfaf198e1950
RUN rustup target add wasm32-unknown-unknown && rustup target list --installed | grep -qx wasm32-unknown-unknown
ENV HOME=/work CARGO_HOME=/work/cargo CARGO_TARGET_DIR=/work/target
WORKDIR /work
USER 65534:65534
COPY --chmod=0444 integrations/project/build-module /usr/local/bin/build-module
ENTRYPOINT ["sh", "/usr/local/bin/build-module"]
