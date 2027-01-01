# syntax=docker/dockerfile:1
FROM rust:bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY --from=sdk / /arkret-rust-sdk/
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY deploy/install.py deploy/supervisor.py deploy/
COPY recorder/livekit_audio.py recorder/requirements-linux.txt recorder/
RUN cargo build --locked --release --bin cadra && \
    target="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')" && \
    python3 -I -B deploy/install.py --worker "$target/release/cadra" --destination /opt/cadra && \
    chmod 755 /opt/cadra /opt/cadra/cadra && chmod 644 /opt/cadra/*.py

FROM python:3.12-slim-bookworm
COPY recorder/requirements-linux.txt /opt/requirements-linux.txt
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libstdc++6 && rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir --only-binary=:all: --require-hashes -r /opt/requirements-linux.txt
COPY --from=build /opt/cadra /opt/cadra
USER 10002:10002
WORKDIR /opt/cadra
RUN python -I -B -c "from livekit.rtc._ffi_client import FfiClient; FfiClient.instance._dispose()" && \
    { status=0; result="$(./cadra 2>&1)" || status=$?; test "$status" = 1 && test "$result" = 'Cadra refused recording (Configuration)'; }
ENTRYPOINT ["python", "-I", "-B", "/opt/cadra/supervisor.py"]
