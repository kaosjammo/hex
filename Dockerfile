# Build from the HEX root with docker build --platform linux/amd64 -t hex-tools .
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl file libarchive-tools \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash hex
USER hex
WORKDIR /home/hex
COPY --chown=hex:hex scripts/ ./scripts/
RUN scripts/setup.sh && rm -rf .cache/downloads
COPY --chown=hex:hex . .
RUN scripts/smoke.sh
ENTRYPOINT ["bash", "-c", "source /home/hex/scripts/env.sh && exec \"$@\"", "--"]
CMD ["bash"]
