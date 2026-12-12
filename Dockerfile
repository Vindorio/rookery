# Rookery, two stages:
#
# 1. build: Erlang 29.1.2 and Gleam 1.19.2, a C toolchain for the SQLite NIF,
#    and an Erlang shipment of the server.
# 2. run: slim Erlang. Everything rookery writes lives on a volume at /data.
#
#     docker build -t rookery .
#     docker run -p 8080:8080 -e PORT=8080 -v rookery-data:/data rookery
#
# Settings are environment variables: see src/rookery/config.gleam. A public
# ROOKERY_PUBLIC_URL needs ROOKERY_SECRET_KEY.

FROM erlang:29.1.2 AS build

ARG GLEAM_VERSION=1.19.2
ARG GLEAM_SHA256=2ba2afb66ca9f6dcc01a4a6e9169b6942963bad6483bec9571ddc078cfe6f41f
RUN curl -fsSL -o /tmp/gleam.tar.gz \
      "https://github.com/gleam-lang/gleam/releases/download/v${GLEAM_VERSION}/gleam-v${GLEAM_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
 && echo "${GLEAM_SHA256}  /tmp/gleam.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/gleam.tar.gz -C /usr/local/bin \
 && rm /tmp/gleam.tar.gz \
 && gleam --version

WORKDIR /src
# Dependencies first, so a code change doesn't fetch them again.
COPY gleam.toml manifest.toml ./
RUN gleam deps download
COPY src src
RUN gleam export erlang-shipment


FROM erlang:29.1.2-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /src/build/erlang-shipment shipment

ENV ROOKERY_DATA=/data
# A small server: keep the Erlang VM to two schedulers.
ENV ERL_FLAGS="+S 2:2 +SDcpu 2:2"
CMD ["/app/shipment/entrypoint.sh", "run"]
