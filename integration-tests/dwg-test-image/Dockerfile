# System-test runner image for dwg-dnssec-signer (Cascade-style act target).
# All peer servers and independent verify tools live HERE — host only needs
# Docker/Podman + act (+ cargo unless +build-inside).
#
# Bleeding-edge stack on Debian unstable (sid):
#   - Base + Knot / NSD / ldns from sid
#   - BIND 9.21.x from Debian experimental (alg 18 needs ≥ 9.21.28)
FROM debian:sid-slim

USER root

SHELL ["/bin/bash", "--login", "-e", "-o", "pipefail", "-c"]

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# Minimum BIND for alg-18 / ML-DSA interop (matches cargo/demo expectations).
ARG BIND_MIN_VERSION=9.21.28

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

# Sid as default; experimental only for bind9* (9.21.x).
RUN printf '%s\n' \
  'deb http://deb.debian.org/debian unstable main' \
  'deb http://deb.debian.org/debian experimental main' \
  > /etc/apt/sources.list \
 && rm -f /etc/apt/sources.list.d/* \
 && printf '%s\n' \
  'Package: *' \
  'Pin: release a=unstable' \
  'Pin-Priority: 700' \
  '' \
  'Package: *' \
  'Pin: release a=experimental' \
  'Pin-Priority: 1' \
  '' \
  'Package: bind9*' \
  'Pin: release a=experimental' \
  'Pin-Priority: 990' \
  > /etc/apt/preferences.d/dwg-systest-bleeding

# Base tooling for act + SoftHSM (trixie).
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      file \
      iproute2 \
      jq \
      nodejs \
      procps \
      python3 \
      python3-dnspython \
      softhsm2 \
      opensc \
      krb5-kdc \
      krb5-admin-server \
      krb5-user \
 && rm -rf /var/lib/apt/lists/*

# DNS peers + independent verify tools.
# BIND 9.21 from experimental; Knot/NSD/ldns from sid.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      -t experimental \
      bind9 \
      bind9-dnsutils \
      bind9-utils \
 && apt-get install -y --no-install-recommends \
      knot \
      knot-dnsutils \
      ldnsutils \
      nsd \
 && rm -rf /var/lib/apt/lists/*

# SoftHSM token for optional HSM smoke (label dwg-systest).
RUN mkdir -p /var/lib/softhsm/tokens \
 && softhsm2-util --init-token --slot 0 --label dwg-systest \
      --pin 1234 --so-pin 1234

# Placeholder dirs for host-mounted or build-inside binaries.
RUN mkdir -p /opt/dwg/cargo-debug/bin /opt/dwg/cargo-release/bin /opt/dwg/bin

# Optional: build signer inside the image (+build-inside). Default is mount host bins.
ARG REBUILD_INSIDE=false
ARG BUILD_PROFILE=debug
ARG RUST_VERSION=1.89

RUN if [[ "$REBUILD_INSIDE" == "true" ]]; then \
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --default-toolchain "${RUST_VERSION}" \
      && . "$HOME/.cargo/env" \
      && apt-get update \
      && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# When +build-inside, act-wrapper sets build context to the repo root.
# Default (host-mounted bins) uses this directory as context (Dockerfile only).
COPY . /tmp/build-context/

RUN if [[ "$REBUILD_INSIDE" == "true" ]]; then \
      . "$HOME/.cargo/env" \
      && rm -rf /src && mv /tmp/build-context /src \
      && cd /src \
      && case "$BUILD_PROFILE" in \
           debug) cargo build --locked \
             --bin dwg-dnssec-signer \
             --bin dwg-dnssec-signer-inline \
             --bin dwg-dnssec-parent-agent ;; \
           release) cargo build --release --locked \
             --bin dwg-dnssec-signer \
             --bin dwg-dnssec-signer-inline \
             --bin dwg-dnssec-parent-agent ;; \
           *) echo "bad BUILD_PROFILE=$BUILD_PROFILE" >&2; exit 1 ;; \
         esac \
      && cp -v -t "/opt/dwg/cargo-${BUILD_PROFILE}/bin/" \
           "target/${BUILD_PROFILE}/dwg-dnssec-signer" \
           "target/${BUILD_PROFILE}/dwg-dnssec-signer-inline" \
           "target/${BUILD_PROFILE}/dwg-dnssec-parent-agent" \
      && cd / && rm -rf /src; \
    else \
      rm -rf /tmp/build-context; \
    fi

# Sanity: tools present, and BIND is new enough for alg 18.
RUN command -v dnssec-verify \
 && command -v named-checkzone \
 && command -v ldns-verify-zone \
 && command -v named \
 && command -v knotd \
 && command -v knotc \
 && command -v nsd \
 && command -v dig \
 && command -v softhsm2-util \
 && python3 -c "import dns.zone, dns.query, dns.rdatatype" \
 && echo "systest BIND: $(dnssec-verify -V 2>&1 | head -1)" \
 && echo "systest Knot: $(knotd -V 2>&1 | head -1)" \
 && echo "systest NSD: $(nsd -v 2>&1 | head -1)" \
 && BIND_MIN_VERSION="${BIND_MIN_VERSION}" python3 - <<'PY'
import os, re, subprocess
min_v = os.environ["BIND_MIN_VERSION"]
out = subprocess.check_output(["dnssec-verify", "-V"], text=True, stderr=subprocess.STDOUT)
m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
assert m, out
got = tuple(int(x) for x in m.groups())
need = tuple(int(x) for x in min_v.split("."))
assert got >= need, f"BIND {got} < required {need} (experimental pin failed?)"
print(f"BIND OK: {got[0]}.{got[1]}.{got[2]} >= {min_v}")
PY

# Runtime user for act jobs. Work dirs and SoftHSM tokens must be writable.
RUN useradd --create-home --uid 1000 --shell /bin/bash dwg \
 && mkdir -p /opt/dwg/cargo-debug/bin /opt/dwg/cargo-release/bin /opt/dwg/bin \
 && chown -R dwg:dwg /opt/dwg /var/lib/softhsm /home/dwg

ENV PATH="/opt/dwg/bin:${PATH}" \
    HOME=/home/dwg
USER dwg
