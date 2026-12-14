# Multi-arch Linux image for release CI: copy prebuilt glibc binaries into
# distroless/cc (Debian 13 / trixie). Expect artifacts/{amd64,arm64}/
# dwg-dnssec-signer{,-inline} and dwg-dnssec-parent-agent next to this file
# (see .github/workflows/release.yml).
#
# Default entrypoint is the offline signer. Override for the experimental
# inline daemon / parent-agent, e.g.:
#   docker run --rm --entrypoint dwg-dnssec-signer-inline IMAGE --help
#
# Local from-source builds: use Dockerfile.source instead.
#
# Debian 13 is required: GitHub Actions ubuntu-latest/24.04 builds need
# glibc ≥ 2.38/2.39, which debian12 distroless does not provide.

FROM gcr.io/distroless/cc-debian13:nonroot

# TARGETARCH is amd64 / arm64 under BuildKit multi-platform builds.
ARG TARGETARCH
COPY --chown=nonroot:nonroot \
  artifacts/${TARGETARCH}/dwg-dnssec-signer \
  artifacts/${TARGETARCH}/dwg-dnssec-signer-inline \
  artifacts/${TARGETARCH}/dwg-dnssec-parent-agent \
  /usr/local/bin/

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/dwg-dnssec-signer"]
