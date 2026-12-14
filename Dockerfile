# Multi-arch Linux image for release CI: copy prebuilt glibc binaries into
# distroless/cc. Expect artifacts/{amd64,arm64}/dwg-dnssec-signer{,-inline}
# and dwg-dnssec-parent-agent next to this file (see .github/workflows/release.yml).
#
# Default entrypoint is the offline signer. Override for the experimental
# inline daemon / parent-agent, e.g.:
#   docker run --rm --entrypoint dwg-dnssec-signer-inline IMAGE --help
#
# Local from-source builds: use Dockerfile.source instead.

FROM gcr.io/distroless/cc-debian12:nonroot

# TARGETARCH is amd64 / arm64 under BuildKit multi-platform builds.
ARG TARGETARCH
COPY --chown=nonroot:nonroot \
  artifacts/${TARGETARCH}/dwg-dnssec-signer \
  artifacts/${TARGETARCH}/dwg-dnssec-signer-inline \
  artifacts/${TARGETARCH}/dwg-dnssec-parent-agent \
  /usr/local/bin/

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/dwg-dnssec-signer"]
