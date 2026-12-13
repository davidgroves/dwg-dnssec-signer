# Multi-arch Linux image for release CI: copy a prebuilt glibc binary into
# distroless/cc. Expect artifacts/{amd64,arm64}/dwg-dnssec-signer next to this
# file (see .github/workflows/release.yml).
#
# Local from-source builds: use Dockerfile.source instead.

FROM gcr.io/distroless/cc-debian12:nonroot

# TARGETARCH is amd64 / arm64 under BuildKit multi-platform builds.
ARG TARGETARCH
COPY --chown=nonroot:nonroot artifacts/${TARGETARCH}/dwg-dnssec-signer /usr/local/bin/dwg-dnssec-signer

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/dwg-dnssec-signer"]
