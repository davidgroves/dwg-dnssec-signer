# Summary

[Introduction](introduction.md)

# Tutorials

- [Sign a zone offline](tutorials/offline-sign.md)
- [Run the inline daemon](tutorials/inline-minimal.md)
- [Demo lab walkthrough](tutorials/demo-lab.md)

# Examples

- [Overview](examples/index.md)
- [Offline KSK + ZSK + CDS](examples/offline-split-keys.md)
- [Offline large zone / spill](examples/offline-large-zone.md)
- [Inline secondary](examples/inline-secondary.md)
- [Strip and serve unsigned](examples/inline-unsign.md)
- [Periodic publish + ZONEMD](examples/inline-periodic-zonemd.md)
- [Lab MERKLE3 ZONEMD (`zonemd-merkle3.`)](examples/inline-merkle3-lab.md)
- [Lab key store, PKCS#8, and KeyBundle](examples/inline-keystore-lab.md)
- [Lab CDS SHA-384 (`child.veryfastroll.`)](examples/inline-cds-sha384-lab.md)
- [Catalog members](examples/inline-catalog.md)
- [Multi-signer (Model 2)](examples/multi-signer.md)
- [Air-gapped KSK ceremony](examples/offline-ksk.md)
- [Parent DS agent](examples/parent-agent.md)
- [SoftHSM keys](examples/hsm-softhsm.md)
- [Review hold](examples/review-hold.md)
- [XFR-over-TLS](examples/xfr-tls.md)
- [ACME for XoT certs](examples/acme-tls.md)
- [Control UI behind a proxy](examples/control-proxy.md)
- [IdP in front of the control plane](examples/idp-proxy.md)

# Install

- [Native install](install/native.md)
- [Containers](install/containers.md)

# Deploy

- [Listeners and addressing](deploy/listeners.md)
- [Control plane and reverse proxy](deploy/reverse-proxy.md)
- [XFR-over-TLS and mTLS](deploy/xfr-tls.md)
- [Helm (Kubernetes)](deploy/helm.md)
- [Helm parent-agent](deploy/helm-parent-agent.md)

# Operate

- [Reload, shutdown, recovery](operate/day2.md)
- [Logs and metrics](operate/observability.md)
- [Backup and restore](operate/backup-restore.md)

# Configure

- [GitOps TOML](configure/toml-gitops.md)
- [Config layers and overrides](configure/layers.md)
- [Soft reload](configure/soft-reload.md)

# Reference

- [Conventions](reference/conventions.md)
- [Zone text and binary formats](reference/zone-formats.md)
- [Offline CLI](reference/offline-cli.md)
  - [sign](reference/offline/sign.md)
  - [verify](reference/offline/verify.md)
  - [checkzone](reference/offline/checkzone.md)
  - [keygen](reference/offline/keygen.md)
  - [ds](reference/offline/ds.md)
  - [settime](reference/offline/settime.md)
  - [revoke](reference/offline/revoke.md)
  - [nsec3-hash](reference/offline/nsec3-hash.md)
  - [tsig-keygen](reference/offline/tsig-keygen.md)
  - [rollover](reference/offline/rollover.md)
  - [ksk](reference/offline/ksk.md)
  - [keys](reference/offline/keys.md)
  - [genzone](reference/offline/genzone.md)
  - [completion](reference/offline/completion.md)
- [Inline daemon CLI](reference/inline-daemon-cli.md)
- [Inline TOML](reference/inline-toml.md)
  - [daemon and paths](reference/inline-toml/daemon.md)
  - [TSIG, SIG(0), GSS-TSIG, templates, catalogs](reference/inline-toml/tsig-templates-catalogs.md)
  - [zones](reference/inline-toml/zones.md)
  - [Rollover and key linkage](reference/inline-toml/rollover-and-keys.md)
  - [hooks, review, HSM](reference/inline-toml/hooks-review-hsm.md)
- [ctl](reference/ctl.md)
- [Metrics and wide events](reference/metrics-events.md)
- [Generated help](reference/generated/README.md)
  - [Clap inventories](reference/generated/cli/README.md)
  - [Option fragments](reference/fragments/README.md)

# Guides

- [Catalogs and templates](guides/catalogs.md)
- [Multi-tenant control authz](guides/multi-tenant-authz.md)
- [Key and algorithm rollover](guides/rollover.md)
- [Multi-signer (Model 2)](guides/multi-signer.md)
- [Offline (air-gapped) KSK](guides/offline-ksk.md)
- [Review hold](guides/review.md)
- [Parent DS and parent-agent](guides/parent-ds.md)
- [Hostname DNS targets](guides/hostname-targets.md)
- [HSM keys](guides/hsm.md)
- [TPM keys](guides/tpm.md)
- [Key store and sealed transport](guides/key-store.md)

# Appendix

- [Maturity](appendix/maturity.md)
- [Offline vs inline](appendix/offline-vs-inline.md)
- [Publish modes and stores](appendix/publish-stores.md)
- [Standards](appendix/standards.md)
- [Security](appendix/security.md)
- [Limits and non-goals](appendix/limits.md)
- [Contributing](appendix/contributing.md)
