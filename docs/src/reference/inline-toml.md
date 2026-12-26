# Inline TOML

Configuration file for `dwg-dnssec-signer-inline serve --config`. See
[Conventions](conventions.md) for path resolution and typography.

Authoritative annotated example:
[`examples/inline-multizone.toml`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/examples/inline-multizone.toml).

## File rules

- `version = 1` is **required** (other values are rejected).
- At least one `[[zones]]` or `[[catalogs]]` is required.
- Relative paths resolve against the config file’s directory.
- Outbound DNS peers (`upstream`, `notify`, `ddns`, parent DS / DSYNC /
  DNSKEY evidence addresses) accept IP literals or DNS names. Names emit a
  **non-fatal warning** and are **not recommended**. Runtime rules:
  [Hostname DNS targets](../guides/hostname-targets.md).
- Soft reload: [Soft reload](../configure/soft-reload.md). Layers:
  [Config layers](../configure/layers.md).

## Sections

| Page | Contents |
|------|----------|
| [daemon and paths](inline-toml/daemon.md) | `[daemon]` (TLS, ACME, QUIC, proxy_auth, authz, otlp, control_store), `[paths]`, `[[authz.groups]]` |
| [TSIG, SIG(0), GSS-TSIG, templates, catalogs](inline-toml/tsig-templates-catalogs.md) | `[[tsig.keys]]`, `[[sig0.keys]]`, GSS-TSIG, `[[templates]]`, `[[catalogs]]` |
| [zones](inline-toml/zones.md) | `[[zones]]` denial, signing, listen, acl, ingress, egress, apex_txt |
| [Rollover and key linkage](inline-toml/rollover-and-keys.md) | rollover, offline_ksk, multi_signer, parent_ds, dsync, dnskey_evidence |
| [hooks, review, HSM](inline-toml/hooks-review-hsm.md) | `[hooks]`, `[review]`, `[hsm]` |

## Minimal skeleton

```toml
version = 1

[daemon]
listen = "127.0.0.1:5353"

[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"

[[zones]]
name = "example."
# key_dir / data_dir / bootstrap derived from [paths] when omitted

[zones.acl]
allow_transfer = ["127.0.0.0/8", "::1/128"]
```
