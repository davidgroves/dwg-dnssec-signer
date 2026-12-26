# Security

## Status

This software is **not expected for production use** at present. The entire
project is **Experimental** and likely to change rapidly. That covers the
offline signer (`dwg-dnssec-signer`), inline daemon
(`dwg-dnssec-signer-inline`), and `dwg-dnssec-parent-agent`.

Relative stability (offline most stable but still under-assured; inline and
parent-agent rapidly evolving; draft-tracking as a moving target) is spelled
out in
[`docs/src/appendix/maturity.md`](docs/src/appendix/maturity.md).

Treat keys, zone data, the control API, and any network listeners as lab or
evaluation surfaces. Do not assume production hardening or SLAs.

## Reporting a vulnerability

Prefer **GitHub private vulnerability reporting** on
[davidgroves/dwg-dnssec-signer](https://github.com/davidgroves/dwg-dnssec-signer/security/advisories/new).
That keeps the report off the public issue tracker until a fix is ready.

Public **GitHub issues** remain available on
[davidgroves/dwg-dnssec-signer](https://github.com/davidgroves/dwg-dnssec-signer/issues)
if you prefer open tracking. Prefer issue titles prefixed with `security:`.

When feasible, open a **pull request that fixes** the issue and link the issue
and PR.

There is no bug bounty and no guaranteed response time. Maintainers triage
public issues as capacity allows.

### What to include

- Affected component (offline `sign` / `verify` / `keygen`, inline daemon,
  parent-agent, HSM path, control API / UI, etc.)
- Version or commit SHA
- Steps to reproduce, expected vs actual behaviour, and impact
- Whether the issue involves private key material, zone confidentiality, auth
  bypass, DoS under intended limits, or crypto / DNSSEC correctness

Do not paste real private keys, tokens, or production zone data into issues or
PRs; use placeholders.

## Scope

**In scope**

- Handling of key material and file permissions (e.g. `.private`, PKCS#8
  sidecars)
- Auth and exposure of the control API, review listener, metrics, TLS / mTLS /
  ACLs when those features are enabled
- Cryptographic or DNSSEC correctness bugs that undermine validation or key
  safety
- Dependency issues that affect shipped binaries of this project (Dependabot
  and GitHub security alerts are enabled)

**Out of scope**

- Demo lab convenience and SoftHSM provisioning (`demo/`, `DEMO_LAB.md`)
- Bugs in third-party interop tools (BIND, ldns) unless our usage is wrong
- Social engineering, physical access, or misconfiguration with no code defect
  (for example exposing `control_listen` without a token)

## Supported versions

While the project is pre-production, security fixes target the **latest
release** and current `main`. Older tags are best-effort only.
