# Maturity

The entire project is **Experimental** and **likely to change rapidly**.
That includes every binary, API, config key, and draft-tracking feature.
There is no Supported claim and no SLA. The software is **not expected for
production use** — see [Security](security.md) and
[`SECURITY.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/SECURITY.md).

Feedback tags on the current 0.x line exist so reviewers can try the
tree, not so operators can rely on it.

## Relative stability

All components are Experimental. Within that:

| Surface | Stance |
|---------|--------|
| `dwg-dnssec-signer` (offline `sign` / `verify` / `keygen`) | **Most stable** — one-shot resign of a text master under `--memory-limit` is a narrower problem than a live daemon. It still **needs better testing and assurance of full correctness**; Track B gates and independent samples are evidence, not a warranty. |
| `dwg-dnssec-signer-inline` | **Rapidly evolving** — ingest, publish, control plane, and store behaviour can shift between tags. |
| `dwg-dnssec-parent-agent` | **Rapidly evolving** — parent DS / CDS / CSYNC automation is still in flux. |
| Draft-tracking features (algs 18/19, ZONEMD MERKLE3, multi-signer, …) | **Experimental** and tied to pre-RFC drafts (below). |

Offline being “most stable” does **not** mean correct under every denial mode,
algorithm, or corner of the zone grammar. Treat signed output as under
evaluation until independent tools and broader assurance close that gap.

## Draft-tracking is a moving target

Where this tree implements **pre-RFC Internet-Drafts** (for example ML-DSA /
MTL-ML-DSA algorithm codepoints, MERKLE3 ZONEMD, multi-signer automation), it
is **shooting at a moving target**. Codepoints, wire formats, and operator
expectations can change or be replaced before anything becomes RFC. Do not
treat those surfaces as frozen; see [Standards](standards.md) and root
[`STANDARDS.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/STANDARDS.md).

Optional evidence (MTL `pqc_ldns`, native aarch64 checklist) is evidence for
reviewers — not a support promise.

## How it was built

The project is **human-directed**, but **almost all of the code was written by
a mixture of LLMs**. Judge the tree by tests, Track B release gates,
independent verify tools, and public issues — not by authorship romance or
distrust alone.

## What would raise confidence later

None of the following is claimed met:

- Broader independent verification coverage beyond samples and small-zone
  interop
- Consecutive green Track B runs across tags for the offline headline path
- A written, satisfied graduation bar for the inline daemon (crash/recovery,
  IXFR without BREAK, review/candidate paths, durable restart, stated scale)

## Out of scope

Product non-goals (rate limiting, `dnssec-signzone` flag compatibility,
in-daemon OIDC, …) stay in [Limits](limits.md). Kubernetes packaging for the
inline daemon is the in-tree Helm chart — see [Helm (Kubernetes)](../deploy/helm.md).
The parent-agent has a sibling chart — [Helm parent-agent](../deploy/helm-parent-agent.md).
