# Example: lab CDS SHA-384 (`child.veryfastroll.`)

Inline zones publish CDS only during KSK/CSK parent-DS rolls. The compose
lab sets `signing.cds_digest_types = "sha384"` on rolling
`child.veryfastroll.`, so those CDS RRsets use DS digest type **4**
(SHA-384, RFC 6605). Other lab CDS, including Model 2 `dual.`, stays on
the signer default: digest type **2** (SHA-256).

ZSK rolls do not publish CDS. `child.veryfastroll.` starts a KSK about
every 40s, so a tools-container dig usually sees type 4 within a couple
of minutes.

Config key: [zones TOML](../reference/inline-toml/zones.md). Offline
equivalent: `sign --cds-digest sha384`. Watch the rolls themselves with
`demo/scripts/13b-veryfastroll-watch.sh`.

## Signer TOML (lab)

```toml
[[zones]]
name = "child.veryfastroll."

[zones.signing]
cds_digest_types = "sha384"
```

## Dig CDS (tools container)

From the repository:

```bash
./demo/scripts/00-bootstrap.sh
cd demo && docker compose up --build -d
# wait until distribution answers SOA, then:
./scripts/44-cds-sha384.sh
```

Manual path in the tools shell (`docker compose exec tools bash`).
Distribution QUERY needs no TSIG. CDS is empty except during a KSK roll.
CDS RDATA is key tag, algorithm, digest type, digest:

```bash
lab-dig distribution-dual0 dual CDS
# digest type 2, 64 hex digits (SHA-256)

# Repeat until the KSK roll publishes CDS:
lab-dig distribution child.veryfastroll CDS +dnssec
# digest type 4, 96 hex digits (SHA-384)
```

Host helper: `./demo/scripts/44-cds-sha384.sh`.
