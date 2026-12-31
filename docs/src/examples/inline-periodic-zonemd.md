# Example: periodic publish + ZONEMD

RFC 8976 SIMPLE ZONEMD is computed only at **periodic** publish. Streaming
publish + SIMPLE ZONEMD refuses to start. Experimental MERKLE3 may use
stream mode; the compose lab zone `zonemd-merkle3.` is documented in
[Lab MERKLE3 ZONEMD](inline-merkle3-lab.md).

```toml
[[zones]]
apex = "example."
key_dir = "keys/example."
input = "zones/example.zone"

[zones.denial]
mode = "nsec3optout"

[zones.signing]
publish_mode = "periodic"
publish_interval = "30s"
zonemd = "sha384"              # or "sha512"
# zonemd_scheme = "simple"     # default; "merkle3" is experimental
journal = 64
inception = "now-1h"
expiration = "now+14d"
refresh = "7d"
serial_policy = "unixtime"     # keep | increment | unixtime | yyyymmdd

[zones.acl]
allow_transfer = ["127.0.0.0/8", "::1/128"]
```

Force a publish tick:

```bash
dwg-dnssec-signer-inline ctl publish example.
dig @127.0.0.1 -p 5353 example. ZONEMD +norecurse
```

Pair with [Review hold](review-hold.md) when humans must approve each signed
cutover. Concepts: [Publish modes and stores](../appendix/publish-stores.md).
