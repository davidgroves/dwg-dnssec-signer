TTL values accept tokens or durations: `negative`, `soa`, `soa-minimum`,
`key` (DNSKEY/CDS), `dnskey`, `nsec`, or `300` / `5m` / `1h` / `2d` / `1w`.
NSEC/NSEC3 TTL must equal `min(SOA TTL, SOA.MINIMUM)` unless
`--allow-nonstandard-denial-ttl`.
