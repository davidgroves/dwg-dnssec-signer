Peak process **RSS** (`8G`, `512M`, …). Page cache is excluded. Values below
1 GiB warn once; behaviour under 1 GiB is untested. Large allocations must
come from the budgeted pools — the signer does not `mmap` the input zone.
