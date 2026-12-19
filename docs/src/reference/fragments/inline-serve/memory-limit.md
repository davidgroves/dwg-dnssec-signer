Current-RSS serving bound (`auto`, `512M`, `8G`, …). Requires `--data-dir`
(or config `data_dir` / `paths.data_root`) so every zone uses redb.

The daemon samples current RSS (`inline_rss_bytes`). If that exceeds the
configured limit it logs `memory.limit_exceeded` with `action=serving` and
keeps answering SOA, IXFR, and AXFR. This is not a peak-RSS kill switch and
does not refuse start after a one-time overshoot. The cgroup / container
memory limit must stay above `memory_limit`.
