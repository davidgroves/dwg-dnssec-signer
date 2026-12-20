BIND-style TSIG key file (`key "name" { algorithm hmac-sha256; secret "..."; };`).
Preferred over `--tsig-algo` / `--tsig-name` / `--tsig-value`, which are hidden
because argv secrets show up in process lists. Requires `--axfr-from`. The file
must contain exactly one key. `hmac-md5` is not supported.
