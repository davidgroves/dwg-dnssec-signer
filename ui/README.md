# Control Web UI

Embedded Alpine.js ops UI served from the inline control listener (`/`).

Built assets live in `ui/dist/` and are compiled into the binary via `rust-embed`.
For live iteration, run the daemon with `--ui-dir ui/dist` (or `DWG_UI_DIR`).

Auth and API contracts are documented in the main [README](../README.md) § Control API.
