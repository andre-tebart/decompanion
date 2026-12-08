# `dcp libs declare` rejects a `{name}` path; `dcp libs candidates` ignores declared archives

- **Source:** server.dll session 2026-12-08 (gildegold), the LIBCMT worker (commit 40d0ad41)
- **Area:** `dcp libs declare`, `dcp libs candidates`
- **Problem:**
  - `dcp --target server libs declare "{vc6sp5crt}/LIBCMT.LIB" --why ...` fails with "no such archive"; the worker
    declared the absolute path and edited the toml to the `{name}` form by hand (as the exe's `{dxsdk7}/lib/dinput.lib`).
  - `dcp libs candidates` scans only the toolchain root's archives (VC98/Lib), so after the server declared SP5's
    LIBCMT (8047) it still reports the root's 9782 LIBCMT and its placement, not the declared one's.
- **Proposal:** expand `{name}` paths in `libs declare` (and write them back in that form); in `libs candidates`, scan
  the declared archives too and mark them `declared=yes`.
- **Repro:** gildegold 40d0ad41.
