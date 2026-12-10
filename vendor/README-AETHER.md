# Vendored Aether v2.4.0 — provenance and rules

## What this is

The Aether WARP core, vendored as source so DMcore 0.11.0 can drive it
in-process instead of spawning `libaether.so` as a separate process
(see `PLAN.md` §11 and `research/aether-inventory.md` in
`~/workspace/audit-1020/dmcore-rewrite/`).

- Upstream: `CluvexStudio/Aether`, tag **`v2.4.0`**, commit `d58f9d56`
  (2026-10-24). The exact bytes the Damavand-rust app ships today.
- Tarball: `https://codeload.github.com/CluvexStudio/Aether/tar.gz/refs/tags/v2.4.0`
  SHA-256 `fcbc49214a490cee9a12a2f9c4c6de8154060b647f79e60eb2745b56bfa33ee7`.
- License: **AGPL-3.0-only**. Merging this code makes the combined core
  AGPL-3.0 (see `crates/xray-aether/src/lib.rs`).

## Layout

- `vendor/aether/` — upstream `aether/` (the crate), byte-identical except
  the two path dependencies in its `Cargo.toml` (below). Its own
  `Cargo.lock` is kept as a reference for the pinned resolution; cargo
  ignores nested lockfiles, the workspace root `Cargo.lock` is authoritative.
- `vendor/aether-quiche/` — upstream `quiche/`, pruned to the workspace
  members the Aether crate needs: `quiche`, `octets`, `qlog`. The other
  upstream members (`apps`, `buffer-pool`, `datagram-socket`, `h3i`,
  `netlog`, `qlog-dancer`, `task-killswitch`, `tokio-quiche`) are NOT
  vendored; neither are `quiche/quiche/examples/` nor `quiche/qlog/tests/`.

## The only rewrites (everything else byte-identical)

1. `vendor/aether/Cargo.toml` (2 lines):
   `quiche = { path = "../quiche/quiche", ... }` →
   `quiche = { path = "../aether-quiche/quiche", ... }`;
   `octets = { path = "../quiche/octets" }` →
   `octets = { path = "../aether-quiche/octets" }`.
   Reason: a Cargo git dependency cannot point at a subdirectory, and the
   Aether repo has no root `Cargo.toml`, so a git dependency on the tag
   cannot work at all — vendoring is the only route that builds.
2. `vendor/aether-quiche/Cargo.toml` (workspace root): `members` reduced to
   `["octets", "qlog", "quiche"]`; `[workspace.dependencies]` pruned to
   what those three members reference (plus `mio`/`ring`/`rstest`/`url`,
   which `quiche` only uses in dev-dependencies but cargo still resolves
   through `{ workspace = true }` inheritance at manifest-load time).
   Pruned entries are kept as `# vendored out:` comments so the diff
   against upstream stays reviewable.

## Rules for this tree

- **Do not edit vendored code.** Fixes go upstream or, if unavoidable,
  in `crates/xray-aether/` (the wrapper) with a comment pointing here.
- **Do not bump versions by hand.** An upgrade means: download the new
  tag tarball, re-run `scripts/stage_vendor.py` in
  `~/workspace/audit-1020/dmcore-rewrite/src/aether/`, diff, re-generate
  the lockfile entries from the new `aether/Cargo.lock`, and let CI
  confirm. Any newer upstream must be diffed, not assumed compatible.
- **Psiphon + lyrebird stay sidecars.** They are Go programs spawned by
  the Aether core (`AETHER_PSIPHON_BIN`, `AETHER_TOR_PT`); they cannot
  live inside this Rust core. The wrapper (`crates/xray-aether`) keeps
  passing their paths through.
- **The `tor` feature stays wired.** `xray-aether` exposes `tor`, which
  forwards to `aether/tor` (Arti 0.46), the same flag the upstream
  Android build uses (`--features tor`).

## Known interactions CI must confirm (hand-written lockfile)

- The workspace `[patch.crates-io]` redirects `h2` → `vendor/h2`
  (0.4.20), `smoltcp` → `vendor/smoltcp` (0.14.0), `rustls` →
  `vendor/shaped-rustls` (0.23.40), `quinn` → `vendor/quinn` (0.11.12)
  for the whole workspace graph, including this vendored crate. Those
  versions satisfy Aether's requirements (`h2 ^0.4.15`, `smoltcp ^0.14`,
  `rustls ^0.23`, `quinn ^0.11`), but the shaped-rustls ClientHello
  shaping now also applies to Aether's `reqwest` HTTPS calls — watch the
  WARP API / register paths in CI.
- `boring-sys` (BoringSSL) builds C code with `cmake`/`cc` — the AAR
  workflow already installs `cmake 3.22.1` and NDK 26.3.11579264.
- Upstream's own `[profile.release]` (`lto = "fat"`) does not apply to a
  path dependency; the workspace profile (`lto = "thin"`) governs.
- `vendor/aether/.cargo/config.toml` is Windows-MSVC-only (`crt-static`)
  and is kept for fidelity; it does not affect the Android build.
