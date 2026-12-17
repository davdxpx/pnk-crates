# pnk-crates

Shared GPL-3.0-only Rust crates for the Peanuts Native Kit (`.pnk` v1) ecosystem.

Copyright (C) 2026 davdxpx. Licensed under `GPL-3.0-only` (see [LICENSE](LICENSE)).

## Workspace Crates

- `crates/pnk-format`: `.pnk` v1 ZIP container hardening, zero-game-data validation, `kit.toml` / `compat.toml` parsers, Ed25519 trust/capability evaluation, and module update diffs.
- `crates/pnk-patchops`: typed patch operations (`patch-ops/1`), capability-gated raw code cuts, and named anchors (`pnk-anchors/1`).
- `crates/pnk-profile`: `pnk-runtime/1` configuration parser/serializer, lossless `game.tsv` converter, `profile.bin` compiler/verifier, and multi-build shader resolver.
- `crates/pnk`: unified top-level `.pnk` v1 loader (`pnk::load`, `PnkKit`), high-level FFI/CLI entry points (`pnk::ops`: `probe_kit_*`, `install_kit_file`, `compile_profile_file`, `diff_kit_impact_files`), and the `pnk-check` CLI binary.
- `crates/pnk-keys`: `pnk-keys` CLI for encrypted Ed25519 keys and the root-signed `delegations.toml`, `revocations.toml` and `kit.cert` documents, plus `scripts/create-master-key.ps1` / `.sh` for the one-time offline root key.

## Verification

```sh
cargo fmt --all --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline --workspace
```

Optional full profile conversion check against a local Peanuts Native checkout:

```sh
PEANUTS_GAMES_DIR=/path/to/peanuts-native/games PEANUTS_EXPECT_PROFILE_COUNT=271 \
  cargo test --offline -p pnk-profile --test convert_profiles -- --nocapture
```
