# pnk-crates

Shared GPL-3.0-only Rust crates for the Peanuts Native Kit (`.pnk` v1) ecosystem.

Copyright (C) 2026 davdxpx. Licensed under `GPL-3.0-only` (see [LICENSE](LICENSE)).

## What 1.x promises

Peanuts Native, Mistel and [peanuts-kits](https://github.com/davdxpx/peanuts-kits) read kits with this library. From 1.0.0 on, these stay as they are
until a 2.0.0:

- **The kit format `pnk/1`**: the archive, `kit.toml`, `pnk-runtime/1`, `pnk-compat/1`, `patch-ops/1`, `pnk-anchors/1`, and the signatures and certificates.
  A kit that 1.0.0 opens opens with every 1.x, with the same digests and the same trust.
- **The feed, version 1**: `feed.json`, its signature, and the answers about it. A feed that 1.0.0 reads is read by every 1.x.
- **The public API** of `pnk`, `pnk-format`, `pnk-profile`, `pnk-patchops` and `pnk-keys`: names, signatures and what they do, the JSON of `pnk::ops`,
  and the `code` of an error. Its text is for people and can change.
- **The same bytes**: an unchanged `game.tsv` converts to the same `runtime.toml`, and the same files pack to the same archive.

A 1.x release can add:

- optional keys and fields. A reader from before them ignores them, and a file without them means what it meant. A kit that needs a newer app says so
  in `[abi] needs`.
- `game.tsv` keys, functions, fields of public structs and variants of public enums. Fill a struct up with `..Default::default()` where it has a
  default, and give a `match` a `_` arm.
- a refusal of input that would harm a device or a player.

`profile.bin` is not a format to keep or send: the version that wrote it reads it.

Changes are in [CHANGELOG.md](CHANGELOG.md). A program names the tag it builds with, `tag = "v1.0.0"`, or its commit.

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
PEANUTS_GAMES_DIR=/path/to/peanuts-native/games PEANUTS_EXPECT_PROFILE_COUNT=282 \
  cargo test --offline -p pnk-profile --test convert_profiles -- --nocapture
```
