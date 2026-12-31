# pnk-crates

Shared GPL-3.0-only Rust crates for the Peanuts Native Kit (`.pnk` v1) ecosystem.

Copyright (C) 2026 davdxpx. Licensed under `GPL-3.0-only` (see [LICENSE](LICENSE)).

## What 1.x promises

Peanuts Native, Mistel and [peanuts-kits](https://github.com/davdxpx/peanuts-kits) read kits with this library. From 1.0.0 on, these stay as they are
until a 2.0.0:

- **The kit format `pnk/1`**: the archive, `kit.toml`, `pnk-runtime/1`, `pnk-compat/1`, `pnk-tests/1`, `patch-ops/1`, `pnk-anchors/1`, and the signatures and certificates.
  A kit that 1.0.0 opens opens with every 1.x, with the same digests and the same trust.
- **The feed, version 1**: `feed.json`, its signature, and the answers about it. A feed that 1.0.0 reads is read by every 1.x.
- **The public API** of `pnk`, `pnk-format`, `pnk-profile`, `pnk-patchops` and `pnk-keys`: names, signatures and what they do, the JSON of `pnk::ops`,
  and the `code` of an error. Its text is for people and can change, but the one of
  `needs_newer_app` keeps its start, `the kit needs a newer app, <min_app> or later`: an app reads the version from it.
- **The same bytes**: an unchanged `game.tsv` converts to the same `runtime.toml`, and the same files pack to the same archive.

A 1.x release can add:

- optional keys and fields. A reader from before them ignores them, and a file without them means what it meant.
- words, such as another `status` of a game version or another role of a key ([What a reader does with what it does not know](#what-a-reader-does-with-what-it-does-not-know)).
- `game.tsv` keys, functions, fields of public structs and variants of public enums. The types are `#[non_exhaustive]`: make one with its `new` or
  `default` and set the fields, and give a `match` a `_` arm.
- a refusal of input that would harm a device or a player.

### What a reader does with what it does not know

| In | Unknown | The reader |
|---|---|---|
| `kit.toml` | `status` of a game version | takes it as `untested` |
| `kit.toml` | `engine`; `impact` of a module | takes them as `unknown` and as `code`, the most there is to build |
| `compat.toml` | a grade, a confidence, a severity, a feature's word | keeps it as unknown |
| `runtime.toml` | a driver in `[driver_overrides]` | leaves its rows without effect |
| `delegations.toml` | the role of an entry | leaves out that entry only (`DelegationsDoc::skipped_roles`) |
| `kit.cert` | the role | gives no trust for it |
| `feed.json` | a group of GPUs or a kind of driver | keeps it as text |
| `feed.json` | an entry it cannot read | leaves out that entry and names it in `skipped` |
| the kit | a module, a way to find shaders, a kind of patch or anchor, a `mem_mode`, an `arch` | refuses the kit. With `[abi] needs` the error's code is `needs_newer_app` |

So a kit that uses something new has to name a feature of the app in `[abi] needs`. `unknown_words` lists the words a kit's writer should hear of;
`kitctl check` of peanuts-kits refuses them.

### What decides whether a kit runs

`[abi] needs` against the features of the app, and `engine_baseline` against the app's window of epochs. `core_api`, `profile_schema` and
`shader_chain` are for people and tools: no reader refuses a kit for them. `min_app` is what a player is told, and it decides only in a feed entry
from before `needs`.

`profile/patches.tsv` changes the game's code like a raw cut, and no capability names it. This library carries it as data. The rule is the app's:
only a signed kit may bring one that differs from the app's own.

### What trust a signature gives

| Signed by | Tier |
|---|---|
| a key with the role `official_catalog` or `trusted_ci` | official |
| a key with the role `maintainer` | trusted creator |
| any other key, or none | local |

It is the same whether `delegations.toml` or a `kit.cert` in the kit names the role. A `kit.cert` only adds trust: one that expired, is for another
title or cannot be read changes nothing for a key the reader knows. A revoked key is refused in every case.

### How far a game was tried

The feed says it for each game version of a kit (`builds`), and for each GPU and kind of driver someone tried it on (`gpus`). It comes out of test
reports, `[[device_reports]]` in the `tests.toml` of the kit's catalog (`pnk-tests/1`). They are no part of the kit, so a new report is no new version.

| Status | A report says it when |
|---|---|
| `verified` | the game was played, on exactly this version of the kit, for at least 10 minutes, and the log is linked |
| `supported` | it was played: `perfect`, `playable` or `ingame` |
| `experimental` | it started: `menus` or `boots` |
| `broken` | it does not run: `broken` |
| `untested` | there is no report |

For one GPU and driver the newest report decides when it says `broken`, otherwise the best one. A game version has the best status of all its GPUs.
A report of a later version of the kit does not count for an earlier one. In a kit from a file, `status` in `kit.toml` is all there is.

`gpu_name` gives a GPU one name and its group, however the phone writes it. `driver_kind_of_id` and `driver_kind` give the kind of a driver, by its
`VkDriverId` or by a text. An app that writes a report and the tool that reads it use the same functions.

### One reading of an archive

Every part of a path is ASCII letters, digits, `.`, `_` and `-`, without a dot at the end, and no two paths differ only in upper and lower case. The
entries follow each other without a gap in the order of the directory, with no extra fields, comments, flags or sizes behind the data. A `.toml` file has
at most 1 MiB. `build_pnk_zip` writes such archives. Many ZIP tools do not.

`profile.bin` is not a format to keep or send: the version that wrote it reads it.

Changes are in [CHANGELOG.md](CHANGELOG.md). A program names the tag it builds with, `tag = "v1.1.0"`, or its commit.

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
