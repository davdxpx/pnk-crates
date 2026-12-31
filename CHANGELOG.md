# Changelog

Versions follow [Semantic Versioning](https://semver.org). What stays the same within 1.x is in the [README](README.md#what-1x-promises).

## 1.1.0 (2026-12-31)

- `game.tsv`: the keys `ram_saver`, `dlss_standin`, `link_play`, `nro_build`, `fs_nan_zero`, `skip_layers`, `mesh_occlusion`, `scene_scale_palette`,
  `scene_output`, `scene_scale`, `res_preset` and `res_preset_from` convert to optional parts of `runtime.toml`. `code_word` and `fps_plan_120` convert
  to `CodeDisplayMigrationData`, and the second value of `guest_vulkan` is kept as `guest_vulkan_mode`.
- `runtime.toml` also holds the rows of `mesh_prepass_cut`, `mesh_vegetation_cut` and `romfs_substitute`, `value=` and `default=` of an `option` row, and
  the `feature.` terms of a `recommend` row.
- A `recommend` row can name several settings. `[[driver_rules.actions]]` lists them where `recommend`, `set_option` and `set_policy` cannot hold them
  all. Every other row keeps its bytes.
- `patch-ops/1`: the operations `frame_step`, `code_word` and `obs_action`.
- `game.tsv`: the key `arch` (`32` or `64`, `64` without it) converts to `[metadata] arch` of `runtime.toml`, and a `build` row can say it for one game
  version (`arch=32`). Nothing is written for 64-bit games, so their `runtime.toml` keeps its bytes. A kit for a 32-bit game names the app feature
  `arch.arm32` in `[abi] needs`.

## 1.0.0 (2026-12-24)

The first stable version. Since the commit Peanuts Native 0.2.3 was developed with (16a0e99):

- The feed and the probe report say how far each game version of a kit was played: `builds`, from `[builds."<version>"] status` in `kit.toml`. A feed
  without the field is read as before, and a status this library does not know counts as `untested`.
- How far a game was tried is also said by GPU and kind of driver: `gpus` in each of `builds`, with the status `broken` for a game that does not run
  there. `KitBuild::from_reports` works it out from test reports (`parse_test_reports`, `pnk-tests/1`), and `gpu_name`, `driver_kind` and
  `driver_kind_of_id` name GPUs and drivers alike in the app and in the catalog.
- `game.tsv`: the keys `d16_pass_end`, `option_group`, `tail_declared_sizes` and `tail_release` convert.
- `KitManifest::build_order` keeps the order of `[builds]`. `BuildStatus::parse` and `BuildStatus::as_str` are public.
- What a later version may add no longer breaks this one: unknown words in `kit.toml` and `compat.toml`, unknown roles in `delegations.toml`, unreadable
  feed entries. The README lists what a reader does with each. `needs_newer_app` is the code of a kit that needs more than this library knows.
- A `kit.cert` with the role `maintainer` gives the tier trusted creator, as `delegations.toml` does. It gave official.
- A `kit.cert` that cannot be used no longer blocks a kit whose key is known.
- Versions order as in SemVer, with pre-releases and any count of numbers. A feed with odd versions could stop the reader.
- An archive has one reading: plain names, no gaps, comments, extra fields or data descriptors, `.toml` files up to 1 MiB.
- `diff_kits` reports changes of `kit.toml`'s own tables: baseline and holds, capabilities, and what a game version is built from. A changed `status` or
  `needs` alone asks for nothing to be built.
- `PnkFeedManifest::serial` and the answer's `serial`: a number that grows with every feed.
- `parse_runtime_config` knows every engine family `convert_game_tsv` writes. It refused 66 of the 282 converted profiles.
- The API is ready to grow: public types are `#[non_exhaustive]` with constructors, the modules and TOML types behind them are private, and
  `compare_versions`, `unknown_words`, `max_entry_bytes` and `is_valid_entry_path` are public.
- The tests run on Linux and Windows, and all 282 game profiles of Peanuts Native convert in each run.
