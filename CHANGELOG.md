# Changelog

Versions follow [Semantic Versioning](https://semver.org). What stays the same within 1.x is in the [README](README.md#what-1x-promises).

## 1.0.0 (not released yet)

The first stable version. Since the commit Peanuts Native 0.2.3 was developed with (16a0e99):

- The feed and the probe report say how far each game version of a kit was played: `builds`, from `[builds."<version>"] status` in `kit.toml`. A feed
  without the field is read as before, and a status this library does not know counts as `untested`.
- `game.tsv`: the keys `d16_pass_end`, `option_group`, `tail_declared_sizes` and `tail_release` convert.
- `KitManifest::build_order` keeps the order of `[builds]`. `BuildStatus::parse` and `BuildStatus::as_str` are public.
- `PnkFeedEntry` and `OlderKit` have a default.
- The tests run on Linux and Windows, and all 282 game profiles of Peanuts Native convert in each run.
