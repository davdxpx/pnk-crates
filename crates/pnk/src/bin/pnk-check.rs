// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 davdxpx igawa6

//! `pnk-check` CLI for inspecting, installing, compiling profiles, and diffing `.pnk` v1 archives.

use std::path::Path;
use std::process::ExitCode;

use pnk::{compile_profile_file, diff_kit_impact_files, error_json, install_kit_file, probe_kit_file, to_json_string};
use pnk_format::{PnkError, TrustPolicy};

fn usage() -> &'static str {
    "Usage:
  pnk-check probe <kit.pnk>
  pnk-check install <kit.pnk> <dest_dir> [--allow-tier2]
  pnk-check compile-profile <runtime.toml> <out_profile.bin> [--baseline <u32>]
  pnk-check diff-impact <kit.pnk> <current_pack_dir>"
}

fn run() -> Result<String, PnkError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return Err(PnkError::new("usage", usage()));
    }
    let policy = TrustPolicy::default();
    match args[0].as_str() {
        "probe" => {
            if args.len() != 2 {
                return Err(PnkError::new("usage", usage()));
            }
            let res = probe_kit_file(Path::new(&args[1]), &policy, None)?;
            to_json_string(&res)
        }
        "install" => {
            if args.len() < 3 || args.len() > 4 {
                return Err(PnkError::new("usage", usage()));
            }
            let allow_tier2 = args.get(3).map(String::as_str) == Some("--allow-tier2");
            if args.len() == 4 && !allow_tier2 {
                return Err(PnkError::new("usage", usage()));
            }
            let res = install_kit_file(Path::new(&args[1]), Path::new(&args[2]), &policy, allow_tier2)?;
            to_json_string(&res)
        }
        "compile-profile" => {
            if args.len() != 3 && args.len() != 5 {
                return Err(PnkError::new("usage", usage()));
            }
            let baseline = if args.len() == 5 {
                if args[3] != "--baseline" {
                    return Err(PnkError::new("usage", usage()));
                }
                let val: u32 = args[4]
                    .parse()
                    .map_err(|_| PnkError::new("usage", "baseline must be an unsigned 32-bit integer"))?;
                Some(val)
            } else {
                None
            };
            let res = compile_profile_file(Path::new(&args[1]), Path::new(&args[2]), baseline)?;
            to_json_string(&res)
        }
        "diff-impact" => {
            if args.len() != 3 {
                return Err(PnkError::new("usage", usage()));
            }
            let res = diff_kit_impact_files(Path::new(&args[1]), Path::new(&args[2]), &policy)?;
            to_json_string(&res)
        }
        _ => Err(PnkError::new("usage", usage())),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", error_json(&err));
            ExitCode::FAILURE
        }
    }
}
