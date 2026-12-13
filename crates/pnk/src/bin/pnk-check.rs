// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 davdxpx igawa6

//! `pnk-check` CLI for inspecting, installing, compiling profiles, diffing `.pnk` v1 archives,
//! and verifying signed delegation/revocation/certificate manifests.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use pnk::{compile_profile_file, diff_kit_impact_files, error_json, install_kit_file, probe_kit_file, to_json_string};
use pnk_format::{
    MAX_MANIFEST_BYTES, PnkError, TrustPolicy, key_id_hex, parse_and_verify_delegations, parse_and_verify_kit_cert,
    parse_and_verify_revocations, parse_ed25519_pubkey, parse_root_keys_bytes,
};
use serde::Serialize;

fn usage() -> &'static str {
    "Usage:
  pnk-check probe <kit.pnk> [--root-key <hex_or_toml>] [--date <YYYY-MM-DD>]
  pnk-check install <kit.pnk> <dest_dir> [--allow-tier2]
  pnk-check compile-profile <runtime.toml> <out_profile.bin> [--baseline <u32>]
  pnk-check diff-impact <kit.pnk> <current_pack_dir>
  pnk-check verify-delegations <delegations.toml> <root_pub_hex_or_toml>
  pnk-check verify-revocations <revocations.toml> <root_pub_hex_or_toml>
  pnk-check verify-cert <kit.cert> <root_pub_hex_or_toml>"
}

#[derive(Serialize)]
struct DelegationItemDto {
    key_id: String,
    role: String,
    scope_title_ids: Vec<String>,
    valid_from: Option<String>,
    expires_at: Option<String>,
}

#[derive(Serialize)]
struct VerifyDelegationsResult {
    ok: bool,
    count: usize,
    signed_by_root_key_ids: Vec<String>,
    delegations: Vec<DelegationItemDto>,
}

#[derive(Serialize)]
struct RevocationItemDto {
    key_id: String,
    revoked_on: Option<String>,
    reason: Option<String>,
}

#[derive(Serialize)]
struct VerifyRevocationsResult {
    ok: bool,
    count: usize,
    signed_by_root_key_ids: Vec<String>,
    revocations: Vec<RevocationItemDto>,
}

#[derive(Serialize)]
struct VerifyCertResult {
    ok: bool,
    delegated_key_id: String,
    role: String,
    scope_title_ids: Vec<String>,
    valid_from: Option<String>,
    expires_at: Option<String>,
    signed_by_root_key_id: String,
}

fn read_manifest_file(path: &Path, context: &str) -> Result<Vec<u8>, PnkError> {
    let meta = fs::metadata(path).map_err(|e| PnkError::new("io", format!("{context} ({}): {e}", path.display())))?;
    if !meta.is_file() {
        return Err(PnkError::new(
            "io",
            format!("{context} ({}): not a regular file", path.display()),
        ));
    }
    if meta.len() > MAX_MANIFEST_BYTES as u64 {
        return Err(PnkError::new(
            "size",
            format!("{context} ({}) exceeds {MAX_MANIFEST_BYTES} byte limit", path.display()),
        ));
    }
    fs::read(path).map_err(|e| PnkError::new("io", format!("{context} ({}): {e}", path.display())))
}

fn load_root_keys(arg: &str) -> Result<HashMap<String, [u8; 32]>, PnkError> {
    if let Ok(pk) = parse_ed25519_pubkey(arg.trim(), "root_key") {
        return Ok(HashMap::from([(key_id_hex(&pk), pk)]));
    }
    let bytes = read_manifest_file(Path::new(arg), "root_keys")?;
    parse_root_keys_bytes(&bytes)
}

fn run() -> Result<String, PnkError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return Err(PnkError::new("usage", usage()));
    }
    let mut policy = TrustPolicy::default();
    match args[0].as_str() {
        "probe" => {
            if args.len() < 2 {
                return Err(PnkError::new("usage", usage()));
            }
            let mut idx = 2usize;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--root-key" => {
                        let val = args.get(idx + 1).ok_or_else(|| PnkError::new("usage", usage()))?;
                        policy.root_keys.extend(load_root_keys(val)?);
                        idx += 2;
                    }
                    "--date" => {
                        let val = args.get(idx + 1).ok_or_else(|| PnkError::new("usage", usage()))?;
                        policy.now_utc_date = Some(val.clone());
                        idx += 2;
                    }
                    _ => return Err(PnkError::new("usage", usage())),
                }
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
        "verify-delegations" => {
            if args.len() != 3 {
                return Err(PnkError::new("usage", usage()));
            }
            let bytes = read_manifest_file(Path::new(&args[1]), "verify_delegations")?;
            let root_keys = load_root_keys(&args[2])?;
            let doc = parse_and_verify_delegations(&bytes, &root_keys, &HashSet::new())?;
            to_json_string(&VerifyDelegationsResult {
                ok: true,
                count: doc.entries.len(),
                signed_by_root_key_ids: doc.signed_by_root_key_ids,
                delegations: doc
                    .entries
                    .into_iter()
                    .map(|e| DelegationItemDto {
                        key_id: e.key_id,
                        role: e.role.as_str().to_string(),
                        scope_title_ids: e.scope_title_ids,
                        valid_from: e.valid_from,
                        expires_at: e.expires_at,
                    })
                    .collect(),
            })
        }
        "verify-revocations" => {
            if args.len() != 3 {
                return Err(PnkError::new("usage", usage()));
            }
            let bytes = read_manifest_file(Path::new(&args[1]), "verify_revocations")?;
            let root_keys = load_root_keys(&args[2])?;
            let doc = parse_and_verify_revocations(&bytes, &root_keys, &HashSet::new())?;
            to_json_string(&VerifyRevocationsResult {
                ok: true,
                count: doc.entries.len(),
                signed_by_root_key_ids: doc.signed_by_root_key_ids,
                revocations: doc
                    .entries
                    .into_iter()
                    .map(|e| RevocationItemDto {
                        key_id: e.key_id,
                        revoked_on: e.revoked_on,
                        reason: e.reason,
                    })
                    .collect(),
            })
        }
        "verify-cert" => {
            if args.len() != 3 {
                return Err(PnkError::new("usage", usage()));
            }
            let bytes = read_manifest_file(Path::new(&args[1]), "verify_cert")?;
            let root_keys = load_root_keys(&args[2])?;
            let cert = parse_and_verify_kit_cert(&bytes, &root_keys, &HashSet::new())?;
            to_json_string(&VerifyCertResult {
                ok: true,
                delegated_key_id: cert.delegated_key_id,
                role: cert.role.as_str().to_string(),
                scope_title_ids: cert.scope_title_ids,
                valid_from: cert.valid_from,
                expires_at: cert.expires_at,
                signed_by_root_key_id: cert.signed_by_root_key_id,
            })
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
