// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 davdxpx

//! `pnk-keys` CLI: creates encrypted signing keys and maintains the signed public trust documents.

#![deny(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use pnk_format::DelegationRole;
use pnk_keys::{Grant, KdfParams, KeyKind, MIN_PASSPHRASE_LEN, Result, TrustDir, add_days, fingerprint, today_utc};
use zeroize::Zeroizing;

const PASS_FILE_ENV: &str = "PNK_KEYS_PASSPHRASE_FILE";
const NEW_PASS_FILE_ENV: &str = "PNK_KEYS_NEW_PASSPHRASE_FILE";

#[derive(Parser)]
#[command(
    name = "pnk-keys",
    version,
    about = "Manage signing keys and signed trust documents for .pnk build kits",
    long_about = "Manage signing keys and signed trust documents for .pnk build kits.\n\n\
        A trust folder holds public/ (root_keys.toml, delegations.toml, revocations.toml, issued.toml) \
        and private/ (passphrase-encrypted *.key files, never committed).\n\n\
        Passphrases are read from the terminal without echo. For automated tests only, \
        PNK_KEYS_PASSPHRASE_FILE (and PNK_KEYS_NEW_PASSPHRASE_FILE for new passphrases) may point at a \
        file whose first line is the passphrase."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new trust folder with public/, private/, .gitignore and README.md.
    Init { dir: PathBuf },
    /// Root key commands. Root keys only sign delegations, revocations and kit certificates.
    Root {
        #[command(subcommand)]
        cmd: RootCmd,
    },
    /// Signing key commands. Signing keys sign kits and feeds once a root key authorized them.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Authorize a signing key in delegations.toml and re-sign the document with a root key.
    Delegate {
        dir: PathBuf,
        /// Name of the root key in private/.
        #[arg(long)]
        root: String,
        /// Key name in private/, or the key's Ed25519 public key (64 hex or base64).
        #[arg(long)]
        key: String,
        /// official_catalog, trusted_ci or maintainer.
        #[arg(long, value_parser = parse_role)]
        role: DelegationRole,
        /// Restrict to a 16-hex-digit title id; repeat for several. Omit for all titles.
        #[arg(long = "title")]
        titles: Vec<String>,
        /// Allow every title when replacing a delegation that was limited to some titles.
        #[arg(long, conflicts_with = "titles")]
        all_titles: bool,
        /// Validity in days from today (default 365).
        #[arg(long, conflicts_with = "until")]
        days: Option<u32>,
        /// Last valid day (YYYY-MM-DD, UTC).
        #[arg(long)]
        until: Option<String>,
        /// Free-text note stored in the delegation.
        #[arg(long)]
        note: Option<String>,
    },
    /// Issue an inline kit.cert (pnk-cert/1) for a signing key, signed by a root key.
    Cert {
        dir: PathBuf,
        #[arg(long)]
        root: String,
        /// Key name in private/, or the key's Ed25519 public key (64 hex or base64).
        #[arg(long)]
        key: String,
        #[arg(long, value_parser = parse_role)]
        role: DelegationRole,
        #[arg(long = "title")]
        titles: Vec<String>,
        /// Validity in days from today.
        #[arg(long, default_value_t = 365)]
        days: u32,
        /// Output file; must not exist yet.
        #[arg(long)]
        out: PathBuf,
    },
    /// Revoke a delegated key: add it to revocations.toml (dated today) and drop its delegation.
    Revoke {
        dir: PathBuf,
        #[arg(long)]
        root: String,
        /// 16 lower-case hex digit key id (see `pnk-keys list`).
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Show root keys, delegations (with days left and revocation state), revocations and certificates.
    List { dir: PathBuf },
    /// Verify every public document and key file; exits non-zero on any problem.
    Verify { dir: PathBuf },
    /// Sign an unsigned UTF-8 LF TOML file (feeds and other signed documents) in place.
    Sign {
        dir: PathBuf,
        /// Key name in private/.
        #[arg(long)]
        key: String,
        file: PathBuf,
    },
    /// Verify, then copy root_keys.toml, delegations.toml and revocations.toml for bundling into the app.
    Export {
        dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Re-encrypt a key file under a new passphrase.
    RotatePassphrase {
        dir: PathBuf,
        #[arg(long)]
        name: String,
    },
}

#[derive(Subcommand)]
enum RootCmd {
    /// Create a root key, store it encrypted and add its public key to public/root_keys.toml.
    New {
        dir: PathBuf,
        #[arg(long, default_value = "peanuts-root")]
        name: String,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Create an encrypted signing key.
    New {
        dir: PathBuf,
        #[arg(long)]
        name: String,
    },
}

fn parse_role(s: &str) -> std::result::Result<DelegationRole, String> {
    DelegationRole::parse(s).ok_or_else(|| "expected official_catalog, trusted_ci or maintainer".to_string())
}

fn read_pass_file(var: &str) -> Option<Result<Zeroizing<String>>> {
    let path = std::env::var_os(var)?;
    Some(
        fs::read_to_string(&path)
            .map(Zeroizing::new)
            .map(|all| Zeroizing::new(all.lines().next().unwrap_or_default().to_string()))
            .map_err(|e| format!("{var}: {e}")),
    )
}

fn prompt(label: &str) -> Result<Zeroizing<String>> {
    rpassword::prompt_password(label)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read passphrase: {e}"))
}

fn ask_existing(what: &str) -> Result<Zeroizing<String>> {
    read_pass_file(PASS_FILE_ENV).unwrap_or_else(|| prompt(&format!("Passphrase for {what}: ")))
}

fn ask_new(what: &str, env: &str) -> Result<Zeroizing<String>> {
    let pass = match read_pass_file(env) {
        Some(p) => p?,
        None => {
            let first = prompt(&format!(
                "New passphrase for {what} (min {MIN_PASSPHRASE_LEN} characters): "
            ))?;
            if *first != *prompt("Repeat passphrase: ")? {
                return Err("passphrases do not match".to_string());
            }
            first
        }
    };
    if pass.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(format!("passphrase must be at least {MIN_PASSPHRASE_LEN} characters"));
    }
    Ok(pass)
}

fn grant(
    dir: &TrustDir,
    key: &str,
    role: DelegationRole,
    titles: Vec<String>,
    until: String,
    note: Option<String>,
) -> Result<Grant> {
    Ok(Grant {
        pubkey: dir.resolve_pubkey(key)?,
        role,
        title_ids: titles,
        valid_from: today_utc(),
        expires_at: until,
        note,
    })
}

fn create_key(dir: &Path, name: &str, kind: KeyKind) -> Result<()> {
    let td = TrustDir::open(dir)?;
    let pass = ask_new(&format!("{} key '{name}'", kind.as_str()), PASS_FILE_ENV)?;
    let kf = td.create_key(name, kind, &pass, KdfParams::default(), &today_utc())?;
    println!("Created {} key '{name}'", kind.as_str());
    println!("  key id:      {}", kf.key_id);
    println!("  fingerprint: {}", fingerprint(&kf.pubkey));
    Ok(())
}

fn run(cli: Cli) -> Result<ExitCode> {
    let today = today_utc();
    match cli.cmd {
        Cmd::Init { dir } => {
            TrustDir::init(&dir)?;
            println!("Initialized trust folder {}", dir.display());
        }
        Cmd::Root {
            cmd: RootCmd::New { dir, name },
        } => create_key(&dir, &name, KeyKind::Root)?,
        Cmd::Key {
            cmd: KeyCmd::New { dir, name },
        } => create_key(&dir, &name, KeyKind::Signing)?,
        Cmd::Delegate {
            dir,
            root,
            key,
            role,
            titles,
            all_titles,
            days,
            until,
            note,
        } => {
            let td = TrustDir::open(&dir)?;
            let until = match until {
                Some(u) => u,
                None => add_days(&today, i64::from(days.unwrap_or(365)))?,
            };
            let g = grant(&td, &key, role, titles, until, note)?;
            for line in td.plan_delegation(&g, all_titles)? {
                println!("{line}");
            }
            let pass = ask_existing(&format!("root key '{root}'"))?;
            let e = td.delegate(&root, &pass, &g, all_titles, &today)?;
            println!(
                "Delegated {} as {} until {}",
                e.key_id,
                e.role.as_str(),
                e.expires_at.unwrap_or_default()
            );
        }
        Cmd::Cert {
            dir,
            root,
            key,
            role,
            titles,
            days,
            out,
        } => {
            let td = TrustDir::open(&dir)?;
            if out.exists() {
                return Err(format!("{} already exists", out.display()));
            }
            let g = grant(&td, &key, role, titles, add_days(&today, i64::from(days))?, None)?;
            let pass = ask_existing(&format!("root key '{root}'"))?;
            let cert = td.issue_cert(&root, &pass, &g, &today)?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out)
                .and_then(|mut f| f.write_all(&cert))
                .map_err(|e| format!("{}: {e}", out.display()))?;
            println!("Wrote {} (valid until {})", out.display(), g.expires_at);
        }
        Cmd::Revoke {
            dir,
            root,
            key_id,
            reason,
        } => {
            let td = TrustDir::open(&dir)?;
            let pass = ask_existing(&format!("root key '{root}'"))?;
            let removed = td.revoke(&root, &pass, &key_id, reason.as_deref(), &today)?;
            println!(
                "Revoked {key_id}{}",
                if removed { " and removed its delegation" } else { "" }
            );
        }
        Cmd::List { dir } => print!("{}", TrustDir::open(&dir)?.list(&today)?),
        Cmd::Verify { dir } => {
            let report = TrustDir::open(&dir)?.verify(&today);
            for n in &report.notes {
                println!("ok:      {n}");
            }
            for w in &report.warnings {
                println!("warning: {w}");
            }
            for p in &report.problems {
                println!("PROBLEM: {p}");
            }
            if !report.problems.is_empty() {
                return Ok(ExitCode::FAILURE);
            }
            println!("Trust folder verified.");
        }
        Cmd::Sign { dir, key, file } => {
            let td = TrustDir::open(&dir)?;
            let pass = ask_existing(&format!("key '{key}'"))?;
            let kid = td.sign_file(&key, &pass, &file)?;
            println!("Signed {} with {kid}", file.display());
        }
        Cmd::Export { dir, out } => {
            for p in TrustDir::open(&dir)?.export(&out, &today)? {
                println!("Exported {}", p.display());
            }
        }
        Cmd::RotatePassphrase { dir, name } => {
            let td = TrustDir::open(&dir)?;
            let old = ask_existing(&format!("key '{name}' (current)"))?;
            // Fail on a wrong current passphrase before asking for the new one twice.
            td.load_key(&name)?.unseal(&old)?;
            let new = ask_new(&format!("key '{name}'"), NEW_PASS_FILE_ENV)?;
            td.rotate_passphrase(&name, &old, &new, KdfParams::default())?;
            println!("Passphrase changed for key '{name}'");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
