// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 davdxpx

//! Key and trust management for `.pnk` build kits.
//!
//! Manages a trust folder with encrypted Ed25519 secret keys (`private/*.key`, `pnk-key/1`) and the
//! public documents the app bundles: `root_keys.toml`, the root-signed `delegations.toml` and
//! `revocations.toml`, plus an unsigned `issued.toml` log. Every signed document is parsed back with the
//! `pnk-format` verifiers before it is written, so the tool cannot emit a file the app would refuse.

#![deny(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use pnk_format::{
    DelegationEntry, DelegationRole, DelegationsDoc, PnkError, RevocationEntry, RevocationsDoc, check_date_window,
    format_delegations_toml, format_revocations_toml, is_valid_utc_date, key_id_hex, parse_and_verify_delegations,
    parse_and_verify_kit_cert, parse_and_verify_revocations, parse_ed25519_pubkey, parse_root_keys_bytes, sha256_hex,
    sign_kit_cert, sign_signed_toml, verify_signed_toml,
};
use toml::Value;
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, String>;

pub const KEY_FORMAT: &str = "pnk-key/1";
pub const MIN_PASSPHRASE_LEN: usize = 12;
pub const ROOT_KEYS: &str = "root_keys.toml";
pub const DELEGATIONS: &str = "delegations.toml";
pub const REVOCATIONS: &str = "revocations.toml";
pub const ISSUED: &str = "issued.toml";
/// Delegations expiring within this many days are reported by `verify`.
pub const EXPIRY_WARN_DAYS: i64 = 30;

const SIG_PREFIX: &str = "# mncf-signature: ";

fn pe(e: PnkError) -> String {
    e.to_string()
}

fn io_err(path: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

// ---------------------------------------------------------------------------------------------
// Dates (UTC, YYYY-MM-DD)

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Formats a day count since 1970-01-01 as `YYYY-MM-DD`.
pub fn days_to_date(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Parses a strict `YYYY-MM-DD` date into a day count since 1970-01-01.
pub fn date_to_days(date: &str) -> Result<i64> {
    if !is_valid_utc_date(date) {
        return Err(format!("invalid date {date:?}; expected YYYY-MM-DD"));
    }
    let n = |r: std::ops::Range<usize>| date[r].parse::<i64>().unwrap_or_default();
    Ok(days_from_civil(n(0..4), n(5..7), n(8..10)))
}

/// Today's date in UTC.
pub fn today_utc() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    days_to_date((secs / 86_400) as i64)
}

/// Adds `days` to a `YYYY-MM-DD` date.
pub fn add_days(date: &str, days: i64) -> Result<String> {
    Ok(days_to_date(date_to_days(date)? + days))
}

// ---------------------------------------------------------------------------------------------
// Input checks

/// Key names become file names, so only `[A-Za-z0-9._-]`, 1..=64 chars, not starting with `.`.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !is_windows_device_name(name);
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid key name {name:?}: use 1-64 characters from A-Z a-z 0-9 . _ - (not starting with .)"
        ))
    }
}

fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().to_ascii_lowercase();
    matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || ((stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

fn check_text(label: &str, text: Option<&str>) -> Result<()> {
    match text {
        Some(t) if t.chars().count() > 200 || t.chars().any(char::is_control) => Err(format!(
            "{label} must be at most 200 characters without control characters"
        )),
        _ => Ok(()),
    }
}

fn check_key_id(key_id: &str) -> Result<()> {
    if key_id.len() == 16 && key_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else {
        Err(format!("key id {key_id:?} must be 16 lower-case hex digits"))
    }
}

/// Human-readable fingerprint: the full SHA-256 of the public key in groups of four hex digits.
pub fn fingerprint(pubkey: &[u8; 32]) -> String {
    let hex = sha256_hex(pubkey);
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------------------------
// Encrypted key files (`pnk-key/1`)

/// Argon2id parameters for deriving the key-file encryption key from a passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    /// 256 MiB, 3 passes, 1 lane: roughly a second per unlock on a desktop.
    fn default() -> Self {
        Self {
            m_kib: 256 * 1024,
            t: 3,
            p: 1,
        }
    }
}

impl KdfParams {
    /// Deliberately weak parameters for tests only.
    pub const INSECURE_TEST: Self = Self { m_kib: 64, t: 1, p: 1 };

    fn validate(self) -> Result<Self> {
        // Upper bounds stop a crafted key file from demanding unbounded memory or time.
        let ok = (1..=16).contains(&self.p)
            && (8 * self.p..=4 * 1024 * 1024).contains(&self.m_kib)
            && (1..=64).contains(&self.t);
        if ok {
            Ok(self)
        } else {
            Err(format!("unsupported Argon2id parameters {self:?}"))
        }
    }

    fn derive(self, passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let params = Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|e| format!("Argon2id: {e}"))?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
            .map_err(|e| format!("Argon2id: {e}"))?;
        Ok(out)
    }
}

/// Whether a key may sign trust documents (`root`) or only kits and feeds (`signing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyKind {
    Root,
    Signing,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Signing => "signing",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "root" => Ok(Self::Root),
            "signing" => Ok(Self::Signing),
            _ => Err(format!("unknown key kind {s:?}")),
        }
    }
}

/// A parsed `pnk-key/1` file. The seed stays encrypted until [`KeyFile::unseal`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyFile {
    pub name: String,
    pub kind: KeyKind,
    pub key_id: String,
    pub pubkey: [u8; 32],
    pub created: String,
    pub kdf: KdfParams,
    salt: [u8; 16],
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn decode_fixed<const N: usize>(t: &toml::Table, key: &str) -> Result<[u8; N]> {
    let raw = req(t, key)?;
    STANDARD
        .decode(raw)
        .ok()
        .and_then(|v| <[u8; N]>::try_from(v).ok())
        .ok_or_else(|| format!("key file: {key} must be {N} bytes of base64"))
}

fn req<'a>(t: &'a toml::Table, key: &str) -> Result<&'a str> {
    t.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("key file: missing string field {key}"))
}

fn req_u32(t: &toml::Table, key: &str) -> Result<u32> {
    t.get(key)
        .and_then(Value::as_integer)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| format!("key file: missing integer field {key}"))
}

impl KeyFile {
    /// Encrypts `seed` with a key derived from `passphrase`.
    pub fn seal(
        name: &str,
        kind: KeyKind,
        created: &str,
        seed: &[u8; 32],
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<Self> {
        check_name(name)?;
        if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
            return Err(format!("passphrase must be at least {MIN_PASSPHRASE_LEN} characters"));
        }
        let kdf = kdf.validate()?;
        let pubkey = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let mut kf = Self {
            name: name.to_string(),
            kind,
            key_id: key_id_hex(&pubkey),
            pubkey,
            created: created.to_string(),
            kdf,
            salt: random(),
            nonce: random(),
            ciphertext: Vec::new(),
        };
        let key = kdf.derive(passphrase, &kf.salt)?;
        let aad = kf.aad();
        kf.ciphertext = XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(
                XNonce::from_slice(&kf.nonce),
                Payload {
                    msg: seed,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "encryption failed".to_string())?;
        Ok(kf)
    }

    /// Decrypts the seed. Any wrong passphrase or tampering fails the same way.
    pub fn unseal(&self, passphrase: &str) -> Result<Zeroizing<[u8; 32]>> {
        let key = self.kdf.derive(passphrase, &self.salt)?;
        let aad = self.aad();
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new(key.as_ref().into())
                .decrypt(
                    XNonce::from_slice(&self.nonce),
                    Payload {
                        msg: &self.ciphertext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| {
                    format!(
                        "cannot unlock key '{}': wrong passphrase or damaged key file",
                        self.name
                    )
                })?,
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        if plain.len() != 32 {
            return Err(format!("key '{}': decrypted seed has the wrong length", self.name));
        }
        seed.copy_from_slice(&plain);
        if SigningKey::from_bytes(&seed).verifying_key().to_bytes() != self.pubkey {
            return Err(format!(
                "key '{}': seed does not match the stored public key",
                self.name
            ));
        }
        Ok(seed)
    }

    // Binds kind, key id and public key to the ciphertext so none of them can be swapped.
    fn aad(&self) -> String {
        format!(
            "{KEY_FORMAT}\n{}\n{}\n{}\n",
            self.kind.as_str(),
            self.key_id,
            STANDARD.encode(self.pubkey)
        )
    }

    pub fn to_toml(&self) -> String {
        format!(
            "format = \"{KEY_FORMAT}\"\n\
             name = \"{}\"\n\
             kind = \"{}\"\n\
             key_id = \"{}\"\n\
             pubkey = \"{}\"\n\
             created = \"{}\"\n\
             kdf = \"argon2id\"\n\
             kdf_m_kib = {}\n\
             kdf_t = {}\n\
             kdf_p = {}\n\
             salt = \"{}\"\n\
             cipher = \"xchacha20poly1305\"\n\
             nonce = \"{}\"\n\
             ciphertext = \"{}\"\n",
            self.name,
            self.kind.as_str(),
            self.key_id,
            STANDARD.encode(self.pubkey),
            self.created,
            self.kdf.m_kib,
            self.kdf.t,
            self.kdf.p,
            STANDARD.encode(self.salt),
            STANDARD.encode(self.nonce),
            STANDARD.encode(&self.ciphertext),
        )
    }

    pub fn parse(text: &str) -> Result<Self> {
        let t: toml::Table = toml::from_str(text).map_err(|e| format!("key file: {e}"))?;
        if req(&t, "format")? != KEY_FORMAT {
            return Err(format!("key file: expected format = {KEY_FORMAT:?}"));
        }
        if req(&t, "kdf")? != "argon2id" || req(&t, "cipher")? != "xchacha20poly1305" {
            return Err("key file: unsupported kdf or cipher".to_string());
        }
        let name = req(&t, "name")?.to_string();
        check_name(&name)?;
        let pubkey = parse_ed25519_pubkey(req(&t, "pubkey")?, "key file pubkey").map_err(pe)?;
        let key_id = req(&t, "key_id")?.to_string();
        if key_id != key_id_hex(&pubkey) {
            return Err("key file: key_id does not match pubkey".to_string());
        }
        let ciphertext = STANDARD
            .decode(req(&t, "ciphertext")?)
            .map_err(|_| "key file: ciphertext is not base64".to_string())?;
        Ok(Self {
            name,
            kind: KeyKind::parse(req(&t, "kind")?)?,
            key_id,
            pubkey,
            created: req(&t, "created")?.to_string(),
            kdf: KdfParams {
                m_kib: req_u32(&t, "kdf_m_kib")?,
                t: req_u32(&t, "kdf_t")?,
                p: req_u32(&t, "kdf_p")?,
            }
            .validate()?,
            salt: decode_fixed(&t, "salt")?,
            nonce: decode_fixed(&t, "nonce")?,
            ciphertext,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Trust folder

/// What a delegation or certificate authorizes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Grant {
    pub pubkey: [u8; 32],
    pub role: DelegationRole,
    pub title_ids: Vec<String>,
    pub valid_from: String,
    pub expires_at: String,
    pub note: Option<String>,
}

impl Grant {
    /// A grant for every title, without a note.
    pub fn new(
        pubkey: [u8; 32],
        role: DelegationRole,
        valid_from: impl Into<String>,
        expires_at: impl Into<String>,
    ) -> Self {
        Self {
            pubkey,
            role,
            title_ids: Vec::new(),
            valid_from: valid_from.into(),
            expires_at: expires_at.into(),
            note: None,
        }
    }
}

/// Result of [`TrustDir::verify`]. Any problem means the folder must not be exported.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyReport {
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

#[non_exhaustive]
pub struct TrustDir {
    root: PathBuf,
}

const GITIGNORE: &str =
    "# Secret keys never leave this machine unencrypted and are never committed.\nprivate/\n*.tmp\n";

const DIR_README: &str = "# pnk trust folder\n\n\
Managed by `pnk-keys`. Run `pnk-keys --help` for all commands.\n\n\
- `public/root_keys.toml`: root public keys the app bundles.\n\
- `public/delegations.toml`: signing keys authorized by a root key (signed by root).\n\
- `public/revocations.toml`: revoked key ids (signed by root).\n\
- `public/issued.toml`: unsigned log of every key, delegation, certificate and revocation.\n\
- `private/*.key`: passphrase-encrypted secret keys (`pnk-key/1`). Never commit or upload them.\n\n\
Keep root keys offline. Use `pnk-keys verify` before `pnk-keys export`.\n";

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("out");
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io_err(&tmp))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(io_err(&tmp))?;
    drop(f);
    fs::rename(&tmp, path).map_err(io_err(path))
}

fn write_secret_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(io_err(path))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(io_err(path))
}

fn toml_str(s: &str) -> String {
    Value::String(s.to_string()).to_string()
}

impl TrustDir {
    /// Creates `public/`, `private/`, `.gitignore` and `README.md` in a new or empty folder.
    pub fn init(dir: &Path) -> Result<Self> {
        if dir.join("public").exists() || dir.join("private").exists() {
            return Err(format!("{} already contains a trust folder", dir.display()));
        }
        for sub in ["public", "private"] {
            fs::create_dir_all(dir.join(sub)).map_err(io_err(dir))?;
        }
        fs::write(dir.join(".gitignore"), GITIGNORE).map_err(io_err(dir))?;
        fs::write(dir.join("README.md"), DIR_README).map_err(io_err(dir))?;
        Ok(Self {
            root: dir.to_path_buf(),
        })
    }

    pub fn open(dir: &Path) -> Result<Self> {
        if !dir.join("public").is_dir() || !dir.join("private").is_dir() {
            return Err(format!(
                "{} is not a trust folder (run `pnk-keys init` first)",
                dir.display()
            ));
        }
        Ok(Self {
            root: dir.to_path_buf(),
        })
    }

    pub fn public(&self, file: &str) -> PathBuf {
        self.root.join("public").join(file)
    }

    fn key_path(&self, name: &str) -> PathBuf {
        self.root.join("private").join(format!("{name}.key"))
    }

    /// Generates a fresh key, stores it encrypted, and lists root keys in `root_keys.toml`.
    pub fn create_key(
        &self,
        name: &str,
        kind: KeyKind,
        passphrase: &str,
        kdf: KdfParams,
        today: &str,
    ) -> Result<KeyFile> {
        check_name(name)?;
        let path = self.key_path(name);
        if path.exists() {
            return Err(format!("{} already exists", path.display()));
        }
        let seed = Zeroizing::new(random::<32>());
        let kf = KeyFile::seal(name, kind, today, &seed, passphrase, kdf)?;
        write_secret_new(&path, kf.to_toml().as_bytes())?;
        if kind == KeyKind::Root {
            let roots_path = self.public(ROOT_KEYS);
            let mut text = match fs::read_to_string(&roots_path) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    "# Root public keys for .pnk trust (managed by pnk-keys). Bundle this file with the app.\n\
                     [root_keys]\n"
                        .to_string()
                }
                Err(e) => return Err(io_err(&roots_path)(e)),
            };
            text.push_str(&format!(
                "# {name}, created {today}\n{} = \"{}\"\n",
                kf.key_id,
                STANDARD.encode(kf.pubkey)
            ));
            parse_root_keys_bytes(text.as_bytes()).map_err(pe)?;
            write_atomic(&roots_path, text.as_bytes())?;
        }
        self.log(
            today,
            kind.as_str(),
            &kf.key_id,
            &[("name", Value::String(name.to_string()))],
        )?;
        Ok(kf)
    }

    pub fn load_key(&self, name: &str) -> Result<KeyFile> {
        check_name(name)?;
        let path = self.key_path(name);
        let text = fs::read_to_string(&path).map_err(io_err(&path))?;
        let kf = KeyFile::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if kf.name != name {
            return Err(format!(
                "{}: file name does not match key name {:?}",
                path.display(),
                kf.name
            ));
        }
        Ok(kf)
    }

    /// Rewrites a key file under a new passphrase (and the default KDF parameters given).
    pub fn rotate_passphrase(&self, name: &str, old: &str, new: &str, kdf: KdfParams) -> Result<()> {
        let kf = self.load_key(name)?;
        let seed = kf.unseal(old)?;
        let next = KeyFile::seal(name, kf.kind, &kf.created, &seed, new, kdf)?;
        let path = self.key_path(name);
        let tmp = path.with_extension("key.tmp");
        write_secret_new(&tmp, next.to_toml().as_bytes())?;
        fs::rename(&tmp, &path).map_err(io_err(&path))
    }

    /// Resolves `--key`: a key name in `private/`, or a hex/base64 Ed25519 public key.
    pub fn resolve_pubkey(&self, name_or_pubkey: &str) -> Result<[u8; 32]> {
        if check_name(name_or_pubkey).is_ok() && self.key_path(name_or_pubkey).exists() {
            return Ok(self.load_key(name_or_pubkey)?.pubkey);
        }
        parse_ed25519_pubkey(name_or_pubkey, "--key")
            .map_err(|_| format!("{name_or_pubkey:?} is neither a key name in private/ nor an Ed25519 public key"))
    }

    pub fn root_keys(&self) -> Result<HashMap<String, [u8; 32]>> {
        let path = self.public(ROOT_KEYS);
        let bytes =
            fs::read(&path).map_err(|e| format!("{}: {e} (create one with `pnk-keys root new`)", path.display()))?;
        parse_root_keys_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn read_optional(&self, file: &str) -> Result<Option<Vec<u8>>> {
        let path = self.public(file);
        match fs::read(&path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(&path)(e)),
        }
    }

    /// Verified `revocations.toml`, or an empty document with serial 0 when the file does not exist yet.
    pub fn revocations(&self, roots: &HashMap<String, [u8; 32]>) -> Result<RevocationsDoc> {
        match self.read_optional(REVOCATIONS)? {
            None => Ok(RevocationsDoc::default()),
            Some(b) => {
                parse_and_verify_revocations(&b, roots, &HashSet::new()).map_err(|e| format!("{REVOCATIONS}: {e}"))
            }
        }
    }

    /// Verified `delegations.toml`, or an empty document with serial 0 when the file does not exist yet.
    pub fn delegations(&self, roots: &HashMap<String, [u8; 32]>, revoked: &HashSet<String>) -> Result<DelegationsDoc> {
        match self.read_optional(DELEGATIONS)? {
            None => Ok(DelegationsDoc::default()),
            Some(b) => parse_and_verify_delegations(&b, roots, revoked).map_err(|e| format!("{DELEGATIONS}: {e}")),
        }
    }

    /// [`TrustDir::delegations`] to write it again: refused when it has entries this version would drop.
    fn delegations_to_rewrite(
        &self,
        roots: &HashMap<String, [u8; 32]>,
        revoked: &HashSet<String>,
    ) -> Result<DelegationsDoc> {
        let doc = self.delegations(roots, revoked)?;
        if doc.skipped_roles.is_empty() {
            return Ok(doc);
        }
        Err(format!(
            "{DELEGATIONS} has roles this version does not know ({}): use a newer pnk-keys, this one would drop them",
            doc.skipped_roles.join(", ")
        ))
    }

    fn revoked_set(&self, roots: &HashMap<String, [u8; 32]>) -> Result<HashSet<String>> {
        Ok(self.revocations(roots)?.key_id_set())
    }

    /// Lists what replacing the existing delegation for `grant.pubkey` changes (empty for a new key), and
    /// refuses to widen a title-scoped delegation to all titles unless `all_titles` is set.
    pub fn plan_delegation(&self, grant: &Grant, all_titles: bool) -> Result<Vec<String>> {
        let roots = self.root_keys()?;
        let revoked = self.revoked_set(&roots)?;
        let kid = key_id_hex(&grant.pubkey);
        let doc = self.delegations(&roots, &revoked)?;
        delegation_changes(doc.entries.iter().find(|e| e.key_id == kid), grant, all_titles)
    }

    fn unseal_root(
        &self,
        name: &str,
        passphrase: &str,
        roots: &HashMap<String, [u8; 32]>,
    ) -> Result<(KeyFile, Zeroizing<[u8; 32]>)> {
        let kf = self.load_key(name)?;
        if kf.kind != KeyKind::Root {
            return Err(format!("key '{name}' is not a root key"));
        }
        if !roots.contains_key(&kf.key_id) {
            return Err(format!(
                "root key '{name}' ({}) is not listed in public/{ROOT_KEYS}",
                kf.key_id
            ));
        }
        let seed = kf.unseal(passphrase)?;
        Ok((kf, seed))
    }

    fn write_signed(
        &self,
        file: &str,
        body: &str,
        seed: &[u8; 32],
        check: impl Fn(&[u8]) -> std::result::Result<(), PnkError>,
    ) -> Result<()> {
        let signed = sign_signed_toml(seed, body.as_bytes()).map_err(pe)?;
        check(&signed).map_err(|e| format!("refusing to write {file}: {e}"))?;
        write_atomic(&self.public(file), &signed)
    }

    fn check_grant(
        &self,
        g: &Grant,
        roots: &HashMap<String, [u8; 32]>,
        revoked: &HashSet<String>,
        today: &str,
    ) -> Result<String> {
        check_text("note", g.note.as_deref())?;
        date_to_days(&g.valid_from)?;
        if date_to_days(&g.expires_at)? < date_to_days(today)? {
            return Err(format!("expiry date {} is in the past", g.expires_at));
        }
        let kid = key_id_hex(&g.pubkey);
        if roots.contains_key(&kid) {
            return Err("root keys only sign trust documents; create a separate signing key".to_string());
        }
        if revoked.contains(&kid) {
            return Err(format!("key {kid} is revoked"));
        }
        Ok(kid)
    }

    /// Adds or replaces the delegation for `grant.pubkey` and re-signs `delegations.toml` with the root key.
    pub fn delegate(
        &self,
        root: &str,
        passphrase: &str,
        grant: &Grant,
        all_titles: bool,
        today: &str,
    ) -> Result<DelegationEntry> {
        let roots = self.root_keys()?;
        let revoked = self.revoked_set(&roots)?;
        let kid = self.check_grant(grant, &roots, &revoked, today)?;
        let doc = self.delegations_to_rewrite(&roots, &revoked)?;
        delegation_changes(doc.entries.iter().find(|e| e.key_id == kid), grant, all_titles)?;
        let mut entries = doc.entries;
        let (root_kf, seed) = self.unseal_root(root, passphrase, &roots)?;
        let entry = {
            let mut v = DelegationEntry::new(grant.pubkey, grant.role);
            v.scope_title_ids = grant.title_ids.clone();
            v.valid_from = Some(grant.valid_from.clone());
            v.expires_at = Some(grant.expires_at.clone());
            v.note = grant.note.clone();
            v
        };
        entries.retain(|e| e.key_id != kid);
        entries.push(entry.clone());
        self.write_signed(
            DELEGATIONS,
            &format_delegations_toml(doc.serial + 1, &entries),
            &seed,
            |b| parse_and_verify_delegations(b, &roots, &revoked).map(drop),
        )?;
        self.log_grant(today, "delegation", &kid, grant, &root_kf.key_id)?;
        Ok(entry)
    }

    /// Issues an inline `kit.cert` (`pnk-cert/1`) signed by the root key.
    pub fn issue_cert(&self, root: &str, passphrase: &str, grant: &Grant, today: &str) -> Result<Vec<u8>> {
        let roots = self.root_keys()?;
        let revoked = self.revoked_set(&roots)?;
        let kid = self.check_grant(grant, &roots, &revoked, today)?;
        let (root_kf, seed) = self.unseal_root(root, passphrase, &roots)?;
        let titles: Vec<&str> = grant.title_ids.iter().map(String::as_str).collect();
        let cert = sign_kit_cert(
            &seed,
            &grant.pubkey,
            grant.role,
            &titles,
            Some(&grant.valid_from),
            Some(&grant.expires_at),
        )
        .map_err(pe)?;
        parse_and_verify_kit_cert(&cert, &roots, &revoked).map_err(pe)?;
        self.log_grant(today, "cert", &kid, grant, &root_kf.key_id)?;
        Ok(cert)
    }

    /// Revokes a delegated key: adds it to `revocations.toml` and drops its delegation. Returns whether a
    /// delegation was removed.
    pub fn revoke(
        &self,
        root: &str,
        passphrase: &str,
        key_id: &str,
        reason: Option<&str>,
        today: &str,
    ) -> Result<bool> {
        check_key_id(key_id)?;
        check_text("reason", reason)?;
        let roots = self.root_keys()?;
        if roots.contains_key(key_id) {
            return Err(format!(
                "{key_id} is a root key; remove it from public/{ROOT_KEYS} and ship a new app build instead"
            ));
        }
        let rev_doc = self.revocations(&roots)?;
        let old_revoked = rev_doc.key_id_set();
        if old_revoked.contains(key_id) {
            return Err(format!("{key_id} is already revoked"));
        }
        let del_doc = self.delegations(&roots, &old_revoked)?;
        // The revocation counts by itself. An entry of a role this version does not know would be lost with the rewrite.
        let can_rewrite = del_doc.skipped_roles.is_empty();
        let (mut revs, mut dels) = (rev_doc.entries, del_doc.entries);
        let (root_kf, seed) = self.unseal_root(root, passphrase, &roots)?;

        revs.push({
            let mut v = RevocationEntry::new(key_id.to_string());
            v.revoked_on = Some(today.to_string());
            v.reason = reason.map(str::to_string);
            v
        });
        self.write_signed(
            REVOCATIONS,
            &format_revocations_toml(rev_doc.serial + 1, &revs),
            &seed,
            |b| parse_and_verify_revocations(b, &roots, &HashSet::new()).map(drop),
        )?;
        let before = dels.len();
        dels.retain(|e| e.key_id != key_id);
        let removed = can_rewrite && dels.len() != before;
        if removed {
            let revoked: HashSet<String> = revs.iter().map(|e| e.key_id.clone()).collect();
            self.write_signed(
                DELEGATIONS,
                &format_delegations_toml(del_doc.serial + 1, &dels),
                &seed,
                |b| parse_and_verify_delegations(b, &roots, &revoked).map(drop),
            )?;
        }
        let mut fields = vec![("signed_by", Value::String(root_kf.key_id.clone()))];
        if let Some(r) = reason {
            fields.push(("reason", Value::String(r.to_string())));
        }
        self.log(today, "revocation", key_id, &fields)?;
        Ok(removed)
    }

    /// Appends a `# mncf-signature:` trailer to an unsigned UTF-8 LF TOML file in place.
    pub fn sign_file(&self, key: &str, passphrase: &str, file: &Path) -> Result<String> {
        let bytes = fs::read(file).map_err(io_err(file))?;
        if String::from_utf8_lossy(&bytes)
            .lines()
            .any(|l| l.starts_with(SIG_PREFIX))
        {
            return Err(format!("{} is already signed", file.display()));
        }
        let kf = self.load_key(key)?;
        if kf.kind == KeyKind::Root {
            return Err("root keys only sign trust documents through delegate, cert and revoke".to_string());
        }
        if self.public(ROOT_KEYS).exists() {
            let roots = self.root_keys()?;
            if self.revoked_set(&roots)?.contains(&kf.key_id) {
                return Err(format!("key '{key}' ({}) is revoked", kf.key_id));
            }
        }
        let seed = kf.unseal(passphrase)?;
        let signed = sign_signed_toml(&seed, &bytes).map_err(|e| format!("{}: {e}", file.display()))?;
        verify_signed_toml(
            &signed,
            &HashMap::from([(kf.key_id.clone(), kf.pubkey)]),
            &HashSet::new(),
        )
        .map_err(pe)?;
        write_atomic(file, &signed)?;
        Ok(kf.key_id)
    }

    /// Checks every public document with the `pnk-format` verifiers plus the key files' structure.
    pub fn verify(&self, today: &str) -> VerifyReport {
        let mut r = VerifyReport::default();
        if !self.root.join(".gitignore").is_file() {
            r.warnings
                .push(".gitignore is missing; private/ could be committed by accident".to_string());
        }
        self.verify_key_files(&mut r);
        let roots = match self.root_keys() {
            Ok(k) => k,
            Err(e) => {
                r.problems.push(e);
                return r;
            }
        };
        r.notes.push(format!("{ROOT_KEYS}: {} root key(s)", roots.len()));
        let revoked = match self.revocations(&roots) {
            Ok(doc) => {
                r.notes.push(format!(
                    "{REVOCATIONS}: {} revoked key(s), serial {}",
                    doc.entries.len(),
                    doc.serial
                ));
                doc.key_id_set()
            }
            Err(e) => {
                r.problems.push(e);
                HashSet::new()
            }
        };
        // The revocation set only rejects revoked signers; revoked entries are still returned and reported.
        match self.delegations(&roots, &revoked) {
            Err(e) => r.problems.push(e),
            Ok(doc) => {
                r.notes.push(format!(
                    "{DELEGATIONS}: {} delegation(s), serial {}",
                    doc.entries.len(),
                    doc.serial
                ));
                for d in doc.entries {
                    let who = format!("delegation {} ({})", d.key_id, d.role.as_str());
                    if revoked.contains(&d.key_id) {
                        r.problems.push(format!("{who} is revoked but still delegated"));
                    }
                    if let Err(e) =
                        check_date_window(d.valid_from.as_deref(), d.expires_at.as_deref(), Some(today), &who)
                    {
                        // The app's date-checked parser rejects the whole document, so this blocks export.
                        r.problems
                            .push(format!("{} (renew with `delegate` or remove with `revoke`)", e.message));
                    } else if let Some(left) = d.expires_at.as_deref().and_then(|ea| days_left(ea, today))
                        && left < EXPIRY_WARN_DAYS
                    {
                        r.warnings.push(format!("{who} expires in {left} day(s)"));
                    }
                }
            }
        }
        if let Err(e) = self.issued() {
            r.problems.push(e);
        }
        r
    }

    fn verify_key_files(&self, r: &mut VerifyReport) {
        let dir = self.root.join("private");
        let Ok(rd) = fs::read_dir(&dir) else {
            r.problems.push(format!("{}: cannot read", dir.display()));
            return;
        };
        let mut n = 0;
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("key") {
                continue;
            }
            n += 1;
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
            if let Err(e) = self.load_key(stem) {
                r.problems.push(e);
            }
        }
        r.notes.push(format!("private/: {n} encrypted key file(s)"));
    }

    fn issued(&self) -> Result<Vec<toml::Table>> {
        let Some(bytes) = self.read_optional(ISSUED)? else {
            return Ok(Vec::new());
        };
        let text = String::from_utf8(bytes).map_err(|_| format!("{ISSUED}: not UTF-8"))?;
        let doc: toml::Table = toml::from_str(&text).map_err(|e| format!("{ISSUED}: {e}"))?;
        Ok(doc
            .get("issued")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|v| v.as_table().cloned()).collect())
            .unwrap_or_default())
    }

    /// Plain-text overview of roots, delegations, revocations and issued certificates.
    pub fn list(&self, today: &str) -> Result<String> {
        let roots = self.root_keys()?;
        let rev_doc = self.revocations(&roots)?;
        let revoked = rev_doc.key_id_set();
        let del_doc = self.delegations(&roots, &revoked)?;
        let (revs, dels) = (rev_doc.entries, del_doc.entries);
        let mut out = String::from("Root keys:\n");
        let mut ids: Vec<&String> = roots.keys().collect();
        ids.sort();
        for kid in ids {
            out.push_str(&format!("  {kid}  {}\n", fingerprint(&roots[kid])));
        }
        out.push_str(&format!("\nDelegations (serial {}):\n", del_doc.serial));
        out.push_str(&format!(
            "  {:<16}  {:<16}  {:<10}  {:<10}  {:>9}  {:<7}  scope / note\n",
            "key id", "role", "from", "until", "days left", "revoked"
        ));
        for d in &dels {
            let left = d
                .expires_at
                .as_deref()
                .and_then(|ea| days_left(ea, today))
                .map_or("-".to_string(), |n| n.to_string());
            let scope = scope_text(&d.scope_title_ids);
            out.push_str(&format!(
                "  {:<16}  {:<16}  {:<10}  {:<10}  {:>9}  {:<7}  {scope}{}\n",
                d.key_id,
                d.role.as_str(),
                d.valid_from.as_deref().unwrap_or("-"),
                d.expires_at.as_deref().unwrap_or("-"),
                left,
                if revoked.contains(&d.key_id) { "YES" } else { "no" },
                d.note.as_deref().map(|n| format!(" ({n})")).unwrap_or_default(),
            ));
        }
        out.push_str(&format!("\nRevocations (serial {}):\n", rev_doc.serial));
        for e in &revs {
            out.push_str(&format!(
                "  {}  {}  {}\n",
                e.key_id,
                e.revoked_on.as_deref().unwrap_or("-"),
                e.reason.as_deref().unwrap_or("")
            ));
        }
        out.push_str("\nCertificates issued (from issued.toml):\n");
        let s = |t: &toml::Table, k: &str| t.get(k).and_then(Value::as_str).unwrap_or("-").to_string();
        for t in self.issued()?.iter().filter(|t| s(t, "action") == "cert") {
            let kid = s(t, "key_id");
            out.push_str(&format!(
                "  {kid}  {:<16}  {} .. {}  revoked: {}\n",
                s(t, "role"),
                s(t, "valid_from"),
                s(t, "expires_at"),
                if revoked.contains(&kid) { "YES" } else { "no" }
            ));
        }
        Ok(out)
    }

    /// Verifies the folder and copies the public documents the app bundles into `out`.
    pub fn export(&self, out: &Path, today: &str) -> Result<Vec<PathBuf>> {
        let report = self.verify(today);
        if !report.problems.is_empty() {
            return Err(format!(
                "refusing to export, verify found problems:\n  {}",
                report.problems.join("\n  ")
            ));
        }
        fs::create_dir_all(out).map_err(io_err(out))?;
        let mut written = Vec::new();
        for file in [ROOT_KEYS, DELEGATIONS, REVOCATIONS] {
            let src = self.public(file);
            if src.exists() {
                let dst = out.join(file);
                fs::copy(&src, &dst).map_err(io_err(&dst))?;
                written.push(dst);
            }
        }
        Ok(written)
    }

    fn log_grant(&self, today: &str, action: &str, kid: &str, g: &Grant, root_kid: &str) -> Result<()> {
        let mut fields = vec![
            ("role", Value::String(g.role.as_str().to_string())),
            ("valid_from", Value::String(g.valid_from.clone())),
            ("expires_at", Value::String(g.expires_at.clone())),
            (
                "scope_title_ids",
                Value::Array(g.title_ids.iter().cloned().map(Value::String).collect()),
            ),
            ("signed_by", Value::String(root_kid.to_string())),
        ];
        if let Some(n) = &g.note {
            fields.push(("note", Value::String(n.clone())));
        }
        self.log(today, action, kid, &fields)
    }

    fn log(&self, today: &str, action: &str, key_id: &str, fields: &[(&str, Value)]) -> Result<()> {
        let mut entry = format!(
            "\n[[issued]]\ndate = {}\naction = {}\nkey_id = {}\n",
            toml_str(today),
            toml_str(action),
            toml_str(key_id)
        );
        for (k, v) in fields {
            entry.push_str(&format!("{k} = {v}\n"));
        }
        let path = self.public(ISSUED);
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(io_err(&path))?;
        f.write_all(entry.as_bytes()).map_err(io_err(&path))
    }
}

fn scope_text(ids: &[String]) -> String {
    if ids.is_empty() {
        "all titles".to_string()
    } else {
        ids.join(",")
    }
}

fn delegation_changes(old: Option<&DelegationEntry>, g: &Grant, all_titles: bool) -> Result<Vec<String>> {
    if all_titles && !g.title_ids.is_empty() {
        return Err("--all-titles cannot be combined with --title".to_string());
    }
    let Some(old) = old else {
        return Ok(Vec::new());
    };
    if g.title_ids.is_empty() && !old.scope_title_ids.is_empty() && !all_titles {
        return Err(format!(
            "delegation {} is limited to {}; pass --title to set the scope or --all-titles to allow every title",
            old.key_id,
            old.scope_title_ids.join(",")
        ));
    }
    let mut out = vec![format!("Replacing existing delegation {}:", old.key_id)];
    if old.role != g.role {
        out.push(format!("  role:  {} -> {}", old.role.as_str(), g.role.as_str()));
    }
    if old.scope_title_ids != g.title_ids {
        out.push(format!(
            "  scope: {} -> {}",
            scope_text(&old.scope_title_ids),
            scope_text(&g.title_ids)
        ));
    }
    if old.expires_at.as_deref() != Some(g.expires_at.as_str()) {
        out.push(format!(
            "  until: {} -> {}",
            old.expires_at.as_deref().unwrap_or("-"),
            g.expires_at
        ));
    }
    if out.len() == 1 {
        out.push("  role, scope and expiry unchanged".to_string());
    }
    Ok(out)
}

fn days_left(expires_at: &str, today: &str) -> Option<i64> {
    Some(date_to_days(expires_at).ok()? - date_to_days(today).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_roundtrip_across_leap_years() {
        assert_eq!(days_to_date(0), "1970-01-01");
        assert_eq!(date_to_days("1970-01-01").unwrap(), 0);
        assert_eq!(add_days("2024-02-28", 1).unwrap(), "2024-02-29");
        assert_eq!(add_days("2026-12-17", 365).unwrap(), "2027-12-17");
        assert_eq!(add_days("2000-03-01", -1).unwrap(), "2000-02-29");
        for d in [-1000, 0, 11_000, 20_804, 60_000] {
            assert_eq!(date_to_days(&days_to_date(d)).unwrap(), d);
        }
        assert!(is_valid_utc_date(&today_utc()));
        assert!(date_to_days("2026-02-30").is_err());
    }

    #[test]
    fn names_and_texts_are_restricted() {
        for bad in ["", "../x", "a/b", ".hidden", "a b", "x\\y", "nul", "CON.key", "com1"] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        check_name("peanuts-root_2.v1").unwrap();
        assert!(check_text("note", Some("line\nbreak")).is_err());
        check_text("note", Some("ok \"quoted\"")).unwrap();
    }
}
