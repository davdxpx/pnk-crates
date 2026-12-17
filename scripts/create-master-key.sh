#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 davdxpx
#
# One-time creation of the offline .pnk root (master) key. Same flow as create-master-key.ps1:
# build pnk-keys, create the root key in a temp trust folder (pnk-keys asks for the key passphrase),
# pack key + root_keys.toml + README.txt into an AES-256 7-Zip archive with encrypted names
# (7-Zip asks for the archive password), copy the public key aside, wipe the temp files.
#
# Usage: scripts/create-master-key.sh [OUT_DIR] [NAME]
# Tests only: PNK_TEST_PASSPHRASE_FILE=<file> uses its first line as key passphrase and archive password.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
out_dir="${1:-$HOME/pnk-root-key}"
name="${2:-peanuts-root}"
archive="$out_dir/$name-SECRET.7z"
public_out="$out_dir/public"

[[ -e "$archive" ]] && { echo "error: $archive already exists; this script runs once" >&2; exit 1; }
[[ -e "$public_out" ]] && { echo "error: $public_out already exists" >&2; exit 1; }

seven=""
for c in 7z 7zz 7za; do command -v "$c" >/dev/null 2>&1 && { seven="$c"; break; }; done
[[ -n "$seven" ]] || { echo "error: 7-Zip (7z/7zz/7za) not found; install it. No fallback to weak ZIP encryption." >&2; exit 1; }

# Only test mode may feed passphrases from a file; never inherit that from the caller's environment.
unset PNK_KEYS_PASSPHRASE_FILE PNK_KEYS_NEW_PASSPHRASE_FILE
test_pass=""
if [[ -n "${PNK_TEST_PASSPHRASE_FILE:-}" ]]; then
  echo "WARNING: TEST MODE, passphrase read from a file. Do not use this key for anything real." >&2
  IFS= read -r test_pass < "$PNK_TEST_PASSPHRASE_FILE" || true
fi

echo "==> Building pnk-keys (release)"
cargo build --release --locked -p pnk-keys --manifest-path "$repo/Cargo.toml" --target-dir "$repo/target"
exe="$repo/target/release/pnk-keys"

umask 077
tmp="$(mktemp -d)"
cleanup() {
  find "$tmp" -type f -exec sh -c 'head -c "$(wc -c < "$1" | tr -d " ")" /dev/urandom > "$1"' _ {} \; 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

"$exe" init "$tmp/trust" >/dev/null
echo "==> Creating root key '$name' (choose a strong key passphrase, at least 12 characters)"
if [[ -n "${PNK_TEST_PASSPHRASE_FILE:-}" ]]; then
  out="$(PNK_KEYS_PASSPHRASE_FILE="$PNK_TEST_PASSPHRASE_FILE" "$exe" root new "$tmp/trust" --name "$name")"
else
  out="$("$exe" root new "$tmp/trust" --name "$name")"
fi
echo "$out"
key_id="$(sed -n 's/.*key id: *//p' <<<"$out")"
fpr="$(sed -n 's/.*fingerprint: *//p' <<<"$out")"
created="$(date -u +%Y-%m-%d)"

mkdir "$tmp/bundle"
cp "$tmp/trust/private/$name.key" "$tmp/trust/public/root_keys.toml" "$tmp/bundle/"
cat > "$tmp/bundle/README.txt" <<EOF
.pnk ROOT KEY (offline master key)

Name:        $name
Key id:      $key_id
Fingerprint: $fpr  (SHA-256 of the public key)
Created:     $created (UTC)

Contents
  $name.key        Encrypted secret key (pnk-key/1, Argon2id + XChaCha20-Poly1305).
                   Unlocking it needs the KEY PASSPHRASE (not the archive password).
  root_keys.toml   The matching public key. This is what the app bundles.

How to use it (on an offline machine)
  1. pnk-keys init <trust-dir>
  2. Copy $name.key to <trust-dir>/private/ and root_keys.toml to <trust-dir>/public/
  3. pnk-keys key new <trust-dir> --name <signer>
     pnk-keys delegate <trust-dir> --root $name --key <signer> --role trusted_ci --days 365
     pnk-keys cert / revoke / list / verify  (see pnk-keys --help)
  4. pnk-keys export <trust-dir> --out <app assets dir>
  5. Delete <trust-dir>/private/$name.key when done.

Rules
  - Keep this archive offline: two copies on separate media in separate places.
  - Never commit, upload or e-mail the key file or this archive.
  - The archive password and the key passphrase are two different secrets.
    Hand them over on different channels, never together with the archive.
  - If the key may be compromised: create a new root key, ship an app update whose
    root_keys.toml drops the old key id, and re-issue all delegations.
EOF

mkdir -p "$out_dir"
echo "==> Creating the encrypted archive (7-Zip asks for the ARCHIVE password, twice)"
if [[ -n "$test_pass" ]]; then
  "$seven" a -t7z -mhe=on -mx=9 "-p$test_pass" "$archive" "$tmp/bundle/"* >/dev/null
  "$seven" t "-p$test_pass" "$archive" >/dev/null
else
  "$seven" a -t7z -mhe=on -mx=9 -p "$archive" "$tmp/bundle/"*
  echo "==> Testing the archive (enter the archive password once more)"
  "$seven" t "$archive"
fi

# With encrypted headers a wrong password must not even list the archive (catches an empty password).
if "$seven" l "-p$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" "$archive" >/dev/null 2>&1; then
  echo "error: $archive opens without the right password; delete it and run again with a non-empty archive password" >&2
  exit 1
fi

mkdir -p "$public_out"
cp "$tmp/trust/public/root_keys.toml" "$public_out/"

cat <<EOF

Root key created.
  Archive:     $archive
  Public key:  $public_out/root_keys.toml
  Key id:      $key_id
  Fingerprint: $fpr

Checklist
  [ ] Copy the archive to two offline media, store them in different places, delete other copies.
  [ ] Hand over archive, archive password and key passphrase on three different channels.
  [ ] Commit only public/root_keys.toml (into the app or pnk trust repo).
  [ ] Compare the key id and fingerprint above with what the app shows after bundling.
EOF
