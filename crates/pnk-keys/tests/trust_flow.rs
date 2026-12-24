// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 davdxpx

//! End-to-end trust flow with throwaway keys and weak test KDF parameters: the public documents written by
//! `pnk-keys` must verify with the `pnk-format` parsers and drive `TrustPolicy` the way the app does.

use std::collections::{HashMap, HashSet};
use std::fs;

use pnk_format::{
    DelegationRole, SignatureState, TrustPolicy, TrustTier, check_serial_not_rolled_back, parse_and_verify_delegations,
    parse_and_verify_delegations_at, parse_and_verify_revocations, parse_root_keys_bytes, sign_kit_toml,
    sign_signed_toml, verify_kit_signature_with_cert, verify_signed_toml,
};
use pnk_keys::{DELEGATIONS, Grant, KdfParams, KeyKind, REVOCATIONS, ROOT_KEYS, TrustDir};

const PASS: &str = "correct horse battery";
const KDF: KdfParams = KdfParams::INSECURE_TEST;
const TODAY: &str = "2026-12-17";
const TITLE: &str = "0100000000010000";
const KIT_TOML: &[u8] = b"format = \"pnk/1\"\ntitle_id = \"0100000000010000\"\n";

fn grant(td: &TrustDir, key: &str, role: DelegationRole, from: &str, until: &str) -> Grant {
    {
        let mut v = Grant::new(
            td.resolve_pubkey(key).unwrap(),
            role,
            from.to_string(),
            until.to_string(),
        );
        v.title_ids = vec![TITLE.to_string()];
        v.note = Some("test \"key\"".to_string());
        v
    }
}

/// Builds the app-side policy: delegated official/CI keys are official, maintainers trusted creators.
fn policy(td: &TrustDir, now: &str) -> TrustPolicy {
    let roots = parse_root_keys_bytes(&fs::read(td.public(ROOT_KEYS)).unwrap()).unwrap();
    let revoked = match fs::read(td.public(REVOCATIONS)) {
        Ok(b) => parse_and_verify_revocations(&b, &roots, &HashSet::new())
            .unwrap()
            .key_id_set(),
        Err(_) => HashSet::new(),
    };
    let dels = parse_and_verify_delegations_at(&fs::read(td.public(DELEGATIONS)).unwrap(), &roots, &revoked, Some(now))
        .unwrap();
    let mut p = {
        let mut v = TrustPolicy::default();
        v.root_keys = roots;
        v.revoked_key_ids = revoked;
        v.now_utc_date = Some(now.to_string());
        v
    };
    for d in dels.entries {
        match d.role {
            DelegationRole::Maintainer => p.trusted_creator_keys.insert(d.key_id, d.pubkey),
            _ => p.official_keys.insert(d.key_id, d.pubkey),
        };
    }
    p
}

fn setup() -> (tempfile::TempDir, TrustDir) {
    let tmp = tempfile::tempdir().unwrap();
    let td = TrustDir::init(&tmp.path().join("trust")).unwrap();
    td.create_key("root", KeyKind::Root, PASS, KDF, TODAY).unwrap();
    td.create_key("ci", KeyKind::Signing, PASS, KDF, TODAY).unwrap();
    td.create_key("maint", KeyKind::Signing, PASS, KDF, TODAY).unwrap();
    (tmp, td)
}

fn sign_kit(td: &TrustDir, key: &str) -> Vec<u8> {
    let seed = td.load_key(key).unwrap().unseal(PASS).unwrap();
    sign_kit_toml(&seed, KIT_TOML)
}

#[test]
fn delegate_cert_revoke_verify_with_pnk_format() {
    let (tmp, td) = setup();
    let gitignore = fs::read_to_string(tmp.path().join("trust/.gitignore")).unwrap();
    assert!(gitignore.contains("private/"));

    td.delegate(
        "root",
        PASS,
        &grant(&td, "ci", DelegationRole::TrustedCi, "2026-12-01", "2027-12-01"),
        false,
        TODAY,
    )
    .unwrap();
    td.delegate(
        "root",
        PASS,
        &grant(&td, "maint", DelegationRole::Maintainer, "2026-12-01", "2027-12-01"),
        false,
        TODAY,
    )
    .unwrap();
    // Re-delegating replaces the entry instead of duplicating it.
    td.delegate(
        "root",
        PASS,
        &grant(&td, "ci", DelegationRole::TrustedCi, "2026-12-01", "2027-06-01"),
        false,
        TODAY,
    )
    .unwrap();
    let report = td.verify(TODAY);
    assert!(report.problems.is_empty(), "{report:?}");

    // Delegated CI key -> Official; delegated maintainer -> TrustedCreator.
    let p = policy(&td, TODAY);
    assert_eq!(p.official_keys.len(), 1);
    let v = verify_kit_signature_with_cert(KIT_TOML, Some(&sign_kit(&td, "ci")), None, TITLE, &[], &p).unwrap();
    assert_eq!((v.state, v.tier), (SignatureState::Verified, TrustTier::Official));
    let v = verify_kit_signature_with_cert(KIT_TOML, Some(&sign_kit(&td, "maint")), None, TITLE, &[], &p).unwrap();
    assert_eq!(v.tier, TrustTier::TrustedCreator);

    // Inline kit.cert lets a key verify with only the root key bundled, carrying its role.
    let cert = td
        .issue_cert(
            "root",
            PASS,
            &grant(&td, "maint", DelegationRole::Maintainer, "2026-12-01", "2027-12-01"),
            TODAY,
        )
        .unwrap();
    let root_only = {
        let mut v = TrustPolicy::default();
        v.root_keys = p.root_keys.clone();
        v.now_utc_date = Some(TODAY.to_string());
        v
    };
    let maint_sig = sign_kit(&td, "maint");
    let v = verify_kit_signature_with_cert(KIT_TOML, Some(&maint_sig), Some(&cert), TITLE, &[], &root_only).unwrap();
    assert_eq!(v.tier, TrustTier::TrustedCreator);
    assert_eq!(v.delegation_role.as_deref(), Some("maintainer"));
    assert_eq!(
        v.delegated_by_root.as_deref(),
        Some(td.load_key("root").unwrap().key_id.as_str())
    );
    // The cert is scoped to TITLE.
    let err = verify_kit_signature_with_cert(
        KIT_TOML,
        Some(&maint_sig),
        Some(&cert),
        "0100000000020000",
        &[],
        &root_only,
    )
    .unwrap_err();
    assert_eq!(err.code, "scope");

    // Revoke the CI key: revocations lists it, the delegation is gone, and kits signed by it are refused.
    let ci_kid = td.load_key("ci").unwrap().key_id;
    assert!(td.revoke("root", PASS, &ci_kid, Some("runner rotated"), TODAY).unwrap());
    assert!(td.revoke("root", PASS, &ci_kid, None, TODAY).is_err(), "double revoke");
    let p = policy(&td, TODAY);
    assert!(p.revoked_key_ids.contains(&ci_kid));
    assert!(!p.official_keys.contains_key(&ci_kid));
    let err = verify_kit_signature_with_cert(KIT_TOML, Some(&sign_kit(&td, "ci")), None, TITLE, &[], &p).unwrap_err();
    assert_eq!(err.code, "revoked");
    assert!(td.verify(TODAY).problems.is_empty());
    // A revoked key cannot be delegated again or get a cert.
    let g = grant(&td, "ci", DelegationRole::TrustedCi, "2026-12-01", "2027-12-01");
    assert!(td.delegate("root", PASS, &g, false, TODAY).is_err());
    assert!(td.issue_cert("root", PASS, &g, TODAY).is_err());
    // Root keys cannot be revoked or delegated through the tool.
    let root_kid = td.load_key("root").unwrap().key_id;
    assert!(td.revoke("root", PASS, &root_kid, None, TODAY).is_err());

    let listing = td.list(TODAY).unwrap();
    assert!(listing.contains(&ci_kid) && listing.contains("maintainer") && listing.contains("runner rotated"));

    let out = tmp.path().join("export");
    let files = td.export(&out, TODAY).unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(
        fs::read(out.join(DELEGATIONS)).unwrap(),
        fs::read(td.public(DELEGATIONS)).unwrap()
    );
}

#[test]
fn a_role_this_version_does_not_know_is_never_written_away() {
    let (_tmp, td) = setup();
    let g = grant(&td, "ci", DelegationRole::TrustedCi, "2026-12-01", "2027-12-01");
    td.delegate("root", PASS, &g, false, TODAY).unwrap();
    // A newer tool added an entry of a role from later.
    let file = td.public(DELEGATIONS);
    let text = fs::read_to_string(&file).unwrap();
    let body = text.split("# mncf-signature").next().unwrap().to_string() + "\n[[delegations]]\nrole = \"tester\"\n";
    let seed = td.load_key("root").unwrap().unseal(PASS).unwrap();
    let newer = sign_signed_toml(&seed, body.as_bytes()).unwrap();
    fs::write(&file, &newer).unwrap();

    let g = grant(&td, "maint", DelegationRole::Maintainer, "2026-12-01", "2027-12-01");
    let err = td.delegate("root", PASS, &g, false, TODAY).unwrap_err();
    assert!(err.contains("tester") && err.contains("newer pnk-keys"), "{err}");
    // A key can still be revoked: the revocation counts, the list stays as it is.
    let ci = td.load_key("ci").unwrap().key_id;
    assert!(!td.revoke("root", PASS, &ci, None, TODAY).unwrap());
    assert_eq!(fs::read(&file).unwrap(), newer);
    assert!(policy(&td, TODAY).revoked_key_ids.contains(&ci));
}

#[test]
fn expired_delegations_and_certs_are_refused() {
    let (tmp, td) = setup();
    td.delegate(
        "root",
        PASS,
        &grant(&td, "ci", DelegationRole::OfficialCatalog, "2026-01-01", "2026-02-01"),
        false,
        "2026-01-15",
    )
    .unwrap();
    let roots = parse_root_keys_bytes(&fs::read(td.public(ROOT_KEYS)).unwrap()).unwrap();
    let bytes = fs::read(td.public(DELEGATIONS)).unwrap();
    let err = parse_and_verify_delegations_at(&bytes, &roots, &HashSet::new(), Some(TODAY)).unwrap_err();
    assert_eq!(err.code, "expired");
    assert!(parse_and_verify_delegations_at(&bytes, &roots, &HashSet::new(), Some("2026-01-15")).is_ok());
    assert!(!td.verify(TODAY).problems.is_empty());
    // Issuing something already expired is refused up front.
    let late = grant(&td, "ci", DelegationRole::OfficialCatalog, "2026-01-01", "2026-02-01");
    assert!(
        td.delegate("root", PASS, &late, false, TODAY)
            .unwrap_err()
            .contains("in the past")
    );
    assert!(td.issue_cert("root", PASS, &late, TODAY).is_err());
    assert!(td.export(&tmp.path().join("export"), TODAY).is_err());

    // Expiring soon is a warning, not a problem.
    td.delegate(
        "root",
        PASS,
        &grant(&td, "ci", DelegationRole::OfficialCatalog, "2026-12-01", "2027-01-05"),
        false,
        TODAY,
    )
    .unwrap();
    let report = td.verify(TODAY);
    assert!(report.problems.is_empty() && report.warnings.iter().any(|w| w.contains("expires in 19 day")));

    let cert = td
        .issue_cert(
            "root",
            PASS,
            &grant(&td, "maint", DelegationRole::Maintainer, "2026-01-01", "2026-02-01"),
            "2026-01-15",
        )
        .unwrap();
    let p = {
        let mut v = TrustPolicy::default();
        v.root_keys = roots;
        v.now_utc_date = Some(TODAY.to_string());
        v
    };
    let err = verify_kit_signature_with_cert(KIT_TOML, Some(&sign_kit(&td, "maint")), Some(&cert), TITLE, &[], &p)
        .unwrap_err();
    assert_eq!(err.code, "expired");
}

#[test]
fn wrong_passphrase_and_tampering_fail_cleanly() {
    let (tmp, td) = setup();
    let g = grant(&td, "ci", DelegationRole::TrustedCi, "2026-12-01", "2027-12-01");
    let err = td.delegate("root", "wrong passphrase!", &g, false, TODAY).unwrap_err();
    assert!(err.contains("wrong passphrase"), "{err}");
    assert!(!td.public(DELEGATIONS).exists(), "nothing written on failure");
    assert!(
        td.delegate("ci", PASS, &g, false, TODAY)
            .unwrap_err()
            .contains("not a root key")
    );

    // Short passphrases and unsafe names are rejected.
    assert!(
        td.create_key("short", KeyKind::Signing, "too short", KDF, TODAY)
            .is_err()
    );
    assert!(td.create_key("../escape", KeyKind::Signing, PASS, KDF, TODAY).is_err());
    assert!(
        td.create_key("ci", KeyKind::Signing, PASS, KDF, TODAY).is_err(),
        "no overwrite"
    );

    td.delegate("root", PASS, &g, false, TODAY).unwrap();
    assert!(td.verify(TODAY).problems.is_empty());

    // Tampered public document fails verify.
    let path = td.public(DELEGATIONS);
    let good = fs::read(&path).unwrap();
    let bad = String::from_utf8(good.clone())
        .unwrap()
        .replace("trusted_ci", "official_catalog");
    fs::write(&path, bad).unwrap();
    assert!(!td.verify(TODAY).problems.is_empty());
    fs::write(&path, &good).unwrap();

    // Tampered key file: flipped ciphertext, or relabelled kind (bound as associated data).
    let key_path = tmp.path().join("trust/private/ci.key");
    let text = fs::read_to_string(&key_path).unwrap();
    fs::write(&key_path, text.replace("kind = \"signing\"", "kind = \"root\"")).unwrap();
    assert!(
        td.load_key("ci")
            .unwrap()
            .unseal(PASS)
            .unwrap_err()
            .contains("wrong passphrase or damaged")
    );
    let line = text.lines().find(|l| l.starts_with("ciphertext")).unwrap();
    let flipped = line.replace("ciphertext = \"", "ciphertext = \"AAAA");
    fs::write(&key_path, text.replace(line, &flipped)).unwrap();
    assert!(td.load_key("ci").unwrap().unseal(PASS).is_err());
    fs::write(&key_path, &text).unwrap();

    // Passphrase rotation keeps the key and drops the old passphrase.
    let before = td.load_key("ci").unwrap();
    td.rotate_passphrase("ci", PASS, "another long passphrase", KDF)
        .unwrap();
    let after = td.load_key("ci").unwrap();
    assert_eq!(before.key_id, after.key_id);
    assert!(after.unseal(PASS).is_err());
    after.unseal("another long passphrase").unwrap();
}

#[test]
fn sign_file_appends_verifiable_trailer_once() {
    let (tmp, td) = setup();
    let file = tmp.path().join("feed.toml");
    fs::write(&file, "format = \"pnk-feed/1\"\nepoch = 1\n").unwrap();
    let kid = td.sign_file("ci", PASS, &file).unwrap();
    let kf = td.load_key("ci").unwrap();
    let bytes = fs::read(&file).unwrap();
    let (_, ids) = verify_signed_toml(&bytes, &HashMap::from([(kf.key_id, kf.pubkey)]), &HashSet::new()).unwrap();
    assert_eq!(ids, vec![kid]);
    assert!(td.sign_file("ci", PASS, &file).unwrap_err().contains("already signed"));
    let other = tmp.path().join("other.toml");
    fs::write(&other, "format = \"pnk-feed/1\"\n").unwrap();
    assert!(
        td.sign_file("root", PASS, &other)
            .unwrap_err()
            .contains("root keys only sign")
    );
}

#[test]
fn replacing_a_scoped_delegation_needs_all_titles_and_serials_only_grow() {
    let (_tmp, td) = setup();
    let roots = parse_root_keys_bytes(&fs::read(td.public(ROOT_KEYS)).unwrap()).unwrap();
    let del_doc =
        || parse_and_verify_delegations(&fs::read(td.public(DELEGATIONS)).unwrap(), &roots, &HashSet::new()).unwrap();

    let scoped = grant(&td, "ci", DelegationRole::TrustedCi, "2026-12-01", "2027-12-01");
    assert!(
        td.plan_delegation(&scoped, false).unwrap().is_empty(),
        "new key: nothing replaced"
    );
    td.delegate("root", PASS, &scoped, false, TODAY).unwrap();
    assert_eq!(del_doc().serial, 1);

    // Dropping --title on a scoped delegation is refused unless --all-titles is given.
    let mut wide = scoped.clone();
    wide.title_ids.clear();
    wide.role = DelegationRole::OfficialCatalog;
    assert!(td.plan_delegation(&wide, false).unwrap_err().contains("--all-titles"));
    assert!(td.delegate("root", PASS, &wide, false, TODAY).is_err());
    assert_eq!(del_doc().serial, 1, "nothing written");
    assert!(td.plan_delegation(&scoped, true).is_err(), "--all-titles with --title");

    let plan = td.plan_delegation(&wide, true).unwrap();
    assert!(
        plan.iter().any(|l| l.contains("role:  trusted_ci -> official_catalog")),
        "{plan:?}"
    );
    assert!(
        plan.iter().any(|l| l.contains("scope: 0100000000010000 -> all titles")),
        "{plan:?}"
    );
    td.delegate("root", PASS, &wide, true, TODAY).unwrap();
    let older = fs::read(td.public(DELEGATIONS)).unwrap();
    assert_eq!(del_doc().serial, 2);
    assert!(del_doc().entries[0].scope_title_ids.is_empty());

    // Revocation bumps the revocation serial and, as it drops the delegation, the delegation serial.
    let ci_kid = td.load_key("ci").unwrap().key_id;
    td.revoke("root", PASS, &ci_kid, None, TODAY).unwrap();
    let revs =
        parse_and_verify_revocations(&fs::read(td.public(REVOCATIONS)).unwrap(), &roots, &HashSet::new()).unwrap();
    assert_eq!((revs.serial, del_doc().serial), (1, 3));
    // Revoking a key without a delegation only bumps the revocation serial.
    let maint_kid = td.load_key("maint").unwrap().key_id;
    td.revoke("root", PASS, &maint_kid, None, TODAY).unwrap();
    let revs =
        parse_and_verify_revocations(&fs::read(td.public(REVOCATIONS)).unwrap(), &roots, &HashSet::new()).unwrap();
    assert_eq!((revs.serial, del_doc().serial), (2, 3));
    assert!(td.list(TODAY).unwrap().contains("Delegations (serial 3)"));

    // A reader that stored serial 3 refuses the replayed serial-2 document.
    let replayed = parse_and_verify_delegations(&older, &roots, &HashSet::new()).unwrap();
    assert_eq!(
        check_serial_not_rolled_back(replayed.serial, 3, DELEGATIONS)
            .unwrap_err()
            .code,
        "rollback"
    );
}
