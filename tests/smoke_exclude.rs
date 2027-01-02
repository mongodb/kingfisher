use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

const SECRET: &str = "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";

#[test]
fn exclude_pattern_hides_matches() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let py = dir.path().join("foo.py");
    let txt = dir.path().join("bar.txt");
    fs::write(&py, format!("token = \"{}\"\n", SECRET))?;
    fs::write(&txt, format!("token = \"{}\"\n", SECRET))?;

    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--confidence=low",
            "--no-binary",
            "--no-validate",
            "--format",
            "json",
            "--exclude=*.py",
            "--no-update-check",
        ])
        .assert()
        .code(200)
        .stdout(predicate::str::contains("bar.txt").and(predicate::str::contains("foo.py").not()));

    Ok(())
}

#[test]
fn exclude_git_directory_hides_matches() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let git_dir = dir.path().join(".git");
    std::fs::create_dir(&git_dir)?;
    fs::write(git_dir.join("config"), format!("token = \"{}\"\n", SECRET))?;
    fs::write(dir.path().join("bar.txt"), format!("token = \"{}\"\n", SECRET))?;

    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--confidence=low",
            "--no-binary",
            "--no-validate",
            "--format",
            "json",
            "--exclude=.git",
            "--no-update-check",
        ])
        .assert()
        .code(200)
        .stdout(predicate::str::contains("bar.txt").and(predicate::str::contains("/.git/").not()));

    Ok(())
}

#[test]
fn exclude_tests_preset_hides_test_paths_and_keeps_source() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let tests_dir = dir.path().join("tests");
    let pkg_dir = dir.path().join("pkg");
    let src_dir = dir.path().join("src");
    let billing_dir = dir.path().join("services").join("test_billing");
    let runner_dir = dir.path().join("test_runner");
    fs::create_dir_all(&tests_dir)?;
    fs::create_dir_all(&pkg_dir)?;
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&billing_dir)?;
    fs::create_dir_all(&runner_dir)?;
    fs::write(tests_dir.join("fixture.txt"), format!("token = \"{}\"\n", SECRET))?;
    fs::write(pkg_dir.join("test_auth.py"), format!("token = \"{}\"\n", SECRET))?;
    fs::write(src_dir.join("app.rs"), format!("const TOKEN: &str = \"{}\";\n", SECRET))?;
    // Directories starting with `test_` must NOT be matched by `**/test_*.py`.
    fs::write(billing_dir.join("stripe_prod.py"), format!("token = \"{}\"\n", SECRET))?;
    fs::write(runner_dir.join("secrets.py"), format!("token = \"{}\"\n", SECRET))?;

    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--confidence=low",
            "--no-binary",
            "--no-dedup",
            "--no-validate",
            "--format",
            "json",
            "--exclude-tests",
            "--no-update-check",
        ])
        .assert()
        .code(200)
        .stdout(
            predicate::str::contains("app.rs")
                .and(predicate::str::contains("stripe_prod.py"))
                .and(predicate::str::contains("secrets.py"))
                .and(predicate::str::contains("fixture.txt").not())
                .and(predicate::str::contains("test_auth.py").not()),
        );

    Ok(())
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xFF {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xFF) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn wrap_pem(label: &str, der: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn synthetic_ed25519_pkcs8_pem(seed: [u8; 32], pubkey: [u8; 32]) -> String {
    let oid_ed25519 = [0x06, 0x03, 0x2B, 0x65, 0x70];
    let alg_id = der_tlv(0x30, &oid_ed25519);
    let inner_key = der_tlv(0x04, &seed);
    let priv_octet = der_tlv(0x04, &inner_key);
    let mut pub_bits = vec![0x00];
    pub_bits.extend_from_slice(&pubkey);
    let pub_tag = der_tlv(0x81, &pub_bits);
    let mut seq = Vec::new();
    seq.extend_from_slice(&[0x02, 0x01, 0x01]);
    seq.extend_from_slice(&alg_id);
    seq.extend_from_slice(&priv_octet);
    seq.extend_from_slice(&pub_tag);
    wrap_pem("PRIVATE KEY", &der_tlv(0x30, &seq))
}

fn synthetic_ed25519_cert_pem(cn: &str, not_after_gen: &str, pubkey: [u8; 32]) -> String {
    let oid_ed25519 = [0x06, 0x03, 0x2B, 0x65, 0x70];
    let alg_id = der_tlv(0x30, &oid_ed25519);
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_tlv(0x0C, cn.as_bytes()));
    let name = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
    let mut validity = der_tlv(0x18, b"20180101000000Z");
    validity.extend_from_slice(&der_tlv(0x18, not_after_gen.as_bytes()));
    let validity = der_tlv(0x30, &validity);
    let mut spki_bits = vec![0x00];
    spki_bits.extend_from_slice(&pubkey);
    let mut spki_body = alg_id.clone();
    spki_body.extend_from_slice(&der_tlv(0x03, &spki_bits));
    let spki = der_tlv(0x30, &spki_body);
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
    tbs.extend_from_slice(&[0x02, 0x01, 0x01]);
    tbs.extend_from_slice(&alg_id);
    tbs.extend_from_slice(&name);
    tbs.extend_from_slice(&validity);
    tbs.extend_from_slice(&name);
    tbs.extend_from_slice(&spki);
    let mut cert = der_tlv(0x30, &tbs);
    cert.extend_from_slice(&alg_id);
    cert.extend_from_slice(&der_tlv(0x03, &[0x00, 0xAB, 0xCD, 0xEF]));
    wrap_pem("CERTIFICATE", &der_tlv(0x30, &cert))
}

#[test]
fn ignore_expired_certs_opt_in_skips_only_paired_expired_bundles() -> anyhow::Result<()> {
    let seed: [u8; 32] = *b"synthetic-ed25519-seed-012345678";
    let pub_a: [u8; 32] = *b"synthetic-ed25519-pubA-987654321";
    let pub_b: [u8; 32] = *b"synthetic-ed25519-pubB-112233445";
    let key_pem = synthetic_ed25519_pkcs8_pem(seed, pub_a);
    let expired_paired = format!(
        "{key_pem}\n{}",
        synthetic_ed25519_cert_pem("api.contoso-prod.net", "20200101000000Z", pub_a)
    );
    let active_paired = format!(
        "{key_pem}\n{}",
        synthetic_ed25519_cert_pem("api.contoso-prod.net", "20990101000000Z", pub_a)
    );
    let expired_unpaired = format!(
        "{key_pem}\n{}",
        synthetic_ed25519_cert_pem("api.contoso-prod.net", "20200101000000Z", pub_b)
    );
    let expired_and_renewed = format!(
        "{key_pem}\n{}\n{}",
        synthetic_ed25519_cert_pem("api.contoso-prod.net", "20200101000000Z", pub_a),
        synthetic_ed25519_cert_pem("api.contoso-prod.net", "20990101000000Z", pub_a),
    );

    let dir = tempdir()?;
    let expired_path = dir.path().join("expired_paired.pem");
    fs::write(&expired_path, &expired_paired)?;

    // Default scan still detects expired paired bundles.
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            expired_path.to_str().unwrap(),
            "--no-validate",
            "--format",
            "json",
            "--no-update-check",
        ])
        .assert()
        .code(200)
        .stdout(predicate::str::contains("betterleaks.private-key"));

    // Opt-in `--ignore-expired-certs` skips the paired expired bundle.
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args([
            "scan",
            expired_path.to_str().unwrap(),
            "--no-validate",
            "--ignore-expired-certs",
            "--format",
            "json",
            "--no-update-check",
        ])
        .assert()
        .code(0);

    // Active paired, expired UNPAIRED, and multi-cert (expired + renewed active)
    // bundles must still be detected.
    for (name, content) in [
        ("active_paired.pem", &active_paired),
        ("expired_unpaired.pem", &expired_unpaired),
        ("expired_and_renewed.pem", &expired_and_renewed),
    ] {
        let p = dir.path().join(name);
        fs::write(&p, content)?;
        Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .args([
                "scan",
                p.to_str().unwrap(),
                "--no-validate",
                "--ignore-expired-certs",
                "--format",
                "json",
                "--no-update-check",
            ])
            .assert()
            .code(200)
            .stdout(predicate::str::contains("betterleaks.private-key"));
    }

    Ok(())
}
