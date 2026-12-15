use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use assert_cmd::prelude::*;
use predicates::prelude::*;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

// The credentials of the fixture are in String objects with no `password=` text around them,
// so only the lines written from the object graph can match this rule.
const RULE: &str = r#"rules:
  - name: Heap dump password
    id: test.hprof.password
    pattern: '(?i)password[ \t]*=[ \t]*"([^"\r\n]{8,64})"'
    min_entropy: 0.0
    confidence: low
"#;

const SECRET: &str = "Fake-DB-Pa55w0rd-2026!";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join("hprof").join("credentials.hprof")
}

fn scan_with(
    target: &Path,
    rule: &Path,
    extra: &[&str],
    env: &[(&str, &str)],
) -> assert_cmd::assert::Assert {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
    command
        .args(["scan", target.to_str().unwrap(), "--rules-path", rule.to_str().unwrap()])
        .args(["--load-builtins=false", "--confidence=low", "--format", "json"])
        .args(["--no-validate", "--no-update-check"])
        .args(extra);
    for (key, value) in env {
        command.env(key, value);
    }
    command.assert()
}

fn scan(target: &Path, rule: &Path, extra: &[&str]) -> assert_cmd::assert::Assert {
    scan_with(target, rule, extra, &[])
}

fn rule_file(dir: &Path) -> anyhow::Result<PathBuf> {
    let rule = dir.join("rule.yml");
    fs::write(&rule, RULE)?;
    Ok(rule)
}

fn zip_with_dump(path: &Path) -> anyhow::Result<()> {
    let mut zip = ZipWriter::new(fs::File::create(path)?);
    zip.start_file(
        "heap-dump.dmp",
        SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
    )?;
    zip.write_all(&fs::read(fixture())?)?;
    zip.finish()?;
    Ok(())
}

#[test]
fn finds_credentials_held_in_a_java_heap_dump() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    // The name says nothing: the header does.
    let dump = dir.path().join("heap.bin");
    fs::copy(fixture(), &dump)?;

    scan(&dump, &rule, &[])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("FakeCharArrayPw-77!x"))
        .stdout(predicate::str::contains("hprof-credentials.txt"));

    // Without extraction only the raw bytes are scanned, and nothing there reads `password = "..."`.
    scan(&dump, &rule, &["--no-extract-archives"])
        .success()
        .stdout(predicate::str::contains(SECRET).not());
    Ok(())
}

#[test]
fn heap_dump_text_is_scanned_even_with_no_binary() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let dump = dir.path().join("heap.dmp");
    fs::copy(fixture(), &dump)?;

    scan(&dump, &rule, &["--no-binary"]).code(200).stdout(predicate::str::contains(SECRET));
    Ok(())
}

#[test]
fn finds_credentials_in_a_heap_dump_inside_a_zip() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let archive = dir.path().join("support-ticket.zip");
    zip_with_dump(&archive)?;

    scan(&archive, &rule, &[])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("heap-dump.dmp"))
        .stdout(predicate::str::contains("hprof-credentials.txt"));

    // A dump is a leaf transform, not another archive level.
    scan(&archive, &rule, &["--extraction-depth=1"])
        .code(200)
        .stdout(predicate::str::contains(SECRET));
    Ok(())
}

#[test]
fn the_field_pattern_can_be_replaced_and_an_invalid_one_is_ignored() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let dump = dir.path().join("heap.dmp");
    fs::copy(fixture(), &dump)?;

    scan_with(&dump, &rule, &[], &[("KF_HPROF_FIELD_PATTERN", "^password$")])
        .code(200)
        .stdout(predicate::str::contains(SECRET));
    scan_with(&dump, &rule, &[], &[("KF_HPROF_FIELD_PATTERN", "^no-such-field$")])
        .success()
        .stdout(predicate::str::contains(SECRET).not());
    // An invalid expression falls back to the default instead of failing the scan.
    scan_with(&dump, &rule, &[], &[("KF_HPROF_FIELD_PATTERN", "(")])
        .code(200)
        .stdout(predicate::str::contains(SECRET));
    Ok(())
}

#[test]
fn a_file_that_only_looks_like_a_dump_is_scanned_as_raw_bytes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let fake = dir.path().join("notes.txt");
    fs::write(
        &fake,
        "JAVA PROFILE 1.0.2 is the header of a heap dump\npassword = \"Plain-Text-Pw-1\"\n",
    )?;

    scan(&fake, &rule, &[]).code(200).stdout(predicate::str::contains("Plain-Text-Pw-1"));
    Ok(())
}
