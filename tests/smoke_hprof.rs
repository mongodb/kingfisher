use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use assert_cmd::prelude::*;
use predicates::prelude::*;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

#[path = "../src/git_test_fixture.rs"]
mod git_fixture;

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

fn write_zip(path: &Path, entries: &[(&str, &[u8])]) -> anyhow::Result<()> {
    let mut zip = ZipWriter::new(fs::File::create(path)?);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, data) in entries {
        zip.start_file(*name, options)?;
        zip.write_all(data)?;
    }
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
fn heap_dump_filters_use_the_source_extension() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let dump = dir.path().join("heap.dmp");
    fs::copy(fixture(), &dump)?;
    let archive = dir.path().join("support.zip");
    write_zip(&archive, &[("heap.dmp", &fs::read(&dump)?)])?;
    for path in [&dump, &archive] {
        scan(path, &rule, &["--file-extension=dmp"])
            .code(200)
            .stdout(predicate::str::contains(SECRET));
        scan(path, &rule, &["--skip-file-extension=dmp"])
            .success()
            .stdout(predicate::str::contains(SECRET).not());
    }
    Ok(())
}

#[test]
fn finds_credentials_in_a_heap_dump_inside_a_zip() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let dump = fs::read(fixture())?;
    let archive = dir.path().join("support-ticket.zip");
    write_zip(&archive, &[("heap-dump.dmp", &dump)])?;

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
fn finds_credentials_in_a_heap_dump_inside_a_content_sniffed_zip_and_nested_zip()
-> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let dump = fs::read(fixture())?;

    // Small content-sniffed ZIP renamed to `.bin` exercises the shared_budget recursive path.
    let sniffed = dir.path().join("bundle.bin");
    write_zip(&sniffed, &[("heap-dump.dmp", &dump)])?;
    scan(&sniffed, &rule, &[])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("hprof-credentials.txt"));

    // Nested ZIP exercises recursive expansion without consuming an extra archive level for HPROF.
    let inner = dir.path().join("inner.zip");
    write_zip(&inner, &[("heap-dump.dmp", &dump)])?;
    let outer = dir.path().join("outer.zip");
    write_zip(&outer, &[("nested/inner.zip", &fs::read(&inner)?)])?;
    scan(&outer, &rule, &["--extraction-depth=2"])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("nested/inner.zip!heap-dump.dmp!hprof-credentials.txt"));
    Ok(())
}

#[test]
fn finds_credentials_in_a_gzipped_heap_dump() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let gz = dir.path().join("heap-dump.hprof.gz");
    let mut encoder = flate2::write::GzEncoder::new(fs::File::create(&gz)?, Default::default());
    encoder.write_all(&fs::read(fixture())?)?;
    encoder.finish()?;

    scan(&gz, &rule, &[])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("hprof-credentials.txt"));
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

#[test]
fn finds_credentials_in_committed_git_history_heap_dump() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let repo = dir.path().join("repo");
    let repository = gix::init(&repo)?;
    let signature = git_fixture::signature("Test User", "test@example.com");

    // Ensure odd byte length so the Git prepass cannot retain this blob as UTF-16 Unicode.
    let mut dump = fs::read(fixture())?;
    if dump.len().is_multiple_of(2) {
        dump.push(0x00);
    }
    let blob = repository.write_blob(&dump)?.detach();
    let mut tree = repository.empty_tree().edit()?;
    git_fixture::insert(&mut tree, "heap.bin", blob, 0o100644)?;
    let first = git_fixture::commit(
        &repository,
        Some("HEAD"),
        &signature,
        &signature,
        "commit heap dump",
        &tree.write()?.detach(),
        &[],
    )?;
    git_fixture::commit(
        &repository,
        Some("HEAD"),
        &signature,
        &signature,
        "remove heap dump",
        &repository.empty_tree().edit()?.write()?.detach(),
        &[&first],
    )?;

    // `--no-base64` ensures retention depends on the HPROF prepass magic check.
    scan(&repo, &rule, &["--no-base64"])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("hprof-credentials.txt"));
    scan(&repo, &rule, &["--file-extension=bin"])
        .code(200)
        .stdout(predicate::str::contains(SECRET));
    Ok(())
}

#[test]
fn finds_credentials_in_heap_dump_inside_archive_files_fallback_path() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let dump = fs::read(fixture())?;

    // A TAR containing an entry ending in `/.` causes streaming `scan_tar` to return `Ok(None)`
    // and fall back to `decompress_file_to_temp_with_limits`, exercising
    // `CompressedContent::ArchiveFiles` in `enumerate.rs`.
    let archive = dir.path().join("fallback.tar");
    let mut tar_builder = tar::Builder::new(fs::File::create(&archive)?);
    let mut header = tar::Header::new_gnu();
    header.set_size(dump.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar_builder.append_data(&mut header, "heap-dump.dmp", dump.as_slice())?;

    let mut fallback_header = tar::Header::new_gnu();
    fallback_header.as_gnu_mut().unwrap().name[..5].copy_from_slice(b"sub/.");
    fallback_header.set_entry_type(tar::EntryType::Regular);
    fallback_header.set_size(0);
    fallback_header.set_mode(0o644);
    fallback_header.set_cksum();
    tar_builder.append(&fallback_header, std::io::empty())?;
    tar_builder.finish()?;

    scan(&archive, &rule, &[])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("heap-dump.dmp"))
        .stdout(predicate::str::contains("hprof-credentials.txt"));
    Ok(())
}
