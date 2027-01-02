use std::{fs, path::Path, process::Command};

use assert_cmd::prelude::*;
use predicates::prelude::*;
use tempfile::TempDir;

fn compile_cache_command(rules_path: &Path, cache_dir: &Path) -> Command {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
    command
        .args([
            "rules",
            "compile-cache",
            "--no-update-check",
            "--load-builtins=false",
            "--rules-path",
        ])
        .arg(rules_path)
        .arg("--rule-cache-dir")
        .arg(cache_dir);
    command
}

fn write_test_rules(path: &Path) -> anyhow::Result<()> {
    fs::write(
        path,
        "rules:\n  - id: test.secret\n    name: Test secret\n    pattern: 'demo_[0-9]{4}'\n    confidence: high\n",
    )?;
    Ok(())
}

#[test]
fn compile_cache_verifies_rules_without_creating_directories() -> anyhow::Result<()> {
    let temporary = TempDir::new()?;
    let rules_path = temporary.path().join("rules.yml");
    let cache_dir = temporary.path().join("cache");
    write_test_rules(&rules_path)?;

    compile_cache_command(&rules_path, &cache_dir)
        .assert()
        .success()
        .stdout(predicate::str::contains("Compiled 1 rules in memory"));
    assert!(!cache_dir.exists());

    // Repeated invocations succeed cleanly without writing legacy Vectorscan `.vscdb` files.
    compile_cache_command(&rules_path, &cache_dir).assert().success();
    Ok(())
}

#[test]
fn compile_cache_ignores_unavailable_legacy_cache_location() -> anyhow::Result<()> {
    let temporary = TempDir::new()?;
    let rules_path = temporary.path().join("rules.yml");
    let cache_dir = temporary.path().join("not-a-directory");
    write_test_rules(&rules_path)?;
    fs::write(&cache_dir, b"an ordinary file prevents cache creation")?;

    compile_cache_command(&rules_path, &cache_dir)
        .assert()
        .success()
        .stdout(predicate::str::contains("Compiled 1 rules in memory"));
    assert_eq!(fs::read(&cache_dir)?, b"an ordinary file prevents cache creation");
    Ok(())
}

#[test]
fn compile_cache_rejects_invalid_rules_without_writing() -> anyhow::Result<()> {
    let temporary = TempDir::new()?;
    let rules = temporary.path().join("bad.yml");
    let cache = temporary.path().join("cache");
    fs::write(
        &rules,
        "rules:\n  - id: test.invalid\n    name: Invalid\n    pattern: '(unterminated'\n    confidence: high\n",
    )?;
    compile_cache_command(&rules, &cache)
        .assert()
        .failure()
        .stdout(predicate::str::contains("Compiled").not());
    assert!(!cache.exists());
    Ok(())
}
