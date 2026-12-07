use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    process::{Command as StdCommand, Output},
    time::{Duration, SystemTime},
};

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use tempfile::tempdir;

const SECRET_A_SUFFIX: &str = "EZopZDMWeildfoFzyH0KnWyQ5Yy3vy0Y2SU6";
const SECRET_B_SUFFIX: &str = "p7R3k9Mx2N5q8W4b6C1d0F9h3J7s5V2x8L4z";
const SECRET_C_SUFFIX: &str = "K4m9N2p6Q8r1S5t3V7w0X2y4Z6a8B1c3D5e7";

fn secret_assignment(suffix: &str) -> String {
    format!("token = \"ghp_{suffix}\"\n")
}

// 2026-04-01T12:00:00Z
const CUTOFF_UNIX: u64 = 1_775_044_800;
const CUTOFF_RFC3339: &str = "2026-04-01T12:00:00Z";

fn write_file_with_mtime(path: &Path, contents: &str, mtime: SystemTime) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    file.set_modified(mtime)?;
    drop(file);
    Ok(())
}

fn finding_paths(stdout: &[u8]) -> Vec<String> {
    let report: Value = serde_json::from_slice(stdout).expect("valid JSON scan report");
    let mut paths: Vec<String> = report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter_map(|finding| finding["finding"]["path"].as_str())
        .map(|path| path.replace('\\', "/"))
        .collect();
    paths.sort();
    paths
}

fn kingfisher() -> Command {
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
}

fn git(repo: &Path, args: &[&str]) -> Output {
    let output =
        StdCommand::new("git").current_dir(repo).args(args).output().expect("git should run");
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn init_git(repo: &Path) {
    fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "--quiet", "--template="]);
    git(repo, &["config", "user.name", "Kingfisher Test"]);
    git(repo, &["config", "user.email", "kingfisher@example.invalid"]);
    git(repo, &["config", "commit.gpgsign", "false"]);
    git(repo, &["config", "core.autocrlf", "false"]);
    git(repo, &["config", "core.hooksPath", ".git/no-hooks"]);
}

#[test]
fn modified_after_filters_files_strictly_after_cutoff() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let cutoff = SystemTime::UNIX_EPOCH + Duration::from_secs(CUTOFF_UNIX);
    let older = cutoff - Duration::from_secs(120);
    let newer = cutoff + Duration::from_secs(120);

    write_file_with_mtime(&dir.path().join("old.txt"), &secret_assignment(SECRET_A_SUFFIX), older)?;
    write_file_with_mtime(
        &dir.path().join("exact.txt"),
        &secret_assignment(SECRET_A_SUFFIX),
        cutoff,
    )?;
    write_file_with_mtime(&dir.path().join("new.txt"), &secret_assignment(SECRET_B_SUFFIX), newer)?;
    write_file_with_mtime(
        &dir.path().join("nested").join("deep").join("stale.txt"),
        &secret_assignment(SECRET_A_SUFFIX),
        older,
    )?;
    write_file_with_mtime(
        &dir.path().join("nested").join("deep").join("recent.txt"),
        &secret_assignment(SECRET_C_SUFFIX),
        newer,
    )?;

    let assert = kingfisher()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--git-history",
            "none",
            "--modified-after",
            CUTOFF_RFC3339,
            "--no-validate",
            "--no-dedup",
            "--format",
            "json",
            "--quiet",
            "--no-update-check",
        ])
        .assert()
        .code(200);

    let paths = finding_paths(&assert.get_output().stdout);
    assert_eq!(paths.len(), 2, "unexpected findings: {paths:?}");
    assert!(paths.iter().any(|p| p.ends_with("/new.txt")), "{paths:?}");
    assert!(paths.iter().any(|p| p.ends_with("/nested/deep/recent.txt")), "{paths:?}");
    assert!(!paths.iter().any(|p| p.ends_with("/old.txt")), "{paths:?}");
    assert!(!paths.iter().any(|p| p.ends_with("/exact.txt")), "{paths:?}");
    assert!(!paths.iter().any(|p| p.ends_with("/stale.txt")), "{paths:?}");

    // A cutoff strictly after every file yields no findings and exit code 0.
    kingfisher()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--git-history",
            "none",
            "--modified-after",
            "2026-04-02T00:00:00Z",
            "--no-validate",
            "--format",
            "json",
            "--no-update-check",
        ])
        .assert()
        .success();

    // Explicit single-file targets also honor --modified-after before opening.
    kingfisher()
        .args([
            "scan",
            dir.path().join("old.txt").to_str().unwrap(),
            "--git-history",
            "none",
            "--modified-after",
            CUTOFF_RFC3339,
            "--no-validate",
            "--format",
            "json",
            "--no-update-check",
        ])
        .assert()
        .success();
    kingfisher()
        .args([
            "scan",
            dir.path().join("new.txt").to_str().unwrap(),
            "--git-history",
            "none",
            "--modified-after",
            CUTOFF_RFC3339,
            "--no-validate",
            "--format",
            "json",
            "--quiet",
            "--no-update-check",
        ])
        .assert()
        .code(200);

    Ok(())
}

#[test]
fn modified_after_accepts_date_offset_and_unix_epoch_formats() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let cutoff = SystemTime::UNIX_EPOCH + Duration::from_secs(CUTOFF_UNIX);
    let older = cutoff - Duration::from_secs(600);
    let newer = cutoff + Duration::from_secs(600);

    write_file_with_mtime(
        &dir.path().join("before.txt"),
        &secret_assignment(SECRET_A_SUFFIX),
        older,
    )?;
    write_file_with_mtime(
        &dir.path().join("after.txt"),
        &secret_assignment(SECRET_B_SUFFIX),
        newer,
    )?;

    for timestamp in [
        "2026-04-01T08:00:00-04:00",
        "2026-04-01T08:00:00-0400",
        "2026-04-01T12:00:00",
        &CUTOFF_UNIX.to_string(),
    ] {
        let assert = kingfisher()
            .args([
                "scan",
                dir.path().to_str().unwrap(),
                "--git-history",
                "none",
                "--modified-after",
                timestamp,
                "--no-validate",
                "--format",
                "json",
                "--quiet",
                "--no-update-check",
            ])
            .assert()
            .code(200);
        let paths = finding_paths(&assert.get_output().stdout);
        assert_eq!(paths.len(), 1, "timestamp={timestamp}: {paths:?}");
        assert!(paths[0].ends_with("/after.txt"), "timestamp={timestamp}: {paths:?}");
    }

    // Date-only cutoff 2026-04-01 interprets as 2026-04-01T00:00:00Z, so both 11:50Z and 12:10Z match.
    let assert = kingfisher()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--git-history",
            "none",
            "--modified-after",
            "2026-04-01",
            "--no-validate",
            "--no-dedup",
            "--format",
            "json",
            "--quiet",
            "--no-update-check",
        ])
        .assert()
        .code(200);
    let paths = finding_paths(&assert.get_output().stdout);
    assert_eq!(paths.len(), 2, "{paths:?}");

    Ok(())
}

#[test]
fn modified_after_with_git_repo_scans_only_recently_modified_working_tree_files()
-> anyhow::Result<()> {
    let dir = tempdir()?;
    let repo = dir.path().join("repo");
    init_git(&repo);

    let cutoff = SystemTime::UNIX_EPOCH + Duration::from_secs(CUTOFF_UNIX);
    let older = cutoff - Duration::from_secs(3600);
    let newer = cutoff + Duration::from_secs(3600);

    // Commit a secret into history and remove it from the working tree so it exists only in Git history.
    let history_only = repo.join("history_only.txt");
    write_file_with_mtime(&history_only, &secret_assignment(SECRET_A_SUFFIX), older)?;
    git(&repo, &["add", "history_only.txt"]);
    git(&repo, &["commit", "--quiet", "-m", "Add historical secret"]);
    fs::remove_file(&history_only)?;
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "--quiet", "-m", "Remove historical secret"]);

    // Add an older tracked file and a newer modified working-tree file.
    let old_tracked = repo.join("old_tracked.txt");
    write_file_with_mtime(&old_tracked, &secret_assignment(SECRET_B_SUFFIX), older)?;
    git(&repo, &["add", "old_tracked.txt"]);
    git(&repo, &["commit", "--quiet", "-m", "Add old tracked file"]);
    File::options().write(true).open(&old_tracked)?.set_modified(older)?;

    let new_worktree = repo.join("new_worktree.txt");
    write_file_with_mtime(&new_worktree, &secret_assignment(SECRET_C_SUFFIX), newer)?;

    // Without `--git-history none`, `--modified-after` is rejected.
    kingfisher()
        .args([
            "scan",
            repo.to_str().unwrap(),
            "--modified-after",
            CUTOFF_RFC3339,
            "--no-validate",
            "--no-update-check",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--git-history none"));

    // With `--git-history none` and `--exclude .git`, only the newly modified working-tree file is reported.
    let assert = kingfisher()
        .args([
            "scan",
            repo.to_str().unwrap(),
            "--git-history",
            "none",
            "--exclude",
            ".git",
            "--modified-after",
            CUTOFF_RFC3339,
            "--no-validate",
            "--no-dedup",
            "--format",
            "json",
            "--quiet",
            "--no-update-check",
        ])
        .assert()
        .code(200);

    let paths = finding_paths(&assert.get_output().stdout);
    assert_eq!(paths.len(), 1, "{paths:?}");
    assert!(paths[0].ends_with("/new_worktree.txt"), "{paths:?}");

    Ok(())
}

#[cfg(unix)]
#[test]
fn modified_after_skips_unmodified_files_without_opening_them() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    // Root bypasses mode 000 read checks, so skip only when running as uid 0.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }

    let dir = tempdir()?;
    let cutoff = SystemTime::UNIX_EPOCH + Duration::from_secs(CUTOFF_UNIX);
    let older = cutoff - Duration::from_secs(300);
    let newer = cutoff + Duration::from_secs(300);

    let unreadable_old = dir.path().join("unreadable_old.txt");
    write_file_with_mtime(&unreadable_old, &secret_assignment(SECRET_A_SUFFIX), older)?;
    fs::set_permissions(&unreadable_old, fs::Permissions::from_mode(0o000))?;

    let recent = dir.path().join("recent.txt");
    write_file_with_mtime(&recent, &secret_assignment(SECRET_B_SUFFIX), newer)?;

    // Ensure permissions are restored on drop so tempdir cleanup always succeeds.
    struct RestorePerms(std::path::PathBuf);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }
    let _guard = RestorePerms(unreadable_old.clone());

    // 1. With cutoff newer than `unreadable_old.txt`, Kingfisher skips it from metadata alone
    //    and never calls open(), so there is no permission error.
    let report_dir = tempdir()?;
    let report_path = report_dir.path().join("report.json");
    let skip_run = kingfisher()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--git-history",
            "none",
            "--modified-after",
            CUTOFF_RFC3339,
            "--no-validate",
            "--format",
            "json",
            "--output",
            report_path.to_str().unwrap(),
            "--no-update-check",
        ])
        .assert()
        .code(200);

    let skip_stderr = String::from_utf8_lossy(&skip_run.get_output().stderr);
    assert!(
        !skip_stderr.contains("Permission denied") && !skip_stderr.contains("Failed to load blob"),
        "expected unmodified file not to be opened, got stderr:\n{skip_stderr}"
    );
    let paths = finding_paths(&fs::read(&report_path)?);
    assert_eq!(paths.len(), 1, "{paths:?}");
    assert!(paths[0].ends_with("/recent.txt"), "{paths:?}");

    // 2. Control check: with an earlier cutoff so `unreadable_old.txt` passes the mtime filter,
    //    Kingfisher attempts to open it and surfaces the permission error.
    let control_run = kingfisher()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--git-history",
            "none",
            "--modified-after",
            "2026-01-01T00:00:00Z",
            "--no-validate",
            "--format",
            "json",
            "--no-update-check",
        ])
        .output()?;
    let control_stderr = String::from_utf8_lossy(&control_run.stderr);
    assert!(
        control_stderr.contains("Permission denied")
            || control_stderr.contains("Failed to load blob"),
        "expected control run to attempt opening unreadable_old.txt, got stderr:\n{control_stderr}"
    );

    Ok(())
}

#[test]
fn modified_after_filters_pre_commit_files() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let repo = dir.path();
    init_git(repo);

    let cutoff = SystemTime::UNIX_EPOCH + Duration::from_secs(CUTOFF_UNIX);
    let older = cutoff - Duration::from_secs(120);
    let newer = cutoff + Duration::from_secs(120);

    write_file_with_mtime(&repo.join("old.txt"), &secret_assignment(SECRET_A_SUFFIX), older)?;
    write_file_with_mtime(&repo.join("new.txt"), &secret_assignment(SECRET_B_SUFFIX), newer)?;

    let assert = kingfisher()
        .current_dir(repo)
        .args([
            "scan",
            "--pre-commit-files",
            "--modified-after",
            CUTOFF_RFC3339,
            "--no-validate",
            "--no-dedup",
            "--format",
            "json",
            "--quiet",
            "--no-update-check",
            "",
            "old.txt",
            "new.txt",
        ])
        .assert()
        .code(200);

    let paths = finding_paths(&assert.get_output().stdout);
    assert_eq!(paths.len(), 1, "{paths:?}");
    assert!(paths[0].ends_with("new.txt"), "{paths:?}");

    Ok(())
}

#[test]
fn modified_after_rejects_incompatible_inputs_and_invalid_timestamps() -> anyhow::Result<()> {
    let dir = tempdir()?;
    fs::write(dir.path().join("sample.txt"), "hello\n")?;
    let path = dir.path().to_str().unwrap();

    // Piped stdin (`-`) must be rejected before staging stdin.
    kingfisher()
        .args([
            "scan",
            "-",
            "--git-history",
            "none",
            "--modified-after",
            CUTOFF_RFC3339,
            "--no-validate",
            "--no-update-check",
        ])
        .write_stdin(secret_assignment(SECRET_A_SUFFIX))
        .assert()
        .failure()
        .stderr(predicate::str::contains("stdin"));

    // Invalid timestamp rejected at CLI parse time.
    kingfisher()
        .args([
            "scan",
            path,
            "--git-history",
            "none",
            "--modified-after",
            "not-a-timestamp",
            "--no-validate",
            "--no-update-check",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid --modified-after timestamp"));

    // Incompatible Git diff and remote source flags rejected.
    for (extra, expected_err) in [
        (&["--staged"][..], "Git ref or diff options"),
        (&["--since-commit", "HEAD~1"][..], "Git ref or diff options"),
        (&["--since-hours", "2"][..], "Git ref or diff options"),
        (&["--branch", "main"][..], "Git ref or diff options"),
        (&["--branch", "main", "--branch-root"][..], "Git ref or diff options"),
        (&["--git-url", "https://example.com/org/repo.git"][..], "local filesystem scans"),
        (&["--s3-bucket", "example-bucket"][..], "local filesystem scans"),
    ] {
        let mut cmd = kingfisher();
        cmd.args(["scan", "--git-history", "none", "--modified-after", CUTOFF_RFC3339]);
        if !extra.contains(&"--git-url") && !extra.contains(&"--s3-bucket") {
            cmd.arg(path);
        }
        cmd.args(extra).args(["--no-validate", "--no-update-check"]);
        cmd.assert().failure().stderr(predicate::str::contains(expected_err));
    }

    Ok(())
}
