#[path = "../src/git_test_fixture.rs"]
mod fixture;

use std::{fs, path::Path};

use anyhow::Result;

const KEPT: &str = "acme_A1b2C3d4E5f6G7h8";
const SKIPPED: &str = "acme_J1k2L3m4N5o6P7q8";

fn rules(root: &Path) -> Result<std::path::PathBuf> {
    let path = root.join("rules.yml");
    fs::write(
        &path,
        "rules:\n  - id: acme.path-selection\n    name: Path selection fixture\n    pattern: '(acme_[A-Za-z0-9]{16})'\n    min_entropy: 0\n    confidence: high\n",
    )?;
    Ok(path)
}

fn scan(path: &Path, rules: &Path, git: bool) -> Result<Vec<serde_json::Value>> {
    scan_from(path, rules, git, None)
}

fn scan_from(
    path: &Path,
    rules: &Path,
    git: bool,
    cwd: Option<&Path>,
) -> Result<Vec<serde_json::Value>> {
    let mut command = assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"));
    command.arg("scan").arg(path).arg("--rules-path").arg(rules).args([
        "--load-builtins=false",
        "--no-validate",
        "--no-update-check",
        "--format",
        "json",
        "--path-prefix",
        "configs/",
        "--skip-path-prefix",
        "configs/generated/",
        "--file-extension",
        "env",
        "--file-extension",
        "yaml",
        "--skip-file-extension",
        "yaml",
        "--git-history",
        if git { "full" } else { "none" },
        "--commit-metadata=false",
    ]);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let result = command.assert().code(200);
    let report: serde_json::Value = serde_json::from_slice(&result.get_output().stdout)?;
    let findings = report["findings"].as_array().unwrap().clone();
    assert!(report["metadata"]["summary"]["blobs_scanned"].is_u64());
    assert_eq!(findings.len(), 1, "only the selected file must contribute findings");
    assert_eq!(findings[0]["finding"]["snippet"], KEPT);
    Ok(findings)
}

#[test]
fn explicit_file_input_preserves_its_cwd_relative_directories() -> Result<()> {
    let root = tempfile::tempdir()?;
    fs::create_dir_all(root.path().join("configs"))?;
    fs::write(root.path().join("configs/key.env"), KEPT)?;
    let rules = rules(root.path())?;
    let canonical_cwd = root.path().canonicalize()?;
    // On Windows canonicalize adds a verbatim prefix, but current_dir can return
    // an ordinary drive path. Both spellings must retain configs/.
    #[cfg(windows)]
    let working_directories = [canonical_cwd.as_path(), root.path()];
    // Resolve Unix temp-directory symlinks (e.g. /var -> /private/var on macOS).
    #[cfg(not(windows))]
    let working_directories = [canonical_cwd.as_path()];
    for cwd in working_directories {
        scan_from(Path::new("configs/key.env"), &rules, false, Some(cwd))?;
        scan_from(&cwd.join("configs/key.env"), &rules, false, Some(cwd))?;
    }
    Ok(())
}

#[test]
fn ordinary_files_with_bangs_are_not_mistaken_for_archive_members() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("source");
    fs::create_dir_all(source.join("configs"))?;
    fs::write(source.join("configs/key!literal.env"), KEPT)?;
    fs::create_dir_all(source.join("outside!configs"))?;
    fs::write(source.join("outside!configs/key.env"), SKIPPED)?;
    scan(&source, &rules(root.path())?, false)?;
    Ok(())
}

#[test]
fn filesystem_paths_are_relative_to_the_selected_root() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("source");
    fs::create_dir_all(source.join("configs/generated"))?;
    fs::write(source.join("configs/key.env"), KEPT)?;
    fs::write(source.join("configs/generated/key.env"), SKIPPED)?;
    fs::write(source.join("configs/settings.yaml"), SKIPPED)?;
    fs::write(source.join("outside.env"), SKIPPED)?;
    scan(&source, &rules(root.path())?, false)?;
    Ok(())
}

#[test]
fn archive_members_use_logical_paths_for_selection() -> Result<()> {
    use std::io::Write;
    let root = tempfile::tempdir()?;
    let archive = root.path().join("source!literal.zip");
    let file = fs::File::create(&archive)?;
    let mut zip = zip::ZipWriter::new(file);
    for (name, content) in [
        ("configs/key!literal.env", KEPT),
        ("outside!configs/key.env", SKIPPED),
        ("configs/generated/key.env", SKIPPED),
        ("outside.env", SKIPPED),
    ] {
        zip.start_file(name, zip::write::SimpleFileOptions::default())?;
        zip.write_all(content.as_bytes())?;
    }
    drop(zip.finish()?);
    scan(&archive, &rules(root.path())?, false)?;
    Ok(())
}

#[test]
fn git_exclusions_still_apply_without_detailed_commit_metadata() -> Result<()> {
    let root = tempfile::tempdir()?;
    let rules = rules(root.path())?;
    let source = root.path().join("repository.git");
    let repo = gix::init_bare(&source)?;
    let kept = repo.write_blob(KEPT.as_bytes())?.detach();
    let skipped = repo.write_blob(SKIPPED.as_bytes())?.detach();
    let link = repo.write_blob(b"acme_B2c3D4e5F6g7H8i9")?.detach();
    let mut vendor = repo.empty_tree().edit()?;
    fixture::insert(&mut vendor, "dependency.env", skipped, 0o100644)?;
    fixture::insert(&mut vendor, "link", link, 0o120000)?;
    let mut tree = repo.empty_tree().edit()?;
    fixture::insert(&mut tree, "vendor", vendor.write()?.detach(), 0o040000)?;
    fixture::insert(&mut tree, "app.env", kept, 0o100644)?;
    let tree = tree.write()?.detach();
    let signature = fixture::signature("Scanner test", "scanner@example.com");
    fixture::commit(&repo, Some("HEAD"), &signature, &signature, "fixture", &tree, &[])?;

    for flags in [
        &["--commit-metadata=false", "--exclude-vendor"][..],
        &["--turbo", "--exclude", "vendor/"][..],
    ] {
        let result = assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
            .arg("scan")
            .arg(&source)
            .arg("--rules-path")
            .arg(&rules)
            .args([
                "--load-builtins=false",
                "--no-validate",
                "--no-update-check",
                "--format",
                "json",
            ])
            .args(flags)
            .assert()
            .code(200);
        let report: serde_json::Value = serde_json::from_slice(&result.get_output().stdout)?;
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{flags:?} must exclude the dependency");
        assert_eq!(findings[0]["finding"]["snippet"], KEPT);
        assert_eq!(findings[0]["finding"]["path"], "app.env");
    }
    Ok(())
}

#[test]
fn repository_selection_filters_shared_blob_appearances_for_azure_and_other_git_sources()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("repository.git");
    let repo = gix::init_bare(&source)?;
    fixture::origin(&repo, "https://dev.azure.com/example/project/_git/repository")?;
    let kept = repo.write_blob(KEPT.as_bytes()).map(gix::Id::detach)?;
    let skipped = repo.write_blob(SKIPPED.as_bytes()).map(gix::Id::detach)?;
    let generated = {
        let mut tree = repo.empty_tree().edit()?;
        fixture::insert(&mut tree, "key.env", skipped, 0o100644)?;
        tree.write()?.detach()
    };
    let configs = {
        let mut tree = repo.empty_tree().edit()?;
        fixture::insert(&mut tree, "key!literal.env", kept, 0o100644)?;
        fixture::insert(&mut tree, "settings.yaml", skipped, 0o100644)?;
        fixture::insert(&mut tree, "generated", generated, 0o040000)?;
        tree.write()?.detach()
    };
    let mut tree = repo.empty_tree().edit()?;
    // The unselected alias sorts first and must not consume the shared tree.
    fixture::insert(&mut tree, "backup", configs, 0o040000)?;
    fixture::insert(&mut tree, "configs", configs, 0o040000)?;
    fixture::insert(&mut tree, "outside.env", kept, 0o100644)?;
    let tree = tree.write()?.detach();
    let signature = fixture::signature("Scanner test", "scanner@example.com");
    let commit =
        fixture::commit(&repo, Some("HEAD"), &signature, &signature, "fixture", &tree, &[])?;
    let findings = scan(&source, &rules(root.path())?, true)?;
    let finding = &findings[0]["finding"];
    assert_eq!(finding["path"], "configs/key!literal.env");
    let git = &finding["git_metadata"];
    assert_eq!(
        git["repository_url"], "https://dev.azure.com/example/project/_git/repository",
        "repository identity must survive --commit-metadata=false"
    );
    assert_eq!(git["file"]["path"], "configs/key!literal.env");
    assert_eq!(git["commit"]["id"], commit.to_string());
    assert!(git["commit"]["url"].as_str().is_some_and(|url| !url.is_empty()));
    for field in ["date", "author", "committer"] {
        assert!(
            git["commit"].get(field).is_none(),
            "internal commit {field} must respect --commit-metadata=false"
        );
    }
    Ok(())
}

#[test]
fn exclude_vendor_keeps_svg_files_and_invalid_exclude_fails_early() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("source");
    fs::create_dir_all(&source)?;
    fs::write(source.join("diagram.svg"), format!("<svg><script>{KEPT}</script></svg>"))?;
    let rules = rules(root.path())?;

    let result = assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .arg("scan")
        .arg(&source)
        .arg("--rules-path")
        .arg(&rules)
        .args([
            "--load-builtins=false",
            "--no-validate",
            "--no-update-check",
            "--exclude-vendor",
            "--format",
            "json",
        ])
        .assert()
        .code(200);
    let report: serde_json::Value = serde_json::from_slice(&result.get_output().stdout)?;
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "--exclude-vendor must still scan text SVG files");
    assert_eq!(findings[0]["finding"]["snippet"], KEPT);

    // Invalid --exclude glob must fail eagerly during scan setup even in non-pre-commit modes.
    assert_cmd::Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .arg("scan")
        .arg(&source)
        .arg("--rules-path")
        .arg(&rules)
        .args([
            "--load-builtins=false",
            "--no-validate",
            "--no-update-check",
            "--exclude",
            "[unclosed",
        ])
        .assert()
        .failure();

    Ok(())
}
