#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""
Copies documentation from /docs/ into docs-site/docs/ with transformations:
- Removes breadcrumb links ([<- Back to README](../README.md))
- Removes repository-only blocks marked with docs-site:exclude
- Rewrites internal links for MkDocs site structure
- Adds SEO frontmatter (title + description)
"""

import os
import re
import shutil

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DOCS_SRC = os.path.join(REPO_ROOT, "docs")
DOCS_DST = os.path.join(REPO_ROOT, "docs-site", "docs")
LLMS_SRC = os.path.join(REPO_ROOT, "llms.txt")
LLMS_DST = os.path.join(DOCS_DST, "llms.txt")
VIEWER_SRC_DIR = os.path.join(DOCS_SRC, "viewer")
VIEWER_DST_DIR = os.path.join(DOCS_DST, "viewer")
VIEWER_CLI_BOOTSTRAP = (
    "    // GitHub Pages serves this file statically; only the bundled local viewer\n"
    "    // has the CLI's /report endpoint.\n"
    "    const isHostedViewer = window.location.hostname.endsWith(\".github.io\");\n"
    "    if (!isHostedViewer && /^https?:$/.test(window.location.protocol)) bootCliReport();\n"
    "    else rA();\n"
)
VIEWER_STATIC_BOOTSTRAP = (
    "    // Static docs-site build: skip the CLI-only /report bootstrap.\n"
    "    rA();\n"
)

# Mapping: source filename -> (destination path, title, description)
DOC_MAP = {
    "../crates/kingfisher-rules/data/imported-rules-capabilities.md": (
        "rules/imported-capabilities.md",
        "Imported Rule Capabilities",
        "Built-in rule capabilities, validation bindings, bare-token detection, and placeholder exclusions.",
    ),
    "INDEX.md": (
        "reference/documentation-index.md",
        "Documentation Index",
        "Task-oriented map of Kingfisher documentation for users, operators, LLM agents, rule authors, and library developers.",
    ),
    "INSTALLATION.md": (
        "getting-started/installation.md",
        "Installation",
        "Install Kingfisher via Homebrew, mise, PyPI, Docker, install scripts, or compile from source. Includes pre-commit hook setup.",
    ),
    "USAGE.md": (
        "usage/basic-scanning.md",
        "Basic Scanning",
        "Learn how to scan files, Git repos, and platforms for secrets with Kingfisher. Includes output formats, filtering, and validation options.",
    ),
    "INTEGRATIONS.md": (
        "usage/integrations.md",
        "Platform Integrations",
        "Scan GitHub, GitLab, Azure Repos, Bitbucket, Gitea, Hugging Face, Docker, S3, GCS, Azure Blob Storage, Jira, Confluence, Slack, and Teams for leaked secrets.",
    ),
    "ALERTS.md": (
        "usage/alerts.md",
        "Alert Webhooks",
        "Send scan summaries and finding details to Slack, Teams, Discord, Mattermost, Google Chat, or any HTTPS webhook.",
    ),
    "DEFENDER_WORKFLOW.md": (
        "usage/defender-workflow.md",
        "Defender Workflow",
        "Follow an end-to-end workflow for detecting, validating, notifying on, mapping, and revoking exposed credentials.",
    ),
    "ADVANCED.md": (
        "usage/advanced.md",
        "Advanced Configuration",
        "Advanced Kingfisher features: confidence levels, validation tuning, CI pipeline scanning, filtering, suppression, and profiling.",
    ),
    "BASELINE.md": (
        "usage/baseline.md",
        "Baseline Management",
        "Track known secrets with baselines to suppress known findings and detect only new credential leaks.",
    ),
    "DEPLOYMENT.md": (
        "usage/deployment.md",
        "Deployment",
        "Deployment strategies for Kingfisher: self-serve CLI, CI/pre-commit enforcement, centralized scanning, and embedded library.",
    ),
    "CONFIG.md": (
        "usage/configuration.md",
        "Project Configuration (kingfisher.yaml)",
        "Use kingfisher.yaml as project-default policy: confidence, filters, output, alerts, and global flags. Loaded only via --config FILE.",
    ),
    "BLAST_RADIUS.md": (
        "features/blast-radius.md",
        "Blast Radius",
        "Map identity, permissions, and resources across 43 open-source providers, including AWS and GCP.",
    ),
    "AUDIT_LOG.md": (
        "features/repository-audit.md",
        "Repository Scan Audit Log",
        "Record repository discovery, fetch and scan outcomes, timing, Git snapshot coverage, and incremental JSONL lifecycle events.",
    ),
    "REVOCATION_PROVIDERS.md": (
        "features/revocation.md",
        "Secret Revocation",
        "Contain leaked credentials directly from the CLI with conservative provider-specific revocation flows.",
    ),
    "PARSING.md": (
        "features/parsing.md",
        "Source Code Parsing",
        "Available language parser backends and the scan-time context verification gate for eligible HTML and CSS files.",
    ),
    "CONTEXT_VERIFICATION.md": (
        "features/context-verification.md",
        "Parser-Based Context Verification",
        "Understand parser-based verification of contextual secret matches in eligible HTML and CSS files.",
    ),
    "FINGERPRINT.md": (
        "features/fingerprints.md",
        "Finding Fingerprints",
        "Stable fingerprints for deduplication and tracking of discovered secrets across scans.",
    ),
    "MULTI_STEP_REVOCATION.md": (
        "features/multi-step-revocation.md",
        "Multi-Step Revocation",
        "Configure lookup-then-delete HTTP revocation workflows for credentials that require multiple API requests.",
    ),
    "TOKEN_REVOCATION_SUPPORT.md": (
        "features/token-revocation-support.md",
        "Token Revocation Support",
        "Understand the relationship between Betterleaks detectors and Kingfisher's operational revocation capabilities.",
    ),
    "RULES.md": (
        "rules/overview.md",
        "Kingfisher Custom Rules",
        "Write shared or private custom rules in Kingfisher YAML or Betterleaks TOML; contribute generally useful detectors to Betterleaks.",
    ),
    "ARCHITECTURE.md": (
        "reference/architecture.md",
        "Architecture",
        "Kingfisher architecture: CLI orchestration, shared detection, Rust/Python/Node embedding, execution controls, validation, and reporting.",
    ),
    "PERFORMANCE.md": (
        "reference/performance.md",
        "Why Kingfisher Is Fast Without Vectorscan",
        "How Kingfisher uses SIMD filtering, lazy regex compilation and pack-ordered Git scanning to scan large repositories with bounded memory.",
    ),
    "LIBRARY.md": (
        "reference/library.md",
        "Rust Library Crates",
        "Embed secret detection, live validation, and explicit revocation in Rust applications using Kingfisher's reusable library crates.",
    ),
    "PYPI.md": (
        "reference/python-bindings.md",
        "Python Bindings",
        "Use native Python modules for secret detection, validation and revocation. Includes uv examples, local tests and PyPI publishing.",
    ),
    "JAVASCRIPT.md": (
        "reference/javascript-bindings.md",
        "JavaScript and TypeScript SDK",
        "Explore Kingfisher's stable Node SDK (1.1.6) with native Node-API detection, validation, revocation, and VS Code workspace extensions.",
    ),
    "COMPARISON.md": (
        "reference/comparison.md",
        "Kingfisher Capabilities & Open-Source Benchmarks",
        "Compare published benchmarks, live verification, revocation, and licenses across Kingfisher, TruffleHog OSS, and Gitleaks.",
    ),
    "PROJECT.md": (
        "reference/project.md",
        "Project Background",
        "Kingfisher production use, open source integrations, lineage, evolution, roadmap, and contribution links.",
    ),
}

# Link rewriting rules: old link target -> new relative path
# These are approximate; the script handles common patterns
LINK_REWRITES = {
    "../docs-site/docs/comparisons/index.md": "../comparisons/index.md",
    "../docs-site/docs/comparisons/kingfisher-vs-gitleaks.md": "../comparisons/kingfisher-vs-gitleaks.md",
    "../docs-site/docs/comparisons/kingfisher-vs-trufflehog.md": "../comparisons/kingfisher-vs-trufflehog.md",
    "../docs-site/docs/blog/posts/2026-11-23-investigate-a-leaked-credential.md": "../blog/posts/2026-11-23-investigate-a-leaked-credential.md",
    "../docs-site/docs/rules/builtin-rules.md": "../rules/builtin-rules.md",
    "../crates/kingfisher-rules/data/imported-rules-capabilities.md": "../rules/imported-capabilities.md",
    "INDEX.md": "../reference/documentation-index.md",
    "INSTALLATION.md": "../getting-started/installation.md",
    "USAGE.md": "../usage/basic-scanning.md",
    "INTEGRATIONS.md": "../usage/integrations.md",
    "ADVANCED.md": "../usage/advanced.md",
    "BASELINE.md": "../usage/baseline.md",
    "DEPLOYMENT.md": "../usage/deployment.md",
    "CONFIG.md": "../usage/configuration.md",
    "ALERTS.md": "../usage/alerts.md",
    "DEFENDER_WORKFLOW.md": "../usage/defender-workflow.md",
    "BLAST_RADIUS.md": "../features/blast-radius.md",
    "AUDIT_LOG.md": "../features/repository-audit.md",
    "REVOCATION_PROVIDERS.md": "../features/revocation.md",
    "TOKEN_REVOCATION_SUPPORT.md": "../features/token-revocation-support.md",
    "MULTI_STEP_REVOCATION.md": "../features/multi-step-revocation.md",
    "PARSING.md": "../features/parsing.md",
    "CONTEXT_VERIFICATION.md": "../features/context-verification.md",
    "TREE_SITTER.md": "../features/parsing.md",
    "FINGERPRINT.md": "../features/fingerprints.md",
    "RULES.md": "../rules/overview.md",
    "ARCHITECTURE.md": "../reference/architecture.md",
    "PERFORMANCE.md": "../reference/performance.md",
    "LIBRARY.md": "../reference/library.md",
    "PYPI.md": "../reference/python-bindings.md",
    "JAVASCRIPT.md": "../reference/javascript-bindings.md",
    "COMPARISON.md": "../reference/comparison.md",
    "PROJECT.md": "../reference/project.md",
}


def add_frontmatter(content: str, title: str, description: str) -> str:
    """Add YAML frontmatter to the beginning of the content."""
    # Remove existing frontmatter if present
    if content.startswith("---"):
        end = content.find("---", 3)
        if end != -1:
            content = content[end + 3:].lstrip("\n")

    frontmatter = f"""---
title: "{title}"
description: "{description}"
---

"""
    return frontmatter + content


def remove_breadcrumbs(content: str) -> str:
    """Remove [<- Back to README](../README.md) style links."""
    content = re.sub(
        r"\[←?\s*Back to README\]\([^\)]+\)\s*\n?", "", content
    )
    return content


def rewrite_links(content: str, *, root_level: bool = False) -> str:
    """Rewrite links for nested guide pages or a page at the site root."""
    site_prefix = "" if root_level else "../"
    for old, new in LINK_REWRITES.items():
        new = site_prefix + new.removeprefix("../")
        # Handle various link patterns:
        # [text](FILENAME.md) or [text](./FILENAME.md) or [text](docs/FILENAME.md)
        content = re.sub(
            rf"\((?:\./|docs/)?{re.escape(old)}(#[^\)]+)?\)",
            lambda m: f"({new}{m.group(1) if m.group(1) else ''})",
            content,
        )
    # Rewrite image references from docs/ relative paths (markdown and HTML src=)
    for image_name in ("runtime-comparison.png", "binary-size-comparison.png"):
        content = content.replace(
            f"](./{image_name}", f"]({site_prefix}assets/images/{image_name}"
        )
        content = content.replace(
            f'src="./{image_name}"', f'src="{site_prefix}assets/images/{image_name}"'
        )
    content = content.replace("](./assets/icons/", f"]({site_prefix}assets/icons/")
    content = content.replace("](assets/screenshots/", f"]({site_prefix}assets/screenshots/")
    content = content.replace("](viewer/investigation-demo.json)", f"]({site_prefix}viewer/investigation-demo.json)")
    # Rewrite links to files that live at non-standard site locations
    content = content.replace("](../README.md)", f"]({site_prefix}getting-started/quick-start.md)")
    content = content.replace("](../CHANGELOG.md)", f"]({site_prefix}changelog.md)")
    for filename in ("AGENTS.md", "CONTRIBUTING.md", "SECURITY.md", "LICENSE"):
        content = re.sub(
            rf"\]\(\.\./{re.escape(filename)}(#[^\)]+)?\)",
            lambda m: f"](https://github.com/mongodb/kingfisher/blob/main/{filename}{m.group(1) or ''})",
            content,
        )
    # Source-only guides and Rust examples are browsed in the repository.
    for guide in ("PUBLISHING.md", "benchmark/README.md"):
        content = content.replace(
            "](" + guide,
            "](https://github.com/mongodb/kingfisher/blob/main/docs/" + guide,
        )

    def source_link(match: re.Match) -> str:
        label = match.group(1)
        path = match.group(2)
        suffix = match.group(3)
        if label.startswith("!"):
            # Image sources need bytes, not GitHub's HTML blob viewer. Ordinary
            # links to those same files should still open the repository viewer.
            url = f"https://raw.githubusercontent.com/mongodb/kingfisher/main/{path}"
        else:
            view = "tree" if path.endswith("/") else "blob"
            url = f"https://github.com/mongodb/kingfisher/{view}/main/{path}"
        return f"{label}({url}{suffix})"

    content = re.sub(
        r"(!?\[[^\]\n]*\])\((?:\.\./)?((?:crates|custom-rules|examples|python|javascript|\.github)/[^)\s#?]*)([^)]*)\)",
        source_link,
        content,
    )
    content = content.replace(
        "](revocation-sources.md",
        "](https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/revocation-sources.md",
    )
    content = content.replace(
        "](../javascript)", "](https://github.com/mongodb/kingfisher/tree/main/javascript)"
    )
    content = content.replace(
        "](../../../docs/RULES.md", "](rules/overview.md" if root_level else "](overview.md"
    )
    return content


def fix_table_spacing(content: str) -> str:
    """Ensure a blank line exists before markdown table headers.

    Markdown requires a blank line before a table when preceded by other
    block-level content (like italic text). Without it, the table renders
    as plain text.
    """
    # Match a non-blank line followed immediately by a table header row
    content = re.sub(
        r"(\S[^\n]*)\n(\|[^\n]+\|\s*\n\|[-| :]+\|)",
        r"\1\n\n\2",
        content,
    )
    return content


def process_file(src_path: str, dst_path: str, title: str, description: str):
    """Read, transform, and write a single documentation file."""
    with open(src_path, "r", encoding="utf-8") as f:
        content = f.read()

    exclude_starts = content.count("<!-- docs-site:exclude -->")
    if exclude_starts:
        content, removed_blocks = re.subn(
            r"(?ms)^<!-- docs-site:exclude -->\n.*?^<!-- /docs-site:exclude -->(?:\n+|\Z)",
            "",
            content,
        )
        # A replacement can consume an extra opening marker before its closing marker.
        if removed_blocks != exclude_starts:
            raise ValueError(f"Unmatched or nested docs-site:exclude marker in {src_path}")
        content = content.rstrip() + "\n"
    content = remove_breadcrumbs(content)
    content = rewrite_links(content)
    content = fix_table_spacing(content)
    content = add_frontmatter(content, title, description)

    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    with open(dst_path, "w", encoding="utf-8") as f:
        f.write(content)

    print(f"  {os.path.basename(src_path)} -> {os.path.relpath(dst_path, DOCS_DST)}")


def copy_changelog():
    """Copy CHANGELOG.md to docs-site with frontmatter."""
    src = os.path.join(REPO_ROOT, "CHANGELOG.md")
    dst = os.path.join(DOCS_DST, "changelog.md")
    if os.path.exists(src):
        with open(src, "r", encoding="utf-8") as f:
            content = f.read()
        content = rewrite_links(content, root_level=True)
        content = add_frontmatter(
            content,
            "Changelog",
            "Kingfisher release history: new features, rules, bug fixes, and improvements.",
        )
        with open(dst, "w", encoding="utf-8") as f:
            f.write(content)
        print("  CHANGELOG.md -> changelog.md")


def copy_llms_index():
    """Publish the root machine-readable documentation map."""
    if os.path.exists(LLMS_SRC):
        shutil.copy2(LLMS_SRC, LLMS_DST)
        print("  llms.txt -> llms.txt")
    else:
        print("  WARNING: llms.txt not found, skipping")


def transform_viewer_for_docs_site(content: str) -> str:
    """Disable the CLI-only embedded report bootstrap in the hosted viewer."""
    if VIEWER_CLI_BOOTSTRAP not in content:
        raise RuntimeError(
            "Could not find CLI bootstrap marker in report viewer"
        )
    return content.replace(VIEWER_CLI_BOOTSTRAP, VIEWER_STATIC_BOOTSTRAP, 1)


def copy_report_viewer():
    """Publish a static-hosted copy of the report viewer into docs-site/docs."""
    src_index = os.path.join(VIEWER_SRC_DIR, "index.html")
    dst_index = os.path.join(VIEWER_DST_DIR, "index.html")
    if not os.path.exists(src_index):
        print(
            "  WARNING: docs/viewer/index.html not found, "
            "skipping viewer publish"
        )
        return

    os.makedirs(VIEWER_DST_DIR, exist_ok=True)

    with open(src_index, "r", encoding="utf-8") as f:
        content = f.read()
    transformed = transform_viewer_for_docs_site(content)
    with open(dst_index, "w", encoding="utf-8") as f:
        f.write(transformed)
    print("  viewer/index.html -> viewer/index.html")

    shutil.copy2(
        os.path.join(VIEWER_SRC_DIR, "kingfisher_logo.png"),
        os.path.join(VIEWER_DST_DIR, "kingfisher_logo.png"),
    )
    print("  viewer/kingfisher_logo.png -> viewer/kingfisher_logo.png")

    for sample in ("sample-report.json", "investigation-demo.json"):
        sample_src = os.path.join(VIEWER_SRC_DIR, sample)
        if os.path.exists(sample_src):
            shutil.copy2(sample_src, os.path.join(VIEWER_DST_DIR, sample))
            print(f"  viewer/{sample} -> viewer/{sample}")

    screenshots_src = os.path.join(DOCS_SRC, "assets", "screenshots")
    if os.path.isdir(screenshots_src):
        shutil.copytree(
            screenshots_src,
            os.path.join(DOCS_DST, "assets", "screenshots"),
            dirs_exist_ok=True,
        )
        print("  assets/screenshots -> assets/screenshots")


def main():
    print("Preparing documentation...")
    for src_name, (dst_rel, title, desc) in DOC_MAP.items():
        src_path = os.path.join(DOCS_SRC, src_name)
        dst_path = os.path.join(DOCS_DST, dst_rel)
        if os.path.exists(src_path):
            process_file(src_path, dst_path, title, desc)
        else:
            print(f"  WARNING: {src_name} not found, skipping")

    copy_changelog()
    copy_llms_index()
    for image_name in ("runtime-comparison.png", "binary-size-comparison.png"):
        shutil.copy2(
            os.path.join(DOCS_SRC, image_name),
            os.path.join(DOCS_DST, "assets", "images", image_name),
        )
    copy_report_viewer()
    print("Done.")


if __name__ == "__main__":
    main()
