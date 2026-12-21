"""Keep repository documentation links valid in generated MkDocs pages."""

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "prepare_docs", ROOT / "docs-site/scripts/prepare-docs.py"
)
prepare_docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare_docs)

mkdocs_spec = importlib.util.spec_from_file_location(
    "docs_site_mkdocs", ROOT / "docs-site/scripts/mkdocs.py"
)
docs_site_mkdocs = importlib.util.module_from_spec(mkdocs_spec)
mkdocs_spec.loader.exec_module(docs_site_mkdocs)


class PrepareDocsTests(unittest.TestCase):
    def test_javascript_guide_and_source_links_are_mapped(self):
        self.assertIn("JAVASCRIPT.md", prepare_docs.DOC_MAP)
        self.assertEqual(
            prepare_docs.rewrite_links("[guide](JAVASCRIPT.md#scan-content)"),
            "[guide](../reference/javascript-bindings.md#scan-content)",
        )
        self.assertEqual(
            prepare_docs.rewrite_links("[source](../javascript) [example](../javascript/examples/content.cjs)"),
            "[source](https://github.com/mongodb/kingfisher/tree/main/javascript) "
            "[example](https://github.com/mongodb/kingfisher/blob/main/javascript/examples/content.cjs)",
        )

    def test_source_images_use_raw_bytes_but_normal_links_use_blob_viewer(self):
        path = "javascript/examples/kingfisher-workbench/screenshots/report-overview.png"
        raw_url = f"https://raw.githubusercontent.com/mongodb/kingfisher/main/{path}"
        blob_url = f"https://github.com/mongodb/kingfisher/blob/main/{path}"
        for root_level in (False, True):
            for prefix in ("", "../"):
                with self.subTest(root_level=root_level, prefix=prefix):
                    self.assertEqual(
                        prepare_docs.rewrite_links(
                            f'![synthetic findings]({prefix}{path} "Workbench") '
                            f"[screenshot]({prefix}{path}#preview)",
                            root_level=root_level,
                        ),
                        f'![synthetic findings]({raw_url} "Workbench") '
                        f"[screenshot]({blob_url}#preview)",
                    )

    def test_javascript_frontmatter_is_stable_when_regenerated(self):
        destination, title, description = prepare_docs.DOC_MAP["JAVASCRIPT.md"]
        with tempfile.TemporaryDirectory(prefix="SDK docs fixture ") as temporary:
            root = Path(temporary)
            source = root / "JAVASCRIPT.md"
            source.write_text(
                "# SDK\n\n![showcase](../javascript/examples/workbench/report.png)\n",
                encoding="utf-8",
            )
            target = root / destination
            with patch.object(prepare_docs, "DOCS_DST", str(root)):
                prepare_docs.process_file(str(source), str(target), title, description)
            generated = target.read_text(encoding="utf-8")
            frontmatter = generated.split("---", 2)[1]
            self.assertIn('title: "JavaScript and TypeScript SDK"', frontmatter)
            manifest = json.loads((ROOT / "javascript/package.json").read_text(encoding="utf-8"))
            self.assertIn(f"stable Node SDK ({manifest['version']})", frontmatter)
            self.assertNotIn("preview", frontmatter)
            self.assertNotIn("0.1.0", frontmatter)
            self.assertIn(
                "![showcase](https://raw.githubusercontent.com/mongodb/kingfisher/main/"
                "javascript/examples/workbench/report.png)",
                generated,
            )

    def test_nested_pages_keep_existing_relative_links(self):
        for source, destination in prepare_docs.LINK_REWRITES.items():
            with self.subTest(source=source):
                self.assertEqual(
                    prepare_docs.rewrite_links(f"[guide]({source}#section)"),
                    f"[guide]({destination}#section)",
                )

    def test_comparison_publishes_runtime_chart_and_omits_repository_only_content(self):
        destination, title, description = prepare_docs.DOC_MAP["COMPARISON.md"]
        source = ROOT / "docs/COMPARISON.md"
        with tempfile.TemporaryDirectory(prefix="comparison docs fixture ") as temporary:
            target = Path(temporary) / destination
            with patch.object(prepare_docs, "DOCS_DST", temporary):
                prepare_docs.process_file(str(source), str(target), title, description)
            generated = target.read_text(encoding="utf-8")
            self.assertIn("](../assets/images/runtime-comparison.png)", generated)
            self.assertIn("](../assets/images/binary-size-comparison.png)", generated)
            self.assertIn("## Binary Size Comparison", generated)
            self.assertIn("### Validated/Verified Findings Comparison", generated)
            self.assertNotIn("runtime-comparison-original.png", generated)
            self.assertNotIn("NoseyParker", generated)

    def test_malformed_exclusion_blocks_fail_before_writing_page(self):
        start = "<!-- docs-site:exclude -->\n"
        end = "<!-- /docs-site:exclude -->\n"
        for label, block in (
            ("missing end", start + "Repository-only text\n"),
            ("malformed end", start + "Repository-only text\n" + end.replace("-->", "--")),
            ("nested start", start + "Repository-only text\n" + start + end),
        ):
            with self.subTest(block=label), tempfile.TemporaryDirectory() as temporary:
                source = Path(temporary) / "source.md"
                target = Path(temporary) / "generated.md"
                source.write_text(start + "Excluded\n" + end + block, encoding="utf-8")

                with self.assertRaisesRegex(ValueError, r"docs-site:exclude marker in .*source\.md"):
                    prepare_docs.process_file(str(source), str(target), "Title", "Description")

                self.assertFalse(target.exists())

    def test_root_pages_rewrite_mapped_docs_without_parent_prefix(self):
        for source, destination in prepare_docs.LINK_REWRITES.items():
            with self.subTest(source=source):
                self.assertEqual(
                    prepare_docs.rewrite_links(f"[guide]({source}#section)", root_level=True),
                    f"[guide]({destination.removeprefix('../')}#section)",
                )

    def test_root_links_preserve_migration_anchor(self):
        for source in ("LIBRARY.md", "./LIBRARY.md", "docs/LIBRARY.md"):
            with self.subTest(source=source):
                self.assertEqual(
                    prepare_docs.rewrite_links(
                        f"[Rust migration guide]({source}#migrating-to-rules-and-scanner-20)",
                        root_level=True,
                    ),
                    "[Rust migration guide](reference/library.md#migrating-to-rules-and-scanner-20)",
                )

    def test_root_special_links_use_root_relative_destinations(self):
        content = (
            "[README](../README.md) [changelog](../CHANGELOG.md) "
            "![chart](./runtime-comparison.png)"
        )
        self.assertEqual(
            prepare_docs.rewrite_links(content, root_level=True),
            "[README](getting-started/quick-start.md) [changelog](changelog.md) "
            "![chart](assets/images/runtime-comparison.png)",
        )

    def test_root_source_documents_preserve_anchors(self):
        content = (
            "[notices](../CONTRIBUTING.md#third-party-license-notices) "
            "[build](../CONTRIBUTING.md#javascripttypescript-sdk-development) "
            "[guidance](../AGENTS.md#scope) [security](../SECURITY.md) [license](../LICENSE)"
        )
        for root_level in (False, True):
            with self.subTest(root_level=root_level):
                self.assertEqual(
                    prepare_docs.rewrite_links(content, root_level=root_level),
                    content.replace("](../", "](https://github.com/mongodb/kingfisher/blob/main/"),
                )

    def test_provider_contract_links_resolve_to_repository_sources(self):
        path = "crates/kingfisher-rules/data/revocation-sources.md#provider-contracts"
        expected = f"[sources](https://github.com/mongodb/kingfisher/blob/main/{path})"
        for target in ("revocation-sources.md#provider-contracts", "../" + path, path):
            for root_level in (False, True):
                with self.subTest(target=target, root_level=root_level):
                    self.assertEqual(
                        prepare_docs.rewrite_links(f"[sources]({target})", root_level=root_level),
                        expected,
                    )

    def test_external_links_and_inline_source_paths_remain_unchanged(self):
        content = (
            "[source](https://github.com/mongodb/kingfisher/blob/main/docs/LIBRARY.md#section) "
            "`docs/LIBRARY.md`"
        )
        self.assertEqual(prepare_docs.rewrite_links(content, root_level=True), content)

    def test_copy_changelog_rewrites_links_without_modifying_source(self):
        with tempfile.TemporaryDirectory(prefix="docs fixture ") as temporary:
            root = Path(temporary)
            destination = root / "site-docs"
            destination.mkdir()
            source = root / "CHANGELOG.md"
            content = (
                "# Changelog\n\n"
                "[Rust migration guide](docs/LIBRARY.md#migrating-to-rules-and-scanner-20)\n"
            )
            source.write_text(content, encoding="utf-8")
            with patch.object(prepare_docs, "REPO_ROOT", str(root)), \
                 patch.object(prepare_docs, "DOCS_DST", str(destination)):
                prepare_docs.copy_changelog()
            generated = (destination / "changelog.md").read_text(encoding="utf-8")
            self.assertIn('title: "Changelog"', generated)
            self.assertIn(
                "[Rust migration guide](reference/library.md#migrating-to-rules-and-scanner-20)",
                generated,
            )
            self.assertNotIn("](docs/LIBRARY.md", generated)
            self.assertEqual(source.read_text(encoding="utf-8"), content)


class DocsSiteUvScriptTests(unittest.TestCase):
    def test_docs_scripts_declare_pep723_inline_metadata_and_no_requirements_file(self):
        self.assertFalse((ROOT / "docs-site/requirements.txt").exists())
        mkdocs_script = (ROOT / "docs-site/scripts/mkdocs.py").read_text(encoding="utf-8")
        prepare_script = (ROOT / "docs-site/scripts/prepare-docs.py").read_text(encoding="utf-8")
        for script in (mkdocs_script, prepare_script):
            self.assertIn("# /// script", script)
            self.assertIn("# ///", script)
        for dependency in ("mkdocs-material", "mkdocs-minify-plugin", "mkdocs-rss-plugin", "pyyaml"):
            self.assertIn(dependency, mkdocs_script)

    def test_mkdocs_wrapper_injects_default_config_only_when_appropriate(self):
        default_config = str(ROOT / "docs-site/mkdocs.yml")
        self.assertEqual(
            docs_site_mkdocs.build_command(["build", "--strict"])[4:],
            ["build", "-f", default_config, "--strict"],
        )
        self.assertEqual(
            docs_site_mkdocs.build_command(["serve"])[4:],
            ["serve", "-f", default_config],
        )
        self.assertEqual(
            docs_site_mkdocs.build_command(["--quiet", "build", "--strict"])[4:],
            ["--quiet", "build", "-f", default_config, "--strict"],
        )
        self.assertEqual(
            docs_site_mkdocs.build_command(["-qv", "--no-color", "serve"])[4:],
            ["-qv", "--no-color", "serve", "-f", default_config],
        )
        for args in (
            ["build", "-f", "custom.yml"],
            ["build", "--config-file=custom.yml"],
            ["build", "--help"],
            ["--quiet", "build", "-f", "custom.yml"],
            ["--quiet", "build", "--help"],
            ["--quiet", "--help", "build"],
            ["-V", "build"],
            ["--help"],
        ):
            with self.subTest(args=args):
                cmd = docs_site_mkdocs.build_command(args)
                self.assertNotIn(default_config, cmd)

    def test_mkdocs_wrapper_preserves_compact_configuration_flags(self):
        for flag in ("-fcustom.yml", "-qfcustom.yml"):
            with self.subTest(flag=flag):
                cmd = docs_site_mkdocs.build_command(["build", flag])
                self.assertEqual(cmd[-1], flag)

    def test_mkdocs_wrapper_does_not_shadow_the_package(self):
        command = docs_site_mkdocs.build_command(["--help"])
        module_index = command.index("-m")
        cwd = Path(docs_site_mkdocs.__file__).parent
        # Check resolution without executing the module, which could recurse on regression.
        result = subprocess.run(
            [
                *command[:module_index],
                "-c",
                "from importlib.util import find_spec; "
                "from pathlib import Path; "
                "spec = find_spec('mkdocs'); "
                "print(bool(spec and spec.origin and Path(spec.origin).resolve() == Path('mkdocs.py').resolve()))",
            ],
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.stdout.strip(), "False")


if __name__ == "__main__":
    unittest.main()
