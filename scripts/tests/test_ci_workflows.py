"""Keep build and release wiring headless after removal of the desktop feature.

These are focused text contracts, not a YAML parser; actionlint validates syntax.
Run with: python3 -m unittest discover -s scripts/tests -p test_ci_workflows.py -v
"""
from pathlib import Path
import re
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[2]


def section(workflow, key):
    match = re.search(rf"(?ms)^{re.escape(key)}:\n(.*?)(?=^\S|\Z)", workflow)
    if match is None:
        raise AssertionError(f"Missing workflow section: {key}")
    return match.group(1)


def job(workflow, name):
    match = re.search(
        rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [\w-]+:\n|\Z)",
        section(workflow, "jobs"),
    )
    if match is None:
        raise AssertionError(f"Missing workflow job: {name}")
    return match.group(1)


class CiWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workflows = ROOT / ".github/workflows"
        cls.ci = (workflows / "ci.yml").read_text(encoding="utf-8")
        cls.release = (workflows / "release.yml").read_text(encoding="utf-8")

    def test_removed_desktop_features_and_dependencies_are_not_available(self):
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        features = manifest["features"]
        for name in ("gui", "gui-tests"):
            with self.subTest(feature=name):
                self.assertNotIn(name, features)
                self.assertNotIn(name, features["default"])
        self.assertFalse(any(name.startswith("gpui") for name in manifest["dependencies"]))

    def test_removed_desktop_build_target_and_workflow_are_not_available(self):
        self.assertFalse((ROOT / ".github/workflows/wizard.yml").exists())
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertNotRegex(makefile, r"(?i)\bwizard(?:-gui)?\b|\bgui(?:-tests)?\b")

    def test_default_macos_ci_keeps_both_architectures(self):
        macos = job(self.ci, "macos")
        for contract in ("arch: arm64", "runs_on: macos-15", "arch: x64",
                         "runs_on: macos-15-intel", "run: make tests"):
            with self.subTest(contract=contract):
                self.assertIn(contract, macos)

    def test_native_workflows_do_not_reference_removed_desktop_features(self):
        for workflow in sorted((ROOT / ".github/workflows").glob("*.yml")):
            with self.subTest(workflow=workflow.name):
                contents = workflow.read_text(encoding="utf-8")
                self.assertNotRegex(contents, r"(?i)\bwizard\b|\bgui-tests\b|--features[= ]gui\b")

    def test_headless_ci_retains_pinned_tools(self):
        for action in ("actions/checkout", "dtolnay/rust-toolchain", "swatinem/rust-cache"):
            with self.subTest(action=action):
                self.assertRegex(self.ci, rf"uses: {re.escape(action)}@[0-9a-f]{{40}}\b")
        self.assertIn('RUST_TOOLCHAIN: "1.99.0"', self.ci)

    def test_release_calls_reusable_ci_workflow(self):
        self.assertIn("workflow_call:", section(self.ci, "on"))
        self.assertIn("uses: ./.github/workflows/ci.yml", job(self.release, "tests"))

    def test_release_uses_standard_linux_optimization(self):
        self.assertNotIn("LINUX_RELEASE_OPT_LEVEL", self.release)

    def test_packaging_tools_and_rust_builder_images_are_pinned(self):
        for label, contents in (("ci.yml", self.ci), ("release.yml", self.release)):
            with self.subTest(workflow=label):
                for line in contents.splitlines():
                    if "cargo install" in line and ("cargo-deb" in line or "cargo-generate-rpm" in line):
                        self.assertRegex(
                            line,
                            r"cargo install --locked --version [0-9]+\.[0-9]+\.[0-9]+ cargo-(?:deb|generate-rpm)\b",
                        )
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertRegex(makefile, r"rust:1\.99\.0-alpine3\.23@sha256:[0-9a-f]{64}\b")
        self.assertNotIn("--pull=always", makefile)
        dockerfile_source = (ROOT / "docker/Dockerfile.source").read_text(encoding="utf-8")
        self.assertRegex(dockerfile_source, r"FROM rust:1\.99\.0-alpine3\.23@sha256:[0-9a-f]{64} AS builder\b")


if __name__ == "__main__":
    unittest.main()
