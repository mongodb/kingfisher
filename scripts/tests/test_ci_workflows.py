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
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        cls.rust = manifest["workspace"]["package"]["rust-version"] + ".0"

    def test_pure_rust_engine_needs_no_vectorscan_archive(self):
        workflows = ROOT / ".github/workflows"
        jobs = ("ci.yml", "release.yml", "node-sdk.yml", "python-sdk.yml")
        for path in [workflows / name for name in jobs] + [ROOT / "Makefile"]:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("vectorscan-prebuilt", text)
                self.assertNotIn("VECTORSCAN_BUILD_FROM_SOURCE", text)
                self.assertNotIn("VECTORSCAN_PREBUILT_DIR", text)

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

    def test_builds_use_workspace_minimum_rust(self):
        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        self.assertEqual(toolchain["toolchain"]["channel"], self.rust)
        workflows = ROOT / ".github/workflows"
        for name in ("ci.yml", "release.yml", "python-sdk.yml", "node-sdk.yml"):
            with self.subTest(workflow=name):
                workflow = (workflows / name).read_text(encoding="utf-8")
                self.assertIn(f'RUST_TOOLCHAIN: "{self.rust}"', workflow)
                self.assertIn("toolchain: ${{ env.RUST_TOOLCHAIN }}", workflow)
                self.assertNotRegex(workflow, r"\btoolchain: \d+\.")
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn(f"RUST_MIN_VERSION := {self.rust}", makefile.splitlines())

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
        image = re.search(r"^RUST_ALPINE_IMAGE := (\S+)$", makefile, re.MULTILINE)
        self.assertIsNotNone(image)
        self.assertRegex(image[1], rf"^rust:{re.escape(self.rust)}-alpine3\.23@sha256:[0-9a-f]{{64}}$")
        self.assertNotIn("--pull=always", makefile)
        dockerfile_source = (ROOT / "docker/Dockerfile.source").read_text(encoding="utf-8")
        self.assertIn(f"FROM {image[1]} AS builder", dockerfile_source.splitlines())


if __name__ == "__main__":
    unittest.main()
