import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
DIGEST_RE = re.compile(r"ghcr\.io/mongodb/kingfisher:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}\b")


def make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def build_fake_archive(dest_dir: Path, payload: str = "#!/usr/bin/env bash\necho fake-kingfisher \"$@\"\n") -> tuple[Path, str]:
    binary = dest_dir / "kingfisher"
    make_executable(binary, payload)
    archive = dest_dir / "archive.tgz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(binary, arcname="kingfisher")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    return archive, digest


def restricted_path(stub_bin: Path, include_gh: bool) -> str:
    """Create a PATH containing stubbed curl (and optionally gh) plus system utilities without host gh."""
    shim_dir = stub_bin / "sys"
    shim_dir.mkdir(exist_ok=True)
    for tool in ("awk", "bash", "cat", "chmod", "cp", "dirname", "env", "grep", "gunzip", "gzip", "install",
                 "mkdir", "mktemp", "mv", "openssl", "rm", "sha256sum", "shasum", "tar", "tr", "uname"):
        found = shutil.which(tool)
        if found:
            target = shim_dir / tool
            if not target.exists():
                target.symlink_to(found)
    if include_gh:
        # Use stubbed gh in stub_bin directly.
        return f"{stub_bin}{os.pathsep}{shim_dir}"
    return f"{stub_bin}{os.pathsep}{shim_dir}"


class InstallScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _create_curl_stub(self, stub_bin: Path, archive_path: Path, resolved_tag: str = "v2.23.0") -> Path:
        log_file = self.tmp_path / "curl.log"
        bundle_file = self.tmp_path / "multiple.intoto.jsonl"
        bundle_file.write_text('{"mediaType":"application/vnd.dev.sigstore.bundle+json"}\n', encoding="utf-8")
        make_executable(
            stub_bin / "curl",
            f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> {str(log_file)!r}
out=""
url=""
write_out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -w) write_out="$2"; shift 2 ;;
    --proto) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
if [[ "$write_out" == "%{{url_effective}}" ]]; then
  printf 'https://github.com/mongodb/kingfisher/releases/tag/{resolved_tag}'
  exit 0
fi
if [[ "$url" == *"/multiple.intoto.jsonl" ]]; then
  cp {str(bundle_file)!r} "$out"
elif [[ "$url" == *"/releases/download/"* ]]; then
  cp {str(archive_path)!r} "$out"
else
  echo "Unexpected URL: $url" >&2
  exit 22
fi
""",
        )
        return log_file

    def _create_gh_stub(self, stub_bin: Path, exit_code: int = 0) -> Path:
        log_file = self.tmp_path / "gh.log"
        make_executable(
            stub_bin / "gh",
            f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> {str(log_file)!r}
exit {exit_code}
""",
        )
        return log_file

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_install_kingfisher_sh_fails_closed_without_gh_or_sha256(self):
        stub_bin = self.tmp_path / "bin"
        stub_bin.mkdir()
        archive, _ = build_fake_archive(self.tmp_path)
        self._create_curl_stub(stub_bin, archive)
        install_dir = self.tmp_path / "install"

        env = {"PATH": restricted_path(stub_bin, include_gh=False), "HOME": str(self.tmp_path)}
        proc = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-kingfisher.sh"), "--tag", "v2.23.0", str(install_dir)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Fail-closed verification requires", proc.stderr)
        self.assertFalse((install_dir / "kingfisher").exists())

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_install_kingfisher_sh_sha256_mismatch_aborts_before_extraction(self):
        stub_bin = self.tmp_path / "bin"
        stub_bin.mkdir()
        archive, _ = build_fake_archive(self.tmp_path)
        self._create_curl_stub(stub_bin, archive)
        install_dir = self.tmp_path / "install"

        env = {"PATH": restricted_path(stub_bin, include_gh=False), "HOME": str(self.tmp_path)}
        proc = subprocess.run(
            [
                "bash",
                str(SCRIPTS_DIR / "install-kingfisher.sh"),
                "--tag",
                "v2.23.0",
                "--sha256",
                "0" * 64,
                str(install_dir),
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("SHA-256 digest mismatch", proc.stderr)
        self.assertFalse((install_dir / "kingfisher").exists())

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_install_kingfisher_sh_succeeds_with_matching_sha256(self):
        stub_bin = self.tmp_path / "bin"
        stub_bin.mkdir()
        archive, digest = build_fake_archive(self.tmp_path)
        self._create_curl_stub(stub_bin, archive)
        install_dir = self.tmp_path / "install"

        env = {"PATH": restricted_path(stub_bin, include_gh=False), "HOME": str(self.tmp_path)}
        proc = subprocess.run(
            [
                "bash",
                str(SCRIPTS_DIR / "install-kingfisher.sh"),
                "--tag",
                "v2.23.0",
                "--sha256",
                digest.upper(),
                str(install_dir),
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((install_dir / "kingfisher").is_file())

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_install_kingfisher_sh_verifies_slsa_attestation_with_resolved_tag(self):
        stub_bin = self.tmp_path / "bin"
        stub_bin.mkdir()
        archive, _ = build_fake_archive(self.tmp_path)
        self._create_curl_stub(stub_bin, archive, resolved_tag="v2.23.0")
        gh_log = self._create_gh_stub(stub_bin, exit_code=0)
        install_dir = self.tmp_path / "install"

        env = {"PATH": restricted_path(stub_bin, include_gh=True), "HOME": str(self.tmp_path)}
        proc = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-kingfisher.sh"), str(install_dir)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((install_dir / "kingfisher").is_file())
        gh_args = gh_log.read_text(encoding="utf-8")
        self.assertIn("attestation verify", gh_args)
        self.assertIn("--repo mongodb/kingfisher", gh_args)
        self.assertIn("--signer-workflow mongodb/kingfisher/.github/workflows/release.yml", gh_args)
        self.assertIn("--source-ref refs/tags/v2.23.0", gh_args)
        self.assertIn("--bundle", gh_args)

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_install_kingfisher_sh_fails_closed_when_attestation_fails(self):
        stub_bin = self.tmp_path / "bin"
        stub_bin.mkdir()
        archive, _ = build_fake_archive(self.tmp_path)
        self._create_curl_stub(stub_bin, archive)
        self._create_gh_stub(stub_bin, exit_code=1)
        install_dir = self.tmp_path / "install"

        env = {"PATH": restricted_path(stub_bin, include_gh=True), "HOME": str(self.tmp_path)}
        proc = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-kingfisher.sh"), "--tag", "v2.23.0", str(install_dir)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("SLSA provenance verification failed", proc.stderr)
        self.assertFalse((install_dir / "kingfisher").exists())

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_pre_commit_auto_sh_verifies_before_caching_and_tracks_sha256(self):
        stub_bin = self.tmp_path / "bin"
        stub_bin.mkdir()
        archive, digest = build_fake_archive(self.tmp_path)
        self._create_curl_stub(stub_bin, archive, resolved_tag="v2.23.0")
        cache_dir = self.tmp_path / "cache"

        # Mismatch fails closed without installing or executing
        env_bad = {
            "PATH": restricted_path(stub_bin, include_gh=False),
            "HOME": str(self.tmp_path),
            "KINGFISHER_CACHE_DIR": str(cache_dir),
            "KINGFISHER_VERSION": "2.23.0",
            "KINGFISHER_SHA256": "f" * 64,
        }
        proc_bad = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "kingfisher-pre-commit-auto.sh")],
            env=env_bad,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc_bad.returncode, 0)
        self.assertFalse((cache_dir / "kingfisher").exists())

        # Exact digest succeeds, records resolved tag + digest, and executes scan
        env_good = dict(env_bad, KINGFISHER_SHA256=digest)
        proc_good = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "kingfisher-pre-commit-auto.sh")],
            env=env_good,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_good.returncode, 0, proc_good.stderr)
        self.assertIn("fake-kingfisher scan . --staged --quiet --no-update-check", proc_good.stdout)
        self.assertEqual((cache_dir / ".version").read_text(encoding="utf-8").strip(), "v2.23.0")
        self.assertEqual((cache_dir / ".sha256").read_text(encoding="utf-8").strip(), digest)

    @unittest.skipIf(os.name == "nt", "POSIX bash installer test")
    def test_install_husky_sh_installs_local_helper_and_pinned_docker(self):
        repo = self.tmp_path / "node-repo"
        (repo / ".husky").mkdir(parents=True)

        # --auto-install copies local helper instead of curl | bash
        proc = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-husky.sh"), "--auto-install"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        hook = (repo / ".husky" / "pre-commit").read_text(encoding="utf-8")
        self.assertNotIn("curl", hook)
        self.assertIn('"$(dirname -- "$0")/kingfisher-pre-commit-auto.sh"', hook)
        self.assertTrue((repo / ".husky" / "kingfisher-pre-commit-auto.sh").is_file())

        # --uninstall removes both pre-commit entry and local helper
        proc_un = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-husky.sh"), "--uninstall"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_un.returncode, 0, proc_un.stderr)
        self.assertFalse((repo / ".husky" / "kingfisher-pre-commit-auto.sh").exists())

        # --use-docker writes digest-pinned image (writable mount required by --staged)
        proc_docker = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-husky.sh"), "--use-docker"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_docker.returncode, 0, proc_docker.stderr)
        docker_hook = (repo / ".husky" / "pre-commit").read_text(encoding="utf-8")
        self.assertRegex(docker_hook, DIGEST_RE)
        self.assertIn(':/src ', docker_hook)
        self.assertNotIn(":/src:ro", docker_hook)
        self.assertNotIn(":latest", docker_hook)

        # --uninstall removes custom digest-pinned mirror Docker hooks too
        proc_un_default = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-husky.sh"), "--uninstall"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_un_default.returncode, 0, proc_un_default.stderr)
        custom_img = "mycorp.azurecr.io/sec/scanner:2.23.0@sha256:" + ("a" * 64)
        env_custom = dict(os.environ, KINGFISHER_DOCKER_IMAGE=custom_img)
        proc_custom = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-husky.sh"), "--use-docker"],
            cwd=repo,
            env=env_custom,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_custom.returncode, 0, proc_custom.stderr)
        self.assertIn(custom_img, (repo / ".husky" / "pre-commit").read_text(encoding="utf-8"))
        proc_un_custom = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-husky.sh"), "--uninstall"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_un_custom.returncode, 0, proc_un_custom.stderr)
        self.assertNotIn(custom_img, (repo / ".husky" / "pre-commit").read_text(encoding="utf-8"))

        # Floating KINGFISHER_DOCKER_IMAGE override is rejected
        env_bad = dict(os.environ, KINGFISHER_DOCKER_IMAGE="ghcr.io/mongodb/kingfisher:latest")
        proc_bad = subprocess.run(
            ["bash", str(SCRIPTS_DIR / "install-husky.sh"), "--use-docker"],
            cwd=repo,
            env=env_bad,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc_bad.returncode, 0)
        self.assertIn("@sha256:", proc_bad.stderr)

    def test_powershell_scripts_and_pre_commit_hooks_enforce_fail_closed_pinning(self):
        hooks = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
        self.assertNotIn("ghcr.io/mongodb/kingfisher:latest", hooks)
        self.assertGreaterEqual(len(DIGEST_RE.findall(hooks)), 2)

        for script_name in ("install-kingfisher.ps1", "kingfisher-pre-commit-auto.ps1"):
            content = (SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
            with self.subTest(script=script_name):
                self.assertIn("gh attestation verify", content)
                self.assertIn("--signer-workflow", content)
                self.assertIn("--source-ref", content)
                self.assertIn("multiple.intoto.jsonl", content)
                self.assertIn("Get-FileHash", content)
                self.assertLess(content.index("gh attestation verify"), content.index("Expand-Archive -Path"))


if __name__ == "__main__":
    unittest.main()
