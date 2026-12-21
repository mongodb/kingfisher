"""Create and run the offline training corpus for release PGO builds."""

from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tarfile
import zlib

ROOT = Path(__file__).resolve().parents[1]

RULES = r"""rules:
  - name: Synthetic fixture credential
    id: workshop.synthetic-credential
    pattern: 'fixture_(sk_[a-z0-9]{30})\b'
    confidence: high
    visible: true
    examples: ['fixture_sk_g4m6x2p8k9j1n7q3s5a0v8r2e6c4t9']
    negative_examples: ['fixture_sk_incomplete']
  - name: Synthetic fixture context
    id: workshop.synthetic-context
    pattern: 'fixture_ctx_([a-f0-9]{16})\b'
    confidence: high
    visible: false
    examples: ['fixture_ctx_12fe34dc56ba7890']
  - name: Synthetic fixture credential with context
    id: workshop.synthetic-credential-with-context
    pattern: 'fixture_(key_[a-z0-9]{30})\b'
    confidence: high
    visible: true
    examples: ['fixture_key_g4m6x2p8k9j1n7q3s5a0v8r2e6c4t9']
    depends_on_rule:
      - rule_id: workshop.synthetic-context
        variable: ACCOUNT
        within: '1L'
        optional: false
"""


def pdf_document(lines):
    """Build a one-page PDF with a compressed text stream and a named-glyph font encoding."""
    text = b"".join(b"(" + line.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
                    + b") Tj T* " for line in lines)
    content = zlib.compress(b"BT /F1 9 Tf 11 TL 36 756 Td " + text + b"ET")
    glyphs = b" ".join(b"/" + name for name in (
        b"space", b"exclam", b"quotedbl", b"numbersign", b"dollar", b"percent", b"ampersand",
        b"quotesingle", b"parenleft", b"parenright", b"asterisk", b"plus", b"comma", b"hyphen",
        b"period", b"slash"))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding 5 0 R >>",
        b"<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [32 " + glyphs + b"] >>",
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(content) + content + b"\nendstream",
    ]
    document = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(document))
        document += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(document)
    document += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    document += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    document += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1, xref)
    return bytes(document)


def git_fixture(path):
    """Create packed, repeatable history independent of the caller's Git configuration."""
    empty_template = path / "template"
    empty_template.mkdir()
    repository = path / "history"
    repository.mkdir()
    env = {
        **{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_DATE": "2020-01-01T00:00:00+00:00",
        "GIT_COMMITTER_DATE": "2020-01-01T00:00:00+00:00",
    }

    def git(*args):
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-c", "user.name=Benchmark Fixture",
             "-c", "user.email=benchmark@example.invalid", *args],
            cwd=repository,
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )

    git("init", "--quiet", "--template", empty_template)
    for commit in range(16):
        for index in range(40):
            source = repository / f"source-{index % 5}-{index}.txt"
            source.write_text(f"source changed at fixture version {commit}\n" * (40 + index),
                              encoding="ascii")
        git("add", ".")
        git("commit", "--quiet", "-m", f"fixture {commit}")
    git("gc", "--quiet", "--prune=now")
    return repository


def train(binary, directory, env):
    """Collect counts for Git, built-in and custom rules, and common report formats."""
    git_history = git_fixture(directory)
    rules = directory / "rules.yml"
    rules.write_text(RULES, encoding="ascii")

    dense = directory / "dense.txt"
    with dense.open("w", encoding="ascii") as output_file:
        for row in range(36_000):
            token = hashlib.sha256(str(row).encode("ascii")).hexdigest()[:30]
            output_file.write(f"record {row:05d} fixture_sk_{token} trailing values\n")

    clean = directory / "clean"
    clean.mkdir()
    payload = b"ordinary configuration output for a clean source file\n" * 36
    with tarfile.open(directory / "clean.tar", "w") as archive:
        for row in range(10_000):
            name = f"source-{row:05d}.txt"
            (clean / name).write_bytes(payload)
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))

    database = directory / "synthetic.sqlite"
    with closing(sqlite3.connect(database)) as connection, connection:
        for table in range(4):
            connection.execute(f"CREATE TABLE rows{table} (comment TEXT, payload TEXT)")
            connection.executemany(
                f"INSERT INTO rows{table} VALUES (?, ?)",
                ((f"row {row}", "plain example text\n" * (120 + row % 30))
                 for row in range(4000)),
            )
            for row in range(16):
                token = hashlib.sha256(f"{table}-{row}".encode("ascii")).hexdigest()[:30]
                connection.execute(f"INSERT INTO rows{table} VALUES (?, ?)",
                                   (f"fixture {row}", f"fixture_sk_{token}"))

    # PDF extraction is otherwise untrained, and PGO then optimizes it as cold code.
    pdfs = directory / "pdfs"
    pdfs.mkdir()
    for index in range(400):
        lines = [f"{index}.{line} ordinary page text for extraction".encode("ascii")
                 for line in range(60)]
        if index % 8 == 0:
            token = hashlib.sha256(f"pdf-{index}".encode("ascii")).hexdigest()[:30]
            lines[30] = f"fixture_sk_{token}".encode("ascii")
        (pdfs / f"document-{index:04}.pdf").write_bytes(pdf_document(lines))

    def cli(*args):
        result = subprocess.run([binary, *args], cwd=ROOT, env=env, stdout=subprocess.DEVNULL)
        if result.returncode not in (0, 200):
            raise subprocess.CalledProcessError(result.returncode, [binary, *args])

    scan_flags = ["--quiet", "--no-update-check", "--no-validate", "--redact", "--no-dedup",
                  "--jobs", "4"]
    custom_flags = ["--no-base64", "--load-builtins=false", "--rules-path", rules]
    cli("scan", git_history, *scan_flags, "--git-history", "full", "--format", "json")
    cli("rules", "list", "--no-update-check", "--format", "json")
    for source in ("src", "testdata"):
        cli("scan", ROOT / source, *scan_flags, "--git-history", "none", "--format", "json")
    for source in (dense, directory / "clean.tar", clean, database, pdfs):
        cli("scan", source, *scan_flags, *custom_flags, "--format", "json")
    for report in ("toon", "sarif", "jsonl"):
        cli("scan", dense, *scan_flags, *custom_flags, "--format", report)

    # Default scans deduplicate findings. Without this run, PGO treats deduplication as cold.
    result = subprocess.run(
        [binary, "scan", dense, "--quiet", "--no-update-check", "--no-validate",
         "--redact", "--jobs", "4", "--format", "json", "--no-base64",
         "--load-builtins=false", "--rules-path", rules],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
    )
    if result.returncode != 200:
        raise RuntimeError(f"default deduplication training finished with {result.returncode}")


def smoke(binary, stage, env):
    rules = stage / "rules.yml"
    if not rules.exists():
        rules.write_text(RULES, encoding="ascii")
    sample = stage / "smoke.txt"
    sample.write_text("fixture_sk_g4m6x2p8k9j1n7q3s5a0v8r2e6c4t9\n", encoding="ascii")
    result = subprocess.run(
        [binary, "scan", sample, "--quiet", "--no-update-check", "--no-validate", "--redact",
         "--load-builtins=false", "--rules-path", rules, "--format", "json"],
        cwd=ROOT,
        env={**env, "KF_RULE_CACHE_DIR": str(stage / "rule-cache")},
        stdout=subprocess.PIPE,
        text=True,
    )
    if result.returncode != 200 or len(json.loads(result.stdout)["findings"]) != 1:
        raise SystemExit("The size-optimized CLI failed its synthetic scan smoke test.")
