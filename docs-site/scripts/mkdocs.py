#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "mkdocs-material>=9.8.2",
#     "mkdocs-minify-plugin>=0.8",
#     "mkdocs-rss-plugin>=1.20",
#     "pyyaml>=6.0.4",
# ]
# ///
"""Run MkDocs for docs-site using PEP 723 inline script dependencies via uv.

Examples:
    uv run docs-site/scripts/mkdocs.py build
    uv run docs-site/scripts/mkdocs.py build --strict
    uv run docs-site/scripts/mkdocs.py build -f custom.yml
    uv run docs-site/scripts/mkdocs.py serve
"""

from pathlib import Path
import subprocess
import sys


DOCS_SITE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = DOCS_SITE_DIR / "mkdocs.yml"
CONFIG_SUBCOMMANDS = {"build", "gh-deploy", "serve"}
GLOBAL_LONG_FLAGS = {"--quiet", "--verbose", "--color", "--no-color"}
GLOBAL_SHORT_FLAGS = frozenset("qv")


def _is_global_flag(arg: str) -> bool:
    if arg in GLOBAL_LONG_FLAGS:
        return True
    return (
        len(arg) >= 2
        and arg[0] == "-"
        and not arg.startswith("--")
        and set(arg[1:]) <= GLOBAL_SHORT_FLAGS
    )


def _find_config_subcommand_index(args: list[str]) -> int | None:
    for index, arg in enumerate(args):
        if _is_global_flag(arg):
            continue
        return index if arg in CONFIG_SUBCOMMANDS else None
    return None


def _has_config_flag(args: list[str]) -> bool:
    return any(
        arg in {"-f", "--config-file"} or arg.startswith("--config-file=")
        for arg in args
    )


def _has_help_flag(args: list[str]) -> bool:
    return any(arg in {"-h", "--help"} for arg in args)


def build_command(argv: list[str]) -> list[str]:
    args = list(argv)
    subcommand_index = _find_config_subcommand_index(args)
    if (
        subcommand_index is not None
        and not _has_config_flag(args[subcommand_index + 1 :])
        and not _has_help_flag(args[subcommand_index + 1 :])
    ):
        # Click uses the last value for repeated options, including compact short flags.
        insert_at = subcommand_index + 1
        args[insert_at:insert_at] = ["-f", str(DEFAULT_CONFIG)]
    # The wrapper shares the package's name; exclude the working directory from imports.
    return [sys.executable, "-I", "-m", "mkdocs", *args]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    cmd = build_command(args)
    try:
        return subprocess.run(cmd, check=False).returncode
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
