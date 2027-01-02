"""Rule cache compatibility contracts, using local rules and no provider requests."""
from pathlib import Path

import pytest

from kingfisher_sdk import Rules, ScanInput, Scanner

DEMO_RULE = Path(__file__).resolve().parents[1] / "examples" / "demo.yml"
TOKEN = "demo_abcd1234efgh5678"


def load_demo(**kwargs):
    return Rules([DEMO_RULE], builtins=False, **kwargs)


def assert_detects(rules):
    finding, = Scanner(rules).scan(TOKEN)
    assert finding.rule_id == "acme.python-demo"
    assert finding.secret == TOKEN


@pytest.fixture(autouse=True)
def isolated_cache(monkeypatch, tmp_path):
    cache = tmp_path / "env cache"
    monkeypatch.setenv("KF_RULE_CACHE_DIR", str(cache))
    return cache


def test_in_memory_compilation_reports_bypassed_without_vscdb(isolated_cache):
    first = load_demo()
    assert first.cache_status == "bypassed"
    assert_detects(first)
    assert not list(isolated_cache.glob("*.vscdb")) if isolated_cache.exists() else True

    second = load_demo()
    assert second.cache_status == "bypassed"
    assert_detects(second)
    assert second.metadata() == first.metadata()
    assert second.detail("acme.python-demo") == first.detail("acme.python-demo")


def test_explicit_directory_accepts_path_and_str(isolated_cache, tmp_path):
    explicit = tmp_path / "explicit cache"
    first = load_demo(cache_dir=explicit)
    assert first.cache_status == "bypassed"
    assert_detects(first)
    assert not isolated_cache.exists()
    second = load_demo(cache_dir=str(explicit))
    assert second.cache_status == "bypassed"
    assert_detects(second)


@pytest.mark.parametrize("explicit", [False, True])
def test_opt_out_and_existing_legacy_vscdb_are_left_untouched(isolated_cache, tmp_path, explicit):
    selected = tmp_path / "explicit" if explicit else isolated_cache
    options = {"cache_dir": selected} if explicit else {}
    uncached = load_demo(cache=False, **options)
    assert uncached.cache_status == "bypassed"
    assert_detects(uncached)
    assert not selected.exists()

    # Pre-existing corrupt legacy `.vscdb` files must neither break loading nor be mutated.
    selected.mkdir(parents=True, exist_ok=True)
    legacy = selected / "legacy.vscdb"
    legacy.write_bytes(b"corrupt cache must remain untouched")
    assert_detects(load_demo(**options))
    assert_detects(load_demo(cache=False, **options))
    assert legacy.read_bytes() == b"corrupt cache must remain untouched"


def test_cache_io_failure_is_best_effort(tmp_path):
    # A regular file cannot be a directory; deterministic on Windows and Unix,
    # even for root. Scanning must succeed without touching the file.
    blocker = tmp_path / "not a directory"
    blocker.write_bytes(b"keep")
    rules = load_demo(cache_dir=blocker / "cache")
    assert rules.cache_status == "bypassed"
    assert_detects(rules)
    assert blocker.read_bytes() == b"keep"


def test_builtin_loads_preserve_metadata_filtering_and_confidence(isolated_cache):
    first = Rules(confidence="medium")
    second = Rules(confidence="medium")
    assert first.cache_status == "bypassed"
    assert second.cache_status == "bypassed"
    assert second.metadata() == first.metadata()

    token = 'pscale ID "abcdefghijkl"'
    expected = [(f.rule_id, f.secret) for f in Scanner(first).scan(token)]
    assert expected
    assert [(f.rule_id, f.secret) for f in Scanner(second).scan(token)] == expected

    # Collection-level source filtering must survive repeated loads.
    ignored = ScanInput("repo/node_modules/package.js", data=token.encode())
    assert Scanner(first).scan_input(ignored) == []
    assert Scanner(second).scan_input(ignored) == []

    high = Rules(confidence="high")
    assert high.cache_status == "bypassed"
    assert len(high) <= len(first)
    assert not isolated_cache.exists()
