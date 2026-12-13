"""Shared helpers: run the engine as a subprocess (CLI tests) or import it
as a module (unit tests). All fixtures are synthetic and offline."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE = REPO_ROOT / "scripts" / "envclerk.py"

# Fake-but-secret-shaped tokens used in fixtures. These are synthetic;
# tests assert they NEVER appear in tool output (redaction guarantee).
# NOTE: built by concatenation so that no contiguous token-shaped
# literal appears in this repo's source - secret scanners (GitHub
# push protection included) must never see a plausible token here.
FAKE_OPENAI = "sk-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7"
FAKE_GITHUB = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"


def write(tmp_path: Path, rel: str, content: str) -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def run_cli(*args: str, cwd=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ENGINE), *args],
        capture_output=True, text=True, cwd=cwd, timeout=120)


def run_scan(root, *extra: str) -> subprocess.CompletedProcess:
    return run_cli("scan", str(root), *extra)


def scan_json(root, *extra: str) -> dict:
    proc = run_scan(root, "--json", *extra)
    assert proc.returncode in (0, 1), proc.stderr
    return json.loads(proc.stdout)


def findings(root, *extra: str) -> list[dict]:
    return scan_json(root, *extra)["findings"]


def codes(root, *extra: str) -> list[str]:
    return [f["code"] for f in findings(root, *extra)]


@pytest.fixture
def engine():
    sys.path.insert(0, str(ENGINE.parent))
    import envclerk
    return envclerk


def extract_usage_helper(engine, source: str):
    """Unit-level access to engine.extract_usage for pattern tests."""
    return engine.extract_usage(source)
