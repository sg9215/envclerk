"""Resource bounds, hostile inputs, path boundaries, determinism."""

import json
import os
import sys

from conftest import write, run_scan, scan_json


def test_file_cap_marks_partial(tmp_path):
    for i in range(5):
        write(tmp_path, f"mod{i}.py",
              f"import os\nX{i} = os.environ['CAP_KEY_{i}']\n")
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json", "--max-files", "3")
    assert report["scan"]["partial"] is True
    assert any("PARTIAL" in n for n in report["notes"])
    assert report["scan"]["py_files"] == 3


def test_file_cap_cli_exit_still_gate_based(tmp_path):
    for i in range(4):
        write(tmp_path, f"mod{i}.py", "print(1)\n")
    proc = run_scan(tmp_path, "--max-files", "2")
    assert proc.returncode == 0  # nothing gate-worthy found


def test_oversized_file_skipped_with_note(tmp_path):
    write(tmp_path, "big.py", "import os\nA = os.environ['BIG_KEY']\n")
    write(tmp_path, "small.py", "print(1)\n")  # 9 bytes < cap
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json", "--max-bytes", "10")
    assert report["scan"]["py_files"] == 1
    assert any("oversized" in n for n in report["notes"])
    # big.py was skipped, so BIG_KEY was never seen - honest partial view
    assert "BIG_KEY" not in {f["key"] for f in report["findings"]}


def test_binary_file_skipped(tmp_path):
    p = tmp_path / "blob.py"
    p.write_bytes(b"import os\x00garbage" + b"\x00" * 50)
    write(tmp_path, "app.py", "import os\nA = os.environ['APP_KEY']\n")
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json")
    assert any("binary" in n for n in report["notes"])
    assert "APP_KEY" in {f["key"] for f in report["findings"]}


def test_syntax_error_file_skipped_with_note(tmp_path):
    write(tmp_path, "broken.py", "def (:\n  pass\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['APP_KEY']\n")
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json")
    assert report["scan"]["syntax_skips"] == 1
    assert any("syntax errors" in n for n in report["notes"])


def test_non_utf8_decoded_without_crash(tmp_path):
    p = tmp_path / "latin.py"
    p.write_bytes(b"# caf\xe9 comment\nimport os\nA = os.environ['L_KEY']\n")
    write(tmp_path, ".env.example", "")
    proc = run_scan(tmp_path, "--json")
    assert proc.returncode in (0, 1)
    data = json.loads(proc.stdout)
    keys_ = {f["key"] for f in data["findings"]}
    assert "L_KEY" in keys_


def test_symlinked_directory_not_followed(tmp_path):
    import uuid
    outside = tmp_path.parent / f"envclerk_out_{uuid.uuid4().hex[:8]}"
    outside.mkdir()
    write(outside, "secret.py",
          "import os\nA = os.environ['OUT_KEY']\n")
    os.symlink(outside, tmp_path / "linkdir")
    write(tmp_path, ".env.example", "")
    try:
        report = scan_json(tmp_path, "--json")
        assert report["scan"]["py_files"] == 0
        assert any("symlinked directory" in n for n in report["notes"])
        assert "OUT_KEY" not in {f["key"] for f in report["findings"]}
    finally:
        import shutil
        shutil.rmtree(outside, ignore_errors=True)


def test_file_symlink_escape_blocked(tmp_path):
    outside = tmp_path.parent / "envclerk_outside_target.py"
    outside.write_text("import os\nA = os.environ['ESCAPE_KEY']\n",
                       encoding="utf-8")
    try:
        os.symlink(outside, tmp_path / "inside_link.py")
        write(tmp_path, ".env.example", "")
        report = scan_json(tmp_path, "--json")
        assert report["scan"]["py_files"] == 0
        assert any("escaping the scan root" in n
                   for n in report["notes"])
        assert "ESCAPE_KEY" not in {f["key"] for f in report["findings"]}
    finally:
        outside.unlink(missing_ok=True)


def test_file_symlink_within_root_allowed(tmp_path):
    write(tmp_path, "real.py", "import os\nA = os.environ['IN_KEY']\n")
    os.symlink(tmp_path / "real.py", tmp_path / "alias_link.py")
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json")
    assert report["scan"]["py_files"] == 2
    assert "IN_KEY" in {f["key"] for f in report["findings"]}


def test_ignored_dirs_skipped(tmp_path):
    write(tmp_path, "node_modules/pkg/x.py",
          "import os\nA = os.environ['NODE_KEY']\n")
    write(tmp_path, ".git/hook.py", "import os\nB = os.environ['GIT_KEY']\n")
    write(tmp_path, "__pycache__/c.py", "import os\nC = os.environ['PC_KEY']\n")
    write(tmp_path, "app.py", "import os\nD = os.environ['APP_KEY']\n")
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json")
    assert report["scan"]["py_files"] == 1
    keys_ = {f["key"] for f in report["findings"]}
    assert keys_ == {"APP_KEY"}


def test_unreadable_directory_noted(tmp_path):
    d = tmp_path / "locked"
    d.mkdir()
    write(tmp_path, "app.py", "import os\nA = os.environ['APP_KEY']\n")
    write(tmp_path, ".env.example", "")
    if os.geteuid() == 0:
        import pytest
        pytest.skip("running as root: chmod-based unreadable dir not "
                    "reproducible")
    d.chmod(0o000)
    try:
        report = scan_json(tmp_path, "--json")
        assert any("unreadable directory" in n for n in report["notes"])
    finally:
        d.chmod(0o755)


def test_scan_is_read_only(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['RO_KEY']\n")
    write(tmp_path, ".env.example", "RO_KEY=1\n")
    write(tmp_path, ".env", "LOCAL=1\n")
    before = sorted(
        (str(p.relative_to(tmp_path)), p.stat().st_mtime_ns,
         p.stat().st_size)
        for p in tmp_path.rglob("*") if p.is_file())
    run_scan(tmp_path, "--json")
    after = sorted(
        (str(p.relative_to(tmp_path)), p.stat().st_mtime_ns,
         p.stat().st_size)
        for p in tmp_path.rglob("*") if p.is_file())
    assert before == after
    assert sorted(p.name for p in tmp_path.rglob("*")) == \
        [".env", ".env.example", "app.py"]


def test_deterministic_output(tmp_path):
    write(tmp_path, "b_module.py",
          "import os\nA = os.environ['K_B']\nB = os.environ['K_A']\n")
    write(tmp_path, "a_module.py", "import os\nC = os.environ['K_C']\n")
    write(tmp_path, ".env.example", "K_A=1\nSTALE=2\nSTALE=3\n")
    out1 = run_scan(tmp_path, "--json").stdout
    out2 = run_scan(tmp_path, "--json").stdout
    assert out1 == out2
    report = json.loads(out1)
    # severity order: missing (medium) first, then stale (low), then dup
    assert [f["code"] for f in report["findings"]] == \
        ["EC-001", "EC-001", "EC-002", "EC-008"]


def test_cyclic_symlink_does_not_hang(tmp_path):
    """A symlink cycle (dir pointing at its own parent) must not loop."""
    if not hasattr(os, "symlink"):
        import pytest
        pytest.skip("symlinks unavailable on this platform")
    link = tmp_path / "selfloop"
    try:
        os.symlink(tmp_path, link)
    except (OSError, NotImplementedError):
        import pytest
        pytest.skip("symlink creation denied on this platform")
    write(tmp_path, "app.py", "import os\nA = os.environ['CYCLE_KEY']\n")
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json")
    assert any("symlinked directory" in n for n in report["notes"])
    assert "CYCLE_KEY" in {f["key"] for f in report["findings"]}
