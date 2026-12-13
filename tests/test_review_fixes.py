"""Regression tests for issues found by the independent review (Phase 6).
Each test corresponds to a specific audit finding."""

import json
import os
import subprocess
import sys

from conftest import write, run_cli, run_scan, scan_json, codes, FAKE_OPENAI


# --- M1: FIFO / non-regular files must be skipped, never read ---

def test_fifo_file_skipped_not_read(tmp_path):
    if not hasattr(os, "mkfifo"):
        import pytest
        pytest.skip("mkfifo unavailable on this platform")
    fifo = tmp_path / "evil.py"
    try:
        os.mkfifo(fifo)
    except OSError:
        import pytest
        pytest.skip("mkfifo denied on this platform")
    write(tmp_path, "app.py", "import os\nA = os.environ['APP_KEY']\n")
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json")
    assert any("non-regular file" in n for n in report["notes"])
    assert "APP_KEY" in {f["key"] for f in report["findings"]}


# --- M2: unreadable scan root must exit 2, never a green exit 0 ---

def test_unreadable_root_exits_2(tmp_path):
    root = tmp_path / "locked"
    root.mkdir()
    if os.geteuid() == 0:
        import pytest
        pytest.skip("running as root: unreadable dir not reproducible")
    root.chmod(0o000)
    try:
        proc = run_cli("scan", str(root))
        assert proc.returncode == 2
        assert "could not be read" in proc.stderr
    finally:
        root.chmod(0o755)


# --- M3: declaration files honor --max-bytes ---

def test_oversized_declaration_file_skipped(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['APP_KEY']\n")
    big = tmp_path / ".env.example"
    big.write_text("# padding\n" + "X" * 20000 + "\n", encoding="utf-8")
    report = scan_json(tmp_path, "--json", "--max-bytes", "100")
    assert any("oversized env file" in n for n in report["notes"])
    # no declaration file is in effect now -> EC-009
    assert "EC-009" in [f["code"] for f in report["findings"]]


# --- M4: text report cannot be forged via newlines in keys ---

def test_text_report_escapes_newlines_and_ansi(tmp_path):
    hostile = ("OK_1\nMEDIUM\n  [EC-004] hardcoded-secret  evil.py:1  FAKE"
               "  str literal of length 9 matching github token\n"
               "\x1b[31mANSI\x1b[0m")
    write(tmp_path, "app.py", f"import os\nA = os.environ[{hostile!r}]\n")
    write(tmp_path, ".env.example", "")
    proc = run_scan(tmp_path)
    text = proc.stdout
    lines = text.splitlines()
    # the forged row must not exist as a line of its own
    assert not any(line.startswith("  [EC-004]") for line in lines)
    # exactly one finding row (the EC-001 for the hostile key), and the
    # newline/ANSI control characters are escaped inside it
    rows = [line for line in lines if line.startswith("  [")]
    assert len(rows) == 1
    assert rows[0].startswith("  [EC-001]")
    assert "\\x0a" in rows[0] and "\\x1b" in rows[0]
    assert "\x1b[" not in text
    # JSON mode escapes as well
    proc_json = run_scan(tmp_path, "--json")
    assert "\x1b[" not in proc_json.stdout


# --- M5: gitignore '*' must not cross '/', '**' must ---

def test_star_does_not_cross_slash(tmp_path):
    write(tmp_path, ".gitignore", "sub/*.env\n")
    write(tmp_path, "sub/deep/.env", "X=1\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['X']\n")
    assert "EC-006" in codes(tmp_path)


def test_globstar_crosses_slash(tmp_path):
    write(tmp_path, ".gitignore", "**/.env\n")
    write(tmp_path, "sub/deep/.env", "X=1\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['X']\n")
    assert "EC-006" not in codes(tmp_path)


def test_question_mark_does_not_cross_slash(engine):
    assert engine.gitignore_covers([("a?c", False)], "abc") is True
    assert engine.gitignore_covers([("a?c", False)], "a/c") is False


def test_char_class(engine):
    assert engine.gitignore_covers([(".[a-b]env", False)], ".aenv") is True
    assert engine.gitignore_covers([(".[a-b]env", False)], ".cenv") is False


# --- L1: symlink size bypass closed ---

def test_symlink_size_bypass_closed(tmp_path):
    target = tmp_path / "target.py"
    target.write_text("import os\nA = os.environ['BYPASS_KEY']\n"
                      + "# " + "x" * 5000 + "\n", encoding="utf-8")
    os.symlink(target, tmp_path / "link.py")
    write(tmp_path, ".env.example", "")
    report = scan_json(tmp_path, "--json", "--max-bytes", "1000")
    assert any("oversized file" in n for n in report["notes"])
    assert "BYPASS_KEY" not in {f["key"] for f in report["findings"]}


# --- L2: token-shaped text in key position is scrubbed ---

def test_token_shaped_key_scrubbed_from_output(tmp_path):
    token_key = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    write(tmp_path, "app.py", f"import os\nA = os.environ[{token_key!r}]\n")
    write(tmp_path, ".env.example", "")
    for args in ((), ("--json",)):
        proc = run_scan(tmp_path, *args)
        assert token_key not in proc.stdout
        assert "[token-shaped text removed]" in proc.stdout


# --- L5: pathological deep AST must skip, not crash with exit 1 ---

def test_deep_ast_recursion_skipped(tmp_path):
    # a chain of attribute accesses deep enough to overflow the parser
    expr = "v = a" + ".b" * 60000
    write(tmp_path, "deep.py", expr + "\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['APP_KEY']\n")
    write(tmp_path, ".env.example", "")
    proc = run_scan(tmp_path, "--json")
    assert proc.returncode in (0, 1)
    assert "Traceback" not in proc.stderr
    data = json.loads(proc.stdout)
    assert "APP_KEY" in {f["key"] for f in data["findings"]}


def test_demo_out_failure_exit_2(tmp_path):
    proc = run_cli("demo", "--out", "/proc/self/nope/impossible")
    assert proc.returncode == 2
    assert "could not write" in proc.stderr
    assert "Traceback" not in proc.stderr


# --- L7: --max-files must be >= 1 ---

def test_max_files_zero_is_usage_error(tmp_path):
    proc = run_cli("scan", str(tmp_path), "--max-files", "0")
    assert proc.returncode == 2


# --- L8: --ignore . must not silence EC-009 ---

def test_ignore_dot_does_not_silence_ec009(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['APP_KEY']\n")
    assert "EC-009" in codes(tmp_path)
    assert "EC-009" in codes(tmp_path, "--ignore", ".")


# --- L4: token shape beats placeholder words ---

def test_token_shape_beats_placeholder_word(engine):
    value = "sk-" + "a1B2c3D4e5F6g7H8i9J0k1L2example"
    assert engine.is_secret_shaped(value) == "openai-style key"
    assert engine.is_secret_shaped("your-secret-value-placeholder") is None


# --- parser: quoted values with trailing comments, multi-line quotes ---

def test_quoted_value_with_trailing_comment(engine, tmp_path):
    p = write(tmp_path, ".env.example", 'KEY="quoted" # trailing comment\n')
    decls, malformed, _ = engine.parse_env_file(p)
    assert malformed == []
    assert set(decls) == {"KEY"}
    assert decls["KEY"]["empty"] is False


def test_multiline_quoted_value(engine, tmp_path):
    p = write(tmp_path, ".env.example", 'KEY="line one\nline two"\nNEXT=1\n')
    decls, malformed, _ = engine.parse_env_file(p)
    assert malformed == []
    assert set(decls) == {"KEY", "NEXT"}
    assert decls["KEY"]["line"] == 1
    assert decls["NEXT"]["line"] == 3


def test_malformed_invalid_key_not_echoed(engine, tmp_path):
    p = write(tmp_path, ".env.example", "SPACED OUT KEY=1\n")
    _, malformed, _ = engine.parse_env_file(p)
    assert len(malformed) == 1
    assert "SPACED OUT KEY" not in malformed[0][1]
