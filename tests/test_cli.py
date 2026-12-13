"""CLI behavior: exit codes, JSON schema, subcommands."""

import json

from conftest import write, run_cli, run_scan, scan_json


def test_exit_0_when_clean(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['A_KEY']\n")
    write(tmp_path, ".env.example", "A_KEY=1\n")
    assert run_scan(tmp_path).returncode == 0


def test_exit_1_on_medium(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['MISS_KEY']\n")
    write(tmp_path, ".env.example", "")
    assert run_scan(tmp_path).returncode == 1


def test_exit_1_on_high(tmp_path):
    write(tmp_path, ".env", "X=1\n")
    assert run_scan(tmp_path).returncode == 1


def test_exit_0_on_low_only(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['A_KEY']\n")
    write(tmp_path, ".env.example", "A_KEY=1\nSTALE_A=2\n")
    assert run_scan(tmp_path).returncode == 0


def test_min_severity_low_gates_everything(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['A_KEY']\n")
    write(tmp_path, ".env.example", "A_KEY=1\nSTALE_A=2\n")
    assert run_scan(tmp_path, "--min-severity", "low").returncode == 1
    assert run_scan(tmp_path, "--min-severity", "medium").returncode == 0


def test_min_severity_high_ignores_medium(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['MISS_KEY']\n")
    write(tmp_path, ".env.example", "")
    assert run_scan(tmp_path, "--min-severity", "high").returncode == 0


def test_json_schema(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['SCHEMA_KEY']\n")
    write(tmp_path, ".env.example", "A_KEY=1\n")
    report = scan_json(tmp_path)
    assert report["tool"] == "envclerk"
    assert report["version"] == "1.0.0"
    for field in ("root", "scan", "gate", "summary", "findings", "notes"):
        assert field in report
    for field in ("py_files", "declaration_file", "declared_keys",
                  "used_keys", "partial", "syntax_skips"):
        assert field in report["scan"]
    finding = report["findings"][0]
    for field in ("code", "severity", "file", "line", "key", "detail"):
        assert field in finding


def test_version_flag():
    proc = run_cli("--version")
    assert proc.returncode == 0
    assert "envclerk 1.0.0" in proc.stdout


def test_no_subcommand_prints_help_exit_2():
    proc = run_cli()
    assert proc.returncode == 2
    assert "usage:" in proc.stdout


def test_missing_root_exit_2():
    proc = run_cli("scan", "/nonexistent/envclerk/root/xyz")
    assert proc.returncode == 2
    assert "not a directory" in proc.stderr


def test_invalid_min_severity_choice_exit_2(tmp_path):
    proc = run_cli("scan", str(tmp_path), "--min-severity", "bogus")
    assert proc.returncode == 2


def test_file_root_not_directory_exit_2(tmp_path):
    f = write(tmp_path, "file.txt", "x")
    assert run_cli("scan", str(f)).returncode == 2


def test_selfcheck_exit_0():
    proc = run_cli("selfcheck")
    assert proc.returncode == 0
    assert "6/6 checks passed" in proc.stdout


def test_demo_exit_0_and_report(tmp_path):
    proc = run_cli("demo", "--out", str(tmp_path / "out"))
    assert proc.returncode == 0
    assert "summary:" in proc.stdout
    assert "synthetic" in proc.stdout
    report_file = tmp_path / "out" / "demo-report.txt"
    json_file = tmp_path / "out" / "demo-report.json"
    assert report_file.is_file() and json_file.is_file()
    text = report_file.read_text()
    assert "EC-001" in text
    data = json.loads(json_file.read_text())
    assert data["tool"] == "envclerk"


def test_demo_deterministic(tmp_path):
    # demo uses a fixed root label, so output is byte-identical across runs
    out1 = run_cli("demo").stdout
    out2 = run_cli("demo").stdout
    assert out1 == out2


def test_help_lists_subcommands():
    proc = run_cli("--help")
    assert "scan" in proc.stdout and "selfcheck" in proc.stdout
