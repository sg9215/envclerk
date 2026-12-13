"""Text rendering: grouping, gate lines, notes, determinism."""

from conftest import write, run_scan, scan_json, findings, FAKE_OPENAI


def test_severity_groups_ordered(tmp_path):
    write(tmp_path, "app.py",
          "import os\nA = os.environ['ACTUAL_MISSING']\n"
          "B = os.environ['MISS_A']\n")
    write(tmp_path, ".env.example",
          f"MISS_A=1\nSTALE_A=2\nSECRET_ONE={FAKE_OPENAI}\n")
    proc = run_scan(tmp_path)
    text = proc.stdout
    high = text.index("HIGH")      # EC-005 real secret in example
    medium = text.index("MEDIUM")  # EC-001 ACTUAL_MISSING
    low = text.index("LOW")        # EC-002 stale
    assert high < medium < low


def test_gate_pass_line(tmp_path):
    write(tmp_path, "app.py", "print('no env')\n")
    write(tmp_path, ".env.example", "")
    proc = run_scan(tmp_path)
    assert "gate (min-severity: medium): PASS" in proc.stdout


def test_gate_fail_line(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['MISS_A']\n")
    write(tmp_path, ".env.example", "")
    proc = run_scan(tmp_path)
    assert "gate (min-severity: medium): FAIL" in proc.stdout


def test_notes_rendered(tmp_path):
    write(tmp_path, "broken.py", "def (:\n")
    proc = run_scan(tmp_path)
    assert "notes:" in proc.stdout
    assert "syntax errors" in proc.stdout


def test_clean_project_message(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['A_KEY']\n")
    write(tmp_path, ".env.example", "A_KEY=1\n")
    proc = run_scan(tmp_path)
    assert "no findings" in proc.stdout


def test_text_and_json_consistent_counts(tmp_path):
    write(tmp_path, "app.py",
          "import os\nA = os.environ['MISS_A']\nB = os.environ['MISS_B']\n")
    write(tmp_path, ".env.example", "STALE_A=1\n")
    report = scan_json(tmp_path)
    assert report["summary"]["findings"] == len(report["findings"])
    assert report["summary"]["by_code"]["EC-001"] == 2
    assert report["summary"]["by_code"]["EC-002"] == 1


def test_partial_scan_marker_in_text(tmp_path):
    for i in range(4):
        write(tmp_path, f"m{i}.py", "print(1)\n")
    proc = run_scan(tmp_path, "--max-files", "2")
    assert "[PARTIAL SCAN]" in proc.stdout
