"""Contract logic: EC-001 missing, EC-002 stale, EC-009 no file."""

from conftest import write, codes, findings


def test_missing_var_reports_ec001(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['MISSING_A']\n")
    write(tmp_path, ".env.example", "OTHER=1\n")
    fs = findings(tmp_path)
    hit = [f for f in fs if f["code"] == "EC-001"][0]
    assert hit["key"] == "MISSING_A"
    assert hit["file"] == "app.py"
    assert hit["line"] == 2
    assert hit["severity"] == "medium"
    assert ".env.example" in hit["detail"]


def test_ec001_reports_reference_count(tmp_path):
    write(tmp_path, "a.py", "import os\nX = os.environ['M_KEY']\n")
    write(tmp_path, "b/c.py", "import os\nY = os.environ.get('M_KEY')\n")
    write(tmp_path, ".env.example", "")
    hit = [f for f in findings(tmp_path) if f["code"] == "EC-001"][0]
    assert "2 time(s)" in hit["detail"]
    assert "2 file(s)" in hit["detail"]


def test_ec001_reports_first_reference_only(tmp_path):
    write(tmp_path, "a.py",
          "import os\nA = os.environ['M1']\nB = os.environ['M1']\n")
    write(tmp_path, ".env.example", "")
    hits = [f for f in findings(tmp_path) if f["code"] == "EC-001"]
    assert len(hits) == 1
    assert hits[0]["line"] == 2


def test_stale_declaration_reports_ec002(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['USED_A']\n")
    write(tmp_path, ".env.example", "USED_A=1\nDEAD_ONE=2\nDEAD_TWO=3\n")
    stale = [f for f in findings(tmp_path) if f["code"] == "EC-002"]
    assert {f["key"] for f in stale} == {"DEAD_ONE", "DEAD_TWO"}
    assert all(f["severity"] == "low" for f in stale)
    assert all(f["file"] == ".env.example" for f in stale)


def test_no_declaration_file_reports_ec009(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['ANY_A']\n")
    fs = findings(tmp_path)
    hit = [f for f in fs if f["code"] == "EC-009"][0]
    assert hit["severity"] == "medium"
    assert ".env.example" in hit["detail"]


def test_no_declaration_file_no_usage_clean(tmp_path):
    write(tmp_path, "app.py", "print('hello')\n")
    assert codes(tmp_path) == []


def test_declaration_priority_example_over_template(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['A_KEY']\n")
    write(tmp_path, ".env.template", "NOT_USED_X=1\n")
    write(tmp_path, ".env.example", "A_KEY=1\n")
    fs = findings(tmp_path)
    assert [f["code"] for f in fs] == []  # example used -> A_KEY declared


def test_nested_template_found_when_no_example(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['B_KEY']\n")
    write(tmp_path, "config/.env.template", "B_KEY=1\n")
    assert codes(tmp_path) == []


def test_root_level_declaration_is_the_single_authority(tmp_path):
    """Documented: exactly one declaration file is authoritative (priority:
    .env.example > .env.template > .env.sample; root-level beats nested).
    A nested .env.example is a different project's contract, not this one's
    drift, so its keys are not audited here."""
    write(tmp_path, "app.py", "import os\nA = os.environ['ROOT_KEY']\n")
    write(tmp_path, ".env.example", "ROOT_KEY=1\n")
    write(tmp_path, "nested/.env.example", "NESTED_ONLY=2\n")
    assert codes(tmp_path) == []


def test_fully_consistent_contract_clean(tmp_path):
    write(tmp_path, "app.py",
          "import os\nA = os.environ['A_KEY']\n"
          "import os\nB = os.getenv('B_KEY', 'x')\n")
    write(tmp_path, ".env.example", "A_KEY=1\nB_KEY=2\n")
    assert codes(tmp_path) == []


def test_ignore_prefix_filters_findings(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['DJANGO_SET']\n")
    write(tmp_path, ".env.example", "")
    assert "EC-001" in codes(tmp_path)
    assert "EC-001" not in codes(tmp_path, "--ignore", "DJANGO_")


def test_ignore_only_filters_matching_prefix(tmp_path):
    write(tmp_path, "app.py",
          "import os\nA = os.environ['DJANGO_SET']\n"
          "B = os.environ['KEEP_ME']\n")
    write(tmp_path, ".env.example", "")
    keys_ = {f["key"] for f in findings(tmp_path)
             if f["code"] == "EC-001"}
    assert keys_ == {"DJANGO_SET", "KEEP_ME"}
    keys_2 = {f["key"] for f in findings(tmp_path, "--ignore", "DJANGO_")
              if f["code"] == "EC-001"}
    assert keys_2 == {"KEEP_ME"}


def test_missing_and_stale_sorted_by_severity(tmp_path):
    write(tmp_path, "app.py", "import os\nA = os.environ['M_A']\n")
    write(tmp_path, ".env.example", "STALE_A=1\n")
    fs = findings(tmp_path)
    assert fs[0]["code"] == "EC-001"   # medium first
    assert fs[-1]["code"] == "EC-002"  # low last
