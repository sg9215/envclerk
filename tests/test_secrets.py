"""Secret heuristics: EC-004 hardcoded, EC-005 in examples, redaction."""

from conftest import (write, findings, run_scan, FAKE_OPENAI, FAKE_GITHUB,
                      FAKE_AWS)


def test_hardcoded_token_reported_ec004(tmp_path):
    write(tmp_path, "settings.py", f'API_TOKEN = "{FAKE_GITHUB}"\n')
    write(tmp_path, ".env.example", "API_TOKEN=placeholder\n")
    fs = findings(tmp_path)
    hit = [f for f in fs if f["code"] == "EC-004"][0]
    assert hit["key"] == "API_TOKEN"
    assert hit["severity"] == "high"
    assert "github token" in hit["detail"]
    assert "length 40" in hit["detail"]


def test_hardcoded_high_entropy_reported(tmp_path):
    fixture_value = "aB3xY9zW2qL8mN4vC6tR5wK1jH7gF0dS"
    write(tmp_path, "settings.py", f'CLIENT_SECRET = "{fixture_value}"\n')
    write(tmp_path, ".env.example", "CLIENT_SECRET=placeholder\n")
    hit = [f for f in findings(tmp_path) if f["code"] == "EC-004"][0]
    assert "high-entropy" in hit["detail"]


def test_hardcoded_aws_key_reported(tmp_path):
    write(tmp_path, "settings.py", f'AWS_ACCESS_KEY = "{FAKE_AWS}"\n')
    write(tmp_path, ".env.example", "AWS_ACCESS_KEY=placeholder\n")
    assert "EC-004" in [f["code"] for f in findings(tmp_path)]


def test_placeholder_value_not_flagged(tmp_path):
    write(tmp_path, "settings.py",
          'API_TOKEN = "your-token-here"\n'
          'PASSWORD = "changeme"\n'
          'SECRET = "xxxxxxxx"\n')
    write(tmp_path, ".env.example", "")
    assert "EC-004" not in [f["code"] for f in findings(tmp_path)]


def test_short_or_low_entropy_value_not_flagged(tmp_path):
    write(tmp_path, "settings.py",
          'API_TOKEN = "abc123"\n'
          'PASSWORD = "hunter2"\n'
          'SECRET_KEY = None\n')
    write(tmp_path, ".env.example", "")
    assert "EC-004" not in [f["code"] for f in findings(tmp_path)]


def test_non_credential_name_not_flagged(tmp_path):
    """Documented limitation: both a credential-ish name AND a secret-shaped
    literal are required; HOST = "<token>" is not flagged."""
    write(tmp_path, "settings.py", f'HOST = "{FAKE_OPENAI}"\n')
    write(tmp_path, ".env.example", "HOST=placeholder\n")
    assert "EC-004" not in [f["code"] for f in findings(tmp_path)]


def test_annotated_assignment_flagged(tmp_path):
    write(tmp_path, "settings.py", f'API_TOKEN: str = "{FAKE_OPENAI}"\n')
    write(tmp_path, ".env.example", "API_TOKEN=placeholder\n")
    assert "EC-004" in [f["code"] for f in findings(tmp_path)]


def test_tuple_assignment_not_flagged(tmp_path):
    """Documented limitation: unpacking targets are not checked."""
    write(tmp_path, "settings.py",
          f'A, B = "{FAKE_OPENAI}", "x"\n')
    write(tmp_path, ".env.example", "")
    assert "EC-004" not in [f["code"] for f in findings(tmp_path)]


def test_real_secret_in_example_ec005(tmp_path):
    write(tmp_path, ".env.example", f"OPENAI_KEY={FAKE_OPENAI}\n")
    hit = [f for f in findings(tmp_path) if f["code"] == "EC-005"][0]
    assert hit["key"] == "OPENAI_KEY"
    assert hit["severity"] == "high"
    assert "openai-style key" in hit["detail"]


def test_placeholders_in_example_not_flagged(tmp_path):
    write(tmp_path, ".env.example",
          "A=your-key-here\nB=CHANGE_ME\nC=<your token>\n"
          "D=my-example-value\nE=\n")
    assert "EC-005" not in [f["code"] for f in findings(tmp_path)]


def test_entropy_fallback_requires_length_and_classes(engine):
    short = "aB3xY9zW2qL8mN4vC6tR5wK1j"          # 25 chars, 3 classes
    at_boundary = "aB3xY9zW2qL8mN4vC6tR5wK1jH7gF0"  # 30 chars
    assert engine.is_secret_shaped(short) is None
    assert engine.is_secret_shaped(at_boundary) == "high-entropy string"


def test_entropy_fallback_skips_urls_and_emails(engine):
    assert engine.is_secret_shaped(
        "postgres://user:supersecretpassword@host.example.com/db") is None
    assert engine.is_secret_shaped(
        "some.one@example-long-string-with-classes-12345") is None


def test_redaction_no_token_value_in_output(tmp_path):
    write(tmp_path, "settings.py", f'API_TOKEN = "{FAKE_GITHUB}"\n')
    write(tmp_path, ".env.example", f"OTHER={FAKE_OPENAI}\nUSED=1\n")
    write(tmp_path, "app.py", "import os\nU = os.environ['USED']\n")
    for args in ((), ("--json",)):
        proc = run_scan(tmp_path, *args)
        assert FAKE_GITHUB not in proc.stdout
        assert FAKE_OPENAI not in proc.stdout
        assert FAKE_GITHUB not in proc.stderr


def test_env_values_never_in_json_but_keys_are(tmp_path):
    write(tmp_path, "app.py", "import os\nU = os.environ['VISIBLE_KEY']\n")
    write(tmp_path, ".env.example", "OTHER_KEY=SUPERSECRETVALUE123\n")
    proc = run_scan(tmp_path, "--json")
    assert "SUPERSECRETVALUE123" not in proc.stdout
    assert "VISIBLE_KEY" in proc.stdout  # key reported, value never
