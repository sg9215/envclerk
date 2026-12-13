"""EC-006 and .gitignore pattern matching."""

from conftest import write, codes, engine


def covered(engine, patterns_text, relpath):
    pats = []
    for raw in patterns_text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        negate = s.startswith("!")
        if negate:
            s = s[1:]
        pats.append((s, negate))
    return engine.gitignore_covers(pats, relpath)


def test_bare_name_covers_any_depth(engine):
    assert covered(engine, ".env", ".env")
    assert covered(engine, ".env", "config/.env")


def test_anchored_slash_name_covers_root_only(engine):
    assert covered(engine, "/.env", ".env")
    assert not covered(engine, "/.env", "config/.env")


def test_star_pattern(engine):
    assert covered(engine, "*.env", "prod.env")
    assert not covered(engine, "*.env", "env.txt")


def test_prefix_dot_pattern(engine):
    assert covered(engine, ".env*", ".env")
    assert covered(engine, ".env*", ".env.local")
    assert not covered(engine, ".env*", "env.local")


def test_directory_pattern_covers_children(engine):
    assert covered(engine, "secrets/", "secrets/.env")
    assert covered(engine, "secrets/", "secrets/sub/.env")
    assert not covered(engine, "secrets/", "other/.env")


def test_path_pattern_exact(engine):
    assert covered(engine, "config/.env", "config/.env")
    assert not covered(engine, "config/.env", ".env")


def test_negation_last_wins(engine):
    pats_text = "*.local\n!keep.local\n"
    assert covered(engine, pats_text, "drop.local")
    assert not covered(engine, pats_text, "keep.local")


def test_comments_and_blanks_ignored(engine):
    assert covered(engine, "# comment\n\n.env\n", ".env")


def test_ec006_fires_when_env_not_ignored(tmp_path):
    write(tmp_path, ".env", "LOCAL_ONLY=1\n")
    write(tmp_path, ".gitignore", "*.pyc\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['LOCAL_ONLY']\n")
    assert "EC-006" in codes(tmp_path)


def test_ec006_fires_without_gitignore(tmp_path):
    write(tmp_path, ".env", "LOCAL_ONLY=1\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['LOCAL_ONLY']\n")
    assert "EC-006" in codes(tmp_path)


def test_no_ec006_when_covered(tmp_path):
    write(tmp_path, ".env", "LOCAL_ONLY=1\n")
    write(tmp_path, ".gitignore", ".env\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['LOCAL_ONLY']\n")
    assert "EC-006" not in codes(tmp_path)


def test_declaration_file_never_flagged_as_ec006(tmp_path):
    write(tmp_path, ".env.example", "A=1\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['A']\n")
    assert "EC-006" not in codes(tmp_path)


def test_nested_env_checked(tmp_path):
    write(tmp_path, "config/.env", "LOCAL_ONLY=1\n")
    write(tmp_path, ".gitignore", ".env\n")
    write(tmp_path, "app.py", "import os\nA = os.environ['LOCAL_ONLY']\n")
    assert "EC-006" not in codes(tmp_path)
    write(tmp_path, ".gitignore", "/.env\n")
    assert "EC-006" in codes(tmp_path)
