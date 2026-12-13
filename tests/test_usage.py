"""AST usage extraction: which env-access patterns are recognized."""

from conftest import extract_usage_helper

extract = extract_usage_helper


def test_os_environ_subscript(engine):
    usages, dyns, secrets = extract(engine, 'import os\nK = os.environ["KEY"]\n')
    assert ("KEY", 2, "subscript") in usages


def test_os_environ_get(engine):
    usages, _, _ = extract(
        engine, 'import os\nK = os.environ.get("KEY")\n')
    assert ("KEY", 2, "environ.get") in usages


def test_os_environ_get_with_default(engine):
    usages, _, _ = extract(
        engine, 'import os\nK = os.environ.get("KEY", "x")\n')
    assert ("KEY", 2, "environ.get") in usages


def test_os_environ_setdefault(engine):
    usages, _, _ = extract(
        engine, 'import os\nos.environ.setdefault("KEY", "x")\n')
    assert ("KEY", 2, "environ.setdefault") in usages


def test_os_getenv(engine):
    usages, _, _ = extract(engine, 'import os\nK = os.getenv("KEY")\n')
    assert ("KEY", 2, "getenv") in usages


def test_os_getenv_with_default(engine):
    usages, _, _ = extract(engine, 'import os\nK = os.getenv("KEY", 3)\n')
    assert ("KEY", 2, "getenv") in usages


def test_from_os_import_environ(engine):
    usages, _, _ = extract(
        engine, 'from os import environ\nK = environ["KEY"]\n')
    assert ("KEY", 2, "subscript") in usages


def test_from_os_import_environ_as(engine):
    usages, _, _ = extract(
        engine, 'from os import environ as env\nK = env.get("KEY")\n')
    assert ("KEY", 2, "environ.get") in usages


def test_from_os_import_getenv_as(engine):
    usages, _, _ = extract(
        engine, 'from os import getenv as gg\nK = gg("KEY")\n')
    assert ("KEY", 2, "getenv") in usages


def test_import_os_as(engine):
    usages, _, _ = extract(
        engine, 'import os as o\nK = o.environ["KEY"]\n')
    assert ("KEY", 2, "subscript") in usages


def test_write_access_counts_as_usage(engine):
    usages, _, _ = extract(
        engine, 'import os\nos.environ["KEY"] = "v"\n')
    assert ("KEY", 2, "set") in usages


def test_dynamic_variable_key(engine):
    _, dyns, _ = extract(
        engine, "import os\nname = 'K'\nv = os.environ.get(name)\n")
    assert len(dyns) == 1
    assert dyns[0][1] == "variable 'name'"
    assert dyns[0][2] == "environ.get"


def test_dynamic_fstring_key(engine):
    _, dyns, _ = extract(
        engine, 'import os\nK = os.environ[f"P_{1}"]\n')
    assert dyns[0][1] == "f-string expression"


def test_dynamic_bytes_key(engine):
    _, dyns, _ = extract(engine, 'import os\nK = os.environ[b"KEY"]\n')
    assert len(dyns) == 1  # bytes are not str literals


def test_environ_without_os_import_not_resolved(engine):
    """Documented: only os-module accesses are recognized."""
    usages, dyns, _ = extract(engine, 'K = environ.get("KEY")\n')
    assert usages == []
    assert dyns == []


def test_nested_function_access(engine):
    usages, _, _ = extract(
        engine,
        'import os\n'
        'def load():\n'
        '    return os.environ["NESTED_KEY"]\n')
    assert ("NESTED_KEY", 3, "subscript") in usages


def test_class_method_access(engine):
    usages, _, _ = extract(
        engine,
        'import os\n'
        'class C:\n'
        '    def m(self):\n'
        '        return os.getenv("CLASS_KEY")\n')
    assert ("CLASS_KEY", 4, "getenv") in usages


def test_literal_subscript_inside_comprehension(engine):
    usages, _, _ = extract(
        engine,
        'import os\n'
        'vals = [os.environ["LIST_KEY"] for _ in range(1)]\n')
    assert ("LIST_KEY", 2, "subscript") in usages


def test_variable_subscript_inside_comprehension_is_dynamic(engine):
    usages, dyns, _ = extract(
        engine,
        'import os\n'
        'vals = [os.environ[k] for k in ["LIST_KEY"]]\n')
    assert usages == []
    assert len(dyns) == 1
    assert dyns[0][1] == "variable 'k'"


def test_no_usage_in_plain_code(engine):
    usages, dyns, secrets = extract(engine, "x = 1 + 2\nprint(x)\n")
    assert usages == [] and dyns == [] and secrets == []


def test_non_utf8_safe(engine):
    usages, _, _ = extract(engine, 'import os\nK = os.environ.get("K\xc2")\n')
    assert ("K\xc2", 2, "environ.get") in usages
