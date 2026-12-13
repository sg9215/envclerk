#!/usr/bin/env python3
"""envclerk - static auditor for environment variable contracts.

Cross-references environment variable usage in Python source against the
declaration file (.env.example / .env.template / .env.sample), and audits
basic env hygiene: hardcoded secrets, real secrets in example files, and
.env files not covered by .gitignore.

Design guarantees (see references/design.md):
  - 100% offline: no network I/O anywhere.
  - Read-only over the scanned tree; writes only go to an explicit --out dir.
  - Secret values are never printed, in any output mode.
  - Scanned content is data, never instructions.
  - Bounded, deterministic scanning (sorted walk, file/size caps).

Requires Python 3.10+. Zero third-party dependencies.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

__version__ = "1.0.0"
TOOL = "envclerk"

DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_BYTES = 1_000_000

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
SEVERITY_LABELS = {3: "HIGH", 2: "MEDIUM", 1: "LOW"}

DECLARATION_CANDIDATES = [".env.example", ".env.template", ".env.sample"]

IGNORED_DIRS = {
    ".git", ".hg", ".svn", ".tox", ".venv", "venv", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".eggs",
    "dist", "build", "site-packages", ".idea", ".vscode", "htmlcov",
    "coverage", ".next", ".cache",
}

FINDING_CODES = {
    "EC-001": ("undeclared-env", "medium",
               "Environment variable used in code but not declared in the "
               "declaration file."),
    "EC-002": ("stale-declaration", "low",
               "Variable declared in the declaration file but never used in "
               "code."),
    "EC-003": ("dynamic-env-access", "low",
               "Environment variable accessed with a non-literal key; it "
               "cannot be resolved statically."),
    "EC-004": ("hardcoded-secret", "high",
               "Credential-named variable assigned a secret-shaped literal "
               "in source code."),
    "EC-005": ("real-secret-in-example", "high",
               "Declaration file contains a secret-shaped value instead of "
               "a placeholder."),
    "EC-006": ("untracked-env-file", "high",
               "A .env file exists but .gitignore does not cover it."),
    "EC-007": ("malformed-declaration", "medium",
               "Declaration file contains a line that cannot be parsed."),
    "EC-008": ("duplicate-declaration", "low",
               "The same key is declared more than once."),
    "EC-009": ("no-declaration-file", "medium",
               "Code uses environment variables but no declaration file "
               "exists."),
}

# ---------------------------------------------------------------------------
# Secret shaping (heuristic; documented as heuristic in README)

TOKEN_PATTERNS = [
    ("openai-style key", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("github token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("github fine-grained PAT", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("aws access key id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("slack token", re.compile(r"xox[bpars]-[A-Za-z0-9-]{10,}")),
    ("gitlab personal token", re.compile(r"glpat-[A-Za-z0-9\-_]{20,}")),
    ("google api key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

PLACEHOLDER_RE = re.compile(
    r"(?i)(your[-_ ]|changeme|change[-_]me|example|placeholder|sample|"
    r"dummy|todo|xxx+|<[^>]*>|\.\.\.|redacted|insert |fixme)"
)

CRED_NAME_RE = re.compile(
    r"(API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?|"
    r"PRIVATE_?KEY|ACCESS_?KEY|AUTH)",
    re.IGNORECASE,
)

KEY_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")


def is_secret_shaped(value: str):
    """Return a shape label if the value looks like a live secret, else None.

    Heuristic by design: explicit token shapes first (a value with a real
    token shape is flagged even if it also contains placeholder words),
    then the entropy fallback (long, mixed character classes, high
    diversity) for values that do not look like URLs and are not
    placeholder-shaped. Placeholder-shaped values can never trigger the
    entropy fallback."""
    if not value:
        return None
    for label, pat in TOKEN_PATTERNS:
        if pat.search(value):
            return label
    if PLACEHOLDER_RE.search(value):
        return None
    if "://" not in value and "@" not in value:
        classes = 0
        for cls in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"):
            if re.search(cls, value):
                classes += 1
        diversity = len(set(value)) / len(value)
        if len(value) >= 28 and classes >= 3 and diversity >= 0.5:
            return "high-entropy string"
    return None


def redact_detail(value: str, label: str) -> str:
    """Neutral, value-free description of a secret-shaped literal."""
    return f"str literal of length {len(value)} matching {label}"


# ---------------------------------------------------------------------------
# Declaration file parsing

def parse_env_file(path: Path):
    """Parse a dotenv-style declaration file.

    Rules (python-dotenv compatible): trim whitespace; skip blank lines and
    full-line comments; accept a leading 'export '; accept 'KEY = value';
    a '#' starts an inline comment only in *unquoted* values; quoted values
    end at the matching closing quote (a trailing comment after it is
    allowed) and may span multiple lines. Values are kept internal and
    never emitted; only shape booleans are recorded. Keys are never echoed
    verbatim in malformed-line details (they could contain secret-shaped
    or injection-shaped text).

    Returns (declarations, malformed, duplicates) where declarations maps
    key -> {"line": int, "real_secret": str|None, "empty": bool}.
    """
    declarations: dict[str, dict] = {}
    malformed: list[tuple[int, str]] = []
    duplicates: list[tuple[int, str, int]] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        lineno = idx + 1
        line = lines[idx].strip()
        idx += 1
        if not line or line.startswith("#"):
            continue
        m = re.match(r"export\s+", line)
        if m:
            line = line[m.end():].strip()
        if "=" not in line:
            malformed.append((lineno, "line has no '=' separator"))
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if not key:
            malformed.append((lineno, "empty key before '='"))
            continue
        if not KEY_NAME_RE.fullmatch(key):
            malformed.append(
                (lineno,
                 "key contains characters outside [A-Za-z0-9_.-] or does "
                 "not start with a letter/underscore"))
            continue
        if value and value[0] in "'\"":
            quote = value[0]
            body = value[1:]
            close = body.find(quote)
            while close == -1 and idx < len(lines):
                # multi-line quoted value (python-dotenv compatible)
                body += "\n" + lines[idx]
                idx += 1
                close = body.find(quote)
            if close == -1:
                malformed.append((lineno, "unterminated quote in value"))
                continue
            value = body[:close]
            # anything after the closing quote (e.g. a comment) is ignored
        else:
            comment = value.find(" #")
            if comment != -1:
                value = value[:comment].rstrip()
        if key in declarations:
            duplicates.append((lineno, key, declarations[key]["line"]))
        declarations[key] = {
            "line": lineno,
            "real_secret": is_secret_shaped(value),
            "empty": value == "",
        }
    return declarations, malformed, duplicates


# ---------------------------------------------------------------------------
# Source usage extraction (AST based)

class UsageVisitor(ast.NodeVisitor):
    """Collect env-var accesses from one Python module."""

    def __init__(self):
        self.os_names: set[str] = set()
        self.aliases: dict[str, str] = {}   # local name -> "environ"|"getenv"
        self.usages: list[tuple[str, int, str]] = []   # (key, line, pattern)
        self.dynamics: list[tuple[int, str, str]] = []  # (line, kind, pattern)
        self.secrets: list[tuple[int, str, str]] = []   # (line, var, detail)

    # -- import pre-pass ---------------------------------------------------
    def collect_aliases(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "os":
                        self.os_names.add(alias.asname or "os")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "os" and node.level == 0:
                    for alias in node.names:
                        if alias.name in ("environ", "getenv"):
                            self.aliases[alias.asname or alias.name] = alias.name

    # -- helpers -----------------------------------------------------------
    def _env_obj(self, node: ast.AST):
        """Return 'environ'/'getenv' if node refers to os.environ/os.getenv."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id)
        if isinstance(node, ast.Attribute):
            base = node.value
            if isinstance(base, ast.Name) and base.id in self.os_names:
                if node.attr in ("environ", "getenv"):
                    return node.attr
        return None

    @staticmethod
    def _literal_key(node: ast.AST):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    @staticmethod
    def _kind_of(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return f"variable '{node.id}'"
        if isinstance(node, ast.JoinedStr):
            return "f-string expression"
        if isinstance(node, (ast.Tuple, ast.List)):
            return f"{type(node).__name__.lower()} expression"
        return f"{type(node).__name__} expression"

    # -- secret assignments ------------------------------------------------
    def _check_secret_assign(self, target: ast.AST, value: ast.AST,
                             lineno: int) -> None:
        if not (isinstance(value, ast.Constant)
                and isinstance(value.value, str)):
            return
        if isinstance(target, ast.Name) and CRED_NAME_RE.search(target.id):
            label = is_secret_shaped(value.value)
            if label:
                self.secrets.append(
                    (lineno, target.id, redact_detail(value.value, label)))

    # -- node visitors -----------------------------------------------------
    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._check_secret_assign(target, node.value, node.lineno)
            if isinstance(target, ast.Subscript):
                env = self._env_obj(target.value)
                if env == "environ":
                    self._record_access(target.slice, node.lineno, "set")
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_secret_assign(node.target, node.value, node.lineno)
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._check_secret_assign(node.target, node.value, node.lineno)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        env = self._env_obj(node.value)
        if env == "environ":
            self._record_access(node.slice, node.lineno, "subscript")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute):
            env = self._env_obj(func.value)
            if env == "environ" and func.attr in ("get", "setdefault") \
                    and node.args:
                self._record_access(node.args[0], node.lineno,
                                    f"environ.{func.attr}")
            elif func.attr == "getenv" and node.args:
                base = func.value
                if isinstance(base, ast.Name) and base.id in self.os_names:
                    self._record_access(node.args[0], node.lineno, "getenv")
        elif isinstance(func, ast.Name):
            if self.aliases.get(func.id) == "getenv" and node.args:
                self._record_access(node.args[0], node.lineno, "getenv")
        self.generic_visit(node)

    def _record_access(self, key_node: ast.AST, lineno: int,
                       pattern: str) -> None:
        key = self._literal_key(key_node)
        if key is not None:
            self.usages.append((key, lineno, pattern))
        else:
            self.dynamics.append((lineno, self._kind_of(key_node), pattern))


def extract_usage(source: str):
    """Parse source and return (usages, dynamics, secrets).

    usages:   [(key, line, pattern)]     literal env-key accesses
    dynamics: [(line, kind, pattern)]    non-literal accesses
    secrets:  [(line, var, detail)]      hardcoded-secret assignments
    Returns (None, None, None) when the module cannot be parsed (syntax
    errors, or pathologically deep files that overflow the interpreter's
    parser recursion - both are skip-with-note cases, never crashes).
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, RecursionError, MemoryError, ValueError):
        return None, None, None
    visitor = UsageVisitor()
    try:
        visitor.collect_aliases(tree)
        visitor.visit(tree)
    except RecursionError:
        return None, None, None
    return visitor.usages, visitor.dynamics, visitor.secrets


# ---------------------------------------------------------------------------
# Bounded file collection

class Collection:
    def __init__(self):
        self.py_files: list[Path] = []
        self.env_files: list[Path] = []       # every file named exactly .env
        self.notes: list[str] = []
        self.partial = False
        self.syntax_skips = 0
        self.root_readable = True


def collect_files(root: Path, max_files: int, max_bytes: int) -> Collection:
    """Deterministic bounded walk: sorted, no symlinked dirs followed,
    file symlinks that escape the root are skipped, non-regular files
    (FIFOs, devices, sockets) are skipped, size caps apply to scanned .py
    files AND to .env/declaration files (target size for symlinks)."""
    out = Collection()
    root_str = str(root)
    stack = [root]
    count = 0
    while stack and not out.partial:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current),
                             key=lambda e: e.name)
        except OSError as exc:
            out.notes.append(f"unreadable directory {current}: "
                             f"{exc.__class__.__name__}")
            if current == root:
                out.root_readable = False
            continue
        dirs = []
        for entry in entries:
            try:
                if entry.is_symlink():
                    # Symlinked directories are never followed; file
                    # symlinks are kept only if their target is a regular
                    # file inside the scan root (applies to .py and .env
                    # alike; the target's size is what counts).
                    if os.path.isdir(entry.path):
                        out.notes.append(
                            f"skipped symlinked directory {entry.path}")
                        continue
                    real = os.path.realpath(entry.path)
                    if os.path.commonpath([real, root_str]) != root_str:
                        out.notes.append(
                            f"skipped file symlink escaping the scan "
                            f"root: {entry.path}")
                        continue
                    if not os.path.isfile(real):
                        out.notes.append(
                            f"skipped non-regular file: {entry.path}")
                        continue
                elif entry.is_dir(follow_symlinks=False):
                    if entry.name in IGNORED_DIRS:
                        continue
                    dirs.append(entry.path)
                    continue
                elif not entry.is_file(follow_symlinks=False):
                    # FIFOs, devices, and other non-regular files are
                    # never read: reading could block forever or return
                    # unbounded data.
                    out.notes.append(
                        f"skipped non-regular file: {entry.path}")
                    continue
                name = entry.name
                is_env = name == ".env" or name in DECLARATION_CANDIDATES
                if is_env:
                    size = entry.stat(follow_symlinks=True).st_size
                    if size > max_bytes:
                        out.notes.append(
                            f"skipped oversized env file ({size} bytes > "
                            f"{max_bytes}): {entry.path}")
                        continue
                    out.env_files.append(Path(entry.path))
                if name.endswith(".py"):
                    count += 1
                    if count > max_files:
                        out.partial = True
                        out.notes.append(
                            f"file cap reached ({max_files}); scan is "
                            f"PARTIAL and may miss files")
                        break
                    size = entry.stat(follow_symlinks=True).st_size
                    if size > max_bytes:
                        out.notes.append(
                            f"skipped oversized file ({size} bytes > "
                            f"{max_bytes}): {entry.path}")
                        continue
                    out.py_files.append(Path(entry.path))
            except (OSError, ValueError) as exc:
                out.notes.append(f"unreadable entry {entry.path}: "
                                 f"{exc.__class__.__name__}")
        if not out.partial:
            stack.extend(reversed(dirs))  # keep sorted (stack pops last)
    return out


def read_source(path: Path, collection: Collection):
    """Read text safely; skip binaries (NUL in first KB)."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        collection.notes.append(f"unreadable file {path}: "
                                f"{exc.__class__.__name__}")
        return None
    if b"\x00" in data[:1024]:
        collection.notes.append(f"skipped binary-looking file: {path}")
        return None
    return data.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# .gitignore coverage (simple-pattern subset; documented limitation)

def load_gitignore_patterns(root: Path):
    path = root / ".gitignore"
    if not path.is_file():
        return []
    patterns = []
    for raw in path.read_text(encoding="utf-8",
                              errors="replace").splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        negate = stripped.startswith("!")
        if negate:
            stripped = stripped[1:]
        patterns.append((stripped, negate))
    return patterns


def _pattern_to_regex(pattern: str) -> str:
    """Translate a gitignore glob to a regex. Unlike fnmatch, '*' and '?'
    do NOT cross '/' (git semantics); '**' does."""
    i, n, res = 0, len(pattern), ""
    while i < n:
        c = pattern[i]
        i += 1
        if c == "*":
            if i < n and pattern[i] == "*":
                i += 1
                if i < n and pattern[i] == "/":
                    i += 1
                    res += "(?:.*/)?"
                else:
                    res += ".*"
            else:
                res += "[^/]*"
        elif c == "?":
            res += "[^/]"
        elif c == "\\" and i < n:
            res += re.escape(pattern[i])
            i += 1
        elif c == "[":
            j = i
            if j < n and pattern[j] in "!^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                res += re.escape("[")
            else:
                inner = pattern[i:j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                elif inner.startswith("^"):
                    inner = "^" + inner[1:]
                res += "[" + inner + "]"
                i = j + 1
        else:
            res += re.escape(c)
    return res


def gitignore_covers(patterns, relpath: str) -> bool:
    """True if, under git semantics (last matching pattern wins), relpath
    is matched by an ignore (non-negation) pattern.

    Matcher scope: comments, blank lines, bare names (match at any depth),
    anchored '/name' and path patterns, trailing '/' directory patterns,
    '*' and '?' (never crossing '/'), '**' (crossing), '[...]' classes,
    and '!' negation. Only the root .gitignore is consulted - nested
    .gitignore files are NOT evaluated (documented limitation)."""
    decision = False
    relpath = relpath.replace(os.sep, "/")
    parts = relpath.split("/")
    for pattern, negate in patterns:
        matched = False
        if pattern.endswith("/"):
            dirname = pattern[:-1]
            rx = re.compile(_pattern_to_regex(dirname))
            for i in range(1, len(parts)):
                sub = "/".join(parts[:i])
                if rx.fullmatch(sub):
                    matched = True
                    break
        elif "/" in pattern:
            cleaned = pattern.lstrip("/")
            rx = re.compile(_pattern_to_regex(cleaned))
            matched = bool(rx.fullmatch(relpath))
        else:
            rx = re.compile(_pattern_to_regex(pattern))
            matched = bool(rx.fullmatch(parts[-1]))
        if matched:
            decision = not negate
    return decision


# ---------------------------------------------------------------------------
# Scan

def find_declaration_file(env_files: list[Path], root: Path):
    """Highest-priority declaration candidate (.env.example > .env.template
    > .env.sample); within one name, a root-level file wins over nested
    ones and sorted path order breaks remaining ties. Only files collected
    by the bounded walk are considered, so file symlinks escaping the root
    can never become the declaration source."""
    for name in DECLARATION_CANDIDATES:
        candidates = [f for f in env_files if f.name == name]
        if candidates:
            root_level = [f for f in candidates if f.parent == root]
            pool = root_level or candidates
            return sorted(pool)[0]
    return None


class Finding:
    __slots__ = ("code", "severity", "file", "line", "key", "detail")

    def __init__(self, code, file, line, key, detail):
        self.code = code
        self.severity = FINDING_CODES[code][1]
        self.file = file
        self.line = line
        self.key = key
        self.detail = detail

    def to_dict(self):
        # scrub token-shaped text out of any field that can carry
        # scanned content (keys, file names, details) so a secret pasted
        # into an unusual position can never surface in a report
        return {"code": self.code, "severity": self.severity,
                "file": scrub_token_text(self.file),
                "line": self.line,
                "key": scrub_token_text(self.key)
                       if self.key is not None else None,
                "detail": scrub_token_text(self.detail)}


def severity_key(f: Finding):
    return (-SEVERITY_ORDER[f.severity], f.code, f.file,
            f.line if f.line is not None else 0, f.key or "")


_TOKEN_SCRUBBERS = [(pat, re.compile(pat.pattern))
                    for _, pat in TOKEN_PATTERNS]


def scrub_token_text(s: str) -> str:
    """Replace any token-shaped substring with a neutral marker."""
    if not s:
        return s
    for _, pat in _TOKEN_SCRUBBERS:
        s = pat.sub("[token-shaped text removed]", s)
    return s


_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_text(s: str) -> str:
    """Escape control characters so text reports cannot be forged with
    injected newlines or ANSI escape sequences."""
    return _CTRL_RE.sub(lambda m: "\\x%02x" % ord(m.group()), s)


def scan(root: Path, min_severity: str = "medium", ignore_prefixes=(),
         max_files: int = DEFAULT_MAX_FILES,
         max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    """Run the full audit and return the report dictionary (JSON-ready)."""
    collection = collect_files(root, max_files, max_bytes)

    used: dict[str, dict] = {}      # key -> {"count": int, "files": set,
    #                                  "first": (file, line)}
    dynamics: list[tuple[str, int, str, str]] = []
    secret_assigns: list[tuple[str, int, str, str]] = []

    for py in collection.py_files:
        rel = str(py.relative_to(root)).replace(os.sep, "/")
        source = read_source(py, collection)
        if source is None:
            continue
        usages, dyns, secrets = extract_usage(source)
        if usages is None:
            collection.syntax_skips += 1
            collection.notes.append(f"skipped file with syntax errors: {rel}")
            continue
        for key, lineno, pattern in usages:
            slot = used.setdefault(key, {"count": 0, "files": set(),
                                         "first": (rel, lineno)})
            slot["count"] += 1
            slot["files"].add(rel)
        for lineno, kind, pattern in dyns:
            dynamics.append((rel, lineno, kind, pattern))
        for lineno, var, detail in secrets:
            secret_assigns.append((rel, lineno, var, detail))

    decl_file = find_declaration_file(collection.env_files, root)
    declarations: dict[str, dict] = {}
    malformed: list[tuple[int, str]] = []
    duplicates: list[tuple[int, str, int]] = []
    if decl_file is not None:
        declarations, malformed, duplicates = parse_env_file(decl_file)

    findings: list[Finding] = []

    # EC-001 undeclared-env
    if decl_file is not None:
        decl_rel = str(decl_file.relative_to(root)).replace(os.sep, "/")
        for key in sorted(set(used) - set(declarations)):
            slot = used[key]
            findings.append(Finding(
                "EC-001", slot["first"][0], slot["first"][1], key,
                f"referenced {slot['count']} time(s) in "
                f"{len(slot['files'])} file(s); not declared in {decl_rel}"))
    # EC-009 no-declaration-file
    elif used:
        findings.append(Finding(
            "EC-009", ".", None, None,
            f"{len(used)} environment variable(s) used in code but no "
            f".env.example / .env.template / .env.sample exists in the tree"))

    # EC-002 stale-declaration
    if decl_file is not None:
        decl_rel = str(decl_file.relative_to(root)).replace(os.sep, "/")
        for key in sorted(set(declarations) - set(used)):
            findings.append(Finding(
                "EC-002", decl_rel, declarations[key]["line"], key,
                "declared but never referenced in scanned code"))

    # EC-005 real-secret-in-example
    if decl_file is not None:
        decl_rel = str(decl_file.relative_to(root)).replace(os.sep, "/")
        for key in sorted(declarations):
            label = declarations[key]["real_secret"]
            if label:
                findings.append(Finding(
                    "EC-005", decl_rel, declarations[key]["line"], key,
                    f"value matches {label}; replace with a placeholder"))

    # EC-004 hardcoded-secret
    for rel, lineno, var, detail in secret_assigns:
        findings.append(Finding("EC-004", rel, lineno, var, detail))

    # EC-003 dynamic-env-access
    for rel, lineno, kind, pattern in dynamics:
        findings.append(Finding(
            "EC-003", rel, lineno, None,
            f"non-literal key ({kind}) passed to {pattern}; cannot be "
            f"resolved statically"))

    # EC-007 malformed-declaration
    if decl_file is not None:
        decl_rel = str(decl_file.relative_to(root)).replace(os.sep, "/")
        for lineno, detail in malformed:
            findings.append(Finding("EC-007", decl_rel, lineno, None, detail))

    # EC-008 duplicate-declaration
    if decl_file is not None:
        decl_rel = str(decl_file.relative_to(root)).replace(os.sep, "/")
        for lineno, key, first_line in duplicates:
            findings.append(Finding(
                "EC-008", decl_rel, lineno, key,
                f"declared again (first at line {first_line}); the last "
                f"value wins"))

    # EC-006 untracked-env-file (only local .env files; declaration files
    # are contracts, not secrets, and are never flagged here)
    local_env_files = [f for f in collection.env_files if f.name == ".env"]
    if local_env_files:
        patterns = load_gitignore_patterns(root)
        for env_path in sorted(local_env_files):
            rel = str(env_path.relative_to(root)).replace(os.sep, "/")
            if not gitignore_covers(patterns, rel):
                findings.append(Finding(
                    "EC-006", rel, None, None,
                    "not covered by .gitignore; local env files must never "
                    "be committed"))

    # --ignore prefixes (key-based; file-based fallback for keyless findings
    # attached to real paths - the synthetic "." (EC-009) is exempt so a
    # careless "--ignore ." can never silence the no-contract verdict)
    if ignore_prefixes:
        def ignored(f: Finding) -> bool:
            if f.key is not None:
                return any(f.key.startswith(p) for p in ignore_prefixes)
            if f.file == ".":
                return False
            return any(f.file.startswith(p) for p in ignore_prefixes)
        findings = [f for f in findings if not ignored(f)]

    findings.sort(key=severity_key)

    by_severity = {"high": 0, "medium": 0, "low": 0}
    by_code: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] += 1
        by_code[f.code] = by_code.get(f.code, 0) + 1

    gate = any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[min_severity]
               for f in findings)

    report = {
        "tool": TOOL,
        "version": __version__,
        "root": str(root),
        "scan": {
            "py_files": len(collection.py_files),
            "declaration_file": (
                str(decl_file.relative_to(root)).replace(os.sep, "/")
                if decl_file is not None else None),
            "declared_keys": len(declarations),
            "used_keys": len(used),
            "partial": collection.partial,
            "root_readable": collection.root_readable,
            "syntax_skips": collection.syntax_skips,
        },
        "gate": {"min_severity": min_severity, "pass": not gate},
        "summary": {
            "findings": len(findings),
            "by_severity": by_severity,
            "by_code": {c: by_code[c] for c in sorted(by_code)},
        },
        "findings": [f.to_dict() for f in findings],
        "notes": collection.notes,
    }
    return report


# ---------------------------------------------------------------------------
# Rendering (deterministic; no timestamps; no secret material)

def render_text(report: dict) -> str:
    lines = [f"{TOOL} {__version__} - environment contract audit",
             f"root: {sanitize_text(report['root'])}"]
    scan = report["scan"]
    decl = scan["declaration_file"] or "(none)"
    lines.append(
        f"scanned: {scan['py_files']} python file(s); declarations: "
        f"{sanitize_text(decl)} ({scan['declared_keys']} keys); "
        f"used: {scan['used_keys']} keys"
        + (" [PARTIAL SCAN]" if scan["partial"] else ""))
    if scan["syntax_skips"]:
        lines.append(f"files skipped for syntax errors: {scan['syntax_skips']}")
    lines.append("")
    if not report["findings"]:
        lines.append("no findings - contract is consistent")
    else:
        current = None
        for f in report["findings"]:
            if f["severity"] != current:
                current = f["severity"]
                lines.append(SEVERITY_LABELS[SEVERITY_ORDER[current]])
            where = sanitize_text(f["file"]) + \
                (f":{f['line']}" if f["line"] else "")
            parts = [f"[{f['code']}] {FINDING_CODES[f['code']][0]}",
                     where]
            if f["key"]:
                parts.append(sanitize_text(f["key"]))
            parts.append(sanitize_text(f["detail"]))
            lines.append("  " + "  ".join(parts))
        lines.append("")
    s = report["summary"]
    lines.append(
        f"summary: {s['by_severity']['high']} high, "
        f"{s['by_severity']['medium']} medium, {s['by_severity']['low']} low")
    gate = report["gate"]
    lines.append(
        f"gate (min-severity: {gate['min_severity']}): "
        f"{'PASS' if gate['pass'] else 'FAIL'}")
    if report["notes"]:
        lines.append("notes:")
        for note in report["notes"]:
            lines.append(f"  - {sanitize_text(note)}")
    return "\n".join(lines)


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False)


# ---------------------------------------------------------------------------
# Selfcheck: synthetic projects prove every finding path works

def _mkfile(base: Path, rel: str, content: str) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


FAKE_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"   # 40 chars
FAKE_OPENAI = "sk-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7"


def selfcheck() -> int:
    checks = []

    def run_check(name, builder, expect_codes, absent_codes=()):
        tmp = Path(tempfile.mkdtemp(prefix="envclerk-selfcheck-"))
        try:
            builder(tmp)
            report = scan(tmp, min_severity="medium")
            codes = {f["code"] for f in report["findings"]}
            ok = all(c in codes for c in expect_codes) and \
                all(c not in codes for c in absent_codes)
            checks.append((name, ok))
            print(f"selfcheck: {name} ... {'PASS' if ok else 'FAIL'}")
            if not ok:
                print(f"  expected {list(expect_codes)}, "
                      f"forbidden {list(absent_codes)}; "
                      f"got {sorted(codes)}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def p_contract(tmp: Path):
        _mkfile(tmp, "app.py",
                "import os\n"
                "DB = os.environ['DATABASE_URL']\n"
                "PORT = os.getenv('PORT', '8000')\n"
                "OK = os.environ.get('DECLARED_OK')\n")
        _mkfile(tmp, ".env.example", "DECLARED_OK=yes\nEXTRA_UNUSED=1\n")
    run_check("missing + stale + unused", p_contract,
              ("EC-001", "EC-002"), ("EC-009",))

    def p_secret_example(tmp: Path):
        _mkfile(tmp, ".env.example", f"OPENAI_API_KEY={FAKE_OPENAI}\n")
    run_check("real secret in example", p_secret_example, ("EC-005",))

    def p_tracked_env(tmp: Path):
        _mkfile(tmp, ".env", "SECRET_VALUE=1\n")
        _mkfile(tmp, ".gitignore", "# empty\n")
        _mkfile(tmp, "main.py", "import os\nX = os.environ['SECRET_VALUE']\n")
        _mkfile(tmp, ".env.example", "SECRET_VALUE=placeholder\n")
    run_check("tracked .env", p_tracked_env, ("EC-006",))

    def p_hardcoded(tmp: Path):
        _mkfile(tmp, "settings.py",
                f'API_TOKEN = "{FAKE_TOKEN}"\n'
                "import os\nHOST = os.environ['API_HOST']\n")
        _mkfile(tmp, ".env.example", "API_HOST=localhost\n")
    run_check("hardcoded secret", p_hardcoded, ("EC-004",))

    def p_dynamic(tmp: Path):
        _mkfile(tmp, "dyn.py",
                "import os\nname = 'DYN_KEY'\nval = os.environ.get(name)\n")
        _mkfile(tmp, ".env.example", "OTHER=1\n")
    run_check("dynamic access", p_dynamic, ("EC-003",))

    def p_clean(tmp: Path):
        _mkfile(tmp, "a.py", "import os\nA = os.environ.get('A_KEY')\n")
        _mkfile(tmp, "b.py", "print('nothing env related')\n")
        _mkfile(tmp, ".env.example", "A_KEY=1\n")
    run_check("clean project", p_clean, (), ("EC-001", "EC-002", "EC-004",
                                             "EC-005", "EC-006", "EC-007"))

    failed = [name for name, ok in checks if not ok]
    print(f"selfcheck: {len(checks) - len(failed)}/{len(checks)} checks passed")
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# Demo: fixed synthetic project, deterministic output

DEMO_PROJECT = {
    "app/settings.py": (
        "import os\n"
        "\n"
        "DATABASE_URL = os.environ['DATABASE_URL']\n"
        "REDIS_HOST = os.getenv('REDIS_HOST', 'localhost')\n"
        "API_KEY = os.environ.get('API_KEY')\n"
        "\n"
        "# legacy - never referenced any more\n"
        "OLD_MODE = 'unused'\n"
    ),
    "app/worker.py": (
        "import os\n"
        "from os import getenv\n"
        "\n"
        "QUEUE = getenv('WORKER_QUEUE')\n"
        "RETRIES = getenv('WORKER_RETRIES', '3')\n"
        "TOKEN = os.environ['WORKER_TOKEN']\n"
        "FLAGS = os.environ.get('FEATURE_FLAGS')\n"
    ),
    "app/legacy.py": (
        "import os\n"
        "\n"
        "feature = 'LEGACY_' + 'FLAG'\n"
        "FLAG = os.environ.get(feature)\n"
    ),
    ".env.example": (
        "# database\n"
        "DATABASE_URL = postgres://user:placeholder@localhost:5432/app\n"
        "REDIS_HOST = localhost\n"
        "# api\n"
        "API_KEY = your-key-here\n"
        "# worker\n"
        "WORKER_QUEUE = default\n"
        "WORKER_RETRIES = 3\n"
        "WORKER_TOKEN = change-me\n"
        "# stale - kept by mistake\n"
        "OLD_MODE = 0\n"
    ),
    ".gitignore": (".env\n__pycache__/\n*.pyc\n"),
}


DEMO_ROOT_LABEL = "<demo-project>"


def demo(out_dir: Path | None) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="envclerk-demo-"))
    try:
        for rel, content in DEMO_PROJECT.items():
            _mkfile(tmp, rel, content)
        report = scan(tmp, min_severity="medium")
        # fixed root label: demo output is byte-identical across runs and
        # the committed example reports can be regenerated verbatim
        report["root"] = DEMO_ROOT_LABEL
        text = render_text(report)
        print(text)
        if out_dir is not None:
            try:
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "demo-report.txt").write_text(text + "\n",
                                                         encoding="utf-8")
                (out_dir / "demo-report.json").write_text(
                    render_json(report) + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"error: could not write demo report: "
                      f"{exc.__class__.__name__}", file=sys.stderr)
                return 2
            print(f"demo: report written to {out_dir}/demo-report.txt "
                  f"(+ .json)")
        print("demo: all fixture values are synthetic; nothing real was "
              "scanned")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL,
        description="Static auditor for environment variable contracts "
                    "(offline, read-only, zero dependencies).")
    parser.add_argument("--version", action="version",
                        version=f"{TOOL} {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser(
        "scan", help="audit a project tree (default: current directory)")
    p_scan.add_argument("root", nargs="?", default=".",
                        help="project root to scan")
    p_scan.add_argument("--json", action="store_true",
                        help="machine-readable JSON report")
    p_scan.add_argument("--min-severity", choices=("low", "medium", "high"),
                        default="medium",
                        help="lowest severity that fails the exit gate "
                             "(default: medium)")
    p_scan.add_argument("--ignore", action="append", default=[],
                        metavar="PREFIX",
                        help="ignore findings whose key (or path) starts "
                             "with PREFIX (repeatable)")
    p_scan.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES,
                        help="cap on scanned .py files (default "
                             "%(default)s)")
    p_scan.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                        help="cap on per-file size in bytes, applied to "
                             "scanned files and env files alike "
                             "(default %(default)s)")

    sub.add_parser("selfcheck",
                   help="run built-in correctness checks on synthetic "
                        "projects")
    p_demo = sub.add_parser("demo", help="scan a synthetic demo project")
    p_demo.add_argument("--out", type=Path, default=None,
                        help="also write demo-report.txt/.json to this "
                             "directory")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 2
    if args.command == "selfcheck":
        return selfcheck()
    if args.command == "demo":
        return demo(args.out)

    if args.max_files < 1 or args.max_bytes < 1:
        parser.error("--max-files and --max-bytes must be >= 1")
        return 2
    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: scan root is not a directory: {root}",
              file=sys.stderr)
        return 2
    try:
        report = scan(root,
                      min_severity=args.min_severity,
                      ignore_prefixes=tuple(args.ignore),
                      max_files=args.max_files,
                      max_bytes=args.max_bytes)
    except OSError as exc:
        print(f"error: scan failed: {exc.__class__.__name__}",
              file=sys.stderr)
        return 2
    except Exception as exc:          # never leak a traceback or exit 1
        print(f"error: internal scan failure: {exc.__class__.__name__}",
              file=sys.stderr)
        return 2
    if not report["scan"]["root_readable"]:
        # a green build from a directory we never read would be a false
        # success - fail hard instead
        print("error: scan root could not be read; nothing was scanned",
              file=sys.stderr)
        return 2
    print(render_json(report) if args.json else render_text(report))
    return 0 if report["gate"]["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
