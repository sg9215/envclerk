# Changelog

All notable changes to envclerk are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-13

### Added

- Single-file, stdlib-only audit engine (`scripts/envclerk.py`) with three
  subcommands: `scan`, `selfcheck`, `demo`.
- Nine finding codes covering the environment-variable contract and env
  hygiene: EC-001 undeclared-env (medium), EC-002 stale-declaration (low),
  EC-003 dynamic-env-access (low), EC-004 hardcoded-secret (high),
  EC-005 real-secret-in-example (high), EC-006 untracked-env-file (high),
  EC-007 malformed-declaration (medium), EC-008 duplicate-declaration
  (low), EC-009 no-declaration-file (medium).
- AST-based usage extraction for `os.environ[...]`,
  `os.environ.get`, `os.environ.setdefault`, `os.getenv`, including
  `import os as o` and `from os import environ/getenv` aliases, plus
  honest EC-003 reporting for non-literal keys.
- python-dotenv-compatible declaration parser: `export` prefixes, spaces
  around `=`, matching quotes, inline comments in unquoted values,
  duplicate and malformed line detection.
- Secret-shape engine: explicit token patterns (OpenAI-style, GitHub,
  GitHub fine-grained PAT, AWS, Slack, GitLab, Google, PEM blocks) and an
  entropy fallback, with placeholder whitelisting; values are never
  emitted — findings carry neutral shape descriptions only.
- `.gitignore` coverage check (common pattern subset, last-match-wins
  semantics) for every local `.env` file.
- Deterministic bounded scanning: sorted walk, symlinked directories never
  followed, escaping file symlinks skipped, `--max-files` (default 5000)
  and `--max-bytes` (default 1000000) caps, binary and syntax-error files
  skipped with notes; partial scans are flagged in the report.
- CI gate semantics: exit `0` clean / `1` findings at or above
  `--min-severity` / `2` usage or scan error; `--ignore PREFIX` filters.
- Deterministic JSON and text reports (no timestamps — identical trees
  produce byte-identical output; the demo renders a fixed
  `<demo-project>` root label so its output is byte-identical across runs
  and committed examples regenerate verbatim).
- `selfcheck` command: six synthetic micro-projects prove every finding
  path fires and clean projects stay clean.
- `demo` command with fixed synthetic project and optional `--out`
  report export.
- 152-test pytest suite (offline) covering parsing, extraction, contract
  logic, secret shapes and false-positive avoidance, gitignore matching,
  path boundaries including symlink escape, resource caps, CLI exit codes,
  JSON schema, redaction guarantee, injection-neutrality, and
  determinism.
- GitHub Actions CI (pytest 3.10/3.11/3.12 + selfcheck + demo smoke).
- SKILL.md agent instructions, README with banner and verified badges,
  SECURITY.md, CONTRIBUTING.md, design & threat-model record
  (`references/design.md`), finding-code catalog
  (`references/finding-codes.md`), and committed demo outputs.

### Hardened (independent review, pre-release)

- Non-regular files (FIFOs, devices) are never read — a hostile tree
  cannot block the scan forever or exhaust memory.
- An unreadable scan root is a hard error (exit 2), never a silent green
  build; pathological files that overflow the interpreter's parser
  recursion are skipped with a note, never a traceback.
- The per-file byte cap applies to env/declaration files too, and symlink
  size is measured on the link target (no bypass).
- Report integrity: token-shaped text is scrubbed from key/file/detail
  fields, malformed-line reasons no longer echo the offending key, and
  text reports escape control characters (newlines, ANSI) so scanned
  content cannot forge additional finding rows.
- `.gitignore` matching now follows git slash semantics (`*`/`?` never
  cross `/`) and supports `**` globstar and `[...]` classes; the
  root-only scope is documented.
- Declaration parsing gained python-dotenv-compatible quoting: trailing
  comments after a closing quote and multi-line quoted values.
- `--ignore .` can no longer silence the EC-009 verdict; `--max-files`
  counts scanned `.py` files (help relabeled) and rejects values < 1.
