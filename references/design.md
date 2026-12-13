# envclerk — Design & Security Engineering Record

Status: design locked before implementation (Phase 2 + Phase 3 of the
skill-publish process). Any later change must update this file.

## 1. Problem

Deployment failures caused by environment variables that are used in code
but never declared in `.env.example` are a recurring, well-documented pain
(team write-ups on Reddit and dev.to describe broken builds from exactly
this; Microsoft Learn documents the same failure class for missing env
vars). The reverse problem — stale declarations nobody uses any more —
litters onboarding docs. And `.env.example` files sometimes carry real
secrets because nobody reviewed them.

Existing alternatives each cover only part of the gap:

- **dotenv-linter** lints `.env` *file syntax* (duplicates, blank lines)
  but never looks at the code.
- **envalid / dotenvx / python-dotenv** validate at *runtime*, in-process —
  the deploy has to fail first for the check to fire.
- **Infisical / Vault** are secret *management platforms* — heavy, networked,
  a different problem.
- **hushkey** (sibling repo in this portfolio) brokers *runtime* credential
  injection and scrubs transcripts; it does not audit the declaration
  contract statically.

Nobody ships a portable, offline, zero-dependency *static* auditor that
cross-references env-var **usage in source code** against the **declaration
file**, plus basic env hygiene (tracked `.env`, real secrets in examples,
hardcoded credentials). Teams currently hand-roll this as throwaway CI
scripts.

## 2. Product definition

- **Name**: envclerk (GitHub/npm/PyPI: all free at design time; checked).
- **Tagline**: Every environment variable, accounted for.
- **Users**: developers and CI engineers running Python projects; AI coding
  agents asked to audit an env contract before a deploy.
- **Trigger conditions**: "audit my env vars", "check .env.example",
  "which env vars are missing", "env drift", "find hardcoded API keys",
  "clean up unused env vars", "prepare the env contract for deploy".
- **USP**: static cross-reference of code usage ↔ declarations, zero
  dependencies, 100% offline, deterministic output, values never printed.
- **Inputs**: a project root (default cwd). **Outputs**: human report or
  `--json` machine report; exit code acts as a CI gate.
- **Non-goals (scope discipline)**: no runtime validation, no secret
  management, no network fetching, no JavaScript/Go support in v1.0
  (documented limitation), no auto-fixing.

## 3. Finding codes (v1.0.0 — 9 codes)

| Code    | Severity | Meaning |
|---------|----------|---------|
| EC-001  | MEDIUM   | `undeclared-env` — used in code, absent from the declaration file |
| EC-002  | LOW      | `stale-declaration` — declared, never used anywhere |
| EC-003  | LOW      | `dynamic-env-access` — non-literal key; cannot statically resolve (honest limitation surfaced, never guessed) |
| EC-004  | HIGH     | `hardcoded-secret` — credential-named variable assigned a secret-shaped literal |
| EC-005  | HIGH     | `real-secret-in-example` — declaration value matches secret shapes instead of a placeholder |
| EC-006  | HIGH     | `untracked-env-file` — `.env` exists but `.gitignore` does not cover it |
| EC-007  | MEDIUM   | `malformed-declaration` — unparsable/invalid line in the declaration file |
| EC-008  | LOW      | `duplicate-declaration` — same key declared more than once |
| EC-009  | MEDIUM   | `no-declaration-file` — code uses env vars but no `.env.example`/`.env.template`/`.env.sample` exists anywhere |

Severity order: HIGH > MEDIUM > LOW. Default CI gate `--min-severity medium`
fails the run on any MEDIUM/HIGH; `--min-severity low` gates everything;
`--min-severity high` gates only secrets and tracked `.env` files.

## 4. Architecture

Single stdlib-only Python file `scripts/envclerk.py` (three subcommands):

- `scan [root] [--json] [--min-severity low|medium|high] [--ignore PREFIX]… [--max-files N] [--max-bytes N]`
  - `collect_files()` — bounded, deterministic walk (sorted, hidden and
    build dirs skipped, symlinks never followed, escape-checked,
    non-regular files such as FIFOs never read, byte caps applied to
    scanned files and env files alike with target size for symlinks)
  - `extract_usage()` — AST pass over every `*.py`: resolves
    `os.environ[...]`, `os.environ.get(...)`, `os.environ.setdefault(...)`,
    `os.getenv(...)`, including `from os import environ, getenv` aliases;
    non-literal keys become EC-003 (expression *kind* only, never source
    text); pathological files that overflow the interpreter's parser
    recursion are skipped with a note, never a crash
  - `parse_env_file()` — declaration file with python-dotenv-compatible
    rules (trim, `export` prefix, `KEY = value`, `#` comments outside
    quotes for unquoted values, quoted values end at the matching closing
    quote — trailing comments after it are allowed — and may span
    multiple lines; keys are never echoed verbatim in malformed-line
    details)
  - secret-shape engine — explicit token patterns first (OpenAI `sk-…`,
    GitHub `ghp_`/`github_pat_`, AWS `AKIA`, Slack `xox`, GitLab
    `glpat-`, Google `AIza`, PEM headers), then an entropy fallback
    (length ≥ 28, ≥ 3 character classes, high diversity) for values that
    do not look like URLs and are not placeholder-shaped (your,
    changeme, example, placeholder, xxx, todo, dummy, sample, `<…>`, `…`)
  - `load_gitignore_patterns()` + `gitignore_covers()` — root `.gitignore`
    only (documented limitation), simple-pattern coverage check for every
    `.env` found (comments, `*.ext`, trailing `/`, anchored `/name`, bare
    `name`, `*`/`?` never crossing `/`, `**` crossing, `[...]` classes,
    `!` negation, last-match-wins)
  - renderers — deterministic text and JSON (sorted findings, no
    timestamps → byte-identical output for identical trees, including
    `demo`, which renders a fixed `<demo-project>` root label); text
    output escapes control characters and all report fields are scrubbed
    for token-shaped text so scanned content cannot forge report lines or
    leak secrets pasted into unusual positions
- `selfcheck` — builds synthetic micro-projects in a temp dir and asserts
  expected codes fire / do not fire; standalone correctness proof
- `demo [--out DIR]` — builds a fixed synthetic project, scans it, prints
  the report; CI smoke test

Exit codes: `0` clean (or findings below the gate), `1` gate failure,
`2` usage/internal error. Documented in README + finding-codes reference.

## 5. Security engineering (Phase 3 decisions)

1. **Fully offline.** The engine performs zero network I/O. A regression
   test greps the engine source for `urllib`, `http.client`, `socket`,
   `requests`, `subprocess` and fails if any appears.
2. **Read-only over the scanned root.** The engine never writes to or
   deletes anything under the scanned tree; outputs go to stdout or an
   explicitly requested `--out` directory.
3. **Values never printed.** Finding objects carry no secret material:
   secret findings report file, line, variable name, and a neutral shape
   description ("str literal of length 51 matching token pattern AKIA").
   A redaction test plants a known fake token and asserts the literal
   value appears nowhere in text or JSON output.
4. **Scanned content is data, not instructions.** The engine is
   deterministic code, so instruction-shaped comments in a scanned repo
   cannot alter behavior; the agent-facing SKILL.md forbids treating
   report content as instructions. A regression test scans a file with
   injection-shaped content and asserts the comment text never leaks into
   output.
5. **Path boundaries.** Directory symlinks are never followed; a file
   symlink that resolves outside the scan root is skipped with a note.
   Regression test plants an escape symlink.
6. **Resource bounds.** `--max-files` (default 5000) caps the scanned .py
   files; `--max-bytes` (default 1,000,000) skips oversized files with a
   note and applies to env/declaration files too; traversal is sorted and
   iterative (an explicit stack, no directory recursion); non-regular
   files (FIFOs, devices) are never read, so a hostile tree can neither
   block the scan forever nor exhaust memory. AST parsing and visiting run
   under the interpreter's own recursion limits; files that overflow them
   are skipped with a note instead of crashing the scan.
7. **Robust decoding.** Files are read with `errors='replace'`; NUL-byte
   binaries in the first KB are skipped with a note; malformed `.env`
   lines become EC-007 findings, never crashes.
8. **No dangerous primitives.** No `eval`, `exec`, `shell=True`,
   `subprocess`, or dynamic imports anywhere in the engine; no unsafe
   deserialization (JSON only, written by us, parsed only by consumers).
9. **Least privilege.** The skill's SKILL.md grants read-only analysis;
   fixing findings requires the user's explicit action in their own repo;
   the agent must never "clean up" unused variables autonomously.
10. **Honest uncertainty.** Dynamic env access is reported as
    unresolvable (EC-003), never guessed; gitignore coverage is a
    documented subset matcher; secret heuristics are explicitly labeled
    heuristic and can produce false positives/negatives (README says so).

## 6. Failure scenarios

| Scenario | Behavior |
|---|---|
| No `.env.example` + env usage present | EC-009, exit gate per severity |
| Empty declaration file + no usage | clean, exit 0 |
| Root does not exist / not a directory | exit 2 with non-sensitive message |
| Root exists but cannot be read | exit 2 (`root_readable` gate) — never a silent green build |
| Binary or non-UTF-8 file | skipped, note recorded |
| File (or env file) > max bytes | skipped, note recorded |
| FIFO / device / non-regular file | never read, note recorded |
| Walk cap exceeded | scan stops, note recorded (report is partial — stated in output) |
| Pathologically deep AST file | skipped, note recorded — no traceback |
| `KEY = value` (spaces) | accepted (python-dotenv compatible) |
| `KEY="quoted" # comment` | accepted (comment after closing quote ignored) |
| Multi-line quoted value | accepted (joined until the closing quote) |
| Duplicate keys | EC-008; last value wins for matching |
| `export KEY=value` | accepted |
| Inline `# comment` in unquoted value | stripped (python-dotenv rule); preserved inside quotes |
| `.env` tracked by git | EC-006 |

## 7. Testing strategy

pytest, fully offline. Planned groups (~150 tests): env-file parsing
rules; usage extraction patterns incl. aliases and dynamic detection;
contract logic (missing/stale/no-file); secret shapes, entropy fallback,
placeholder whitelist, false-positive avoidance; gitignore matcher; path
boundaries incl. symlink escape; resource bounds; CLI exit codes and JSON
schema; redaction guarantee; injection-shaped content neutrality;
determinism (two runs byte-identical); selfcheck and demo as subprocess
smoke tests; plus a regression file dedicated to the independent review's
findings (FIFO skip, unreadable-root exit, declaration byte cap, text-report
forging, gitignore slash semantics, token scrubbing, deep-AST skip). Every
bug found during development gains a regression test.

## 8. Release plan

MIT license; v1.0.0 tag with zip asset; CI runs pytest (3.10/3.11/3.12)
+ `selfcheck` + `demo` smoke; remote verification (file tree, README
badges, commit, release, CI status) before any release verdict. Badge
values are measured locally first and never invented.
