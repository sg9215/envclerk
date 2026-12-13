<p align="center">
  <img src="assets/banner.png" alt="envclerk" width="880">
</p>

# envclerk

**Every environment variable, accounted for.**

envclerk is a static auditor for environment-variable contracts. It reads
your Python source with an AST parser, extracts every environment variable
your code actually uses, and cross-references that against your declaration
file (`.env.example` / `.env.template` / `.env.sample`). The gap between the
two sides is exactly what breaks deploys: variables used in code but missing
from the declaration file produce the infamous *"missing environment
variable"* failure on a fresh checkout; declarations nobody uses any more
litter your onboarding docs. envclerk also audits the hygiene around the
contract — hardcoded credentials in source, real secrets committed as
"examples", and local `.env` files that `.gitignore` does not cover.

Teams currently hand-roll this check as throwaway CI scripts; envclerk is
that check as a portable, deterministic tool with **zero dependencies** that
runs **100% offline** and never prints a secret value.

[![CI](https://github.com/sg9215/envclerk/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/envclerk/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-success)](#security-model)
[![Tests](https://img.shields.io/badge/tests-152-brightgreen)](#testing)

## The problem

The failure mode is well documented across community write-ups: a build
works on one machine and breaks in CI or production because an environment
variable was added to the code but never to `.env.example` — teams
repeatedly describe it and then hand-roll their own guards ([r/devops:
catching missing environment
variables](https://www.reddit.com/r/devops/comments/107yge5/recommended_ways_to_catch_missing_environment),
[dev.to: stopping CI breakage from missing env
variables](https://dev.to/xserhio/how-to-stop-your-team-from-breaking-ci-with-missing-env-variables-2lbf),
[dev.to: catching `.env.example` drift before a production
deploy](https://dev.to/umutgungor/how-to-catch-missing-env-variables-and-envexample-drift-before-production-deploy-1ii4)).
The reverse drift is quieter but real: stale declarations that mislead
every new contributor ([r/node: catching unused env
variables](https://www.reddit.com/r/node/comments/1r67bte/built_a_cli_tool_to_catch_unused_env_variables)).

Existing tools each cover only part of the gap:

| Tool | What it checks | What it misses |
|---|---|---|
| **dotenv-linter** | `.env` file *syntax* (duplicates, blank lines, ordering) | never looks at your code |
| **envalid / dotenvx / python-dotenv** | runtime validation, in-process | the deploy has to fail first; requires code integration |
| **Infisical / Vault** | secret management at platform scale | heavy, networked, a different problem |
| **hushkey** (sibling project) | runtime credential brokering + transcript scrubbing for agents | does not audit the declaration contract statically |

envclerk is the missing static side: it audits the **contract** (usage ↔
declaration) plus the **hygiene** (secrets in code, tracked `.env` files)
before anything ships.

## What it finds — 9 finding codes

| Code | Severity | Meaning |
|---|---|---|
| `EC-001` undeclared-env | MEDIUM | used in code, absent from the declaration file — the classic deploy breaker |
| `EC-002` stale-declaration | LOW | declared, never used anywhere |
| `EC-003` dynamic-env-access | LOW | non-literal key; cannot be resolved statically (reported honestly, never guessed) |
| `EC-004` hardcoded-secret | HIGH | credential-named variable assigned a secret-shaped literal in source |
| `EC-005` real-secret-in-example | HIGH | declaration value looks like a live secret instead of a placeholder |
| `EC-006` untracked-env-file | HIGH | a `.env` exists but `.gitignore` does not cover it |
| `EC-007` malformed-declaration | MEDIUM | unparsable or invalid line in the declaration file |
| `EC-008` duplicate-declaration | LOW | same key declared more than once |
| `EC-009` no-declaration-file | MEDIUM | code uses env vars but no declaration file exists |

Severity order: HIGH > MEDIUM > LOW. Full catalog with causes and fixes:
[references/finding-codes.md](references/finding-codes.md).

## Quick start

No installation needed — the engine is a single stdlib-only file:

```bash
git clone https://github.com/sg9215/envclerk.git
cd envclerk
python3 scripts/envclerk.py scan /path/to/your/project
```

Example output (synthetic demo project):

```text
envclerk 1.0.0 - environment contract audit
root: /tmp/envclerk-demo-…
scanned: 3 python file(s); declarations: .env.example (7 keys); used: 7 keys

MEDIUM
  [EC-001] undeclared-env  app/worker.py:7  FEATURE_FLAGS  referenced 1 time(s) in 1 file(s); not declared in .env.example
LOW
  [EC-002] stale-declaration  .env.example:11  OLD_MODE  declared but never referenced in scanned code
  [EC-003] dynamic-env-access  app/legacy.py:4  non-literal key (variable 'feature') passed to environ.get; cannot be resolved statically

summary: 0 high, 1 medium, 2 low
gate (min-severity: medium): FAIL
```

Or see it live: `python3 scripts/envclerk.py demo` scans a built-in
synthetic project (committed outputs in
[examples/demo-report.txt](examples/demo-report.txt) and
[examples/demo-report.json](examples/demo-report.json)).

## Usage

```bash
python3 scripts/envclerk.py scan [ROOT] [options]

  --json                    machine-readable report (deterministic bytes)
  --min-severity {low,medium,high}
                            lowest severity that fails the gate (default: medium)
  --ignore PREFIX           ignore findings whose key or path starts with
                            PREFIX (repeatable)
  --max-files N             cap scanned files (default 5000)
  --max-bytes N             cap per-file size (default 1000000)

python3 scripts/envclerk.py selfcheck   # built-in correctness checks
python3 scripts/envclerk.py demo [--out DIR]
```

**Exit codes (the CI gate):** `0` clean or findings below the gate;
`1` findings at or above `--min-severity`; `2` usage or scan error.

Recognized usage patterns: `os.environ["K"]`, `os.environ.get`,
`os.environ.setdefault`, `os.getenv` — including `import os as o`,
`from os import environ, getenv` and aliases. Writes
(`os.environ["K"] = …`) count as part of the env surface. Non-literal keys
are reported as EC-003 rather than guessed.

### JSON report

`--json` emits a schema-stable document (`tool`, `version`, `root`, `scan`,
`gate`, `summary`, `findings[]`, `notes[]`). Output is deterministic — no
timestamps — so identical trees produce byte-identical reports, which makes
diffing and snapshot-testing trivial.

## CI integration

```yaml
- name: Audit environment contract
  run: |
    python3 /path/to/envclerk/scripts/envclerk.py scan . --min-severity medium
```

Fails the job on any MEDIUM/HIGH finding. Use `--min-severity high` to gate
only secrets and tracked `.env` files, or `low` for strict hygiene.

## What makes it different

- **Static, not runtime** — catches drift before the deploy fails, with no
  code integration and no runtime cost in your app.
- **Cross-referencing, not linting** — checks usage against declarations,
  which syntax linters and runtime validators both leave uncovered.
- **Zero dependencies** — one stdlib-only file; nothing to install, nothing
  to pin, nothing to audit for supply-chain risk.
- **100% offline** — your code and your secrets never leave the machine.
- **Deterministic** — sorted traversal, sorted findings, no timestamps;
  identical trees produce byte-identical reports, and the demo output is
  byte-identical across runs.
- **Hardened against hostile repos** — non-regular files (FIFOs, devices)
  are never read, token-shaped text is scrubbed out of key/file/detail
  fields, control characters are escaped in text reports so findings
  cannot be forged as extra lines, and a scan root that cannot be read is
  a hard error (exit 2), never a silent green build.
- **Honest about limits** — dynamic accesses are surfaced as unresolvable
  (EC-003), partial scans are flagged in `notes`, heuristics are labeled
  heuristic.

## Security model

- **Read-only over the scanned tree.** The engine never writes to or
  deletes anything it scans; outputs go to stdout or an explicit `--out`.
- **Values never printed.** Finding records carry no secret material: a
  secret finding reports file, line, variable name, and a neutral shape
  description ("str literal of length 40 matching github token"). Tests
  plant known fake tokens and assert they never appear in any output.
- **Scanned content is data, not instructions.** Instruction-shaped
  comments in a scanned repository cannot alter behavior (the engine is
  deterministic code); regression tests cover injection-shaped payloads.
- **Bounded by design.** Sorted finite walk, file-count and file-size caps
  (applied to scanned files and env files alike, target size for
  symlinks), binaries and syntax-error files skipped with notes, symlinked
  directories never followed, file symlinks that escape the scan root
  skipped, and non-regular files (FIFOs, devices) never read — so a
  hostile tree cannot block the scan forever or blow up memory.
- **No dangerous primitives.** No network I/O, no `eval`/`exec`, no
  subprocess, no unsafe deserialization anywhere in the engine; a test
  greps the source to enforce this.
- **Report integrity.** Key/file/detail fields are scrubbed for
  token-shaped text (a secret pasted into an unusual position cannot
  surface), and control characters (newlines, ANSI escapes) are escaped in
  text reports, so scanned content cannot forge additional finding rows in
  your CI log. JSON escaping is handled by `json.dumps`.

Full threat model and engineering decisions:
[references/design.md](references/design.md). Vulnerability reporting:
[SECURITY.md](SECURITY.md).

## Testing

```bash
pip install -r requirements-dev.txt   # pytest only
python3 -m pytest tests/ -q           # 152 tests, fully offline
python3 scripts/envclerk.py selfcheck # standalone correctness proof
```

The suite covers parsing rules, usage extraction, contract logic, secret
shapes (including false-positive avoidance), gitignore matching, path
boundaries (symlink escape), resource caps, CLI exit codes, the JSON
schema, the redaction guarantee, injection-neutrality, and determinism.

## Known limitations

- Python source only (Node/Go/Ruby env access is out of scope in v1.0).
- Only `os.environ`/`os.getenv`-family access is recognized; framework
  wrappers (e.g. pydantic `BaseSettings`) are not resolved.
- Exactly one declaration file is authoritative per scan (priority:
  `.env.example` > `.env.template` > `.env.sample`; root-level beats
  nested). A nested declaration file belongs to a sub-project and is not
  audited here.
- Secret detection is heuristic: token shapes are explicit (and take
  precedence over placeholder-looking words), the entropy fallback can
  miss low-entropy or URL-embedded secrets, and unusual names can
  false-positive. Treat findings as review prompts.
- `.gitignore` coverage uses only the **root** `.gitignore` (nested
  per-directory gitignore files are not evaluated), with the common
  pattern subset: comments, bare names, anchored `/name` paths, trailing
  `/` directory patterns, `*`/`?` (never crossing `/`), `**` (crossing),
  `[...]` classes, `!` negation, last-match-wins.
- `--max-files` counts scanned `.py` files; `.env` files found in the tree
  are tracked separately but also honor the per-file byte cap.

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Issues and PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Every bug
fix ships with a regression test; every new finding code needs a design
note in `references/finding-codes.md` and an entry in `CHANGELOG.md`.
