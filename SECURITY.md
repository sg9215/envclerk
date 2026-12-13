# Security Policy

## Scope

envclerk is a single stdlib-only Python file (`scripts/envclerk.py`) plus
documentation and tests. Its security model is documented in
[references/design.md](references/design.md) and the
[README security model](README.md#security-model) section.

## Guarantees by design

- **No network I/O.** The engine contains no HTTP, socket, or URL-fetching
  code; a regression test fails the build if such primitives appear.
- **Read-only.** Nothing under the scanned tree is ever modified or
  deleted; outputs go to stdout or an explicitly requested directory.
- **No secret material in output.** Findings carry file, line, key name,
  and a neutral shape description — never the value. Additionally, any
  token-shaped text appearing in a key, file name, or detail field is
  scrubbed to a neutral marker, and control characters are escaped in text
  reports so scanned content cannot forge extra finding rows. Tests plant
  synthetic tokens and assert they cannot appear in any output mode.
- **Scanned content is data, not instructions.** Instruction-shaped text in
  a scanned repository cannot change behavior.
- **Bounded scanning.** Sorted finite walk with file-count and file-size
  caps (applied to scanned files and env files alike, target size for
  symlinks); binaries, syntax-error files, unreadable paths, non-regular
  files (FIFOs, devices), and symlinks that escape the scan root are
  skipped with recorded notes; an unreadable scan root is a hard error
  (exit 2), never a silent green build.
- **No dangerous primitives.** No `eval`/`exec`, no subprocess, no shell
  execution, no unsafe deserialization.

## Known limitations (not vulnerabilities, but honesty)

- Secret detection is heuristic: it can miss secrets and can produce false
  positives. Findings are review prompts, not proof of cleanliness.
- `.gitignore` coverage uses only the root `.gitignore` and the common
  pattern subset; exotic patterns and nested per-directory gitignore files
  are not matched.
- Only Python `os.environ`/`os.getenv`-family access is recognized.

## Reporting a vulnerability

Open a GitHub issue describing the problem and a minimal reproduction (do
not include real secrets or tokens in reports — synthetic fixtures only).
For sensitive disclosures, note "security" in the issue title and avoid
posting exploit details publicly; the maintainer will respond and coordinate
disclosure. Please do not test findings against repositories you do not own.
