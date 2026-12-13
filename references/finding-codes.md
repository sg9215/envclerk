# envclerk Finding Codes

Nine codes cover the environment-variable contract and its hygiene.
Severity order: HIGH > MEDIUM > LOW. The default CI gate
(`--min-severity medium`) fails on MEDIUM and HIGH; `--min-severity high`
gates only the security-relevant trio; `low` gates everything.

Severity is a judgment call, documented here so it can be challenged with
evidence rather than vibes:

- **HIGH** = a plausible path to a leaked credential or a committed secret
  file. Even one occurrence deserves same-day attention.
- **MEDIUM** = the contract is broken and a fresh checkout or deploy will
  fail or behave differently than the developer's machine.
- **LOW** = hygiene. Worth batching; not worth paging anyone.

---

## EC-001 — undeclared-env (MEDIUM)

**What it means.** A variable is read (or written) in Python code but has
no line in the declaration file. A fresh clone that follows the
declaration file will crash with `KeyError`, return `None` where a value
was expected, or silently run with a default the author never intended.

**Reported as.** File and line of the *first* reference, the key name,
reference count, and the number of distinct files. Only the first
reference is listed — fixing the declaration fixes all references.

**Fix.** Add `KEY=` (with a placeholder value) to the declaration file. If
the variable genuinely has a default everywhere, declare it anyway so the
contract documents it.

**Common causes.** A var added under deadline pressure; a var only set in
some developers' shells; a var introduced by a library wrapper.

---

## EC-002 — stale-declaration (LOW)

**What it means.** The declaration file documents a variable no scanned
code uses. Stale lines mislead every new contributor into configuring
something that does nothing.

**Reported as.** Declaration file, line number, key.

**Fix.** Delete the line — but confirm first that no *unscanned* consumer
exists (other languages, deployment manifests, or dynamic accesses reported
as EC-003 might still read it).

---

## EC-003 — dynamic-env-access (LOW)

**What it means.** The code builds the key at runtime (`os.environ.get(var)`,
f-strings, concatenation). Static analysis cannot resolve which variable is
meant, and envclerk does not guess.

**Reported as.** File, line, expression kind (`variable 'k'`, `f-string
expression`, …), and the access pattern. The expression itself is never
echoed.

**Fix.** Either enumerate the possible keys in the declaration file with a
comment, or refactor to literal keys. When auditing, treat the count of
EC-003 findings as a lower bound on undeclared surface — say so when
summarizing results.

---

## EC-004 — hardcoded-secret (HIGH)

**What it means.** A variable whose *name* suggests a credential
(`API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `CREDENTIAL`, `PRIVATE_KEY`,
`ACCESS_KEY`, `AUTH`…) is assigned a *value* that matches a known token
shape or the entropy heuristic. This is a secret living in version control.

**Reported as.** File, line, variable name, and a neutral shape
description ("str literal of length 40 matching github token"). The value
is never emitted — not even a prefix.

**Precedence.** Token shapes win over placeholder words: a value that
matches a token pattern is flagged even if it also contains something like
"example" (a token-shaped string should never sit in source code, whatever
the wrapper words).

**Fix.** Revoke/rotate the credential, move the value into the real env
file (never the example file), and purge it from history if the repo is
shared.

**Known false-negative.** A credential stored under a name without a
credential-ish word (e.g. `HOST = "<token>"`) is not flagged. Both the name
and the shape must match; this trade-off avoids drowning users in false
positives on ordinary strings.

---

## EC-005 — real-secret-in-example (HIGH)

**What it means.** The declaration file — which is *designed* to be
committed — contains a value matching a token shape or the entropy
heuristic. Whoever committed it either pasted a real secret or something
indistinguishable from one; either way, rotate.

**Reported as.** Declaration file, line, key, shape label. Value never.

**Fix.** Replace with a placeholder (`your-key-here`, `CHANGE_ME`), and
rotate the credential if there is any chance it was real. Placeholder-
shaped values (`your-…`, `changeme`, `example`, `placeholder`, `sample`,
`dummy`, `xxx…`, `<…>`, `…`, `redacted`) are whitelisted and never flagged.

---

## EC-006 — untracked-env-file (HIGH)

**What it means.** A local `.env` file exists but `.gitignore` does not
cover it. `git add .` will commit real configuration values. envclerk
checks every `.env` in the tree against a last-match-wins interpretation of
`.gitignore`.

**Reported as.** The `.env` path relative to the scan root.

**Fix.** Add `.env` (or the specific path) to `.gitignore` before the next
commit, and check `git status` for anything already staged.

**Matcher scope.** Only the **root** `.gitignore` is consulted (nested
per-directory gitignore files are not evaluated — a documented
limitation). Supported patterns: comments, blank lines, bare names (match
at any depth), anchored `/name` and path patterns, trailing `/`
directory patterns, `*` and `?` (never crossing `/`, per git semantics),
`**` (crossing), `[...]` character classes, `!` negation, and
last-match-wins. An exotic pattern outside this subset could evade
coverage detection (documented limitation, not a silent pass).

---

## EC-007 — malformed-declaration (MEDIUM)

**What it means.** A declaration-file line cannot be parsed: no `=`, empty
key, characters outside `[A-Za-z0-9_.-]` in the key, or an unterminated
quote. Whatever the author meant to declare is not actually declared, so
the contract silently lies.

**Reported as.** Declaration file, line number, and a short reason. The
offending key text is deliberately NOT echoed (a malformed line can carry
secret-shaped or injection-shaped text); the reason is generic. Never the
value.

**Fix.** Repair the line (`KEY=value`, optional quotes, optional `export`
prefix).

---

## EC-008 — duplicate-declaration (LOW)

**What it means.** The same key appears more than once. Most dotenv
implementations let the last occurrence win, so contributors editing
different copies see different behavior.

**Reported as.** Declaration file, line of the later occurrence, key, and
the line of the first.

**Fix.** Keep one declaration.

---

## EC-009 — no-declaration-file (MEDIUM)

**What it means.** Code uses environment variables but no
`.env.example` / `.env.template` / `.env.sample` exists anywhere in the
tree. Onboarding is tribal knowledge.

**Reported as.** One finding with the count of used keys.

**Fix.** Create a declaration file listing every key the scan reports as
missing (EC-001 findings become the checklist the moment the file exists).
