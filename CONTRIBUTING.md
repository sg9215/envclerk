# Contributing to envclerk

Thanks for considering a contribution. The project optimizes for
correctness, determinism, and honest reporting over feature count.

## Ground rules

- **Zero dependencies stays.** `scripts/envclerk.py` must remain
  stdlib-only. If a feature genuinely needs a third-party package, propose
  it in an issue first — the bar is high.
- **Offline stays.** No network I/O anywhere in the engine, ever.
- **Values never printed.** Any change that could leak a secret value into
  text or JSON output is rejected by design (and by the test suite).
- **Determinism stays.** Same tree in, byte-identical report out. No
  timestamps, no dict-ordering surprises; demo output uses a fixed root
  label and is byte-identical across runs.
- **Every bug fix ships with a regression test.** A fix without a test
  reproducing the bug is incomplete.
- **New finding codes need a design note.** Add the code to
  `references/finding-codes.md` (severity, cause, fix) and
  `CHANGELOG.md`, plus positive and negative tests (the negative test
  proving it does not fire on lookalikes).

## Development workflow

```bash
pip install -r requirements-dev.txt   # pytest only
python3 -m pytest tests/ -q           # full suite, offline
python3 scripts/envclerk.py selfcheck # built-in correctness checks
python3 scripts/envclerk.py demo      # smoke test
```

CI runs the same three steps on Python 3.10/3.11/3.12.

## Style

- Python 3.10+ stdlib only; keep the engine in one file.
- Type hints on public functions; docstrings explaining the *why*.
- Text output is UTF-8 with control characters escaped; never introduce
  network I/O, subprocess, or secret-material emission into any code path.
- No placeholders, no dead code, no commented-out experiments.

## Reporting bugs

Open an issue with the smallest synthetic reproduction (never attach real
`.env` files or real tokens — fabricate placeholder fixtures). Include the
full `--json` output for scan-behavior bugs. Nothing is redacted from a
scan report, because the tool scrubs token-shaped text and never emits
secret values by design — if you ever see a plausible token in envclerk's
output, that itself is a bug worth reporting.
