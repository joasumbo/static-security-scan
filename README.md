# static-security-scan

A Claude Code skill that runs Semgrep and CodeQL on a codebase and triages every finding by
reading the code, so the report says what is actually exploitable.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## What it does

1. Works out the scope (whole repo or the files changed on a branch) and the languages present.
2. Runs Semgrep with the default, OWASP Top 10, secrets and language rule packs, writing SARIF.
3. Runs CodeQL for supported languages with the `security-extended` suite and the right build
   mode, writing SARIF.
4. Merges the SARIF files with `scripts/sarif_summary.py`: deduplicates by rule, file and line,
   ranks by CodeQL's `security-severity` score or the SARIF level, and writes a markdown report
   with an empty Triage column.
5. Reads the code behind each finding and fills that column: true positive, false positive or
   needs context, always with the reason. True positives are ranked by who can reach them and
   what an attacker gains, and each gets a concrete fix and a way to test it.

It never adds `nosemgrep` comments, CodeQL suppressions or rule exclusions to make a finding go
away. That decision stays with you.

## Why

Running a scanner is easy; reading its output is the part that gets skipped. A raw run on a
real project returns dozens of findings, most of them noise, and a report that forwards them
untriaged trains the team to ignore the next one. Meanwhile the one SQL injection on a public
endpoint sits in row 37 with the same severity as a debug flag in a local script.

There is also a quieter failure: on some platforms the scanner engine crashes and still writes a
valid SARIF file with zero results. The summary script reads the tool's own error notifications
and exits with code 3 so a crashed run is never mistaken for a clean one.

## Install

```sh
git clone https://github.com/joasumbo/static-security-scan ~/.claude/skills/static-security-scan
```

On Windows:

```powershell
git clone https://github.com/joasumbo/static-security-scan "$env:USERPROFILE\.claude\skills\static-security-scan"
```

Then install the scanners themselves; see `references/install.md`.

## Usage

Prompts that load it:

- "Run a security scan on this repo before we release."
- "Find vulnerabilities in the `api/` folder."
- "Do a security audit of this repo with Semgrep and CodeQL."
- "Procura vulnerabilidades neste projeto."
- "Set up a workflow that scans every PR for security issues."

The summary script on its own:

```sh
python scripts/sarif_summary.py .scan/semgrep.sarif .scan/codeql-python.sarif -o .scan/security-report.md
python scripts/sarif_summary.py .scan --no-report --fail-on error
```

Arguments can be files, folders (every `*.sarif` inside) or quoted glob patterns; the script
expands them itself, so the commands work the same in PowerShell, cmd and POSIX shells. Rule
ids that Semgrep prefixes with the absolute path of a local rule file are cut back to the
registry id or the bare rule id, so reports do not carry your home folder.

Sample table:

```
#  severity           level    rule                                                location               tool         message
-  -----------------  -------  --------------------------------------------------  ---------------------  -----------  ----------------------------------------
1  critical           error    py/command-line-injection                           app.py:23              CodeQL       This command line depends on a [user-...
2  high               error    py/sql-injection                                    app.py:16              CodeQL       This SQL query depends on a [user-pro...
3  high (suppressed)  error    py/flask-debug                                      src/server main.py:40  CodeQL       A Flask app appears to be run in debu...
4  high               error    python.flask.security.audit.hardcoded-config.av...  app.py:7               Semgrep OSS  Hardcoded variable `SECRET_KEY` detec...
```

Exit codes: 0 done, 1 a finding at or above `--fail-on`, 2 unreadable input, 3 a tool recorded
an execution error (pass `--allow-tool-errors` to accept a partial scan knowingly).

The skill looks for bugs in your own code. It is not a dependency or license audit (use
`npm audit` or `pip-audit` for that), and it complements a diff-level security review by
scanning the whole repository.

For CI, copy `assets/security-scan.yml` to `.github/workflows/`. It runs both tools on pull
requests, on pushes to `main` and weekly, and uploads results to GitHub code scanning.

## What's inside

```
static-security-scan/
  SKILL.md                      scan, merge and triage workflow Claude follows
  references/install.md         installing Semgrep and CodeQL on macOS, Linux, Windows
  references/triage.md          per vulnerability class: what makes it real, common false positives
  references/custom-rules.md    turning a finding into a tested Semgrep rule
  assets/security-scan.yml      GitHub Actions workflow for both tools
  assets/semgrep-rules/         Node and Express taint rule with its test file
  scripts/sarif_summary.py      merges SARIF, dedups, ranks, writes the triage report
  scripts/filter_rules.py       filters rule packs for the partial native Windows scan
  tests/                        unittest suites with SARIF and rule pack fixtures
```

## Testing

```sh
python -m unittest discover -s tests
```

The fixtures include a trimmed real Semgrep 1.189 SARIF file, a CodeQL style file with
`security-severity` scores, suppressions and duplicates, the SARIF Semgrep writes when its
engine crashes, SARIF with rule ids from local config paths, and small rule packs in JSON and
YAML. The YAML pack test is skipped when no YAML library is installed.

The Node taint rule has its own Semgrep test:

```sh
semgrep --test assets/semgrep-rules/
```

## Requirements

- Python 3.10 or newer. `sarif_summary.py` uses only the standard library.
- `filter_rules.py` reads JSON with the standard library; for YAML packs it needs PyYAML or
  ruamel.yaml. A pip install of Semgrep already brings ruamel.yaml, so running the script with
  that Python is enough; otherwise `python -m pip install pyyaml`.
- Semgrep (`pip install semgrep` or `brew install semgrep`).
- CodeQL CLI bundle, optional but recommended for data flow analysis.

On native Windows, Semgrep 1.189 crashes on rules built on `pattern-regex` and on some
`metavariable-regex` rules, which takes down most registry packs. Use WSL or Docker there. If
neither is available, `references/install.md` describes a partial native scan: filter the
packs, find the rules that crash, cover the gap with a project taint rule, and state the gap
at the top of the report.

## Contributing

Issues and pull requests are welcome. Useful contributions: SARIF from other tools that the
summary mis-parses (attach a trimmed file), triage notes for vulnerability classes not covered
yet, and corrections to the install notes as the tools change.

## License

MIT. See [LICENSE](LICENSE).
