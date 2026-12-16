---
name: static-security-scan
description: Security audit of a codebase with Semgrep and CodeQL: scans the whole repo or a branch diff, then triages every finding by reading the code (true positive, false positive or needs context, with a reason), ranks by real exploitability and proposes fixes. Complements a built-in diff-level security review by scanning the entire repo with both tools. Use before a release, or when the user says "security scan", "find vulnerabilities", "security audit of this repo", "run semgrep", "run codeql", "check for SQL injection", "SAST", "is this code safe to ship", "procura vulnerabilidades", "análise de segurança", or wants a CI workflow that scans pull requests. Not for dependency or license audits (npm audit, pip-audit). Merges SARIF from both tools into one deduplicated markdown triage report and never silences findings without a stated reason.
---

# Static security scan

Scanners are cheap; triage is the work. A raw Semgrep or CodeQL run on a real project returns
dozens of results, most of which are noise or low impact, and a report that just forwards them
teaches people to ignore the next one. The value of this skill is the second half: reading each
finding in context and saying, with evidence, which ones matter.

Paths written as `<skill-dir>/...` point into this skill's own folder: the base directory
Claude Code shows when the skill loads (usually `~/.claude/skills/static-security-scan`). Run the scripts
from the project root with that full path; the project does not contain them.

## 1. Scope the scan

- Confirm the target: whole repo, a directory, or only the files changed on this branch
  (`git diff --name-only main...HEAD`). A diff scan is right for a PR; a full scan before a
  release.
- Detect languages from the files present (`package.json`, `pyproject.toml`, `go.mod`,
  `pom.xml`, `*.csproj`, `Gemfile`, `composer.json`, `Cargo.toml`). This decides which rule packs
  and which CodeQL extractors to use.
- Check what is installed: `semgrep --version`, `codeql version`. If a tool is missing, read
  `references/install.md` and tell the user what it takes to install; do not silently skip it
  and report a clean scan.
- Pick an output folder for SARIF files and databases. Outside the repo is simplest. If it
  has to live inside (for example `.scan/`), add it to `.gitignore` and pass `--exclude .scan`
  to Semgrep: Semgrep scans every file under the target, including its own earlier output and
  any CodeQL database there, which adds noise and slows the run.

## 2. Run Semgrep

```sh
semgrep scan \
  --config p/default \
  --config p/owasp-top-ten \
  --config p/secrets \
  --config p/<language> \
  --metrics off \
  --exclude .scan \
  --sarif --output .scan/semgrep.sarif
```

Add the language packs that match step 1 (`p/python`, `p/javascript`, `p/typescript`,
`p/golang`, `p/java`, `p/php`, `p/ruby`, `p/csharp`, `p/react`, `p/nextjs`, `p/django`,
`p/flask`, `p/docker`, `p/terraform`). `--metrics off` keeps the run from reporting usage. For
a PR, pass `--baseline-commit <merge-base>` so only new findings appear.

If Semgrep exits with a crash from `semgrep-core` (on Windows it shows as exit code
3221225477), note it, then follow the Windows section in `references/install.md` (WSL or
Docker). Never present a crashed run as "no findings".

If neither WSL nor Docker is available, run the partial native scan described in
`references/install.md`: filter the packs with `<skill-dir>/scripts/filter_rules.py`, drop the
rules that crash, and keep the list of dropped ids. Dropped rules leave holes exactly where
the framework injection rules were, so cover the app's main sinks with a project taint rule:
copy `<skill-dir>/assets/semgrep-rules/` into the project (Node and Express: SQL, file paths,
redirects, `exec`, `eval`), adjust sources and sinks to the code, and run it with
`--config semgrep-rules/ --exclude semgrep-rules` (the test file beside the rule is
vulnerable on purpose). For Python and Flask, write the same shape with sources
`request.args`, `request.form`, `request.get_json()` and sinks `cursor.execute`, `open`,
`send_file`, `redirect`, `subprocess` with `shell=True` (`references/custom-rules.md` has a
Python taint example). Put the coverage gap at the top of the report, before any finding,
so nobody reads the table as a full scan.

## 3. Run CodeQL where it supports the language

CodeQL covers C/C++, C#, Go, Java/Kotlin, JavaScript/TypeScript, Python, Ruby, Swift and
GitHub Actions workflows. It traces data from sources to sinks across files, so it finds
injection bugs Semgrep's single-file patterns miss. One database per language:

```sh
codeql database create .scan/db-python --language=python --build-mode=none --source-root=.
codeql database analyze .scan/db-python codeql/python-queries:codeql-suites/python-security-extended.qls \
  --format=sarif-latest --output=.scan/codeql-python.sarif --download
```

Build modes: `none` for Python, JavaScript/TypeScript, Ruby and also Java and C# when the
build is hard to reproduce; `autobuild` or `manual` (with `--command "<build>"`) for compiled
languages when you want full precision. Compiled languages need the project to build first; if
it does not, use `--build-mode=none` where supported and say that results may be less complete.

Skip CodeQL when it is not installed and the user does not want to install it; say so in the
report rather than implying full coverage.

## 4. Merge and rank

```sh
python <skill-dir>/scripts/sarif_summary.py .scan --output .scan/security-report.md
```

Pass the folder, a list of files, or a quoted pattern (`".scan/*.sarif"`); the script expands
folders and patterns itself, so the same command works in PowerShell, cmd and POSIX shells.

The script deduplicates by rule, file and line, sorts by CodeQL's `security-severity` score
(or the SARIF level when there is none), prints a table and writes a markdown report with an
empty Triage column. `--fail-on error` makes it usable as a CI gate. Findings marked as
suppressed in source are listed separately so the suppressions get reviewed too.

## 5. Triage every finding

For each row, starting from the top:

1. Open the file at the reported line and read the whole function, then its callers.
2. Trace the data: where does the tainted value come from (request, file, env, database,
   constant)? Can an attacker control it? What sanitizing, typing, parameterization or framework
   protection sits between source and sink?
3. Decide:
   - **TP** (true positive): reachable with attacker-controlled input and no effective guard.
   - **FP** (false positive): state the concrete reason, such as "value is an int from the
     route converter", "constant list, no user input", "test fixture never shipped".
   - **? (needs context)**: depends on something not visible in the code (deployment config, an
     upstream proxy, who can reach the endpoint). Say exactly what would settle it.
4. Rank true positives by real exploitability: who can reach it (anonymous, logged-in user,
   admin, local only), what they gain (data read, code execution, account takeover), and how
   hard it is. An unauthenticated SQL injection outranks an admin-only path traversal even if
   the scanner scored them the same.
5. Propose the fix as a concrete diff in the project's style, and say how to verify it (a test
   that sends the malicious input).

Read `references/triage.md` for what to check per vulnerability class (injection, XSS, path
traversal, open redirect, SSRF, deserialization, secrets, crypto, auth) and the usual
false-positive patterns for each.

## Rules for the report

- Never add `nosemgrep`, `// lgtm`, `# codeql[...]`, baseline files or rule exclusions to make a
  finding disappear. Suppression is the user's decision, and it needs a written reason next to
  it. Silenced findings are how real vulnerabilities survive audits.
- Never call a repo "secure". Say what was scanned, with which rules, what was not covered, and
  what was found.
- Hardcoded secrets are true positives until proven otherwise, even in old commits: the fix is
  rotating the credential, not only deleting the line. Do not paste the secret value into the
  report.
- Keep the report proportionate. If there are 200 findings, triage the critical and high ones
  fully and group the rest by rule with a sampled verdict.

## When a pattern repeats

If triage finds a project-specific bug pattern (an internal helper that builds SQL, a wrapper
around `exec`), write a custom Semgrep rule so the next scan catches every instance. Read
`references/custom-rules.md` for the workflow and a template.

## CI

To scan every pull request, copy `<skill-dir>/assets/security-scan.yml` to `.github/workflows/` and adjust
the language matrix. It runs Semgrep and CodeQL and uploads SARIF to GitHub code scanning, so
findings show up as PR annotations.

## Worked example

User: "security audit of this Flask repo before we ship".

1. Files show `pyproject.toml` and `templates/`: Python with Flask.
2. Semgrep with `p/default p/owasp-top-ten p/secrets p/python p/flask`; CodeQL Python database
   with `--build-mode=none` and the security-extended suite.
3. `sarif_summary.py` merges 14 results into 9 rows.
4. Triage, top three:
   - `py/sql-injection` in `users.py:41`, TP. `name` comes from `request.args` and is joined
     into the query string. Anonymous endpoint. Fix: parameterized query
     `cursor.execute("SELECT ... WHERE name = ?", (name,))`, plus a test that sends `' OR '1'='1`.
   - `subprocess-shell-true` in `tools/ping.py:12`, TP. Host comes from the query string;
     `;id` runs a command. Fix: `subprocess.run(["ping", "-c", "1", host], check=True)` and
     validate `host` against a hostname pattern.
   - `generic-api-key` in `settings.py:8`, TP. Live key in source. Fix: read from the
     environment, rotate the key, note that it stays in git history.
5. Report: scope, tools and versions, counts, the triaged table, what was not covered (no
   CodeQL for the shell scripts, infrastructure not reviewed).

## References

- `references/install.md`: installing Semgrep and the CodeQL bundle on macOS, Linux and
  Windows, with known Windows problems. Read when a tool is missing or crashes.
- `references/triage.md`: per vulnerability class, what makes it real and the common false
  positives. Read during step 5.
- `references/custom-rules.md`: writing and testing a Semgrep rule for a pattern you found.
- `<skill-dir>/scripts/filter_rules.py`: filters rule packs by syntax key, id or language for
  the partial native Windows scan.
- `<skill-dir>/assets/semgrep-rules/`: Node and Express taint rule with its test file, a
  starting point when packs cannot run.
- `<skill-dir>/assets/security-scan.yml`: GitHub Actions workflow for both tools on pull requests.
