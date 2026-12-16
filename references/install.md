# Installing the scanners

Install into the user's environment only with their agreement. Both tools download rules or
query packs on first use, so the first run needs network access.

## Semgrep

Semgrep Community Edition is free and runs locally. `--metrics off` stops it from sending usage
data; registry rule packs (`p/...`) are still downloaded from semgrep.dev.

### macOS

```sh
brew install semgrep
# or
python3 -m pip install --user semgrep
```

### Linux

```sh
python3 -m pip install --user semgrep
# or, isolated from system Python
pipx install semgrep
```

### Windows

`pip install semgrep` installs a native Windows build (`semgrep-core.exe` plus its DLLs) in
recent versions. In practice it is not reliable yet:

- With version 1.189.0 on Windows 11, `semgrep-core` dies with exit code 3221225477
  (`0xC0000005`, access violation) on every rule tried that uses `pattern-regex` or
  `pattern-not-regex`, and on some rules that use `metavariable-regex` (other
  `metavariable-regex` rules run fine). Semgrep then reports "the engine was killed ... used
  too much memory", which is misleading, since it happens on a single tiny file. One such
  rule takes the whole run down, so `p/default`, `p/python` and `p/secrets` fail as a whole,
  and the SARIF file still says `executionSuccessful: true` with zero results.
  `scripts/sarif_summary.py` reads the error notification and exits 3 for that reason.
- Structural rules (`pattern: subprocess.run(..., shell=True)`) and taint rules work natively.
- Exit code 3221225794 (`0xC0000142`) sometimes appears with many parallel jobs; `-j 1`
  avoids that one, but not the regex crash.

Until the native build is stable, use one of these on Windows:

**WSL (recommended)**

```sh
wsl --install            # once, from an admin PowerShell, then reboot
wsl
python3 -m pip install --user semgrep   # or: pipx install semgrep
cd /mnt/c/path/to/repo
semgrep scan --config p/default --metrics off --exclude .scan --sarif --output .scan/semgrep.sarif
```

Scanning through `/mnt/c` is slower than a checkout inside the WSL file system; for large repos,
clone into `~/` inside WSL.

**Docker**

```powershell
docker run --rm -v "${PWD}:/src" semgrep/semgrep semgrep scan --config p/default --metrics off --exclude .scan --sarif --output /src/.scan/semgrep.sarif /src
```

Whichever route is used, check the run's error list (`--json` output has an `errors` array,
the text output prints them at the end). A crashed engine produces zero results, and zero
results must not be reported as a clean scan.

### Partial native scan (no WSL, no Docker)

This keeps as much of each pack as runs, and makes the loss visible. Do not filter out every
rule that mentions "regex": the framework injection rules (Express, Flask, Django SQL and path
rules) use `metavariable-regex`, and dropping them all leaves a scan that misses the bugs it
exists to find.

1. Work in a folder outside the repo. Download the packs into a `packs/` folder there, for
   example `https://semgrep.dev/c/p/default` and `https://semgrep.dev/c/p/javascript` saved
   as `packs/default.yml` and `packs/javascript.yml`. Keep the filtered output out of
   `packs/`, so a second run does not read it back as input.
2. Drop only the rules built on `pattern-regex` and `pattern-not-regex`, and keep the printed
   list of dropped ids:

   ```sh
   python <skill-dir>/scripts/filter_rules.py packs/ -o native.yml \
     --drop pattern-regex --drop pattern-not-regex --language javascript > dropped.txt
   semgrep scan --config native.yml --metrics off --exclude .scan --sarif --output .scan/semgrep.sarif
   ```

   The packs are YAML, so the script needs PyYAML or ruamel.yaml. Semgrep's own install
   brings ruamel.yaml, so running the script with the Python that has Semgrep is enough;
   otherwise `python -m pip install pyyaml`.
3. If the run still reports the engine was killed, find the rules that crash by running
   suspects alone. Start with the rules that use `metavariable-regex`, one at a time:

   ```sh
   python <skill-dir>/scripts/filter_rules.py native.yml -o one.yml --keep-id <rule-id>
   semgrep scan --config one.yml --metrics off --json <one source file>
   ```

   A rule whose run lists an error in the `errors` array crashes. Drop each one with
   `--drop-id <rule-id>` in step 2 and add it to the dropped list. Halving the pack (keep
   half the ids, run, recurse into the half that crashes) is faster when there are many.
4. For every class of rule that was dropped (SQL injection, path traversal, open redirect,
   secrets), cover the app's own sinks with a project taint rule. `custom-rules.md` explains
   the workflow, and `<skill-dir>/assets/semgrep-rules/` has a tested Node and Express rule to
   start from. Taint rules without regular expressions run natively.
5. In the report, before any finding, list the dropped rule ids, the classes they covered,
   which of them the project rules now cover, and what stays uncovered (secret detection is
   mostly regex based, so it is usually lost entirely; say so). Recommend a full scan in WSL,
   Docker or CI before release.

## CodeQL

The CodeQL CLI is free for open source code and for local research on any code; scanning
private repositories in CI requires GitHub Advanced Security. Check the license terms that apply
to the user's case before setting it up for a private repo.

Install the **CodeQL bundle**, which contains the CLI and the standard query packs, so analysis
works offline after the first download:

1. Download the archive for the platform from the `github/codeql-action` releases page
   (`codeql-bundle-osx64.tar.gz`, `codeql-bundle-linux64.tar.gz` or
   `codeql-bundle-win64.tar.gz`).
2. Extract it somewhere stable (for example `~/tools/codeql`) and add that `codeql` folder to
   PATH.
3. Check: `codeql version` and `codeql resolve languages`.

macOS also offers `brew install --cask codeql`.

### Windows notes

- Extract with a tool that keeps long paths (Windows tar, 7-Zip); Explorer's built-in unzip can
  fail on the bundle's deep folders. Enable long paths if extraction errors mention path length.
- Run from PowerShell or cmd; the CLI is a `.cmd` wrapper around a bundled JVM, no separate Java
  install is needed.
- Compiled languages need the same toolchain the project builds with (MSBuild or `dotnet` for
  C#, a JDK and Maven or Gradle for Java). For C# and Java, `--build-mode=none` avoids the
  build entirely at some cost in precision.
- Antivirus real-time scanning can slow database creation a lot; exclude the scratch folder if
  allowed.

## Versions to record

Put the tool versions in every report (`semgrep --version`, `codeql version`) so results can be
compared between runs.
