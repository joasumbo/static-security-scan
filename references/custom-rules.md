# Writing a custom Semgrep rule

Write one when triage finds a bug pattern specific to the project: an internal helper that
builds SQL from strings, a wrapper around `subprocess`, a config flag that must never be on.
The rule turns one finding into a check that covers every current and future instance.

## Workflow

1. Copy the vulnerable snippet into `semgrep-rules/<rule-id>.py` (or the project's language).
   Add a fixed version of the same code next to it. The test file must sit beside the rule
   file and share its base name, and the folder must not be hidden (a leading dot), or
   `semgrep --test` finds no tests.
2. Mark the expectations with comments directly above each line:
   `# ruleid: <rule-id>` above lines that must match, `# ok: <rule-id>` above lines that must
   not.
3. Write the rule in `semgrep-rules/<rule-id>.yml`.
4. Run `semgrep --test semgrep-rules/` until it prints "All tests passed".
5. Scan the repo with it: `semgrep scan --config semgrep-rules/ --metrics off`. Triage the new
   hits like any others.
6. Add `--config semgrep-rules/` to the CI command so the rule runs on every PR.

## Template

Example: the project has a helper `db.run(sql)` that executes a raw string, and triage found
it called with f-strings.

`semgrep-rules/raw-sql-helper.yml`:

```yaml
rules:
  - id: raw-sql-helper
    languages: [python]
    severity: ERROR
    message: >-
      db.run() executes the string as is. Build the query with placeholders and pass values
      with db.run_params(sql, params) instead.
    metadata:
      cwe: ["CWE-89: SQL Injection"]
      category: security
    patterns:
      - pattern-either:
          - pattern: db.run(f"...")
          - pattern: db.run("..." + $X)
          - pattern: db.run("..." + $X + "...")
          - pattern: db.run("...".format(...))
          - pattern: db.run("..." % $X)
```

`semgrep-rules/raw-sql-helper.py`:

```python
def search(db, name):
    # ruleid: raw-sql-helper
    db.run(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: raw-sql-helper
    db.run("SELECT * FROM users WHERE name = '" + name + "'")
    # ok: raw-sql-helper
    db.run_params("SELECT * FROM users WHERE name = ?", (name,))
    # ok: raw-sql-helper
    db.run("SELECT count(*) FROM users")
```

## Taint mode for data flow

When the danger depends on where the value came from, use taint mode so constants do not
match:

```yaml
rules:
  - id: request-to-raw-sql-helper
    mode: taint
    languages: [python]
    severity: ERROR
    message: Request data reaches db.run() without parameters.
    pattern-sources:
      - pattern: request.args.get(...)
      - pattern: request.form[...]
    pattern-sanitizers:
      - pattern: int(...)
    pattern-sinks:
      - pattern: db.run(...)
```

For a whole Flask app, the same shape covers the common sinks: sources `request.args`,
`request.form`, `request.values`, `request.get_json()`, `request.view_args`; sinks
`$CUR.execute($SQL, ...)` with `focus-metavariable: $SQL`, `open(...)`, `send_file(...)`,
`redirect(...)` and `subprocess.$F(..., shell=True)`; sanitizers `int(...)` and
`secure_filename(...)`.

## Starting point for Node and Express

`<skill-dir>/assets/semgrep-rules/node-request-to-sink.yml` is a taint rule from request data
(`req.query`, `req.params`, `req.body`, `req.cookies`, `req.headers`) to SQL query text, file
paths (`sendFile`, `download`, `fs.readFile` and friends), redirects, `exec` and `eval`, with
`parseInt` and `Number` as sanitizers. The `.js` file next to it is its test. Copy the folder
into the project, rename helpers to match the code (`$DB.query` is any receiver, so a custom
wrapper usually needs its own sink line), and run `semgrep --test semgrep-rules/` after each
change. It uses no regular expressions, so it also runs on the native Windows build where
the registry's Express rules crash.

## Tips

- Start from the smallest pattern that matches the real finding, then add `pattern-not` for
  each false positive you see, with a test line for it.
- String concatenation is left-associative: `"a" + x + "b"` is not matched by `"..." + $X`,
  so add the three-part form as well (the test file above catches exactly this).
- `...` matches any arguments or statements; `$X` binds an expression you can reuse or
  constrain with `metavariable-pattern`.
- Prefer structural patterns over `pattern-regex`: they understand syntax, and on the native
  Windows build regex-based rules have been seen to crash the engine (see `install.md`).
- Keep the message actionable: say what to use instead, not only what is wrong.
- The test files beside the rules are vulnerable on purpose. Exclude the folder from the main
  scan (`--exclude semgrep-rules`), or their findings land in the report next to the real ones.
