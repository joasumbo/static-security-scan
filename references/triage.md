# Triage guide by vulnerability class

For every finding, answer three questions before choosing a verdict:

1. **Source**: where does the value come from? Request parameters, headers, cookies, uploaded
   files, message queues and third party API responses are attacker controlled. Constants,
   server config and values the code generated itself usually are not.
2. **Path**: what happens between source and sink? Look for type conversion (`int()`,
   route converters, schema validation), allow-lists, escaping, parameterization.
3. **Sink and reach**: what does the dangerous call do, and who can trigger the code path
   (anonymous, any logged-in user, admin, only a cron job, only tests)?

Write the verdict with the evidence: "TP: `q` from `request.args` reaches `cursor.execute`
through string concatenation in `search()`, endpoint is public."

## SQL and NoSQL injection (CWE-89, CWE-943)

Real when: user input is concatenated or formatted into a query string (`+`, f-strings,
`%`, `.format`, template literals), or passed as raw query fragments (`ORDER BY` column names,
`raw()`, `$where`, `extra()`).

Common false positives:
- Parameterized queries the rule did not recognize (`execute(sql, params)` with placeholders).
- Identifiers chosen from a fixed allow-list (`sort = {"name": "name", "date": "created_at"}[key]`).
  In JavaScript, check how the lookup is done before accepting it: a plain object also answers
  for inherited keys, so `TABLES[req.query.t]` returns a function for `constructor` and an
  object for `__proto__`, and `key in TABLES` is true for both. The allow-list holds only with
  `Object.hasOwn(TABLES, key)`, a `Map`, or an object made with `Object.create(null)`. Inherited
  values rarely produce working SQL, but they do get past the check, so say which form is used.
- Query builders and ORMs that bind values (`filter(name=value)`).

Watch for: placeholders in values but user input in identifiers (table, column, sort
direction), which parameters cannot protect.

Fix: bound parameters; allow-list for identifiers.

## Command injection (CWE-78)

Real when: input reaches `shell=True`, `os.system`, `exec`, `child_process.exec`, backticks,
`Runtime.exec` with a single string, or is used as a program name.

Common false positives: fixed command with no interpolated input; input already strictly
validated (for example an integer).

Watch for: argument injection even without a shell, when input can start with `-`
(`git` and `tar` options can execute commands). Use `--` before positional arguments.

Fix: argument lists without a shell; validate against a pattern; `--` separator.

## Cross-site scripting (CWE-79)

Real when: input is rendered without context-aware escaping: `innerHTML`,
`dangerouslySetInnerHTML`, `v-html`, `|safe`, `mark_safe`, `Markup()`, `{!! !!}`, or
concatenated HTML responses.

Common false positives: templating engines with auto-escape on (Jinja2 in Flask, Django
templates, React JSX text); values that are numbers or enums.

Watch for: escaped HTML placed inside a `<script>` block, an event handler or an `href`
(needs URL validation: `javascript:` URLs), and markdown renderers that allow raw HTML.

Fix: let the template escape; sanitize with a maintained library when HTML is required.

## Path traversal (CWE-22)

Real when: input forms part of a file path for read, write, delete or archive extraction.

Common false positives: path built from an ID that is looked up in the database first; input
passed through `basename` and joined to a fixed directory.

Watch for:
- Joins that drop the base. Python `os.path.join(base, user)` and Node `path.resolve(base, user)`
  both return `user` alone when it is absolute (`/etc/passwd`, or `C:\x` on Windows).
- Joins that normalize first. Node `path.join(base, user)` keeps `base` but collapses `..`
  while joining, so `path.join("/srv/uploads", "../../etc/passwd")` is already `/etc/passwd`. A
  check for `..` on the joined result sees nothing; the check has to run on the input, or
  better, on the resolved path against the base folder.
- Zip and tar entries with `../` (zip slip), and symlinks inside the allowed folder.

Fix: resolve the final path and check it is inside the allowed directory
(`resolved.is_relative_to(base)`), or map IDs to paths server side.

## Server-side request forgery (CWE-918)

Real when: the server fetches a URL or host the user controls (webhooks, image proxies,
"import from URL", PDF renderers).

Common false positives: host fixed in code with only a path segment from input, after
encoding.

Watch for: redirects to internal addresses, DNS rebinding, cloud metadata endpoints
(169.254.169.254), alternate IP notations.

Fix: allow-list of hosts; resolve and block private ranges; disable redirects or re-check
after each.

## Open redirect (CWE-601)

Real when: request data reaches `redirect()`, `res.redirect`, `HttpResponseRedirect`, a
`Location` header or a client-side `window.location` assignment, typically a `next`,
`returnTo` or `url` parameter after login. It turns the site's trusted domain into a phishing
link, and in OAuth flows it can leak tokens to the attacker's host.

Common false positives: the value is checked to be a relative path with a check that holds
(see below), or it is looked up in a server-side map of allowed targets.

Watch for checks that a crafted value gets past. "Starts with `/`" accepts `//evil.example`
(protocol-relative) and `/\evil.example` (browsers treat the backslash as a slash).
"Does not contain `://`" accepts `https:evil.example` and `//evil.example`. Checks on a
decoded value can differ from what the browser receives after its own decoding.

Fix: map short names to fixed URLs, or accept only a path that starts with a single `/`
followed by something other than `/` or `\`, then parse it against the site's own origin and
confirm the origin did not change. An allowlist of hosts is the right fix when external
targets are needed.

## Unsafe deserialization (CWE-502)

Real when: untrusted data reaches `pickle.loads`, `yaml.load` without a safe loader,
`ObjectInputStream`, `BinaryFormatter`, PHP `unserialize`, `Marshal.load`.

Common false positives: data read from a file the application itself wrote in a location
users cannot touch.

Fix: JSON or a schema-based format; `yaml.safe_load`; signed payloads if a binary format is
unavoidable.

## Hardcoded secrets (CWE-798)

Treat as true positive unless clearly a placeholder (`changeme`, `xxx`, example keys from
vendor documentation) or a test fixture for a fake service.

Check git history: a secret removed from the current file is still exposed if it was ever
committed. The remediation is to rotate the credential, then move it to the environment or a
secret manager. Never copy the value into the report; give file, line and the kind of secret.

## Weak cryptography (CWE-327, CWE-328, CWE-330)

Real when: MD5 or SHA-1 for passwords or signatures, ECB mode, static IVs, `random` used for
tokens, password hashing without a slow KDF.

Common false positives: MD5 or SHA-1 used as a cache key or checksum, not for security;
`random` used for jitter or test data.

Fix: `secrets` module or the platform CSPRNG for tokens; bcrypt, scrypt or Argon2 for
passwords; AES-GCM with random nonces.

## Authentication and authorization (CWE-285, CWE-639, CWE-352)

Scanners rarely see these directly; they flag symptoms such as CSRF protection disabled,
missing `@login_required`, JWT verification turned off (`verify=False`, `algorithms=["none"]`).

Real when: the route is reachable and changes state or returns data belonging to other users.
Check whether a middleware or decorator higher up already enforces it.

Watch for: object IDs taken from the request without checking ownership (IDOR); this is the
most common serious bug and usually needs manual review, not a scanner.

## Debug and configuration (CWE-489, CWE-215, CWE-16)

`debug=True`, verbose error pages, permissive CORS (`*` with credentials), cookies without
`Secure` or `HttpOnly`.

Real when: the setting applies in production. Check how config is loaded per environment
before marking TP; a debug flag in a `__main__` block used only for local runs is usually
low or FP.

## Ranking true positives

Order by, in this sequence:

1. Reachability: unauthenticated beats authenticated beats admin-only beats local-only.
2. Impact: code execution and full data access beat data leak beat denial of service beat
   information disclosure.
3. Effort: works with a single request beats needs a race or a victim's click.

A CodeQL `security-severity` of 9.8 on an admin-only CLI script can rank below a 7.5 on a
public endpoint. Say why when your ranking differs from the scanner's.

## Same bug, two tools

Semgrep and CodeQL often report the same line under different rule IDs (for example
`sqlalchemy-execute-raw-query` and `py/sql-injection`). The summary keeps both rows because the
rules differ; triage them once and reference the first row from the second.
