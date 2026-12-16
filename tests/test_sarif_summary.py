from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT / "scripts"))

import sarif_summary  # noqa: E402


def load(name: str) -> dict:
    return sarif_summary.load_sarif(FIXTURES / name)


def keyed(findings: list[sarif_summary.Finding]) -> dict[tuple[str, str, int], sarif_summary.Finding]:
    return {(f.rule_id, f.path, f.line): f for f in findings}


class ParseTest(unittest.TestCase):
    def test_codeql_rules_come_from_extensions(self) -> None:
        findings = keyed(sarif_summary.findings_from_sarif(load("codeql.sarif")))
        sql = findings[("py/sql-injection", "app.py", 16)]
        self.assertEqual(sql.level, "error")
        self.assertEqual(sql.score, 8.8)
        self.assertTrue(sql.scored)
        self.assertEqual(sql.severity, "high")
        self.assertEqual(sql.cwes, ["CWE-89"])
        self.assertEqual(sql.tools, ["CodeQL"])

    def test_semgrep_level_falls_back_to_rule_default(self) -> None:
        findings = keyed(sarif_summary.findings_from_sarif(load("semgrep.sarif")))
        shell = findings[("python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", "app.py", 23)]
        self.assertEqual(shell.level, "error")
        self.assertFalse(shell.scored)
        self.assertEqual(shell.cwes, ["CWE-78"])
        debug = findings[("python.flask.security.audit.debug-enabled.debug-enabled", "app.py", 30)]
        self.assertEqual((debug.level, debug.severity), ("warning", "medium"))

    def test_uri_is_decoded_and_absolute_base_dropped(self) -> None:
        paths = {f.path for f in sarif_summary.findings_from_sarif(load("codeql.sarif"))}
        self.assertIn("src/server main.py", paths)
        self.assertFalse(any(p.startswith("/home") for p in paths))

    def test_suppressed_result_is_marked(self) -> None:
        findings = keyed(sarif_summary.findings_from_sarif(load("codeql.sarif")))
        self.assertTrue(findings[("py/flask-debug", "src/server main.py", 40)].suppressed)

    def test_rule_resolved_by_index_when_id_missing(self) -> None:
        document = {
            "runs": [{
                "tool": {"driver": {"name": "X", "rules": [
                    {"id": "x/one", "defaultConfiguration": {"level": "note"}}]}},
                "results": [{"ruleIndex": 0, "message": {"text": "m"},
                             "locations": [{"physicalLocation": {
                                 "artifactLocation": {"uri": "file:///C:/repo/a.py"},
                                 "region": {"startLine": 3}}}]}],
            }]
        }
        (finding,) = sarif_summary.findings_from_sarif(document)
        self.assertEqual((finding.rule_id, finding.level, finding.path), ("x/one", "note", "C:/repo/a.py"))

    def test_not_sarif_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.sarif"
            bad.write_bytes(b'{"results": []}')
            with self.assertRaises(ValueError):
                sarif_summary.load_sarif(bad)


class LocalConfigRuleIdTest(unittest.TestCase):
    """Semgrep prefixes rules loaded from a local file with the file's folder, dots for
    slashes, so an absolute path puts the user's home folder into every rule id."""

    def setUp(self) -> None:
        self.findings = keyed(sarif_summary.findings_from_sarif(load("semgrep-local-config.sarif")))

    def test_registry_rule_keeps_its_registry_id(self) -> None:
        rule_id = "javascript.express.security.audit.express-open-redirect.express-open-redirect"
        self.assertIn((rule_id, "src/server.js", 18), self.findings)

    def test_project_rule_from_absolute_path_keeps_bare_id(self) -> None:
        finding = self.findings[("node-request-to-sink", "src/products.js", 11)]
        self.assertNotIn("alice", finding.message)
        self.assertIn("node-request-to-sink", finding.message)

    def test_relative_config_prefix_is_left_alone(self) -> None:
        self.assertIn(("semgrep-rules.raw-sql-helper", "app/db.py", 4), self.findings)

    def test_no_username_anywhere_in_the_report(self) -> None:
        merged = sarif_summary.merge(list(self.findings.values()))
        report = sarif_summary.render_markdown(merged, ["x.sarif"])
        self.assertNotIn("alice", report)
        self.assertNotIn("alice", sarif_summary.render_table(merged))

    def test_clean_rule_id_cases(self) -> None:
        clean = sarif_summary.clean_rule_id
        self.assertEqual(clean("py/sql-injection", {}), "py/sql-injection")
        self.assertEqual(clean("python.flask.security.open-redirect.open-redirect", {}),
                         "python.flask.security.open-redirect.open-redirect")
        self.assertEqual(clean("Users.alice.repo.rules.my-rule", {}), "my-rule")
        self.assertEqual(clean("D.work.packs.python.lang.security.eval.eval", {}),
                         "python.lang.security.eval.eval")
        self.assertEqual(clean("c.lang.security.insecure-use-gets-fn", {}),
                         "c.lang.security.insecure-use-gets-fn")


class ShortenTest(unittest.TestCase):
    def test_long_rule_id_keeps_its_tail(self) -> None:
        rule_id = "javascript.express.security.audit.express-path-join-resolve-traversal"
        finding = sarif_summary.Finding(rule_id, "a.js", 1, "warning", 5.0, "m", ["T"])
        table = sarif_summary.render_table([finding])
        self.assertIn("...urity.audit.express-path-join-resolve-traversal  a.js:1", table)
        self.assertNotIn("javascript.express", table)

    def test_shorten_tail(self) -> None:
        self.assertEqual(sarif_summary.shorten_tail("abcdefghij", 6), "...hij")
        self.assertEqual(sarif_summary.shorten_tail("abc", 6), "abc")


class InputExpansionTest(unittest.TestCase):
    def test_directory_expands_to_its_sarif_files(self) -> None:
        paths = sarif_summary.expand_inputs([str(FIXTURES)])
        names = [p.name for p in paths]
        self.assertIn("codeql.sarif", names)
        self.assertEqual(names, sorted(names))
        self.assertTrue(all(p.suffix == ".sarif" for p in paths))

    def test_glob_is_expanded_without_a_shell(self) -> None:
        paths = sarif_summary.expand_inputs([str(FIXTURES / "semgrep*.sarif")])
        self.assertEqual({p.name for p in paths},
                         {"semgrep.sarif", "semgrep-crashed.sarif", "semgrep-local-config.sarif"})

    def test_same_file_twice_is_read_once(self) -> None:
        file = str(FIXTURES / "codeql.sarif")
        self.assertEqual(len(sarif_summary.expand_inputs([file, file, str(FIXTURES / "codeql*")])), 1)

    def test_glob_without_matches_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            sarif_summary.expand_inputs([str(FIXTURES / "nothing-*.sarif")])

    def test_empty_directory_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                sarif_summary.expand_inputs([tmp])


class MergeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.findings = sarif_summary.findings_from_sarif(load("codeql.sarif"))
        self.findings += sarif_summary.findings_from_sarif(load("semgrep.sarif"))

    def test_duplicates_collapse_by_rule_file_and_line(self) -> None:
        merged = sarif_summary.merge(self.findings)
        keys = [(f.rule_id, f.path, f.line) for f in merged]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(merged), len(self.findings) - 1)

    def test_same_file_from_two_runs_merges_tools(self) -> None:
        again = sarif_summary.findings_from_sarif(load("codeql.sarif"))
        for finding in again:
            finding.tools = ["CodeQL (second run)"]
        merged = keyed(sarif_summary.merge(self.findings + again))
        self.assertEqual(merged[("py/sql-injection", "app.py", 16)].tools, ["CodeQL", "CodeQL (second run)"])

    def test_sorted_by_score_then_level(self) -> None:
        merged = sarif_summary.merge(self.findings)
        self.assertEqual(merged[0].rule_id, "py/command-line-injection")
        self.assertEqual(merged[0].severity, "critical")
        scores = [f.score for f in merged]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(merged[-1].level, "note")


class ToolErrorTest(unittest.TestCase):
    def test_crashed_engine_is_reported_even_with_success_flag(self) -> None:
        document = load("semgrep-crashed.sarif")
        self.assertEqual(sarif_summary.findings_from_sarif(document), [])
        errors = sarif_summary.tool_errors(document)
        self.assertEqual(len(errors), 1)
        self.assertIn("engine was killed", errors[0])

    def test_clean_run_has_no_errors(self) -> None:
        self.assertEqual(sarif_summary.tool_errors(load("semgrep.sarif")), [])


class ReportTest(unittest.TestCase):
    def test_markdown_has_triage_columns_and_sections(self) -> None:
        merged = sarif_summary.merge(sarif_summary.findings_from_sarif(load("codeql.sarif")))
        report = sarif_summary.render_markdown(merged, ["codeql.sarif"], ["Semgrep OSS: crashed"])
        self.assertIn("| # | Severity | Rule | CWE | Location | Message | Tool | Triage | Notes |", report)
        self.assertIn("## Scan errors", report)
        self.assertIn("## Suppressed in source", report)
        self.assertIn("critical (9.8)", report)
        self.assertIn("Findings: 2 (1 critical, 1 high)", report)

    def test_pipes_in_messages_are_escaped(self) -> None:
        finding = sarif_summary.Finding("r", "a.py", 1, "error", 7.0, "a | b", ["T"])
        report = sarif_summary.render_markdown([finding], ["x"])
        self.assertIn("a \\| b", report)

    def test_empty_input(self) -> None:
        self.assertEqual(sarif_summary.render_table([]), "No findings.")
        self.assertIn("No findings.", sarif_summary.render_markdown([], ["x"]))


class CliTest(unittest.TestCase):
    def run_main(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = sarif_summary.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_writes_report_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.md"
            code, out, _ = self.run_main(str(FIXTURES / "semgrep.sarif"), "-o", str(report))
            self.assertEqual(code, 0)
            self.assertIn("subprocess-shell-tru", out)
            self.assertTrue(report.read_bytes().startswith(b"# Security scan triage"))

    def test_fail_on_levels(self) -> None:
        note_only = {"runs": [{"tool": {"driver": {"name": "T", "rules": []}},
                               "results": [{"ruleId": "r", "level": "note", "message": {"text": "m"}}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "note.sarif"
            path.write_bytes(json.dumps(note_only).encode())
            self.assertEqual(self.run_main(str(path), "--no-report", "--fail-on", "warning")[0], 0)
        semgrep = str(FIXTURES / "semgrep.sarif")
        self.assertEqual(self.run_main(semgrep, "--no-report", "--fail-on", "error")[0], 1)
        self.assertEqual(self.run_main(semgrep, "--no-report", "--fail-on", "warning")[0], 1)

    def test_suppressed_findings_do_not_fail_the_gate(self) -> None:
        document = load("codeql.sarif")
        document["runs"][0]["results"] = [r for r in document["runs"][0]["results"] if r.get("suppressions")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "only-suppressed.sarif"
            path.write_bytes(json.dumps(document).encode())
            self.assertEqual(self.run_main(str(path), "--no-report", "--fail-on", "error")[0], 0)

    def test_tool_errors_exit_3_unless_allowed(self) -> None:
        crashed = str(FIXTURES / "semgrep-crashed.sarif")
        code, _, err = self.run_main(crashed, "--no-report")
        self.assertEqual(code, 3)
        self.assertIn("scan error", err)
        self.assertEqual(self.run_main(crashed, "--no-report", "--allow-tool-errors")[0], 0)

    def test_directory_argument_works_in_any_shell(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scan = Path(tmp)
            for name in ("codeql.sarif", "semgrep.sarif"):
                (scan / name).write_bytes((FIXTURES / name).read_bytes())
            report = scan / "report.md"
            code, out, _ = self.run_main(str(scan), "-o", str(report))
            self.assertEqual(code, 0)
            self.assertIn("py/sql-injection", out)
            self.assertIn("subprocess-shell-tru", out)
            text = report.read_text(encoding="utf-8")
            self.assertIn("codeql.sarif", text)
            self.assertIn("semgrep.sarif", text)

    def test_glob_without_matches_exits_2(self) -> None:
        code, _, err = self.run_main(str(FIXTURES / "nothing-*.sarif"), "--no-report")
        self.assertEqual(code, 2)
        self.assertIn("no SARIF files match", err)

    def test_unreadable_file_exits_2(self) -> None:
        code, _, err = self.run_main(str(FIXTURES / "missing.sarif"), "--no-report")
        self.assertEqual(code, 2)
        self.assertIn("cannot read SARIF", err)


if __name__ == "__main__":
    unittest.main()
