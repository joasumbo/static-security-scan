from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
RULES = Path(__file__).resolve().parent / "fixtures" / "rules"
sys.path.insert(0, str(ROOT / "scripts"))

import filter_rules  # noqa: E402


def ids(rules: list[dict]) -> list[str]:
    return [rule["id"] for rule in rules]


class LoadTest(unittest.TestCase):
    def test_json_pack_needs_no_yaml_library(self) -> None:
        with mock.patch.object(filter_rules, "yaml_loader", return_value=None):
            rules = filter_rules.load_rules([RULES / "pack.json"])
        self.assertEqual(len(rules), 5)

    def test_directory_reads_rule_files_and_skips_others(self) -> None:
        with mock.patch.object(filter_rules, "yaml_loader", return_value=None):
            rules = filter_rules.load_rules([RULES / "more"])
        self.assertEqual(ids(rules), ["javascript.lang.eval", "go.lang.exec"])

    def test_yaml_without_a_library_explains_what_to_install(self) -> None:
        with mock.patch.object(filter_rules, "yaml_loader", return_value=None):
            with self.assertRaises(filter_rules.RuleFileError) as caught:
                filter_rules.load_rules([RULES / "pack.yml"])
        self.assertIn("pip install pyyaml", str(caught.exception))

    @unittest.skipIf(filter_rules.yaml_loader() is None, "no YAML library installed")
    def test_yaml_pack(self) -> None:
        rules = filter_rules.load_rules([RULES / "pack.yml"])
        self.assertEqual(ids(rules), ["yaml.regex-rule", "yaml.structural-rule"])

    def test_file_without_rules_list_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_bytes(b'{"checks": []}')
            with self.assertRaises(filter_rules.RuleFileError):
                filter_rules.load_rules([bad])


class FilterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = filter_rules.load_rules([RULES / "pack.json"])

    def test_drop_pattern_regex_keeps_metavariable_regex_rules(self) -> None:
        result = filter_rules.filter_rules(self.rules, drop_keys=["pattern-regex"])
        self.assertEqual(result.dropped, [("js.regex-secret", "pattern-regex")])
        self.assertIn("javascript.express.sqli", ids(result.kept))

    def test_several_keys_are_found_at_any_depth(self) -> None:
        result = filter_rules.filter_rules(
            self.rules, drop_keys=["pattern-regex", "pattern-not-regex", "metavariable-regex"])
        self.assertEqual(sorted(rule_id for rule_id, _ in result.dropped),
                         ["javascript.express.not-regex", "javascript.express.sqli", "js.regex-secret"])
        self.assertEqual(ids(result.kept), ["javascript.lang.eval", "python.lang.exec"])

    def test_drop_by_id_for_rules_that_crash(self) -> None:
        result = filter_rules.filter_rules(self.rules, drop_ids=["javascript.express.sqli"])
        self.assertEqual(result.dropped, [("javascript.express.sqli", "--drop-id")])

    def test_keep_id_isolates_one_rule_for_bisecting(self) -> None:
        result = filter_rules.filter_rules(self.rules, keep_ids=["javascript.express.sqli"])
        self.assertEqual(ids(result.kept), ["javascript.express.sqli"])
        self.assertEqual(result.dropped, [])

    def test_language_filter_accepts_aliases(self) -> None:
        result = filter_rules.filter_rules(self.rules, languages=["js"])
        self.assertEqual(ids(result.kept),
                         ["javascript.express.sqli", "javascript.express.not-regex", "javascript.lang.eval"])
        self.assertEqual(result.other_language, 2)

    def test_duplicate_ids_across_packs_are_kept_once(self) -> None:
        rules = filter_rules.load_rules([RULES / "pack.json", RULES / "more"])
        result = filter_rules.filter_rules(rules)
        self.assertEqual(ids(result.kept).count("javascript.lang.eval"), 1)
        self.assertEqual(result.duplicates, 1)


class CliTest(unittest.TestCase):
    def run_main(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = filter_rules.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_writes_filtered_pack_and_prints_dropped_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "filtered.yml"
            code, out, _ = self.run_main(str(RULES / "pack.json"), "-o", str(output),
                                         "--drop", "pattern-regex", "--drop", "pattern-not-regex")
            self.assertEqual(code, 0)
            self.assertIn("dropped js.regex-secret (pattern-regex)", out)
            self.assertIn("dropped javascript.express.not-regex (pattern-not-regex)", out)
            self.assertIn("kept 3 of 5 rules", out)
            raw = output.read_bytes()
            self.assertNotIn(b"\r\n", raw)
            written = json.loads(raw)
            self.assertEqual(ids(written["rules"]),
                             ["javascript.express.sqli", "javascript.lang.eval", "python.lang.exec"])

    def test_nothing_left_exits_1_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "filtered.yml"
            code, _, err = self.run_main(str(RULES / "pack.json"), "-o", str(output), "--language", "rust")
            self.assertEqual(code, 1)
            self.assertIn("no rules left", err)
            self.assertFalse(output.exists())

    def test_missing_input_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = self.run_main(str(RULES / "missing.yml"), "-o", str(Path(tmp) / "x.yml"))
        self.assertEqual(code, 2)
        self.assertIn("missing.yml", err)


if __name__ == "__main__":
    unittest.main()
