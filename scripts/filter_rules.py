"""Filter Semgrep rule packs: drop rules by syntax key or id, narrow by language, write the rest.

Built for the native Windows build of Semgrep, where some rule constructs crash the engine
and take the whole pack down with them. Dropping only the rules that crash keeps the rest
of the pack working, and the list of dropped ids is the coverage gap to report.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

RULE_SUFFIXES = {".yml", ".yaml", ".json"}
LANGUAGE_ALIASES = {
    "js": "javascript",
    "ts": "typescript",
    "py": "python",
    "golang": "go",
    "rb": "ruby",
    "c#": "csharp",
    "cs": "csharp",
    "kt": "kotlin",
    "sh": "bash",
    "docker": "dockerfile",
    "tf": "terraform",
    "hcl": "terraform",
}


class RuleFileError(Exception):
    pass


@dataclass
class FilterResult:
    kept: list[dict] = field(default_factory=list)
    dropped: list[tuple[str, str]] = field(default_factory=list)
    other_language: int = 0
    not_selected: int = 0
    duplicates: int = 0


def yaml_loader() -> Callable[[str], Any] | None:
    """PyYAML if present, otherwise ruamel.yaml, which every pip install of Semgrep brings."""
    try:
        import yaml  # type: ignore[import-untyped]

        return yaml.safe_load
    except ImportError:
        pass
    try:
        from ruamel.yaml import YAML  # type: ignore[import-not-found]

        return YAML(typ="safe", pure=True).load
    except ImportError:
        return None


def parse_rules(text: str, name: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        load = yaml_loader()
        if load is None:
            raise RuleFileError(
                f"{name}: reading YAML needs PyYAML or ruamel.yaml. Run this script with the "
                "Python that has Semgrep installed, or `python -m pip install pyyaml`."
            ) from None
        try:
            data = load(text)
        # The two YAML libraries raise unrelated exception types for bad input.
        except Exception as error:  # noqa: BLE001
            raise RuleFileError(f"{name}: cannot parse YAML ({error})") from error
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise RuleFileError(f"{name}: no 'rules' list")
    return [rule for rule in data["rules"] if isinstance(rule, dict) and "id" in rule]


def rule_files(path: Path) -> list[Path]:
    if path.is_dir():
        return sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in RULE_SUFFIXES)
    return [path]


def load_rules(paths: list[Path]) -> list[dict]:
    rules: list[dict] = []
    for path in paths:
        for file in rule_files(path):
            try:
                text = file.read_bytes().decode("utf-8-sig")
            except (OSError, UnicodeDecodeError) as error:
                raise RuleFileError(f"{file}: cannot read ({error})") from error
            rules.extend(parse_rules(text, str(file)))
    return rules


def keys_in(node: Any) -> set[str]:
    found: set[str] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            found.update(str(key) for key in current)
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return found


def normalize_language(name: str) -> str:
    lowered = str(name).strip().lower()
    return LANGUAGE_ALIASES.get(lowered, lowered)


def rule_languages(rule: dict) -> set[str]:
    return {normalize_language(lang) for lang in rule.get("languages") or []}


def filter_rules(
    rules: list[dict],
    drop_keys: list[str] | None = None,
    drop_ids: list[str] | None = None,
    keep_ids: list[str] | None = None,
    languages: list[str] | None = None,
) -> FilterResult:
    result = FilterResult()
    wanted_languages = {normalize_language(lang) for lang in languages or []}
    seen: set[str] = set()
    for rule in rules:
        rule_id = str(rule["id"])
        # Registry packs overlap (p/default and p/owasp-top-ten share many rules), and
        # Semgrep rejects a config that defines the same id twice.
        if rule_id in seen:
            result.duplicates += 1
            continue
        seen.add(rule_id)
        if keep_ids and rule_id not in keep_ids:
            result.not_selected += 1
            continue
        if wanted_languages and not rule_languages(rule) & wanted_languages:
            result.other_language += 1
            continue
        reason = drop_reason(rule, drop_keys or [], drop_ids or [])
        if reason:
            result.dropped.append((rule_id, reason))
        else:
            result.kept.append(rule)
    return result


def drop_reason(rule: dict, drop_keys: list[str], drop_ids: list[str]) -> str | None:
    if str(rule["id"]) in drop_ids:
        return "--drop-id"
    present = keys_in(rule)
    matched = [key for key in drop_keys if key in present]
    return ", ".join(matched) if matched else None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Filter Semgrep rule packs (YAML or JSON files, or folders of them) and "
        "write the remaining rules to one config file. Prints every dropped rule id.",
    )
    parser.add_argument("inputs", nargs="+", help="rule pack files or folders")
    parser.add_argument("-o", "--output", required=True,
                        help="config file to write; JSON content, which Semgrep reads as YAML")
    parser.add_argument("--drop", action="append", default=[], metavar="KEY",
                        help="drop rules that use this rule syntax key anywhere, for example "
                        "pattern-regex (repeatable)")
    parser.add_argument("--drop-id", action="append", default=[], metavar="ID",
                        help="drop this rule id, for rules found to crash (repeatable)")
    parser.add_argument("--keep-id", action="append", default=[], metavar="ID",
                        help="keep only these rule ids, to run a suspect rule alone (repeatable)")
    parser.add_argument("--language", action="append", default=[], metavar="LANG",
                        help="keep only rules for this language, aliases like js accepted (repeatable)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rules = load_rules([Path(name) for name in args.inputs])
    except RuleFileError as error:
        print(f"filter_rules: {error}", file=sys.stderr)
        return 2

    result = filter_rules(rules, args.drop, args.drop_id, args.keep_id, args.language)
    for rule_id, reason in result.dropped:
        print(f"dropped {rule_id} ({reason})")
    total = len(rules) - result.duplicates
    details = [f"{len(result.dropped)} dropped"]
    if result.other_language:
        details.append(f"{result.other_language} for other languages")
    if result.not_selected:
        details.append(f"{result.not_selected} not selected")
    if result.duplicates:
        details.append(f"{result.duplicates} duplicate ids skipped")
    if not result.kept:
        print(f"filter_rules: no rules left out of {total} ({', '.join(details)}); nothing written",
              file=sys.stderr)
        return 1

    text = json.dumps({"rules": result.kept}, indent=2, ensure_ascii=False, default=str) + "\n"
    Path(args.output).write_bytes(text.encode("utf-8"))
    print(f"kept {len(result.kept)} of {total} rules ({', '.join(details)}), written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
