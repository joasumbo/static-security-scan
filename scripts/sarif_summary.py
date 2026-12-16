"""Merge SARIF files from Semgrep, CodeQL or any SARIF 2.1.0 tool into one ranked triage report."""

from __future__ import annotations

import argparse
import glob
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlparse

LEVEL_RANK = {"error": 3, "warning": 2, "note": 1, "none": 0}
# Used only when a rule carries no security-severity score, so that plain SARIF levels
# still sort sensibly next to CodeQL's numeric scores.
LEVEL_SCORE = {"error": 7.0, "warning": 5.0, "note": 2.0, "none": 0.0}
CWE_TAG = re.compile(r"\bcwe[-/](\d+)", re.IGNORECASE)
REGISTRY_RULE_URL = "https://semgrep.dev/r/"
# First segments Semgrep produces when a rule file is given by absolute path, with "/" and
# backslashes turned into dots and the drive colon removed: D:/work/rules becomes D.work.rules.
UNIX_ROOTS = {"home", "Users", "tmp", "private", "var", "mnt", "root", "opt", "Volumes"}
# Top level folders of the Semgrep registry, used to find where a downloaded pack's own
# rule id starts inside a path prefix when the rule carries no registry link.
REGISTRY_ROOTS = {
    "bash", "c", "csharp", "dockerfile", "elixir", "generic", "go", "html", "java",
    "javascript", "json", "kotlin", "ocaml", "php", "python", "ruby", "rust", "scala",
    "solidity", "swift", "terraform", "typescript", "yaml", "problem-based-packs",
}
GLOB_CHARS = set("*?[")


@dataclass
class Finding:
    rule_id: str
    path: str
    line: int
    level: str
    score: float
    message: str
    tools: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    suppressed: bool = False
    scored: bool = False

    @property
    def severity(self) -> str:
        return severity_label(self.score)

    @property
    def location(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path


def severity_label(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def normalize_uri(uri: str, base: str | None = None) -> str:
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        path = unquote(parsed.path)
        # file:///C:/x arrives as /C:/x; the leading slash is not part of a Windows path.
        if len(path) > 2 and path[0] == "/" and path[2] == ":":
            path = path[1:]
    else:
        path = unquote(uri)
    path = path.replace("\\", "/")
    if base and not path.startswith("/") and ":" not in path[:3]:
        path = f"{base.rstrip('/')}/{path}"
    return path.removeprefix("./")


def clean_rule_id(rule_id: str, rule: dict) -> str:
    """Strip the folder prefix Semgrep adds to rules from an absolute local config path.

    Left in place it puts the user's home folder into every row and pushes the part of the
    id that names the rule out of a shortened column.
    """
    help_uri = str(rule.get("helpUri") or "")
    if help_uri.startswith(REGISTRY_RULE_URL):
        registry_id = help_uri[len(REGISTRY_RULE_URL):].strip("/")
        if registry_id and (rule_id == registry_id or rule_id.endswith("." + registry_id)):
            return registry_id
    parts = rule_id.split(".")
    if len(parts) < 3 or not is_absolute_prefix(parts):
        return rule_id
    for index in range(2, len(parts) - 1):
        if parts[index] in REGISTRY_ROOTS:
            return ".".join(parts[index:])
    return parts[-1]


def is_absolute_prefix(parts: list[str]) -> bool:
    first = parts[0]
    is_drive = len(first) == 1 and first.isascii() and first.isupper()
    return is_drive or first in UNIX_ROOTS


def collect_rules(run: dict) -> tuple[dict[str, dict], list[dict]]:
    by_id: dict[str, dict] = {}
    driver = run.get("tool", {}).get("driver", {})
    driver_rules = driver.get("rules") or []
    components = [driver] + list(run.get("tool", {}).get("extensions") or [])
    for component in components:
        for rule in component.get("rules") or []:
            if "id" in rule:
                by_id.setdefault(rule["id"], rule)
    return by_id, driver_rules


def resolve_rule(result: dict, by_id: dict[str, dict], driver_rules: list[dict]) -> tuple[str, dict]:
    rule_ref = result.get("rule") or {}
    rule_id = result.get("ruleId") or rule_ref.get("id")
    index = result.get("ruleIndex", rule_ref.get("index"))
    rule: dict = {}
    if rule_id and rule_id in by_id:
        rule = by_id[rule_id]
    elif isinstance(index, int) and 0 <= index < len(driver_rules):
        rule = driver_rules[index]
        rule_id = rule_id or rule.get("id")
    if not rule_id:
        return "unknown-rule", rule
    return clean_rule_id(str(rule_id), rule), rule


def security_score(result: dict, rule: dict, level: str) -> tuple[float, bool]:
    """Return the score and whether it came from a security-severity property."""
    for source in (result.get("properties") or {}, rule.get("properties") or {}):
        raw = source.get("security-severity")
        if raw is not None:
            try:
                return float(raw), True
            except (TypeError, ValueError):
                pass
    return LEVEL_SCORE.get(level, 0.0), False


def cwe_ids(result: dict, rule: dict) -> list[str]:
    # Semgrep tags read "CWE-89: ...", CodeQL tags read "external/cwe/cwe-089".
    found: list[str] = []
    for source in (rule.get("properties") or {}, result.get("properties") or {}):
        for tag in source.get("tags") or []:
            for number in CWE_TAG.findall(str(tag)):
                cwe = f"CWE-{int(number)}"
                if cwe not in found:
                    found.append(cwe)
    return found


def message_text(result: dict, rule: dict, rule_id: str) -> str:
    message = result.get("message") or {}
    text = message.get("text") or message.get("markdown")
    if not text and message.get("id"):
        template = (rule.get("messageStrings") or {}).get(message["id"], {})
        text = template.get("text")
    if not text:
        text = (rule.get("shortDescription") or {}).get("text", "")
        raw_id = str(rule.get("id") or "")
        if raw_id and raw_id != rule_id:
            text = str(text).replace(raw_id, rule_id)
    return " ".join(str(text).split())


def first_location(result: dict, bases: dict[str, str]) -> tuple[str, int]:
    for location in result.get("locations") or []:
        physical = location.get("physicalLocation") or {}
        artifact = physical.get("artifactLocation") or {}
        uri = artifact.get("uri")
        if not uri:
            continue
        base = bases.get(artifact.get("uriBaseId", ""))
        line = (physical.get("region") or {}).get("startLine", 0)
        return normalize_uri(uri, base), int(line or 0)
    return "(no location)", 0


def base_uris(run: dict) -> dict[str, str]:
    bases: dict[str, str] = {}
    for name, value in (run.get("originalUriBaseIds") or {}).items():
        uri = value.get("uri") if isinstance(value, dict) else None
        # An absolute checkout path would make the report machine specific, and the
        # result URIs are already relative to the repository root.
        if uri and urlparse(uri).scheme != "file":
            bases[name] = uri
    return bases


def findings_from_sarif(document: dict) -> list[Finding]:
    findings: list[Finding] = []
    for run in document.get("runs") or []:
        tool = (run.get("tool", {}).get("driver", {}).get("name") or "unknown").strip()
        by_id, driver_rules = collect_rules(run)
        bases = base_uris(run)
        for result in run.get("results") or []:
            rule_id, rule = resolve_rule(result, by_id, driver_rules)
            default_level = (rule.get("defaultConfiguration") or {}).get("level", "warning")
            level = result.get("level") or default_level
            if level not in LEVEL_RANK:
                level = "warning"
            path, line = first_location(result, bases)
            suppressions = result.get("suppressions") or []
            score, scored = security_score(result, rule, level)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    path=path,
                    line=line,
                    level=level,
                    score=score,
                    message=message_text(result, rule, rule_id),
                    tools=[tool],
                    cwes=cwe_ids(result, rule),
                    suppressed=any(s.get("status", "accepted") == "accepted" for s in suppressions),
                    scored=scored,
                )
            )
    return findings


def tool_errors(document: dict) -> list[str]:
    """Execution problems the tools recorded. A crashed engine can still emit valid SARIF
    with zero results, so these must be surfaced rather than read as a clean scan."""
    errors: list[str] = []
    for run in document.get("runs") or []:
        tool = (run.get("tool", {}).get("driver", {}).get("name") or "unknown").strip()
        for invocation in run.get("invocations") or []:
            if invocation.get("executionSuccessful") is False:
                errors.append(f"{tool}: execution not successful")
            for notification in invocation.get("toolExecutionNotifications") or []:
                if notification.get("level", "warning") != "error":
                    continue
                text = " ".join(str((notification.get("message") or {}).get("text", "")).split())
                errors.append(f"{tool}: {shorten(text, 200)}")
    return errors


def merge(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str, int], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line)
        existing = merged.get(key)
        if existing is None:
            merged[key] = finding
            continue
        for tool in finding.tools:
            if tool not in existing.tools:
                existing.tools.append(tool)
        if finding.score > existing.score:
            existing.score = finding.score
            existing.scored = finding.scored
        for cwe in finding.cwes:
            if cwe not in existing.cwes:
                existing.cwes.append(cwe)
        if LEVEL_RANK[finding.level] > LEVEL_RANK[existing.level]:
            existing.level = finding.level
        existing.suppressed = existing.suppressed and finding.suppressed
    return sorted(
        merged.values(),
        key=lambda f: (-f.score, -LEVEL_RANK[f.level], f.path, f.line, f.rule_id),
    )


def expand_inputs(names: list[str]) -> list[Path]:
    """Turn arguments into SARIF paths: folders give their *.sarif files and glob patterns
    are expanded here, because PowerShell and cmd pass "*" through to the program."""
    paths: list[Path] = []
    seen: set[Path] = set()
    for name in names:
        candidate = Path(name)
        if candidate.is_dir():
            matches = sorted(candidate.glob("*.sarif"))
            if not matches:
                raise ValueError(f"{name}: no .sarif files in this folder")
        elif not candidate.exists() and GLOB_CHARS & set(name):
            matches = sorted(Path(match) for match in glob.glob(name, recursive=True))
            matches = [match for match in matches if match.is_file()]
            if not matches:
                raise ValueError(f"{name}: no SARIF files match this pattern")
        else:
            matches = [candidate]
        for match in matches:
            key = match.resolve()
            if key not in seen:
                seen.add(key)
                paths.append(match)
    return paths


def load_sarif(path: Path) -> dict:
    try:
        document = json.loads(path.read_bytes().decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{path}: cannot read SARIF ({error})") from error
    if not isinstance(document, dict) or not isinstance(document.get("runs"), list):
        raise ValueError(f"{path}: not a SARIF log (no 'runs' array)")
    return document


def shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def shorten_tail(text: str, width: int) -> str:
    """Rule ids and paths are most specific at the end, so cut from the front."""
    return text if len(text) <= width else "..." + text[len(text) - width + 3:]


def render_table(findings: list[Finding], message_width: int = 60) -> str:
    if not findings:
        return "No findings."
    headers = ["#", "severity", "level", "rule", "location", "tool", "message"]
    rows = [
        [
            str(number),
            finding.severity + (" (suppressed)" if finding.suppressed else ""),
            finding.level,
            shorten_tail(finding.rule_id, 50),
            shorten_tail(finding.location, 50),
            ", ".join(finding.tools),
            shorten(finding.message, message_width),
        ]
        for number, finding in enumerate(findings, start=1)
    ]
    widths = [max(len(row[i]) for row in rows + [headers]) for i in range(len(headers))]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(headers)).rstrip()]
    lines.append("  ".join("-" * width for width in widths))
    lines.extend("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in rows)
    return "\n".join(lines)


def md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(findings: list[Finding], sources: list[str], errors: list[str] | None = None) -> str:
    active = [f for f in findings if not f.suppressed]
    suppressed = [f for f in findings if f.suppressed]
    counts: dict[str, int] = {}
    for finding in active:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    order = ["critical", "high", "medium", "low", "info"]
    summary = ", ".join(f"{counts[name]} {name}" for name in order if counts.get(name)) or "none"

    lines = [
        "# Security scan triage",
        "",
        f"Sources: {', '.join(f'`{s}`' for s in sources)}",
        "",
        f"Findings: {len(active)} ({summary}). Suppressed in source: {len(suppressed)}.",
        "",
    ]
    if errors:
        lines += ["## Scan errors", "",
                  "These tools reported errors, so the results below may be incomplete.", ""]
        lines += [f"- {md_cell(error)}" for error in errors]
        lines.append("")
    lines += [
        "Fill the Triage column with `TP` (true positive), `FP` (false positive) or `?` (needs",
        "context), and give the reason in Notes. A finding is only closed with a reason.",
        "",
    ]
    lines.extend(_markdown_table(active))
    if suppressed:
        lines += ["", "## Suppressed in source", "",
                  "Review that each suppression still has a valid reason.", ""]
        lines.extend(_markdown_table(suppressed))
    return "\n".join(lines) + "\n"


def _markdown_table(findings: list[Finding]) -> list[str]:
    if not findings:
        return ["No findings."]
    lines = [
        "| # | Severity | Rule | CWE | Location | Message | Tool | Triage | Notes |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for number, finding in enumerate(findings, start=1):
        cells = [
            str(number),
            f"{finding.severity} ({finding.score:g})" if finding.scored else finding.severity,
            f"`{finding.rule_id}`",
            ", ".join(finding.cwes),
            f"`{finding.location}`",
            md_cell(shorten(finding.message, 160)),
            ", ".join(finding.tools),
            "",
            "",
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def should_fail(findings: list[Finding], threshold: str | None) -> bool:
    if threshold is None:
        return False
    minimum = LEVEL_RANK[threshold]
    return any(LEVEL_RANK[f.level] >= minimum for f in findings if not f.suppressed)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Merge SARIF files, deduplicate by rule, file and line, rank by severity, "
        "print a table and write a markdown triage report.",
    )
    parser.add_argument("sarif", nargs="+",
                        help="SARIF files, folders holding them, or glob patterns such as .scan/*.sarif")
    parser.add_argument("-o", "--output", default="security-report.md",
                        help="markdown report path (default: security-report.md)")
    parser.add_argument("--no-report", action="store_true", help="print the table only")
    parser.add_argument("--fail-on", choices=["error", "warning"],
                        help="exit 1 when an unsuppressed finding has this SARIF level or higher")
    parser.add_argument("--allow-tool-errors", action="store_true",
                        help="do not exit 3 when a tool recorded an execution error")
    parser.add_argument("--width", type=int, default=60, help="message column width in the table")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    findings: list[Finding] = []
    errors: list[str] = []
    try:
        paths = expand_inputs(args.sarif)
        for path in paths:
            document = load_sarif(path)
            findings.extend(findings_from_sarif(document))
            errors.extend(tool_errors(document))
    except ValueError as error:
        print(f"sarif_summary: {error}", file=sys.stderr)
        return 2

    merged = merge(findings)
    print(render_table(merged, args.width))
    if not args.no_report:
        report = render_markdown(merged, [path.as_posix() for path in paths], errors)
        Path(args.output).write_bytes(report.encode("utf-8"))
        print(f"\nReport written to {args.output}")
    for error in errors:
        print(f"sarif_summary: scan error: {error}", file=sys.stderr)
    if should_fail(merged, args.fail_on):
        return 1
    return 3 if errors and not args.allow_tool_errors else 0


if __name__ == "__main__":
    sys.exit(main())
