"""Output formatters: colorized text, JSON, SARIF 2.1.0, Markdown, and rewrite plans."""

from __future__ import annotations

import json
import os
import sys
from typing import TextIO

from . import __version__
from .models import AnalysisSummary, FileReport, Finding, Severity
from .rules import RULE_CATALOG


def _use_color(stream: TextIO | None = None) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    target = stream or sys.stdout
    return hasattr(target, "isatty") and target.isatty()


class _Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def red(self, text: str) -> str:
        return self._wrap("31;1", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33;1", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32;1", text)

    def magenta(self, text: str) -> str:
        return self._wrap("35;1", text)

    def severity(self, sev: Severity, text: str) -> str:
        if sev == Severity.CRITICAL:
            return self.red(text)
        if sev == Severity.HIGH:
            return self.magenta(text)
        if sev == Severity.MEDIUM:
            return self.yellow(text)
        return self.cyan(text)

    def score_bar(self, score: int, width: int = 12) -> str:
        filled = round((score / 100) * width)
        bar = "█" * filled + "░" * (width - filled)
        if score == 0:
            return self.green(bar)
        if score < 55:
            return self.yellow(bar)
        return self.red(bar)


def _truncate(text: str, limit: int = 120) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def format_text(summary: AnalysisSummary, *, color: bool | None = None, show_rewrites: bool = True) -> str:
    pal = _Palette(_use_color() if color is None else color)
    lines: list[str] = []

    if not summary.files:
        lines.append(pal.green("✓ No migration files to analyze."))
        return "\n".join(lines)

    for fr in summary.files:
        bar = pal.score_bar(fr.risk_score)
        grade_color = pal.green if fr.risk_score == 0 else (pal.yellow if fr.risk_score < 55 else pal.red)
        header = (
            f"{pal.bold(fr.file_path)} "
            f"{pal.dim(f'[{fr.source_kind}, {fr.statements_count} stmts]')}  "
            f"{bar} {grade_color(f'{fr.risk_score}/100 ({fr.risk_grade})')}"
        )
        lines.append(header)

        if fr.error:
            lines.append(f"  {pal.red('ERROR')} Failed to parse: {fr.error}")
            lines.append("")
            continue

        if not fr.findings:
            extra = f" ({fr.suppressed_count} suppressed)" if fr.suppressed_count else ""
            lines.append(f"  {pal.green('✓ Zero downtime risks detected')}{pal.dim(extra)}")
            lines.append("")
            continue

        for f in fr.findings:
            sev_badge = pal.severity(f.severity, f"{f.severity.label:<8}")
            badges = " ".join(f"[{b}]" for b in f.badges)
            badge_str = f" {pal.yellow(badges)}" if badges else ""
            lines.append(
                f"  {sev_badge} {pal.bold(f.rule_id)} {pal.dim(f'line {f.line}')}  "
                f"{f.title}{badge_str}"
            )
            lines.append(f"           {pal.dim('lock:')} {f.lock_mode}  {pal.dim('|')}  {f.message}")
            lines.append(f"           {pal.dim('sql :')} {pal.cyan(_truncate(f.statement))}")
            if show_rewrites and f.rewrite_phases:
                first_hint = f.rewrite_phases[0].title
                lines.append(
                    f"           {pal.green('fix :')} {first_hint} "
                    f"{pal.dim(f'(run `lockguard rewrite {fr.file_path}` for full SQL plan)')}"
                )
            lines.append("")

    counts = summary.counts_by_severity()
    parts = [f"{counts[s.label]} {s.label.lower()}" for s in reversed(Severity) if counts[s.label] > 0]
    breakdown = ", ".join(parts) if parts else "0 issues"
    sup_note = f", {summary.total_suppressed} suppressed" if summary.total_suppressed else ""
    lines.append(pal.dim("─" * 72))
    status = pal.red("FAILED") if summary.should_fail else pal.green("PASSED")
    fail_label = summary.fail_on.label.lower() if summary.fail_on else "none"
    target = f"{summary.dialect} (pg {summary.pg_version})" if summary.dialect == "postgres" else summary.dialect
    lines.append(
        f"{status}  {len(summary.files)} file(s) scanned · {breakdown}{sup_note} · "
        f"dialect={target} · fail-on={fail_label}"
    )
    return "\n".join(lines)


def format_json(summary: AnalysisSummary) -> str:
    return json.dumps(summary.to_dict(), indent=2)


def format_sarif(summary: AnalysisSummary) -> str:
    """Format analysis results as valid SARIF 2.1.0 for GitHub Code Scanning."""
    rules_used: dict[str, dict] = {}
    results: list[dict] = []

    for fr in summary.files:
        for f in fr.findings:
            if f.rule_id not in rules_used:
                meta = RULE_CATALOG.get(f.rule_id)
                rules_used[f.rule_id] = {
                    "id": f.rule_id,
                    "name": (meta.title if meta else f.title).replace(" ", ""),
                    "shortDescription": {"text": meta.title if meta else f.title},
                    "fullDescription": {"text": meta.summary if meta else f.message},
                    "help": {
                        "text": f.rewrite_sql or f.message,
                        "markdown": (
                            f"{f.message}\n\n```sql\n{f.rewrite_sql}\n```"
                            if f.rewrite_sql
                            else f.message
                        ),
                    },
                    "defaultConfiguration": {"level": f.severity.sarif_level},
                    "properties": {
                        "tags": ["database", "migrations", "zero-downtime", "sql"],
                        "lock_mode": f.lock_mode,
                    },
                }

            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": f.severity.sarif_level,
                    "message": {"text": f"{f.message} (lock: {f.lock_mode})"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": fr.file_path},
                                "region": {
                                    "startLine": max(1, f.line),
                                    "endLine": max(1, f.end_line),
                                },
                            }
                        }
                    ],
                }
            )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lockguard-sql",
                        "version": __version__,
                        "informationUri": "https://github.com/Vinayvs2005/lockguard-sql",
                        "rules": list(rules_used.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_markdown(summary: AnalysisSummary) -> str:
    """Format a PR-comment-friendly Markdown summary with collapsible rewrite plans."""
    lines: list[str] = []
    icon = "❌" if summary.should_fail else "✅"
    lines.append(f"### {icon} lockguard-sql Migration Risk Report")
    lines.append("")
    counts = summary.counts_by_severity()
    dialect_label = f"`{summary.dialect}` (PG {summary.pg_version})" if summary.dialect == "postgres" else f"`{summary.dialect}`"
    lines.append(
        f"**Dialect:** {dialect_label} · "
        f"**Files:** `{len(summary.files)}` · "
        f"**Max Risk:** `{summary.max_risk_score}/100` · "
        f"**Findings:** {counts['CRITICAL']} critical, {counts['HIGH']} high, "
        f"{counts['MEDIUM']} medium, {counts['LOW']} low"
    )
    lines.append("")

    all_findings: list[tuple[FileReport, Finding]] = [
        (fr, f) for fr in summary.files for f in fr.findings
    ]
    if not all_findings:
        lines.append("> All analyzed migrations look safe for zero-downtime deployment.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | Location | Lock Mode | Impact | Issue |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for fr, f in all_findings:
        impact = ", ".join(f.badges) or "None"
        msg = f.message.replace("|", "\\|")
        lines.append(
            f"| **{f.severity.label}** | `{f.rule_id}` | `{fr.file_path}:{f.line}` | "
            f"`{f.lock_mode}` | {impact} | {msg} |"
        )

    lines.append("")
    lines.append("<details>")
    lines.append("<summary>Suggested zero-downtime expand-and-contract SQL rewrites</summary>")
    lines.append("")
    for fr, f in all_findings:
        if not f.rewrite_sql:
            continue
        lines.append(f"#### `{f.rule_id}` — `{fr.file_path}:{f.line}` ({f.title})")
        lines.append("```sql")
        lines.append(f.rewrite_sql)
        lines.append("```")
        lines.append("")
    lines.append("</details>")
    return "\n".join(lines)


def format_rewrite_plan(report: FileReport, *, dialect: str, pg_version: int) -> str:
    """Format a complete copy-paste-ready safe migration plan for one file."""
    out: list[str] = [
        "-- =====================================================================",
        f"-- lockguard-sql v{__version__} — Zero-Downtime Rewrite Plan",
        f"-- Source  : {report.file_path}",
        f"-- Dialect : {dialect} (PostgreSQL target: {pg_version})",
        f"-- Risk    : {report.risk_score}/100 ({report.risk_grade})",
        "-- =====================================================================",
        "",
    ]
    if not report.findings:
        out.append("-- ✓ No blocking risks found. Original migration is safe to run as-is.")
        return "\n".join(out)

    for idx, f in enumerate(report.findings, start=1):
        out.append(f"-- ---------------------------------------------------------------------")
        out.append(f"-- [{idx}] {f.rule_id} ({f.severity.label}) — {f.title} (line {f.line})")
        out.append(f"-- Lock mode: {f.lock_mode}")
        if f.badges:
            out.append(f"-- Impact   : {', '.join(f.badges)}")
        out.append(f"-- Original : {f.statement}")
        out.append(f"-- ---------------------------------------------------------------------")
        if f.rewrite_sql:
            out.append(f.rewrite_sql)
        else:
            out.append(f"-- {f.message}")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def format_rules(fmt: str = "text") -> str:
    if fmt == "json":
        payload = [
            {
                "rule_id": meta.rule_id,
                "title": meta.title,
                "severity": meta.severity.label,
                "dialects": list(meta.dialects),
                "lock_mode": meta.lock_mode,
                "summary": meta.summary,
            }
            for meta in RULE_CATALOG.values()
        ]
        return json.dumps(payload, indent=2)

    if fmt == "markdown":
        lines = [
            "| Rule | Severity | Dialects | Lock Mode | Description |",
            "| --- | --- | --- | --- | --- |",
        ]
        for meta in RULE_CATALOG.values():
            dialects = ", ".join(meta.dialects)
            lines.append(
                f"| `{meta.rule_id}` | {meta.severity.label} | {dialects} | "
                f"`{meta.lock_mode}` | {meta.summary} |"
            )
        return "\n".join(lines)

    lines = [f"{'RULE':<7} {'SEVERITY':<9} {'DIALECTS':<16} {'LOCK MODE':<20} TITLE"]
    lines.append("-" * 92)
    for meta in RULE_CATALOG.values():
        dialects = ",".join(meta.dialects)
        lines.append(
            f"{meta.rule_id:<7} {meta.severity.label:<9} {dialects:<16} {meta.lock_mode:<20} {meta.title}"
        )
    return "\n".join(lines)
