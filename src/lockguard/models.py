"""Core data models for lockguard-sql."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Severity levels ordered from lowest to highest."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @property
    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def weight(self) -> int:
        return {
            Severity.LOW: 5,
            Severity.MEDIUM: 15,
            Severity.HIGH: 30,
            Severity.CRITICAL: 45,
        }[self]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        normalized = value.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"Unknown severity {value!r}. Expected one of: {valid}") from exc


@dataclass(frozen=True)
class Suppression:
    """An inline suppression comment like ``-- lockguard: ignore LG001 reason: ...``."""

    line: int
    rules: frozenset[str]  # Empty set or {"*"} / {"ALL"} means suppress all rules
    reason: str = ""

    def matches(self, rule_id: str) -> bool:
        if not self.rules or "ALL" in self.rules or "*" in self.rules:
            return True
        return rule_id.upper() in self.rules


@dataclass
class Statement:
    """A single parsed SQL statement (from raw SQL or extracted from Python migrations)."""

    raw: str
    normalized: str
    line: int
    end_line: int
    source_kind: str = "sql"  # "sql", "alembic", "django"
    in_transaction: bool = False
    is_down: bool = False
    suppressions: list[Suppression] = field(default_factory=list)


@dataclass(frozen=True)
class RewritePhase:
    """One phase of a zero-downtime expand-and-contract migration plan."""

    title: str
    notes: str
    sql: str


@dataclass
class Finding:
    """A single migration risk finding."""

    rule_id: str
    title: str
    severity: Severity
    file_path: str
    line: int
    end_line: int
    statement: str
    message: str
    lock_mode: str = "NONE"
    blocks_reads: bool = False
    blocks_writes: bool = False
    rewrites_table: bool = False
    table: str | None = None
    rewrite_phases: list[RewritePhase] = field(default_factory=list)

    @property
    def badges(self) -> list[str]:
        badges: list[str] = []
        if self.blocks_reads:
            badges.append("BLOCKS READS")
        if self.blocks_writes:
            badges.append("BLOCKS WRITES")
        if self.rewrites_table:
            badges.append("REWRITES TABLE")
        return badges

    @property
    def rewrite_sql(self) -> str:
        if not self.rewrite_phases:
            return ""
        chunks: list[str] = []
        for idx, phase in enumerate(self.rewrite_phases, start=1):
            chunks.append(f"-- Phase {idx}: {phase.title}")
            if phase.notes:
                for line in phase.notes.splitlines():
                    chunks.append(f"--   {line}")
            chunks.append(phase.sql.strip())
            chunks.append("")
        return "\n".join(chunks).rstrip()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "file_path": self.file_path,
            "line": self.line,
            "end_line": self.end_line,
            "table": self.table,
            "lock_mode": self.lock_mode,
            "blocks_reads": self.blocks_reads,
            "blocks_writes": self.blocks_writes,
            "rewrites_table": self.rewrites_table,
            "message": self.message,
            "statement": self.statement,
            "rewrite_phases": [
                {"title": p.title, "notes": p.notes, "sql": p.sql}
                for p in self.rewrite_phases
            ],
        }


@dataclass
class FileReport:
    """Analysis result for a single migration file."""

    file_path: str
    source_kind: str
    statements_count: int
    findings: list[Finding] = field(default_factory=list)
    suppressed_count: int = 0
    error: str | None = None

    @property
    def risk_score(self) -> int:
        if not self.findings:
            return 0
        raw = sum(f.severity.weight for f in self.findings)
        # Boost slightly if any finding rewrites a table or blocks reads.
        if any(f.rewrites_table for f in self.findings):
            raw += 10
        if any(f.blocks_reads for f in self.findings):
            raw += 10
        return min(100, raw)

    @property
    def risk_grade(self) -> str:
        score = self.risk_score
        if score == 0:
            return "SAFE"
        if score < 25:
            return "LOW RISK"
        if score < 55:
            return "MODERATE"
        if score < 80:
            return "HIGH RISK"
        return "OUTAGE RISK"

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "source_kind": self.source_kind,
            "statements_count": self.statements_count,
            "risk_score": self.risk_score,
            "risk_grade": self.risk_grade,
            "suppressed_count": self.suppressed_count,
            "error": self.error,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class AnalysisSummary:
    """Aggregate report across all analyzed migration files."""

    dialect: str
    pg_version: int
    fail_on: Severity | None
    files: list[FileReport] = field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return sum(len(fr.findings) for fr in self.files)

    @property
    def total_suppressed(self) -> int:
        return sum(fr.suppressed_count for fr in self.files)

    @property
    def max_risk_score(self) -> int:
        if not self.files:
            return 0
        return max(fr.risk_score for fr in self.files)

    @property
    def should_fail(self) -> bool:
        if self.fail_on is None:
            return False
        for fr in self.files:
            for finding in fr.findings:
                if finding.severity >= self.fail_on:
                    return True
        return False

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.label: 0 for s in Severity}
        for fr in self.files:
            for finding in fr.findings:
                counts[finding.severity.label] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "dialect": self.dialect,
            "pg_version": self.pg_version,
            "fail_on": self.fail_on.label if self.fail_on else None,
            "files_analyzed": len(self.files),
            "total_findings": self.total_findings,
            "total_suppressed": self.total_suppressed,
            "max_risk_score": self.max_risk_score,
            "counts_by_severity": self.counts_by_severity(),
            "should_fail": self.should_fail,
            "files": [fr.to_dict() for fr in self.files],
        }
