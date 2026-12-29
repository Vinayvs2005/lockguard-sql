"""File discovery, inline suppression filtering, and analysis orchestration."""

from __future__ import annotations

import fnmatch
import subprocess
from pathlib import Path

from .config import LockGuardConfig
from .extractors import extract_statements_from_file
from .models import AnalysisSummary, FileReport, Finding, Severity, Statement
from .rules import evaluate_file_level_rules, evaluate_statement

_SUPPORTED_EXTENSIONS = {".sql", ".py"}


def _is_ignored(path: Path, root: Path, patterns: list[str]) -> bool:
    if not patterns:
        return False
    rel_candidates = [path.as_posix(), path.name]
    try:
        rel_candidates.append(path.relative_to(root).as_posix())
    except ValueError:
        pass
    for pattern in patterns:
        for cand in rel_candidates:
            if fnmatch.fnmatch(cand, pattern):
                return True
    return False


def get_changed_files(since_ref: str, cwd: Path | None = None) -> list[Path]:
    """Return paths added or modified relative to a git ref."""
    base = cwd or Path.cwd()
    cmd = ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{since_ref}...HEAD"]
    res = subprocess.run(cmd, cwd=base, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        # Fallback for single-ref diff against working tree
        res = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", since_ref],
            cwd=base,
            capture_output=True,
            text=True,
            check=False,
        )
    if res.returncode != 0:
        raise RuntimeError(f"git diff failed for ref {since_ref!r}: {res.stderr.strip()}")
    files: list[Path] = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        p = (base / line).resolve()
        if p.is_file() and p.suffix.lower() in _SUPPORTED_EXTENSIONS:
            files.append(p)
    return files


def discover_files(
    targets: list[str],
    config: LockGuardConfig,
    *,
    changed_since: str | None = None,
) -> list[Path]:
    """Discover candidate migration files from paths or a git diff ref."""
    root = Path.cwd().resolve()
    discovered: list[Path] = []
    seen: set[Path] = set()

    def add_if_valid(p: Path) -> None:
        resolved = p.resolve()
        if resolved in seen or not resolved.is_file():
            return
        if resolved.suffix.lower() not in _SUPPORTED_EXTENSIONS:
            return
        if _is_ignored(resolved, root, config.ignore_paths):
            return
        # Skip non-migration .py files during directory scans unless explicitly named.
        if resolved.suffix.lower() == ".py":
            parts = {part.lower() for part in resolved.parts}
            if not (parts & {"migrations", "versions", "alembic", "examples"}):
                return
        seen.add(resolved)
        discovered.append(resolved)

    if changed_since:
        for changed in get_changed_files(changed_since, cwd=root):
            add_if_valid(changed)
        return sorted(discovered)

    for raw in targets:
        target = Path(raw)
        if target.is_file():
            resolved = target.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(resolved)
        elif target.is_dir():
            for child in sorted(target.rglob("*")):
                if any(part.startswith(".") or part in {"__pycache__", "node_modules", ".venv", "venv"} for part in child.parts):
                    continue
                add_if_valid(child)
        else:
            raise FileNotFoundError(f"Path not found: {raw}")

    return sorted(discovered)


def _is_suppressed(finding: Finding, stmt: Statement | None, all_stmts: list[Statement]) -> bool:
    if stmt is not None:
        if any(sup.matches(finding.rule_id) for sup in stmt.suppressions):
            return True
    # Also check file-level suppressions attached to the first statement.
    for candidate in all_stmts:
        for sup in candidate.suppressions:
            if sup.line == 1 and sup.matches(finding.rule_id) and "FILE" in sup.reason.upper():
                return True
    return False


def analyze_file(path: Path, config: LockGuardConfig, *, display_path: str | None = None) -> FileReport:
    """Analyze a single migration file and return a ``FileReport``."""
    shown = display_path or _display_path(path)
    try:
        source_kind, statements = extract_statements_from_file(path, include_down=config.include_down)
    except Exception as exc:  # pragma: no cover - defensive guard for malformed files
        return FileReport(
            file_path=shown,
            source_kind="unknown",
            statements_count=0,
            error=str(exc),
        )

    if source_kind == "unknown":
        return FileReport(file_path=shown, source_kind=source_kind, statements_count=0)

    disabled = {r.upper() for r in config.disable_rules}
    ignore_tables = set(config.ignore_tables)
    raw_findings: list[tuple[Finding, Statement | None]] = []

    for stmt in statements:
        for finding in evaluate_statement(
            stmt,
            file_path=shown,
            dialect=config.dialect,
            pg_version=config.pg_version,
            ignore_tables=ignore_tables,
        ):
            raw_findings.append((finding, stmt))

    stmt_by_line = {s.line: s for s in statements}
    for finding in evaluate_file_level_rules(
        statements,
        file_path=shown,
        dialect=config.dialect,
        require_lock_timeout=config.require_lock_timeout,
    ):
        raw_findings.append((finding, stmt_by_line.get(finding.line)))

    kept: list[Finding] = []
    suppressed = 0
    for finding, stmt in raw_findings:
        if finding.rule_id.upper() in disabled:
            continue
        if _is_suppressed(finding, stmt, statements):
            suppressed += 1
            continue
        kept.append(finding)

    kept.sort(key=lambda f: (f.line, -int(f.severity), f.rule_id))
    return FileReport(
        file_path=shown,
        source_kind=source_kind,
        statements_count=len(statements),
        findings=kept,
        suppressed_count=suppressed,
    )


def _display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def analyze_paths(
    targets: list[str],
    config: LockGuardConfig,
    *,
    changed_since: str | None = None,
) -> AnalysisSummary:
    """Analyze multiple files/directories and return an ``AnalysisSummary``."""
    files = discover_files(targets, config, changed_since=changed_since)
    fail_on = None if config.fail_on.lower() == "none" else Severity.parse(config.fail_on)
    summary = AnalysisSummary(
        dialect=config.dialect,
        pg_version=config.pg_version,
        fail_on=fail_on,
    )
    for path in files:
        report = analyze_file(path, config)
        if report.source_kind != "unknown":
            summary.files.append(report)
    return summary
