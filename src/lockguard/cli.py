"""Command-line interface for lockguard-sql."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_file, analyze_paths
from .config import DEFAULT_CONFIG_TEMPLATE, load_config
from .formatters import (
    format_json,
    format_markdown,
    format_rewrite_plan,
    format_rules,
    format_sarif,
    format_text,
)


def _write_github_outputs(risk_score: int, findings_count: int) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if not gh_out:
        return
    try:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"risk_score={risk_score}\n")
            fh.write(f"findings_count={findings_count}\n")
    except OSError:
        pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockguard",
        description="Offline zero-downtime SQL migration risk analyzer & expand-and-contract rewrite generator.",
    )
    parser.add_argument("--version", action="version", version=f"lockguard-sql {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # check
    p_check = sub.add_parser("check", help="Analyze SQL, Alembic, Django, or Prisma migration files.")
    p_check.add_argument("paths", nargs="*", default=["."], help="Files or directories to analyze (default: .)")
    p_check.add_argument("--dialect", choices=["postgres", "mysql"], help="SQL dialect override")
    p_check.add_argument("--pg-version", type=int, help="Target PostgreSQL major version (default: 15)")
    p_check.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "none"],
        help="Exit with status 1 when a finding meets or exceeds this severity",
    )
    p_check.add_argument(
        "--format",
        choices=["text", "json", "sarif", "markdown"],
        default="text",
        help="Output format (default: text)",
    )
    p_check.add_argument("--changed-since", help="Only analyze migrations added/modified since this git ref")
    p_check.add_argument("--output", "-o", help="Write report to a file instead of stdout")
    p_check.add_argument("--config", help="Explicit path to .lockguard.toml or pyproject.toml")
    p_check.add_argument("--disable", help="Comma-separated rule IDs to disable (e.g. LG013,LG018)")
    p_check.add_argument("--no-lock-timeout", action="store_true", help="Disable LG013 lock_timeout requirement")
    p_check.add_argument("--include-down", action="store_true", help="Also analyze down/rollback sections")
    p_check.add_argument("--no-color", action="store_true", help="Disable ANSI color codes in text output")

    # rewrite
    p_rewrite = sub.add_parser("rewrite", help="Generate a safe expand-and-contract SQL plan for a migration file.")
    p_rewrite.add_argument("file", help="Path to migration file")
    p_rewrite.add_argument("--dialect", choices=["postgres", "mysql"], help="SQL dialect override")
    p_rewrite.add_argument("--pg-version", type=int, help="Target PostgreSQL major version")
    p_rewrite.add_argument("--output", "-o", help="Write generated SQL plan to file")
    p_rewrite.add_argument("--config", help="Explicit path to .lockguard.toml or pyproject.toml")

    # rules
    p_rules = sub.add_parser("rules", help="List all built-in migration safety rules.")
    p_rules.add_argument("--format", choices=["text", "json", "markdown"], default="text")

    # init
    p_init = sub.add_parser("init", help="Create a starter .lockguard.toml config file in the current directory.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing .lockguard.toml")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        print(format_rules(args.format))
        return 0

    if args.command == "init":
        target = Path(".lockguard.toml")
        if target.exists() and not args.force:
            print(f"Error: {target} already exists. Use --force to overwrite.", file=sys.stderr)
            return 2
        target.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
        print(f"Created {target}. Customize dialect/pg_version/ignore_paths and run `lockguard check`.")
        return 0

    try:
        config = load_config(args.config)
    except Exception as exc:
        print(f"Error loading config: {exc}", file=sys.stderr)
        return 2

    if args.dialect:
        config.dialect = args.dialect
    if args.pg_version is not None:
        config.pg_version = args.pg_version

    if args.command == "rewrite":
        path = Path(args.file)
        if not path.is_file():
            print(f"Error: File not found: {args.file}", file=sys.stderr)
            return 2
        report = analyze_file(path, config)
        plan = format_rewrite_plan(report, dialect=config.dialect, pg_version=config.pg_version)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(plan, encoding="utf-8")
            print(f"Wrote rewrite plan to {out_path}")
        else:
            print(plan, end="")
        return 0

    # check command
    if args.fail_on:
        config.fail_on = args.fail_on
    if args.no_lock_timeout:
        config.require_lock_timeout = False
    if args.include_down:
        config.include_down = True
    if args.disable:
        extra = [r.strip().upper() for r in args.disable.split(",") if r.strip()]
        config.disable_rules = list(dict.fromkeys([*config.disable_rules, *extra]))

    try:
        summary = analyze_paths(args.paths, config, changed_since=args.changed_since)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = format_json(summary)
    elif args.format == "sarif":
        rendered = format_sarif(summary)
    elif args.format == "markdown":
        rendered = format_markdown(summary)
    else:
        rendered = format_text(summary, color=(False if args.no_color else None))

    _write_github_outputs(summary.max_risk_score, summary.total_findings)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 1 if summary.should_fail else 0
