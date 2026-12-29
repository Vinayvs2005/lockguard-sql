"""Comprehensive unit and CLI tests for lockguard-sql."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from lockguard.analyzer import analyze_file, analyze_paths
from lockguard.cli import main
from lockguard.config import LockGuardConfig, load_config
from lockguard.formatters import format_json, format_markdown, format_rewrite_plan, format_sarif, format_text
from lockguard.rules import RULE_CATALOG
from lockguard.sql_parser import split_sql_statements


def _rule_ids_for_sql(
    sql: str,
    *,
    dialect: str = "postgres",
    pg_version: int = 15,
    require_lock_timeout: bool = False,
    include_down: bool = False,
    ignore_tables: list[str] | None = None,
) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "001_test.sql"
        p.write_text(sql, encoding="utf-8")
        cfg = LockGuardConfig(
            dialect=dialect,
            pg_version=pg_version,
            require_lock_timeout=require_lock_timeout,
            include_down=include_down,
            ignore_tables=ignore_tables or [],
        )
        report = analyze_file(p, cfg)
        return [f.rule_id for f in report.findings]


class TestSqlParser(unittest.TestCase):
    def test_splits_statements_ignoring_semicolons_in_strings_and_comments(self) -> None:
        sql = """
        -- semicolon in comment; should not split
        INSERT INTO logs(msg) VALUES ('hello; world'); /* block; comment */
        DO $$
        BEGIN
            RAISE NOTICE 'inside dollar quote;';
        END $$;
        CREATE INDEX CONCURRENTLY idx_a ON a (b);
        """
        stmts = split_sql_statements(sql)
        self.assertEqual(len(stmts), 3)
        self.assertTrue(stmts[0].normalized.startswith("INSERT INTO logs"))
        self.assertTrue(stmts[1].normalized.startswith("DO $$"))
        self.assertTrue(stmts[2].normalized.startswith("CREATE INDEX CONCURRENTLY"))
        self.assertEqual(stmts[2].line, 8)

    def test_tracks_transaction_blocks(self) -> None:
        sql = """
        BEGIN;
        CREATE INDEX CONCURRENTLY idx_x ON orders (user_id);
        COMMIT;
        CREATE INDEX CONCURRENTLY idx_y ON orders (status);
        """
        stmts = split_sql_statements(sql)
        self.assertEqual(len(stmts), 4)
        self.assertFalse(stmts[0].in_transaction)
        self.assertTrue(stmts[1].in_transaction)
        self.assertTrue(stmts[2].in_transaction)
        self.assertFalse(stmts[3].in_transaction)

    def test_skips_goose_down_section_by_default(self) -> None:
        sql = """
        -- +goose Up
        ALTER TABLE users ADD COLUMN nickname text;
        -- +goose Down
        DROP TABLE users;
        """
        up_only = split_sql_statements(sql, include_down=False)
        with_down = split_sql_statements(sql, include_down=True)
        self.assertEqual(len(up_only), 1)
        self.assertEqual(len(with_down), 2)
        self.assertTrue(with_down[1].is_down)

    def test_parses_inline_suppressions(self) -> None:
        sql = """
        -- lockguard: ignore LG001 reason: small lookup table
        CREATE INDEX idx_small ON tiny_lookup (code);
        """
        rules = _rule_ids_for_sql(sql, require_lock_timeout=False)
        self.assertEqual(rules, [])

    def test_file_level_ignore_suppresses_all(self) -> None:
        sql = """
        -- lockguard-ignore-file
        CREATE INDEX idx_a ON orders (a);
        DROP TABLE legacy;
        """
        rules = _rule_ids_for_sql(sql, require_lock_timeout=True)
        self.assertEqual(rules, [])


class TestRulesPostgres(unittest.TestCase):
    def test_lg001_create_index_and_safe_concurrent(self) -> None:
        self.assertIn("LG001", _rule_ids_for_sql("CREATE INDEX idx_a ON orders (user_id);"))
        self.assertNotIn("LG001", _rule_ids_for_sql("CREATE INDEX CONCURRENTLY idx_a ON orders (user_id);"))

    def test_lg002_drop_index(self) -> None:
        self.assertIn("LG002", _rule_ids_for_sql("DROP INDEX idx_a;"))
        self.assertNotIn("LG002", _rule_ids_for_sql("DROP INDEX CONCURRENTLY idx_a;"))

    def test_lg003_add_column_not_null_without_default(self) -> None:
        rules = _rule_ids_for_sql("ALTER TABLE orders ADD COLUMN code text NOT NULL;")
        self.assertIn("LG003", rules)

    def test_lg004_volatile_default_and_pg_version(self) -> None:
        # Static default is safe on PG 11+
        self.assertNotIn(
            "LG004",
            _rule_ids_for_sql("ALTER TABLE orders ADD COLUMN active boolean NOT NULL DEFAULT true;", pg_version=15),
        )
        # Static default rewrites on PG 10
        self.assertIn(
            "LG004",
            _rule_ids_for_sql("ALTER TABLE orders ADD COLUMN active boolean NOT NULL DEFAULT true;", pg_version=10),
        )
        # Volatile default ALWAYS rewrites even on PG 16
        self.assertIn(
            "LG004",
            _rule_ids_for_sql("ALTER TABLE orders ADD COLUMN token uuid DEFAULT gen_random_uuid();", pg_version=16),
        )

    def test_lg005_foreign_key_not_valid(self) -> None:
        self.assertIn(
            "LG005",
            _rule_ids_for_sql("ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id);"),
        )
        self.assertNotIn(
            "LG005",
            _rule_ids_for_sql("ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID;"),
        )

    def test_lg006_check_constraint_not_valid(self) -> None:
        self.assertIn("LG006", _rule_ids_for_sql("ALTER TABLE orders ADD CONSTRAINT ck_amt CHECK (amount > 0);"))
        self.assertNotIn(
            "LG006",
            _rule_ids_for_sql("ALTER TABLE orders ADD CONSTRAINT ck_amt CHECK (amount > 0) NOT VALID;"),
        )

    def test_lg007_unique_constraint_using_index(self) -> None:
        self.assertIn("LG007", _rule_ids_for_sql("ALTER TABLE users ADD CONSTRAINT uq_email UNIQUE (email);"))
        self.assertNotIn(
            "LG007",
            _rule_ids_for_sql("ALTER TABLE users ADD CONSTRAINT uq_email UNIQUE USING INDEX idx_uq_email;"),
        )

    def test_lg008_alter_column_type(self) -> None:
        self.assertIn("LG008", _rule_ids_for_sql("ALTER TABLE orders ALTER COLUMN amount TYPE numeric(18, 4);"))

    def test_lg009_set_not_null(self) -> None:
        self.assertIn("LG009", _rule_ids_for_sql("ALTER TABLE orders ALTER COLUMN currency SET NOT NULL;"))

    def test_lg010_destructive_ops(self) -> None:
        self.assertIn("LG010", _rule_ids_for_sql("DROP TABLE temp_orders;"))
        self.assertIn("LG010", _rule_ids_for_sql("ALTER TABLE orders DROP COLUMN old_col;"))
        self.assertIn("LG010", _rule_ids_for_sql("TRUNCATE TABLE audit_logs;"))

    def test_lg011_renames(self) -> None:
        self.assertIn("LG011", _rule_ids_for_sql("ALTER TABLE orders RENAME COLUMN total TO amount;"))
        self.assertIn("LG011", _rule_ids_for_sql("ALTER TABLE orders RENAME TO customer_orders;"))

    def test_lg012_concurrently_in_transaction(self) -> None:
        sql = "BEGIN;\nCREATE INDEX CONCURRENTLY idx_a ON orders (id);\nCOMMIT;"
        self.assertIn("LG012", _rule_ids_for_sql(sql))

    def test_lg013_lock_timeout_guard(self) -> None:
        self.assertIn(
            "LG013",
            _rule_ids_for_sql("ALTER TABLE orders ADD COLUMN note text;", require_lock_timeout=True),
        )
        self.assertNotIn(
            "LG013",
            _rule_ids_for_sql("SET lock_timeout = '2s';\nALTER TABLE orders ADD COLUMN note text;", require_lock_timeout=True),
        )

    def test_lg014_maintenance_ops(self) -> None:
        self.assertIn("LG014", _rule_ids_for_sql("VACUUM FULL orders;"))
        self.assertIn("LG014", _rule_ids_for_sql("CLUSTER orders;"))
        self.assertIn("LG014", _rule_ids_for_sql("REINDEX TABLE orders;"))
        self.assertNotIn("LG014", _rule_ids_for_sql("REINDEX TABLE CONCURRENTLY orders;"))

    def test_lg015_unbounded_update_delete(self) -> None:
        self.assertIn("LG015", _rule_ids_for_sql("UPDATE orders SET status = 'done';"))
        self.assertNotIn("LG015", _rule_ids_for_sql("UPDATE orders SET status = 'done' WHERE id = 1;"))
        self.assertIn("LG015", _rule_ids_for_sql("DELETE FROM orders;"))
        self.assertNotIn("LG015", _rule_ids_for_sql("DELETE FROM orders WHERE created_at < now();"))

    def test_lg016_primary_key_and_generated_stored(self) -> None:
        self.assertIn("LG016", _rule_ids_for_sql("ALTER TABLE orders ADD COLUMN pk_id uuid PRIMARY KEY;"))
        self.assertIn(
            "LG016",
            _rule_ids_for_sql("ALTER TABLE orders ADD COLUMN total numeric GENERATED ALWAYS AS (qty * price) STORED;"),
        )

    def test_lg018_chained_alter_table(self) -> None:
        sql = "ALTER TABLE orders ADD COLUMN a text, ADD COLUMN b text;"
        self.assertIn("LG018", _rule_ids_for_sql(sql))

    def test_ignore_tables_skips_configured_table(self) -> None:
        rules = _rule_ids_for_sql(
            "CREATE INDEX idx_c ON countries (iso);",
            ignore_tables=["countries"],
        )
        self.assertEqual(rules, [])


class TestMySQLRules(unittest.TestCase):
    def test_mysql_online_ddl_checks(self) -> None:
        self.assertIn("LG001", _rule_ids_for_sql("CREATE INDEX idx_email ON users (email);", dialect="mysql"))
        self.assertNotIn(
            "LG001",
            _rule_ids_for_sql("CREATE INDEX idx_email ON users (email) ALGORITHM=INPLACE, LOCK=NONE;", dialect="mysql"),
        )
        self.assertIn("LG017", _rule_ids_for_sql("ALTER TABLE users ADD COLUMN bio text;", dialect="mysql"))
        self.assertIn(
            "LG017",
            _rule_ids_for_sql("ALTER TABLE users ADD COLUMN bio text ALGORITHM=COPY, LOCK=EXCLUSIVE;", dialect="mysql"),
        )
        self.assertNotIn(
            "LG017",
            _rule_ids_for_sql("ALTER TABLE users ADD COLUMN bio text ALGORITHM=INSTANT, LOCK=NONE;", dialect="mysql"),
        )
        self.assertIn("LG011", _rule_ids_for_sql("RENAME TABLE old_u TO new_u;", dialect="mysql"))


class TestPythonMigrationExtractors(unittest.TestCase):
    def test_alembic_sample(self) -> None:
        cfg = LockGuardConfig(dialect="postgres", require_lock_timeout=False)
        report = analyze_file(ROOT / "examples" / "alembic_sample.py", cfg)
        self.assertEqual(report.source_kind, "alembic")
        found = {f.rule_id for f in report.findings}
        self.assertTrue({"LG001", "LG003", "LG008"}.issubset(found))

    def test_django_sample(self) -> None:
        cfg = LockGuardConfig(dialect="postgres", require_lock_timeout=False)
        report = analyze_file(ROOT / "examples" / "django_sample.py", cfg)
        self.assertEqual(report.source_kind, "django")
        found = {f.rule_id for f in report.findings}
        self.assertTrue({"LG001", "LG003", "LG011"}.issubset(found))


class TestFormattersAndCLI(unittest.TestCase):
    def test_safe_example_passes_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["check", str(ROOT / "examples" / "safe_postgres.sql"), "--fail-on", "low", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("SAFE", buf.getvalue())
        self.assertIn("PASSED", buf.getvalue())

    def test_unsafe_example_fails_cli_and_emits_valid_sarif_and_json(self) -> None:
        # JSON output
        buf_json = io.StringIO()
        with redirect_stdout(buf_json):
            code = main(["check", str(ROOT / "examples" / "unsafe_postgres.sql"), "--format", "json", "--fail-on", "high"])
        self.assertEqual(code, 1)
        payload = json.loads(buf_json.getvalue())
        self.assertGreaterEqual(payload["total_findings"], 6)
        self.assertTrue(payload["should_fail"])

        # SARIF output
        buf_sarif = io.StringIO()
        with redirect_stdout(buf_sarif):
            code = main(["check", str(ROOT / "examples" / "unsafe_postgres.sql"), "--format", "sarif", "--fail-on", "none"])
        self.assertEqual(code, 0)
        sarif = json.loads(buf_sarif.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "lockguard-sql")
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)

        # Markdown output
        buf_md = io.StringIO()
        with redirect_stdout(buf_md):
            code = main(["check", str(ROOT / "examples" / "unsafe_postgres.sql"), "--format", "markdown", "--fail-on", "none"])
        self.assertEqual(code, 0)
        self.assertIn("<details>", buf_md.getvalue())
        self.assertIn("LG001", buf_md.getvalue())

    def test_rewrite_subcommand_generates_expand_contract_plan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["rewrite", str(ROOT / "examples" / "unsafe_postgres.sql")])
        self.assertEqual(code, 0)
        text = buf.getvalue()
        self.assertIn("Zero-Downtime Rewrite Plan", text)
        self.assertIn("CREATE INDEX CONCURRENTLY", text)
        self.assertIn("NOT VALID", text)
        self.assertIn("VALIDATE CONSTRAINT", text)

    def test_rules_subcommand_lists_all_rules(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["rules", "--format", "json"])
        self.assertEqual(code, 0)
        rules = json.loads(buf.getvalue())
        self.assertEqual(len(rules), len(RULE_CATALOG))

    def test_init_and_config_loading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(main(["init"]), 0)
                cfg = load_config(start_dir=Path(tmp))
                self.assertEqual(cfg.dialect, "postgres")
                # Second init without --force returns exit 2
                err = io.StringIO()
                with redirect_stderr(err):
                    self.assertEqual(main(["init"]), 2)
            finally:
                os.chdir(old_cwd)

    def test_git_changed_since_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            legacy = repo / "001_legacy.sql"
            legacy.write_text("CREATE INDEX idx_old ON old_tbl (a);\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "legacy"], cwd=repo, check=True, capture_output=True)

            # Add a safe migration after main
            new_mig = repo / "002_safe.sql"
            new_mig.write_text(
                "SET lock_timeout = '2s';\nCREATE INDEX CONCURRENTLY idx_new ON orders (a);\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "002_safe.sql"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "safe migration"], cwd=repo, check=True, capture_output=True)

            old_cwd = os.getcwd()
            os.chdir(repo)
            try:
                cfg = LockGuardConfig(dialect="postgres", fail_on="high")
                summary = analyze_paths(["."], cfg, changed_since="HEAD~1")
                self.assertEqual(len(summary.files), 1)
                self.assertEqual(summary.files[0].file_path, "002_safe.sql")
                self.assertEqual(summary.total_findings, 0)
            finally:
                os.chdir(old_cwd)

    def test_text_formatter_includes_badges_and_rewrite_hint(self) -> None:
        cfg = LockGuardConfig(dialect="postgres", fail_on="high", require_lock_timeout=True)
        summary = analyze_paths([str(ROOT / "examples" / "unsafe_postgres.sql")], cfg)
        rendered = format_text(summary, color=False)
        self.assertIn("BLOCKS WRITES", rendered)
        self.assertIn("REWRITES TABLE", rendered)
        self.assertIn("lockguard rewrite", rendered)

    def test_rewrite_plan_for_clean_file(self) -> None:
        cfg = LockGuardConfig(dialect="postgres", require_lock_timeout=True)
        report = analyze_file(ROOT / "examples" / "safe_postgres.sql", cfg)
        plan = format_rewrite_plan(report, dialect="postgres", pg_version=15)
        self.assertIn("No blocking risks found", plan)

    def test_all_formatters_smoke(self) -> None:
        cfg = LockGuardConfig(dialect="postgres", fail_on="high")
        summary = analyze_paths([str(ROOT / "examples" / "unsafe_postgres.sql")], cfg)
        self.assertTrue(format_json(summary))
        self.assertTrue(format_sarif(summary))
        self.assertTrue(format_markdown(summary))


if __name__ == "__main__":
    unittest.main()
