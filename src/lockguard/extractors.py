"""AST-based extractors for Alembic and Django Python migration files.

Zero external dependencies: parses Python migrations with stdlib ``ast`` so
neither Alembic nor Django needs to be installed to lint migrations.
"""

from __future__ import annotations

import ast
from pathlib import Path

from .models import Statement
from .sql_parser import normalize_sql, parse_suppression_comment, split_sql_statements


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_bool(node: ast.AST | None) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _call_name(node: ast.Call) -> tuple[str | None, str]:
    """Return ``(receiver_name, attr_or_func_name)``."""
    func = node.func
    if isinstance(func, ast.Attribute):
        receiver = func.value.id if isinstance(func.value, ast.Name) else None
        return receiver, func.attr
    if isinstance(func, ast.Name):
        return None, func.id
    return None, ""


def _inline_suppression_for_line(lines: list[str], lineno: int) -> list:
    if 1 <= lineno <= len(lines):
        src = lines[lineno - 1]
        if "#" in src:
            comment = src.split("#", 1)[1]
            sup = parse_suppression_comment(comment, lineno)
            if sup is not None:
                return [sup]
    return []


def _make_statement(raw: str, lineno: int, end_line: int, source_kind: str, lines: list[str]) -> Statement:
    sups = _inline_suppression_for_line(lines, lineno)
    if lineno > 1:
        sups.extend(_inline_suppression_for_line(lines, lineno - 1))
    return Statement(
        raw=raw,
        normalized=normalize_sql(raw),
        line=lineno,
        end_line=end_line,
        source_kind=source_kind,
        in_transaction=False,
        is_down=False,
        suppressions=sups,
    )


def _alembic_column_sql(node: ast.AST) -> tuple[str | None, bool, bool]:
    """Extract ``(col_name, nullable, has_server_default)`` from ``sa.Column(...)``."""
    if not isinstance(node, ast.Call):
        return None, True, False
    col_name = _const_str(node.args[0]) if node.args else None
    nullable_val = _const_bool(_kwarg(node, "nullable"))
    nullable = True if nullable_val is None else nullable_val
    has_default = _kwarg(node, "server_default") is not None
    return col_name, nullable, has_default


def _extract_alembic(tree: ast.AST, lines: list[str]) -> list[Statement]:
    """Extract SQL-equivalent statements from an Alembic ``upgrade()`` function."""
    statements: list[Statement] = []
    target_nodes: list[ast.AST] = []
    if isinstance(tree, ast.Module):
        for item in tree.body:
            if isinstance(item, ast.FunctionDef) and item.name == "upgrade":
                target_nodes.append(item)
    if not target_nodes:
        return []

    for func_node in target_nodes:
        for node in ast.walk(func_node):
            if not isinstance(node, ast.Call):
                continue
            receiver, name = _call_name(node)
            if receiver != "op":
                continue
            lineno = getattr(node, "lineno", 1)
            end_lineno = getattr(node, "end_lineno", lineno)

            if name == "execute" and node.args:
                sql_str = _const_str(node.args[0])
                # Also handle sa.text("...")
                if sql_str is None and isinstance(node.args[0], ast.Call):
                    _, inner = _call_name(node.args[0])
                    if inner == "text" and node.args[0].args:
                        sql_str = _const_str(node.args[0].args[0])
                if sql_str:
                    for sub in split_sql_statements(sql_str, source_kind="alembic"):
                        sub.line = lineno + sub.line - 1
                        sub.end_line = lineno + sub.end_line - 1
                        sub.suppressions.extend(_inline_suppression_for_line(lines, lineno))
                        statements.append(sub)
                continue

            if name == "create_index" and len(node.args) >= 2:
                idx_name = _const_str(node.args[0]) or "idx"
                table = _const_str(node.args[1]) or "table"
                cols_node = node.args[2] if len(node.args) >= 3 else _kwarg(node, "columns")
                cols = "col"
                if isinstance(cols_node, (ast.List, ast.Tuple)):
                    parts = [_const_str(e) or "col" for e in cols_node.elts]
                    if parts:
                        cols = ", ".join(parts)
                unique = _const_bool(_kwarg(node, "unique")) is True
                pg_conc = _const_bool(_kwarg(node, "postgresql_concurrently")) is True
                kw_unique = "UNIQUE " if unique else ""
                kw_conc = "CONCURRENTLY " if pg_conc else ""
                sql = f"CREATE {kw_unique}INDEX {kw_conc}{idx_name} ON {table} ({cols});"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "drop_index" and node.args:
                idx_name = _const_str(node.args[0]) or "idx"
                pg_conc = _const_bool(_kwarg(node, "postgresql_concurrently")) is True
                kw_conc = "CONCURRENTLY " if pg_conc else ""
                sql = f"DROP INDEX {kw_conc}{idx_name};"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "add_column" and len(node.args) >= 2:
                table = _const_str(node.args[0]) or "table"
                col_name, nullable, has_default = _alembic_column_sql(node.args[1])
                col_sql = col_name or "col"
                extra = ""
                if not nullable:
                    extra += " NOT NULL"
                if has_default:
                    sd_node = _kwarg(node, "server_default")
                    if sd_node is None and isinstance(node.args[1], ast.Call):
                        sd_node = _kwarg(node.args[1], "server_default")
                    default_expr = _const_str(sd_node) or "DEFAULT_VAL"
                    if isinstance(sd_node, ast.Call):
                        _, fn = _call_name(sd_node)
                        if fn == "text" and sd_node.args:
                            default_expr = _const_str(sd_node.args[0]) or default_expr
                    extra += f" DEFAULT {default_expr}"
                sql = f"ALTER TABLE {table} ADD COLUMN {col_sql} text{extra};"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "drop_column" and len(node.args) >= 2:
                table = _const_str(node.args[0]) or "table"
                col = _const_str(node.args[1]) or "col"
                sql = f"ALTER TABLE {table} DROP COLUMN {col};"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "alter_column" and len(node.args) >= 2:
                table = _const_str(node.args[0]) or "table"
                col = _const_str(node.args[1]) or "col"
                if _kwarg(node, "type_") is not None:
                    sql = f"ALTER TABLE {table} ALTER COLUMN {col} TYPE text;"
                    statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                if _const_bool(_kwarg(node, "nullable")) is False:
                    sql = f"ALTER TABLE {table} ALTER COLUMN {col} SET NOT NULL;"
                    statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                new_name = _const_str(_kwarg(node, "new_column_name"))
                if new_name:
                    sql = f"ALTER TABLE {table} RENAME COLUMN {col} TO {new_name};"
                    statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "create_foreign_key" and len(node.args) >= 3:
                fk_name = _const_str(node.args[0]) or "fk_constraint"
                table = _const_str(node.args[1]) or "table"
                ref_table = _const_str(node.args[2]) or "ref_table"
                sql = f"ALTER TABLE {table} ADD CONSTRAINT {fk_name} FOREIGN KEY (ref_id) REFERENCES {ref_table}(id);"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "create_unique_constraint" and len(node.args) >= 2:
                cname = _const_str(node.args[0]) or "uq_constraint"
                table = _const_str(node.args[1]) or "table"
                sql = f"ALTER TABLE {table} ADD CONSTRAINT {cname} UNIQUE (col);"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "create_check_constraint" and len(node.args) >= 2:
                cname = _const_str(node.args[0]) or "ck_constraint"
                table = _const_str(node.args[1]) or "table"
                sql = f"ALTER TABLE {table} ADD CONSTRAINT {cname} CHECK (true);"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "rename_table" and len(node.args) >= 2:
                old = _const_str(node.args[0]) or "old_table"
                new = _const_str(node.args[1]) or "new_table"
                sql = f"ALTER TABLE {old} RENAME TO {new};"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

            if name == "drop_table" and node.args:
                table = _const_str(node.args[0]) or "table"
                sql = f"DROP TABLE {table};"
                statements.append(_make_statement(sql, lineno, end_lineno, "alembic", lines))
                continue

    statements.sort(key=lambda s: s.line)
    return statements


def _extract_django(tree: ast.AST, lines: list[str]) -> list[Statement]:
    """Extract SQL-equivalent statements from a Django ``Migration.operations`` list."""
    statements: list[Statement] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        receiver, name = _call_name(node)
        if receiver not in {None, "migrations", "ops"}:
            continue
        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno)

        if name == "RunSQL":
            sql_node = node.args[0] if node.args else _kwarg(node, "sql")
            sql_str = _const_str(sql_node)
            if sql_str:
                for sub in split_sql_statements(sql_str, source_kind="django"):
                    sub.line = lineno + sub.line - 1
                    sub.end_line = lineno + sub.end_line - 1
                    sub.suppressions.extend(_inline_suppression_for_line(lines, lineno))
                    statements.append(sub)
            continue

        if name == "AddIndex":
            model = _const_str(_kwarg(node, "model_name")) or "model"
            idx_node = _kwarg(node, "index")
            idx_name = "idx"
            if isinstance(idx_node, ast.Call):
                idx_name = _const_str(_kwarg(idx_node, "name")) or "idx"
            sql = f"CREATE INDEX {idx_name} ON {model} (col);"
            statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
            continue

        if name == "RemoveIndex":
            idx_name = _const_str(_kwarg(node, "name")) or "idx"
            sql = f"DROP INDEX {idx_name};"
            statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
            continue

        if name == "AddField":
            model = _const_str(_kwarg(node, "model_name")) or "model"
            field_name = _const_str(_kwarg(node, "name")) or "field"
            field_node = _kwarg(node, "field")
            is_null = False
            has_default = False
            if isinstance(field_node, ast.Call):
                is_null = _const_bool(_kwarg(field_node, "null")) is True
                has_default = _kwarg(field_node, "default") is not None
            extra = "" if is_null else " NOT NULL"
            if has_default:
                extra += " DEFAULT 'value'"
            sql = f"ALTER TABLE {model} ADD COLUMN {field_name} text{extra};"
            statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
            continue

        if name == "RemoveField":
            model = _const_str(_kwarg(node, "model_name")) or "model"
            field_name = _const_str(_kwarg(node, "name")) or "field"
            sql = f"ALTER TABLE {model} DROP COLUMN {field_name};"
            statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
            continue

        if name == "RenameField":
            model = _const_str(_kwarg(node, "model_name")) or "model"
            old_name = _const_str(_kwarg(node, "old_name")) or "old_field"
            new_name = _const_str(_kwarg(node, "new_name")) or "new_field"
            sql = f"ALTER TABLE {model} RENAME COLUMN {old_name} TO {new_name};"
            statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
            continue

        if name == "RenameModel":
            old_name = _const_str(_kwarg(node, "old_name")) or "old_model"
            new_name = _const_str(_kwarg(node, "new_name")) or "new_model"
            sql = f"ALTER TABLE {old_name} RENAME TO {new_name};"
            statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
            continue

        if name == "DeleteModel":
            model = _const_str(_kwarg(node, "name")) or "model"
            sql = f"DROP TABLE {model};"
            statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
            continue

        if name == "AlterField":
            model = _const_str(_kwarg(node, "model_name")) or "model"
            field_name = _const_str(_kwarg(node, "name")) or "field"
            field_node = _kwarg(node, "field")
            if isinstance(field_node, ast.Call):
                is_null = _const_bool(_kwarg(field_node, "null"))
                if is_null is False:
                    sql = f"ALTER TABLE {model} ALTER COLUMN {field_name} SET NOT NULL;"
                    statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
                else:
                    sql = f"ALTER TABLE {model} ALTER COLUMN {field_name} TYPE text;"
                    statements.append(_make_statement(sql, lineno, end_lineno, "django", lines))
            continue

    statements.sort(key=lambda s: s.line)
    return statements


def detect_source_kind(path: Path, text: str) -> str:
    """Identify whether a file is raw SQL, Alembic Python, or Django Python."""
    suffix = path.suffix.lower()
    if suffix == ".sql":
        return "sql"
    if suffix == ".py":
        if "def upgrade(" in text and ("from alembic import op" in text or "import op" in text or "op." in text):
            return "alembic"
        if "class Migration(" in text or "migrations.Migration" in text:
            return "django"
    return "unknown"


def extract_statements_from_file(path: Path, *, include_down: bool = False) -> tuple[str, list[Statement]]:
    """Read a migration file and return ``(source_kind, statements)``."""
    text = path.read_text(encoding="utf-8")
    kind = detect_source_kind(path, text)
    if kind == "sql":
        return kind, split_sql_statements(text, source_kind="sql", include_down=include_down)
    if kind in {"alembic", "django"}:
        tree = ast.parse(text, filename=str(path))
        lines = text.splitlines()
        if kind == "alembic":
            return kind, _extract_alembic(tree, lines)
        return kind, _extract_django(tree, lines)
    return kind, []
