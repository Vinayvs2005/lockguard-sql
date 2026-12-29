"""Zero-downtime migration rules and expand-and-contract rewrite generators."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Finding, RewritePhase, Severity, Statement

_IDENT = r'(?:"[^"]+"|`[^`]+`|[A-Za-z_][A-Za-z0-9_$]*)'
_QUAL_IDENT = rf"{_IDENT}(?:\s*\.\s*{_IDENT})?"

_CREATE_INDEX_RE = re.compile(
    rf"^CREATE\s+(?P<unique>UNIQUE\s+)?INDEX\s+(?P<conc>CONCURRENTLY\s+)?"
    rf"(?:IF\s+NOT\s+EXISTS\s+)?(?P<idx>{_QUAL_IDENT})\s+ON\s+(?:ONLY\s+)?(?P<table>{_QUAL_IDENT})\s*(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)

_DROP_INDEX_RE = re.compile(
    rf"^DROP\s+INDEX\s+(?P<conc>CONCURRENTLY\s+)?(?:IF\s+EXISTS\s+)?(?P<idx>{_QUAL_IDENT})",
    re.IGNORECASE,
)

_ALTER_TABLE_RE = re.compile(
    rf"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?P<table>{_QUAL_IDENT})\s+(?P<action>.+)$",
    re.IGNORECASE | re.DOTALL,
)

_ADD_COLUMN_RE = re.compile(
    rf"\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?P<col>{_IDENT})\s+(?P<def>[^,]+)",
    re.IGNORECASE,
)

_DROP_COLUMN_RE = re.compile(
    rf"\bDROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?(?P<col>{_IDENT})",
    re.IGNORECASE,
)

_DROP_TABLE_RE = re.compile(
    rf"^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?P<table>{_QUAL_IDENT})",
    re.IGNORECASE,
)

_TRUNCATE_RE = re.compile(
    rf"^TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?(?P<table>{_QUAL_IDENT})",
    re.IGNORECASE,
)

_RENAME_COLUMN_RE = re.compile(
    rf"\bRENAME\s+(?:COLUMN\s+)?(?P<old>{_IDENT})\s+TO\s+(?P<new>{_IDENT})",
    re.IGNORECASE,
)

_RENAME_TABLE_RE = re.compile(
    rf"\bRENAME\s+TO\s+(?P<new>{_QUAL_IDENT})",
    re.IGNORECASE,
)

_RENAME_MYSQL_RE = re.compile(
    rf"^RENAME\s+TABLE\s+(?P<old>{_QUAL_IDENT})\s+TO\s+(?P<new>{_QUAL_IDENT})",
    re.IGNORECASE,
)

_ADD_FK_RE = re.compile(
    rf"\bADD\s+(?:CONSTRAINT\s+(?P<name>{_IDENT})\s+)?FOREIGN\s+KEY\s*\((?P<cols>[^)]+)\)\s*REFERENCES\s+(?P<ref>{_QUAL_IDENT})\s*\((?P<refcols>[^)]+)\)",
    re.IGNORECASE,
)

_ADD_CHECK_RE = re.compile(
    rf"\bADD\s+(?:CONSTRAINT\s+(?P<name>{_IDENT})\s+)?CHECK\s*\((?P<expr>.+?)\)(?=\s*(?:NOT\s+VALID|NO\s+INHERIT|,|$))",
    re.IGNORECASE,
)

_ADD_UNIQUE_RE = re.compile(
    rf"\bADD\s+(?:CONSTRAINT\s+(?P<name>{_IDENT})\s+)?UNIQUE\s*(?P<tail>.*)",
    re.IGNORECASE,
)

_ALTER_COL_TYPE_RE = re.compile(
    rf"\bALTER\s+(?:COLUMN\s+)?(?P<col>{_IDENT})\s+(?:SET\s+DATA\s+)?TYPE\s+(?P<type>[A-Za-z0-9_.\s()]+)",
    re.IGNORECASE,
)

_ALTER_COL_SET_NOT_NULL_RE = re.compile(
    rf"\bALTER\s+(?:COLUMN\s+)?(?P<col>{_IDENT})\s+SET\s+NOT\s+NULL\b",
    re.IGNORECASE,
)

_DEFAULT_EXPR_RE = re.compile(
    r"\bDEFAULT\s+((?:[A-Za-z_][A-Za-z0-9_.]*\s*\([^)]*\))|'[^']*'|[+-]?\d+(?:\.\d+)?|TRUE|FALSE|NULL|CURRENT_TIMESTAMP|CURRENT_DATE|CURRENT_TIME)",
    re.IGNORECASE,
)

_VOLATILE_DEFAULT_RE = re.compile(
    r"\b(?:now|clock_timestamp|statement_timestamp|timeofday|random|gen_random_uuid|uuid_generate_v1|uuid_generate_v4|nextval|md5)\s*\(|\bCURRENT_(?:TIMESTAMP|DATE|TIME)\b",
    re.IGNORECASE,
)

_VACUUM_FULL_RE = re.compile(rf"^VACUUM\s+(?:\([^)]*\)\s*)?FULL\b(?:\s+(?P<table>{_QUAL_IDENT}))?", re.IGNORECASE)
_CLUSTER_RE = re.compile(rf"^CLUSTER\b(?:\s+(?P<table>{_QUAL_IDENT}))?", re.IGNORECASE)
_REINDEX_RE = re.compile(
    rf"^REINDEX\s+(?:\([^)]*\)\s*)?(?P<target>TABLE|INDEX|SCHEMA|DATABASE|SYSTEM)\s+(?P<conc>CONCURRENTLY\s+)?(?P<name>{_QUAL_IDENT})?",
    re.IGNORECASE,
)

_UPDATE_RE = re.compile(rf"^UPDATE\s+(?:ONLY\s+)?(?P<table>{_QUAL_IDENT})\s+SET\b", re.IGNORECASE)
_DELETE_RE = re.compile(rf"^DELETE\s+FROM\s+(?:ONLY\s+)?(?P<table>{_QUAL_IDENT})\b", re.IGNORECASE)

_SET_LOCK_TIMEOUT_RE = re.compile(r"^SET\s+(?:LOCAL\s+)?lock_timeout\s*(?:=|TO)\s*", re.IGNORECASE)
_MYSQL_ALGO_RE = re.compile(r"\bALGORITHM\s*=\s*(INSTANT|INPLACE|COPY|DEFAULT)\b", re.IGNORECASE)
_MYSQL_LOCK_RE = re.compile(r"\bLOCK\s*=\s*(NONE|SHARED|EXCLUSIVE|DEFAULT)\b", re.IGNORECASE)


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    dialects: tuple[str, ...]
    lock_mode: str
    summary: str


RULE_CATALOG: dict[str, RuleMeta] = {
    "LG001": RuleMeta("LG001", "Non-concurrent index creation", Severity.HIGH, ("postgres", "mysql"), "SHARE", "CREATE INDEX blocks writes during build unless run CONCURRENTLY (PG) or with ALGORITHM=INPLACE, LOCK=NONE (MySQL)."),
    "LG002": RuleMeta("LG002", "Non-concurrent index drop", Severity.MEDIUM, ("postgres",), "ACCESS EXCLUSIVE", "DROP INDEX acquires ACCESS EXCLUSIVE unless run CONCURRENTLY."),
    "LG003": RuleMeta("LG003", "ADD COLUMN NOT NULL without DEFAULT", Severity.CRITICAL, ("postgres", "mysql"), "ACCESS EXCLUSIVE", "Fails on non-empty tables or forces an unsafe backfill lock during deploy."),
    "LG004": RuleMeta("LG004", "ADD COLUMN with volatile/rewriting DEFAULT", Severity.HIGH, ("postgres",), "ACCESS EXCLUSIVE", "Volatile DEFAULT (e.g. now(), gen_random_uuid()) or PG < 11 DEFAULT triggers a full table rewrite."),
    "LG005": RuleMeta("LG005", "FOREIGN KEY added without NOT VALID", Severity.HIGH, ("postgres",), "SHARE ROW EXCLUSIVE", "Validates every existing row while locking both parent and child tables."),
    "LG006": RuleMeta("LG006", "CHECK constraint added without NOT VALID", Severity.HIGH, ("postgres",), "ACCESS EXCLUSIVE", "Scans the entire table under ACCESS EXCLUSIVE to validate existing rows."),
    "LG007": RuleMeta("LG007", "UNIQUE constraint added inline", Severity.HIGH, ("postgres",), "ACCESS EXCLUSIVE", "Builds a blocking index under ACCESS EXCLUSIVE instead of attaching a concurrent index with USING INDEX."),
    "LG008": RuleMeta("LG008", "Column type change rewrites table", Severity.CRITICAL, ("postgres", "mysql"), "ACCESS EXCLUSIVE", "ALTER COLUMN TYPE rewrites the table and blocks all reads and writes."),
    "LG009": RuleMeta("LG009", "SET NOT NULL scans table under lock", Severity.HIGH, ("postgres",), "ACCESS EXCLUSIVE", "Scans the entire table under ACCESS EXCLUSIVE unless backed by a validated CHECK constraint (PG 12+)."),
    "LG010": RuleMeta("LG010", "Destructive DROP/TRUNCATE operation", Severity.HIGH, ("postgres", "mysql"), "ACCESS EXCLUSIVE", "Breaks running application instances during rolling deploys and irreversibly deletes data."),
    "LG011": RuleMeta("LG011", "Renaming table or column", Severity.HIGH, ("postgres", "mysql"), "ACCESS EXCLUSIVE", "Breaks live queries referencing the old name during zero-downtime rolling deploys."),
    "LG012": RuleMeta("LG012", "CONCURRENTLY used inside transaction", Severity.CRITICAL, ("postgres",), "ERROR", "PostgreSQL rejects CONCURRENTLY inside a BEGIN/COMMIT transaction block."),
    "LG013": RuleMeta("LG013", "Missing lock_timeout guard", Severity.MEDIUM, ("postgres",), "LOCK QUEUE", "DDL without SET lock_timeout can queue behind a long query and stall all subsequent traffic."),
    "LG014": RuleMeta("LG014", "Blocking maintenance operation", Severity.CRITICAL, ("postgres",), "ACCESS EXCLUSIVE", "VACUUM FULL, CLUSTER, or non-concurrent REINDEX blocks all reads and writes."),
    "LG015": RuleMeta("LG015", "Unbounded UPDATE or DELETE", Severity.HIGH, ("postgres", "mysql"), "ROW EXCLUSIVE", "Missing WHERE clause locks and rewrites every row in the table."),
    "LG016": RuleMeta("LG016", "ADD COLUMN PRIMARY KEY / STORED generated", Severity.CRITICAL, ("postgres",), "ACCESS EXCLUSIVE", "Triggers a full table rewrite and exclusive lock while populating values."),
    "LG017": RuleMeta("LG017", "MySQL ALTER TABLE missing ALGORITHM/LOCK", Severity.MEDIUM, ("mysql",), "METADATA LOCK", "Specify ALGORITHM=INSTANT or INPLACE and LOCK=NONE to prevent silent table copies."),
    "LG018": RuleMeta("LG018", "Chained multi-operation ALTER TABLE", Severity.MEDIUM, ("postgres", "mysql"), "ACCESS EXCLUSIVE", "Combining multiple DDL actions in one ALTER TABLE compounds lock duration and blast radius."),
}


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    start = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(text[start:i].strip())
                start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _clean_ident(raw: str) -> str:
    return raw.strip().replace('"', "").replace("`", "")


def _is_add_column_clause(clause: str) -> bool:
    upper = clause.upper().lstrip()
    if not upper.startswith("ADD "):
        return False
    if re.match(r"^ADD\s+(?:CONSTRAINT|FOREIGN|PRIMARY|UNIQUE|CHECK|INDEX|KEY|FULLTEXT|SPATIAL|PARTITION)\b", upper):
        return False
    return True


def _is_drop_column_clause(clause: str) -> bool:
    upper = clause.upper().lstrip()
    if not upper.startswith("DROP "):
        return False
    if re.match(r"^DROP\s+(?:CONSTRAINT|FOREIGN|PRIMARY|INDEX|KEY|CHECK|PARTITION)\b", upper):
        return False
    return True


def _has_lock_timeout_before(statements: list[Statement], index: int) -> bool:
    return any(_SET_LOCK_TIMEOUT_RE.match(s.normalized) for s in statements[:index])


def _is_lock_acquiring_ddl(norm: str) -> bool:
    return bool(
        re.match(r"^(?:ALTER\s+TABLE|DROP\s+TABLE|DROP\s+INDEX|TRUNCATE\b|RENAME\s+TABLE|REINDEX\b|CLUSTER\b|VACUUM\s+FULL)\b", norm, re.IGNORECASE)
        or (re.match(r"^CREATE\s+(?:UNIQUE\s+)?INDEX\b", norm, re.IGNORECASE) and "CONCURRENTLY" not in norm.upper())
    )


def evaluate_statement(
    stmt: Statement,
    *,
    file_path: str,
    dialect: str = "postgres",
    pg_version: int = 15,
    ignore_tables: set[str] | None = None,
) -> list[Finding]:
    """Evaluate all applicable rules against a single statement."""
    norm = stmt.normalized
    upper = norm.upper()
    findings: list[Finding] = []
    skip_tables = {t.lower() for t in (ignore_tables or set())}

    def should_skip_table(table: str | None) -> bool:
        if not table or not skip_tables:
            return False
        cleaned = _clean_ident(table).lower()
        short = cleaned.split(".")[-1]
        return cleaned in skip_tables or short in skip_tables

    def add(finding: Finding) -> None:
        if should_skip_table(finding.table):
            return
        findings.append(finding)

    # LG012: CONCURRENTLY inside explicit transaction block (PG)
    if dialect == "postgres" and stmt.in_transaction and re.search(r"\bCONCURRENTLY\b", upper):
        if re.match(r"^(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX|REINDEX)\b", upper):
            add(
                Finding(
                    rule_id="LG012",
                    title=RULE_CATALOG["LG012"].title,
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    lock_mode="ERROR",
                    message="PostgreSQL fails with ERROR: cannot run CONCURRENTLY inside a transaction block.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Run outside transaction",
                            notes="Disable wrapping BEGIN/COMMIT in your migration runner (e.g. Alembic autocommit_block, Django atomic=False, Goose -- +goose NO TRANSACTION).",
                            sql=norm.rstrip(";") + ";",
                        )
                    ],
                )
            )

    # LG001: CREATE INDEX
    m = _CREATE_INDEX_RE.match(norm)
    if m:
        table = m.group("table")
        idx = m.group("idx")
        rest = m.group("rest")
        unique = "UNIQUE " if m.group("unique") else ""
        if dialect == "postgres" and not m.group("conc"):
            add(
                Finding(
                    rule_id="LG001",
                    title=RULE_CATALOG["LG001"].title,
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="SHARE",
                    blocks_writes=True,
                    message=f"CREATE {unique}INDEX on '{table}' acquires a SHARE lock that blocks all INSERT/UPDATE/DELETE until the build finishes.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Build index concurrently (no transaction)",
                            notes="Run outside a transaction block. Set lock_timeout so it fails fast instead of piling up locks.",
                            sql=f"SET lock_timeout = '2s';\nCREATE {unique}INDEX CONCURRENTLY IF NOT EXISTS {idx} ON {table} {rest.rstrip(';')};",
                        ),
                        RewritePhase(
                            title="Verify validity if build was interrupted",
                            notes="An interrupted CONCURRENTLY build leaves an INVALID index behind.",
                            sql=f"-- Check pg_index.indisvalid = true for '{_clean_ident(idx)}'; if invalid:\n-- DROP INDEX CONCURRENTLY IF EXISTS {idx};",
                        ),
                    ],
                )
            )
        elif dialect == "mysql":
            has_algo = bool(_MYSQL_ALGO_RE.search(norm))
            has_lock = bool(re.search(r"\bLOCK\s*=\s*NONE\b", upper))
            if not (has_algo and has_lock):
                add(
                    Finding(
                        rule_id="LG001",
                        title=RULE_CATALOG["LG001"].title,
                        severity=Severity.HIGH,
                        file_path=file_path,
                        line=stmt.line,
                        end_line=stmt.end_line,
                        statement=norm,
                        table=table,
                        lock_mode="SHARED",
                        blocks_writes=True,
                        message=f"CREATE {unique}INDEX on '{table}' should explicitly specify ALGORITHM=INPLACE, LOCK=NONE in MySQL to avoid blocking writes.",
                        rewrite_phases=[
                            RewritePhase(
                                title="Online index creation",
                                notes="Fails fast instead of silently falling back to a table copy or blocking writes.",
                                sql=f"{norm.rstrip(';')} ALGORITHM=INPLACE, LOCK=NONE;",
                            )
                        ],
                    )
                )
        return findings

    # LG002: DROP INDEX (PG)
    m = _DROP_INDEX_RE.match(norm)
    if m and dialect == "postgres" and not m.group("conc"):
        idx = m.group("idx")
        add(
            Finding(
                rule_id="LG002",
                title=RULE_CATALOG["LG002"].title,
                severity=Severity.MEDIUM,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                lock_mode="ACCESS EXCLUSIVE",
                blocks_reads=True,
                blocks_writes=True,
                message=f"DROP INDEX '{idx}' acquires ACCESS EXCLUSIVE lock, blocking all reads and writes on the underlying table.",
                rewrite_phases=[
                    RewritePhase(
                        title="Drop index concurrently (no transaction)",
                        notes="Acquires only SHARE UPDATE EXCLUSIVE lock while waiting for active snapshots to finish.",
                        sql=f"SET lock_timeout = '2s';\nDROP INDEX CONCURRENTLY IF EXISTS {idx};",
                    )
                ],
            )
        )
        return findings

    # LG010: DROP TABLE / TRUNCATE
    m = _DROP_TABLE_RE.match(norm)
    if m:
        table = m.group("table")
        add(
            Finding(
                rule_id="LG010",
                title=RULE_CATALOG["LG010"].title,
                severity=Severity.HIGH,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=table,
                lock_mode="ACCESS EXCLUSIVE",
                blocks_reads=True,
                blocks_writes=True,
                message=f"DROP TABLE '{table}' permanently deletes data and breaks older app pods during rolling deploys.",
                rewrite_phases=[
                    RewritePhase(
                        title="Confirm no live references",
                        notes="Deploy code removing all reads/writes to the table first, and keep it idle for at least one release cycle.",
                        sql=f"-- Verify pg_stat_user_tables shows 0 reads/writes for '{_clean_ident(table)}' before dropping.",
                    ),
                    RewritePhase(
                        title="Take snapshot then drop with lock_timeout",
                        notes="Archive data first if rollback may be needed.",
                        sql=f"SET lock_timeout = '2s';\nDROP TABLE IF EXISTS {table};",
                    ),
                ],
            )
        )
        return findings

    m = _TRUNCATE_RE.match(norm)
    if m:
        table = m.group("table")
        add(
            Finding(
                rule_id="LG010",
                title=RULE_CATALOG["LG010"].title,
                severity=Severity.HIGH,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=table,
                lock_mode="ACCESS EXCLUSIVE",
                blocks_reads=True,
                blocks_writes=True,
                message=f"TRUNCATE on '{table}' acquires ACCESS EXCLUSIVE lock and wipes all rows irreversibly.",
                rewrite_phases=[
                    RewritePhase(
                        title="Verify safety or delete in batches",
                        notes="For live tables, prefer batched DELETE with a LIMIT or confirm the table is completely offline.",
                        sql=f"-- DELETE FROM {table} WHERE ctid IN (SELECT ctid FROM {table} LIMIT 5000);",
                    )
                ],
            )
        )
        return findings

    # LG011: MySQL RENAME TABLE
    m = _RENAME_MYSQL_RE.match(norm)
    if m:
        old, new = m.group("old"), m.group("new")
        add(
            Finding(
                rule_id="LG011",
                title=RULE_CATALOG["LG011"].title,
                severity=Severity.HIGH,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=old,
                lock_mode="METADATA LOCK",
                blocks_reads=True,
                blocks_writes=True,
                message=f"RENAME TABLE '{old}' to '{new}' immediately breaks live queries referencing '{old}'.",
                rewrite_phases=[
                    RewritePhase(
                        title="Expand: create new table or view alias",
                        notes="Dual-write from the app to both tables and backfill historical rows before switching reads.",
                        sql=f"-- Create '{new}', backfill from '{old}', deploy dual-read/write, then drop '{old}' in a later release.",
                    )
                ],
            )
        )
        return findings

    # LG014: VACUUM FULL / CLUSTER / REINDEX
    m = _VACUUM_FULL_RE.match(norm)
    if m and dialect == "postgres":
        table = m.group("table")
        add(
            Finding(
                rule_id="LG014",
                title=RULE_CATALOG["LG014"].title,
                severity=Severity.CRITICAL,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=table,
                lock_mode="ACCESS EXCLUSIVE",
                blocks_reads=True,
                blocks_writes=True,
                rewrites_table=True,
                message="VACUUM FULL rewrites the entire table under ACCESS EXCLUSIVE lock, causing total read/write outage.",
                rewrite_phases=[
                    RewritePhase(
                        title="Use online compaction instead",
                        notes="Prefer pg_repack for bloat removal or standard VACUUM (without FULL) to avoid blocking traffic.",
                        sql=f"VACUUM (ANALYZE) {table or 'your_table'};\n-- For disk reclamation without downtime: pg_repack --table {table or 'your_table'}",
                    )
                ],
            )
        )
        return findings

    m = _CLUSTER_RE.match(norm)
    if m and dialect == "postgres":
        table = m.group("table")
        add(
            Finding(
                rule_id="LG014",
                title=RULE_CATALOG["LG014"].title,
                severity=Severity.CRITICAL,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=table,
                lock_mode="ACCESS EXCLUSIVE",
                blocks_reads=True,
                blocks_writes=True,
                rewrites_table=True,
                message="CLUSTER rewrites the table under ACCESS EXCLUSIVE lock, blocking all traffic.",
                rewrite_phases=[
                    RewritePhase(
                        title="Avoid CLUSTER in online migrations",
                        notes="Use pg_repack --order-by instead if physical ordering is required in production.",
                        sql=f"-- pg_repack --table {table or 'your_table'} --order-by <indexed_col>",
                    )
                ],
            )
        )
        return findings

    m = _REINDEX_RE.match(norm)
    if m and dialect == "postgres" and not m.group("conc"):
        target = m.group("target").upper()
        name = m.group("name") or ""
        add(
            Finding(
                rule_id="LG014",
                title=RULE_CATALOG["LG014"].title,
                severity=Severity.HIGH,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=name if target == "TABLE" else None,
                lock_mode="SHARE",
                blocks_writes=True,
                message=f"REINDEX {target} without CONCURRENTLY blocks writes for the entire rebuild duration.",
                rewrite_phases=[
                    RewritePhase(
                        title="Reindex concurrently (PG 12+, no transaction)",
                        notes="Rebuilds indexes in parallel without blocking normal writes.",
                        sql=f"SET lock_timeout = '2s';\nREINDEX {target} CONCURRENTLY {name};",
                    )
                ],
            )
        )
        return findings

    # LG015: Unbounded UPDATE / DELETE
    m = _UPDATE_RE.match(norm)
    if m and not re.search(r"\bWHERE\b", upper):
        table = m.group("table")
        add(
            Finding(
                rule_id="LG015",
                title=RULE_CATALOG["LG015"].title,
                severity=Severity.HIGH,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=table,
                lock_mode="ROW EXCLUSIVE",
                blocks_writes=True,
                message=f"UPDATE on '{table}' has no WHERE clause; on large tables this causes massive row-lock contention, WAL bloat, and replication lag.",
                rewrite_phases=[
                    RewritePhase(
                        title="Backfill in bounded batches",
                        notes="Run from an application job/script in chunks of 1,000-10,000 rows with a brief sleep between batches.",
                        sql=f"-- Repeat until 0 rows updated:\nUPDATE {table}\nSET <col> = <value>\nWHERE id IN (\n  SELECT id FROM {table} WHERE <col> IS DISTINCT FROM <value> LIMIT 5000\n);",
                    )
                ],
            )
        )
        return findings

    m = _DELETE_RE.match(norm)
    if m and not re.search(r"\bWHERE\b", upper):
        table = m.group("table")
        add(
            Finding(
                rule_id="LG015",
                title=RULE_CATALOG["LG015"].title,
                severity=Severity.HIGH,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=table,
                lock_mode="ROW EXCLUSIVE",
                blocks_writes=True,
                message=f"DELETE FROM '{table}' has no WHERE clause; this holds row locks across the entire table and spikes WAL/replication lag.",
                rewrite_phases=[
                    RewritePhase(
                        title="Delete in bounded batches",
                        notes="Chunk deletes to keep transaction duration short and allow autovacuum to keep up.",
                        sql=f"-- Repeat until 0 rows deleted:\nDELETE FROM {table} WHERE id IN (SELECT id FROM {table} LIMIT 5000);",
                    )
                ],
            )
        )
        return findings

    # ALTER TABLE rules
    m = _ALTER_TABLE_RE.match(norm)
    if not m:
        return findings

    table = m.group("table")
    action_str = m.group("action").strip()
    clauses = _split_top_level_commas(action_str)

    # LG018: Chained multi-operation ALTER TABLE
    real_clauses = [
        c for c in clauses
        if not re.match(r"^(?:ALGORITHM|LOCK)\s*=", c, re.IGNORECASE)
    ]
    if len(real_clauses) >= 2:
        add(
            Finding(
                rule_id="LG018",
                title=RULE_CATALOG["LG018"].title,
                severity=Severity.MEDIUM,
                file_path=file_path,
                line=stmt.line,
                end_line=stmt.end_line,
                statement=norm,
                table=table,
                lock_mode="ACCESS EXCLUSIVE" if dialect == "postgres" else "METADATA LOCK",
                blocks_reads=True,
                blocks_writes=True,
                message=f"ALTER TABLE '{table}' chains {len(real_clauses)} operations into one lock; split into separate guarded migrations so each lock is as short as possible.",
                rewrite_phases=[
                    RewritePhase(
                        title="Split into individual statements with lock_timeout",
                        notes="Separate destructive/contract steps from additive/expand steps across distinct deploys.",
                        sql="\n".join(
                            f"SET lock_timeout = '2s';\nALTER TABLE {table} {c};"
                            for c in real_clauses
                        ),
                    )
                ],
            )
        )

    # LG017: MySQL ALTER TABLE without explicit ALGORITHM/LOCK
    if dialect == "mysql":
        algo_match = _MYSQL_ALGO_RE.search(norm)
        lock_match = _MYSQL_LOCK_RE.search(norm)
        algo = algo_match.group(1).upper() if algo_match else None
        lock = lock_match.group(1).upper() if lock_match else None
        if algo == "COPY" or lock == "EXCLUSIVE":
            add(
                Finding(
                    rule_id="LG017",
                    title="MySQL ALTER TABLE uses blocking ALGORITHM/LOCK",
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode=f"ALGORITHM={algo or 'DEFAULT'}, LOCK={lock or 'DEFAULT'}",
                    blocks_writes=True,
                    rewrites_table=(algo == "COPY"),
                    message=f"MySQL ALTER TABLE on '{table}' explicitly requests table-copying or exclusive locking ({algo or 'DEFAULT'}/{lock or 'DEFAULT'}).",
                    rewrite_phases=[
                        RewritePhase(
                            title="Use online schema change",
                            notes="Prefer ALGORITHM=INSTANT/INPLACE, LOCK=NONE or an external online tool (pt-online-schema-change / gh-ost).",
                            sql=f"-- gh-ost --alter \"...\" --table=\"{_clean_ident(table)}\" --execute",
                        )
                    ],
                )
            )
        elif not algo_match or not lock_match:
            add(
                Finding(
                    rule_id="LG017",
                    title=RULE_CATALOG["LG017"].title,
                    severity=Severity.MEDIUM,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="METADATA LOCK",
                    blocks_writes=True,
                    message=f"MySQL ALTER TABLE on '{table}' omits explicit ALGORITHM and LOCK clauses, risking a silent table copy.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Pin online ALGORITHM and LOCK",
                            notes="MySQL will fail fast rather than silently falling back to a blocking table copy.",
                            sql=f"{norm.rstrip(';')} ALGORITHM=INPLACE, LOCK=NONE;",
                        )
                    ],
                )
            )

    for clause in real_clauses:
        c_upper = clause.upper()

        # ADD COLUMN checks (LG003, LG004, LG016)
        if _is_add_column_clause(clause):
            cm = _ADD_COLUMN_RE.search(clause)
            if cm:
                col = cm.group("col")
                col_def = cm.group("def")
                col_def_upper = col_def.upper()
                has_not_null = "NOT NULL" in col_def_upper
                def_match = _DEFAULT_EXPR_RE.search(col_def)
                has_default = def_match is not None

                # LG016: PRIMARY KEY or GENERATED ... STORED
                if dialect == "postgres" and (
                    "PRIMARY KEY" in col_def_upper
                    or re.search(r"\bGENERATED\b.*\bSTORED\b", col_def_upper)
                ):
                    add(
                        Finding(
                            rule_id="LG016",
                            title=RULE_CATALOG["LG016"].title,
                            severity=Severity.CRITICAL,
                            file_path=file_path,
                            line=stmt.line,
                            end_line=stmt.end_line,
                            statement=norm,
                            table=table,
                            lock_mode="ACCESS EXCLUSIVE",
                            blocks_reads=True,
                            blocks_writes=True,
                            rewrites_table=True,
                            message=f"Adding '{col}' as PRIMARY KEY or GENERATED STORED on '{table}' forces a full table rewrite under ACCESS EXCLUSIVE lock.",
                            rewrite_phases=[
                                RewritePhase(
                                    title="Add nullable column first",
                                    notes="Populate via batched backfill or trigger, then attach index/constraint without rewriting the table.",
                                    sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ADD COLUMN {col} <type>;",
                                ),
                                RewritePhase(
                                    title="Backfill and index concurrently",
                                    notes="If creating a PRIMARY KEY, build a UNIQUE INDEX CONCURRENTLY and attach it with USING INDEX.",
                                    sql=f"CREATE UNIQUE INDEX CONCURRENTLY { _clean_ident(table) }_{ _clean_ident(col) }_pk_idx ON {table} ({col});\nALTER TABLE {table} ADD CONSTRAINT { _clean_ident(table) }_pkey PRIMARY KEY USING INDEX { _clean_ident(table) }_{ _clean_ident(col) }_pk_idx;",
                                ),
                            ],
                        )
                    )
                    continue

                # LG003: NOT NULL without DEFAULT
                if has_not_null and not has_default:
                    safe_name = f"chk_{_clean_ident(table)}_{_clean_ident(col)}_not_null"
                    add(
                        Finding(
                            rule_id="LG003",
                            title=RULE_CATALOG["LG003"].title,
                            severity=Severity.CRITICAL,
                            file_path=file_path,
                            line=stmt.line,
                            end_line=stmt.end_line,
                            statement=norm,
                            table=table,
                            lock_mode="ACCESS EXCLUSIVE" if dialect == "postgres" else "METADATA LOCK",
                            blocks_reads=True,
                            blocks_writes=True,
                            message=f"Adding NOT NULL column '{col}' to '{table}' without a DEFAULT fails on non-empty tables and locks the table.",
                            rewrite_phases=[
                                RewritePhase(
                                    title="Expand: add column as nullable",
                                    notes="Instant metadata-only operation in PostgreSQL and MySQL (ALGORITHM=INSTANT).",
                                    sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ADD COLUMN {col} <type>;",
                                ),
                                RewritePhase(
                                    title="Backfill existing rows in batches",
                                    notes="Update application code to write the new column, then backfill legacy rows in chunks.",
                                    sql=f"-- Backfill outside migration:\n-- UPDATE {table} SET {col} = <default> WHERE {col} IS NULL AND id IN (...LIMIT 5000);",
                                ),
                                RewritePhase(
                                    title="Validate NOT NULL without full-table lock (PG 12+)",
                                    notes="CHECK ... NOT VALID validates without blocking reads/writes; then SET NOT NULL skips the table scan.",
                                    sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ADD CONSTRAINT {safe_name} CHECK ({col} IS NOT NULL) NOT VALID;\nALTER TABLE {table} VALIDATE CONSTRAINT {safe_name};\nALTER TABLE {table} ALTER COLUMN {col} SET NOT NULL;\nALTER TABLE {table} DROP CONSTRAINT {safe_name};",
                                ),
                            ],
                        )
                    )
                # LG004: volatile DEFAULT or PG < 11 DEFAULT
                elif dialect == "postgres" and has_default:
                    default_expr = def_match.group(1)
                    is_volatile = bool(_VOLATILE_DEFAULT_RE.search(default_expr))
                    if is_volatile or pg_version < 11:
                        reason = (
                            f"volatile DEFAULT '{default_expr}'"
                            if is_volatile
                            else f"PostgreSQL {pg_version} (< 11) DEFAULT"
                        )
                        add(
                            Finding(
                                rule_id="LG004",
                                title=RULE_CATALOG["LG004"].title,
                                severity=Severity.HIGH,
                                file_path=file_path,
                                line=stmt.line,
                                end_line=stmt.end_line,
                                statement=norm,
                                table=table,
                                lock_mode="ACCESS EXCLUSIVE",
                                blocks_reads=True,
                                blocks_writes=True,
                                rewrites_table=True,
                                message=f"Adding column '{col}' to '{table}' with {reason} forces a full table rewrite under ACCESS EXCLUSIVE lock.",
                                rewrite_phases=[
                                    RewritePhase(
                                        title="Add nullable column with no default",
                                        notes="Metadata-only; takes milliseconds regardless of table size.",
                                        sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ADD COLUMN {col} <type>;",
                                    ),
                                    RewritePhase(
                                        title="Set default for new rows only",
                                        notes="New inserts pick up the default without rewriting existing rows.",
                                        sql=f"ALTER TABLE {table} ALTER COLUMN {col} SET DEFAULT {default_expr};",
                                    ),
                                    RewritePhase(
                                        title="Backfill existing rows in batches",
                                        notes="Run in an async job, then apply CHECK NOT VALID -> VALIDATE -> SET NOT NULL if required.",
                                        sql=f"-- UPDATE {table} SET {col} = {default_expr} WHERE {col} IS NULL AND id IN (...LIMIT 5000);",
                                    ),
                                ],
                            )
                        )
            continue

        # LG010: DROP COLUMN
        if _is_drop_column_clause(clause):
            dm = _DROP_COLUMN_RE.search(clause)
            col = dm.group("col") if dm else "<column>"
            add(
                Finding(
                    rule_id="LG010",
                    title=RULE_CATALOG["LG010"].title,
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="ACCESS EXCLUSIVE",
                    blocks_reads=True,
                    blocks_writes=True,
                    message=f"DROP COLUMN '{col}' on '{table}' breaks running app instances still issuing SELECT * or referencing '{col}' during rolling deploys.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Contract step 1: stop referencing column in code",
                            notes="Deploy app code that removes all reads/writes (and ORM model field) for the column.",
                            sql=f"-- If '{col}' is NOT NULL, drop the constraint first:\n-- ALTER TABLE {table} ALTER COLUMN {col} DROP NOT NULL;",
                        ),
                        RewritePhase(
                            title="Contract step 2: drop column in a follow-up deploy",
                            notes="Always run with lock_timeout.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} DROP COLUMN IF EXISTS {col};",
                        ),
                    ],
                )
            )
            continue

        # LG011: RENAME COLUMN / RENAME TABLE
        rm = _RENAME_COLUMN_RE.search(clause)
        if rm:
            old_c, new_c = rm.group("old"), rm.group("new")
            add(
                Finding(
                    rule_id="LG011",
                    title=RULE_CATALOG["LG011"].title,
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="ACCESS EXCLUSIVE",
                    blocks_reads=True,
                    blocks_writes=True,
                    message=f"Renaming column '{old_c}' -> '{new_c}' on '{table}' breaks live app queries during a rolling deploy.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Expand: add new column",
                            notes="Keep old column intact so current app pods continue working.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ADD COLUMN {new_c} <type>;",
                        ),
                        RewritePhase(
                            title="Dual-write & backfill",
                            notes="Write both columns in app code, backfill historical rows in batches, then switch reads to the new column.",
                            sql=f"-- UPDATE {table} SET {new_c} = {old_c} WHERE {new_c} IS NULL AND id IN (...LIMIT 5000);",
                        ),
                        RewritePhase(
                            title="Contract: drop old column in a later deploy",
                            notes="Only after zero running pods reference the old column.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} DROP COLUMN IF EXISTS {old_c};",
                        ),
                    ],
                )
            )
            continue

        rm_t = _RENAME_TABLE_RE.search(clause)
        if rm_t:
            new_t = rm_t.group("new")
            add(
                Finding(
                    rule_id="LG011",
                    title=RULE_CATALOG["LG011"].title,
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="ACCESS EXCLUSIVE",
                    blocks_reads=True,
                    blocks_writes=True,
                    message=f"Renaming table '{table}' -> '{new_t}' breaks live queries referencing '{table}'.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Use a compatibility VIEW during transition",
                            notes="Rename atomically only if you immediately expose a view with the old name, or dual-write to a new table.",
                            sql=f"BEGIN;\nSET lock_timeout = '2s';\nALTER TABLE {table} RENAME TO {new_t};\nCREATE VIEW {table} AS SELECT * FROM {new_t};\nCOMMIT;",
                        )
                    ],
                )
            )
            continue

        # LG005: FOREIGN KEY without NOT VALID (PG)
        if dialect == "postgres" and "FOREIGN KEY" in c_upper and "NOT VALID" not in c_upper:
            fkm = _ADD_FK_RE.search(clause)
            cname = fkm.group("name") if fkm and fkm.group("name") else f"fk_{_clean_ident(table)}"
            add(
                Finding(
                    rule_id="LG005",
                    title=RULE_CATALOG["LG005"].title,
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="SHARE ROW EXCLUSIVE",
                    blocks_writes=True,
                    message=f"Adding FOREIGN KEY '{cname}' on '{table}' without NOT VALID scans all rows while blocking writes on both tables.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Add constraint as NOT VALID (metadata-only)",
                            notes="Enforces the FK immediately for new writes without scanning existing rows.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} {clause} NOT VALID;",
                        ),
                        RewritePhase(
                            title="Validate existing rows online",
                            notes="VALIDATE CONSTRAINT takes SHARE UPDATE EXCLUSIVE (does not block reads or writes).",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} VALIDATE CONSTRAINT {cname};",
                        ),
                    ],
                )
            )
            continue

        # LG006: CHECK constraint without NOT VALID (PG)
        if dialect == "postgres" and "CHECK" in c_upper and "ADD " in c_upper and "NOT VALID" not in c_upper:
            ckm = _ADD_CHECK_RE.search(clause)
            cname = ckm.group("name") if ckm and ckm.group("name") else f"chk_{_clean_ident(table)}"
            add(
                Finding(
                    rule_id="LG006",
                    title=RULE_CATALOG["LG006"].title,
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="ACCESS EXCLUSIVE",
                    blocks_reads=True,
                    blocks_writes=True,
                    message=f"Adding CHECK constraint '{cname}' on '{table}' without NOT VALID scans the whole table under ACCESS EXCLUSIVE lock.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Add CHECK as NOT VALID",
                            notes="Enforces the constraint for new writes immediately without scanning old rows.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} {clause} NOT VALID;",
                        ),
                        RewritePhase(
                            title="Validate online",
                            notes="Runs under SHARE UPDATE EXCLUSIVE so reads and writes continue uninterrupted.",
                            sql=f"ALTER TABLE {table} VALIDATE CONSTRAINT {cname};",
                        ),
                    ],
                )
            )
            continue

        # LG007: UNIQUE constraint without USING INDEX (PG)
        if dialect == "postgres" and "ADD " in c_upper and "UNIQUE" in c_upper and "USING INDEX" not in c_upper:
            uqm = _ADD_UNIQUE_RE.search(clause)
            cname = uqm.group("name") if uqm and uqm.group("name") else f"uq_{_clean_ident(table)}"
            idx_name = f"idx_{_clean_ident(cname)}"
            tail = uqm.group("tail").strip() if uqm else "(<col>)"
            add(
                Finding(
                    rule_id="LG007",
                    title=RULE_CATALOG["LG007"].title,
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="ACCESS EXCLUSIVE",
                    blocks_reads=True,
                    blocks_writes=True,
                    message=f"Adding UNIQUE constraint '{cname}' on '{table}' builds a blocking index under ACCESS EXCLUSIVE lock.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Create unique index concurrently (no transaction)",
                            notes="Allows normal reads and writes while enforcing uniqueness.",
                            sql=f"SET lock_timeout = '2s';\nCREATE UNIQUE INDEX CONCURRENTLY {idx_name} ON {table} {tail};",
                        ),
                        RewritePhase(
                            title="Attach index as UNIQUE constraint",
                            notes="Instant metadata-only switch once the index exists.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ADD CONSTRAINT {cname} UNIQUE USING INDEX {idx_name};",
                        ),
                    ],
                )
            )
            continue

        # LG008: ALTER COLUMN TYPE
        tm = _ALTER_COL_TYPE_RE.search(clause)
        if tm:
            col = tm.group("col")
            new_type = tm.group("type").strip()
            add(
                Finding(
                    rule_id="LG008",
                    title=RULE_CATALOG["LG008"].title,
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="ACCESS EXCLUSIVE",
                    blocks_reads=True,
                    blocks_writes=True,
                    rewrites_table=True,
                    message=f"Changing type of '{table}.{col}' to '{new_type}' typically rewrites the entire table under ACCESS EXCLUSIVE lock.",
                    rewrite_phases=[
                        RewritePhase(
                            title="Expand: add new column with target type",
                            notes="Metadata-only operation.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ADD COLUMN {col}_v2 {new_type};",
                        ),
                        RewritePhase(
                            title="Dual-write and backfill",
                            notes="Write both columns from application code (or a trigger) and backfill existing rows in batches.",
                            sql=f"-- UPDATE {table} SET {col}_v2 = {col}::{new_type} WHERE {col}_v2 IS NULL AND id IN (...LIMIT 5000);",
                        ),
                        RewritePhase(
                            title="Switch reads, then drop old column",
                            notes="Complete cutover across separate deploys for zero downtime.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} DROP COLUMN IF EXISTS {col};",
                        ),
                    ],
                )
            )
            continue

        # LG009: ALTER COLUMN SET NOT NULL (PG)
        nm = _ALTER_COL_SET_NOT_NULL_RE.search(clause)
        if nm and dialect == "postgres":
            col = nm.group("col")
            chk = f"chk_{_clean_ident(table)}_{_clean_ident(col)}_not_null"
            add(
                Finding(
                    rule_id="LG009",
                    title=RULE_CATALOG["LG009"].title,
                    severity=Severity.HIGH,
                    file_path=file_path,
                    line=stmt.line,
                    end_line=stmt.end_line,
                    statement=norm,
                    table=table,
                    lock_mode="ACCESS EXCLUSIVE",
                    blocks_reads=True,
                    blocks_writes=True,
                    message=f"SET NOT NULL on '{table}.{col}' scans every row under ACCESS EXCLUSIVE lock unless backed by a validated CHECK constraint (PG 12+).",
                    rewrite_phases=[
                        RewritePhase(
                            title="Add CHECK ... NOT VALID (fast metadata lock)",
                            notes="Enforces NOT NULL for all new writes immediately.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ADD CONSTRAINT {chk} CHECK ({col} IS NOT NULL) NOT VALID;",
                        ),
                        RewritePhase(
                            title="Validate existing rows without blocking traffic",
                            notes="Takes SHARE UPDATE EXCLUSIVE lock only.",
                            sql=f"ALTER TABLE {table} VALIDATE CONSTRAINT {chk};",
                        ),
                        RewritePhase(
                            title="Promote to native NOT NULL and drop temp CHECK (PG 12+)",
                            notes="PostgreSQL proves no NULLs exist from the validated CHECK constraint and skips the table scan.",
                            sql=f"SET lock_timeout = '2s';\nALTER TABLE {table} ALTER COLUMN {col} SET NOT NULL;\nALTER TABLE {table} DROP CONSTRAINT {chk};",
                        ),
                    ],
                )
            )
            continue

    return findings


def evaluate_file_level_rules(
    statements: list[Statement],
    *,
    file_path: str,
    dialect: str = "postgres",
    require_lock_timeout: bool = True,
) -> list[Finding]:
    """Evaluate rules that span multiple statements in a file (e.g. LG013)."""
    findings: list[Finding] = []
    if dialect == "postgres" and require_lock_timeout:
        for idx, stmt in enumerate(statements):
            if _is_lock_acquiring_ddl(stmt.normalized) and not _has_lock_timeout_before(statements, idx):
                findings.append(
                    Finding(
                        rule_id="LG013",
                        title=RULE_CATALOG["LG013"].title,
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        line=stmt.line,
                        end_line=stmt.end_line,
                        statement=stmt.normalized,
                        lock_mode="LOCK QUEUE",
                        message="No SET lock_timeout found before lock-acquiring DDL. If a slow query holds a lock, this migration stalls ALL subsequent queries in a lock queue pileup.",
                        rewrite_phases=[
                            RewritePhase(
                                title="Guard migration with lock_timeout and statement_timeout",
                                notes="Fails fast and safely retries instead of cascading into a production outage.",
                                sql="SET lock_timeout = '2s';\nSET statement_timeout = '30s';",
                            )
                        ],
                    )
                )
                break  # Report once per file to stay high-signal.
    return findings
