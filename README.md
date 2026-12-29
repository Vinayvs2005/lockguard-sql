# lockguard-sql

**Catch table-locking SQL migrations in CI before they take down production — and generate copy-paste-ready expand-and-contract rewrites.**

[![CI](https://github.com/Vinayvs2005/lockguard-sql/actions/workflows/ci.yml/badge.svg)](https://github.com/Vinayvs2005/lockguard-sql/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#why-lockguard-sql)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

Every engineering team eventually ships a "tiny" migration — adding a `NOT NULL` column, creating an index, adding a foreign key, or altering a column type — that acquires an `ACCESS EXCLUSIVE` lock, piles up every incoming query behind it, and turns a 2-second deploy into a 20-minute outage.

**`lockguard-sql`** catches those traps **offline in milliseconds** — no live database connection, no Docker container, no ORM install, and **zero runtime dependencies**.

---

## Why lockguard-sql?

| Feature | `lockguard-sql` | Live-DB checkers | Generic SQL linters |
| --- | :---: | :---: | :---: |
| Works completely offline (no DB needed) | Yes | No | Yes |
| Zero runtime dependencies (pure Python stdlib) | Yes | No | No |
| PostgreSQL + MySQL dialect awareness | Yes | Usually single DB | Limited |
| AST extraction for **Alembic** & **Django** migrations (no installs!) | Yes | No | No |
| Generates **multi-phase expand-and-contract SQL rewrites** | Yes | No | No |
| **Git-diff mode** (`--changed-since`) for instant legacy-repo adoption | Yes | Rarely | Rarely |
| **SARIF 2.1.0** (GitHub Code Scanning) + PR Markdown + JSON | Yes | Partial | Partial |
| Inline suppression with documented reason (`-- lockguard: ignore`) | Yes | Varies | Yes |

---

## 30-Second Quickstart

```bash
pip install git+https://github.com/Vinayvs2005/lockguard-sql.git
```

Or run locally without installing:

```bash
git clone https://github.com/Vinayvs2005/lockguard-sql.git
cd lockguard-sql
PYTHONPATH=src python3 -m lockguard check examples/unsafe_postgres.sql
```

### 1. Check your migrations

```bash
lockguard check migrations/
```

Real output on `examples/unsafe_postgres.sql`:

```text
examples/unsafe_postgres.sql [sql, 8 stmts]  ████████████ 100/100 (OUTAGE RISK)
  HIGH     LG001 line 5   Non-concurrent index creation [BLOCKS WRITES]
           lock: SHARE  |  CREATE INDEX on 'orders' acquires a SHARE lock that blocks all INSERT/UPDATE/DELETE until the build finishes.
           sql : CREATE INDEX idx_orders_user_id ON orders (user_id)
           fix : Build index concurrently (no transaction) (run `lockguard rewrite examples/unsafe_postgres.sql` for full SQL plan)

  CRITICAL LG003 line 7   ADD COLUMN NOT NULL without DEFAULT [BLOCKS READS] [BLOCKS WRITES]
           lock: ACCESS EXCLUSIVE  |  Adding NOT NULL column 'tracking_code' to 'orders' without a DEFAULT fails on non-empty tables and locks the table.
           sql : ALTER TABLE orders ADD COLUMN tracking_code text NOT NULL
           fix : Expand: add column as nullable (run `lockguard rewrite examples/unsafe_postgres.sql` for full SQL plan)

  HIGH     LG011 line 17  Renaming table or column [BLOCKS READS] [BLOCKS WRITES]
           lock: ACCESS EXCLUSIVE  |  Renaming column 'total_cents' -> 'amount_cents' on 'orders' breaks live app queries during a rolling deploy.
           sql : ALTER TABLE orders RENAME COLUMN total_cents TO amount_cents
           fix : Expand: add new column (run `lockguard rewrite examples/unsafe_postgres.sql` for full SQL plan)

  HIGH     LG015 line 19  Unbounded UPDATE or DELETE [BLOCKS WRITES]
           lock: ROW EXCLUSIVE  |  UPDATE on 'orders' has no WHERE clause; on large tables this causes massive row-lock contention, WAL bloat, and replication lag.
           sql : UPDATE orders SET status = 'archived'
           fix : Backfill in bounded batches (run `lockguard rewrite examples/unsafe_postgres.sql` for full SQL plan)

────────────────────────────────────────────────────────────────────────
FAILED  1 file(s) scanned · 2 critical, 6 high, 1 medium · dialect=postgres (pg 15) · fail-on=high
```

### 2. Generate a zero-downtime rewrite plan

```bash
lockguard rewrite examples/unsafe_postgres.sql
```

```sql
-- ---------------------------------------------------------------------
-- [3] LG003 (CRITICAL) — ADD COLUMN NOT NULL without DEFAULT (line 7)
-- Lock mode: ACCESS EXCLUSIVE
-- Impact   : BLOCKS READS, BLOCKS WRITES
-- Original : ALTER TABLE orders ADD COLUMN tracking_code text NOT NULL
-- ---------------------------------------------------------------------
-- Phase 1: Expand: add column as nullable
--   Instant metadata-only operation in PostgreSQL and MySQL (ALGORITHM=INSTANT).
SET lock_timeout = '2s';
ALTER TABLE orders ADD COLUMN tracking_code <type>;

-- Phase 2: Backfill existing rows in batches
--   Update application code to write the new column, then backfill legacy rows in chunks.
-- Backfill outside migration:
-- UPDATE orders SET tracking_code = <default> WHERE tracking_code IS NULL AND id IN (...LIMIT 5000);

-- Phase 3: Validate NOT NULL without full-table lock (PG 12+)
--   CHECK ... NOT VALID validates without blocking reads/writes; then SET NOT NULL skips the table scan.
SET lock_timeout = '2s';
ALTER TABLE orders ADD CONSTRAINT chk_orders_tracking_code_not_null CHECK (tracking_code IS NOT NULL) NOT VALID;
ALTER TABLE orders VALIDATE CONSTRAINT chk_orders_tracking_code_not_null;
ALTER TABLE orders ALTER COLUMN tracking_code SET NOT NULL;
ALTER TABLE orders DROP CONSTRAINT chk_orders_tracking_code_not_null;
```

### 3. Adopt on legacy repos with zero noise

Have 500 old migrations? Only lint files touched in the current pull request:

```bash
lockguard check --changed-since origin/main
```

### 4. Supported Migration Formats

- **Raw SQL** (`.sql`) — Flyway, Liquibase, Supabase, Prisma (`migrations/*/migration.sql`), Goose (`-- +goose Up` / `-- +goose Down`), dbmate (`-- migrate:up` / `-- migrate:down`)
- **Alembic** (`versions/*.py`) — parsed with Python's `ast` module (no Alembic install needed)
- **Django** (`migrations/*.py`) — parsed with Python's `ast` module (no Django install needed)

Down/rollback sections (`-- +goose Down`, `-- migrate:down`) are skipped automatically unless you pass `--include-down`.

---

## GitHub Action (PR Check + Code Scanning)

Add `.github/workflows/migrations.yml` to your repo:

```yaml
name: Migration Safety
on: [pull_request]

jobs:
  lockguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Vinayvs2005/lockguard-sql@main
        with:
          path: migrations/
          dialect: postgres
          pg-version: "15"
          fail-on: high
          changed-since: origin/${{ github.base_ref }}
```

### Upload findings inline to GitHub Security / Code Scanning (SARIF)

```yaml
      - uses: Vinayvs2005/lockguard-sql@main
        with:
          path: migrations/
          format: sarif
          fail-on: none
          output: lockguard.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: lockguard.sarif
```

### Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/Vinayvs2005/lockguard-sql
    rev: main
    hooks:
      - id: lockguard-sql
```

---

## Configuration (`.lockguard.toml`)

Scaffold a starter config with:

```bash
lockguard init
```

```toml
dialect = "postgres"          # "postgres" or "mysql"
pg_version = 15               # Target PostgreSQL major version
fail_on = "high"              # "low", "medium", "high", "critical", or "none"
require_lock_timeout = true   # Warn when DDL omits SET lock_timeout (PG)
include_down = false          # Set true to also scan rollback/down sections

disable_rules = []
ignore_paths = []
ignore_tables = ["countries", "currencies"]
```

You can also place settings under `[tool.lockguard]` inside `pyproject.toml`.

### Inline Suppressions

Document intentional exceptions right above the SQL statement (or on the same line):

```sql
-- lockguard: ignore LG001 reason: static lookup table has < 50 rows
CREATE INDEX idx_currencies_iso ON currencies (iso_code);
```

Skip an entire file with `-- lockguard-ignore-file` at the top.

---

## Built-in Rules

Run `lockguard rules` (supports `--format text|json|markdown`):

| Rule | Severity | Dialects | Lock Mode | Description |
| --- | --- | --- | --- | --- |
| `LG001` | HIGH | postgres, mysql | `SHARE` | CREATE INDEX blocks writes during build unless run CONCURRENTLY (PG) or with ALGORITHM=INPLACE, LOCK=NONE (MySQL). |
| `LG002` | MEDIUM | postgres | `ACCESS EXCLUSIVE` | DROP INDEX acquires ACCESS EXCLUSIVE unless run CONCURRENTLY. |
| `LG003` | CRITICAL | postgres, mysql | `ACCESS EXCLUSIVE` | Fails on non-empty tables or forces an unsafe backfill lock during deploy. |
| `LG004` | HIGH | postgres | `ACCESS EXCLUSIVE` | Volatile DEFAULT (e.g. now(), gen_random_uuid()) or PG < 11 DEFAULT triggers a full table rewrite. |
| `LG005` | HIGH | postgres | `SHARE ROW EXCLUSIVE` | Validates every existing row while locking both parent and child tables. |
| `LG006` | HIGH | postgres | `ACCESS EXCLUSIVE` | Scans the entire table under ACCESS EXCLUSIVE to validate existing rows. |
| `LG007` | HIGH | postgres | `ACCESS EXCLUSIVE` | Builds a blocking index under ACCESS EXCLUSIVE instead of attaching a concurrent index with USING INDEX. |
| `LG008` | CRITICAL | postgres, mysql | `ACCESS EXCLUSIVE` | ALTER COLUMN TYPE rewrites the table and blocks all reads and writes. |
| `LG009` | HIGH | postgres | `ACCESS EXCLUSIVE` | Scans the entire table under ACCESS EXCLUSIVE unless backed by a validated CHECK constraint (PG 12+). |
| `LG010` | HIGH | postgres, mysql | `ACCESS EXCLUSIVE` | Breaks running application instances during rolling deploys and irreversibly deletes data. |
| `LG011` | HIGH | postgres, mysql | `ACCESS EXCLUSIVE` | Breaks live queries referencing the old name during zero-downtime rolling deploys. |
| `LG012` | CRITICAL | postgres | `ERROR` | PostgreSQL rejects CONCURRENTLY inside a BEGIN/COMMIT transaction block. |
| `LG013` | MEDIUM | postgres | `LOCK QUEUE` | DDL without SET lock_timeout can queue behind a long query and stall all subsequent traffic. |
| `LG014` | CRITICAL | postgres | `ACCESS EXCLUSIVE` | VACUUM FULL, CLUSTER, or non-concurrent REINDEX blocks all reads and writes. |
| `LG015` | HIGH | postgres, mysql | `ROW EXCLUSIVE` | Missing WHERE clause locks and rewrites every row in the table. |
| `LG016` | CRITICAL | postgres | `ACCESS EXCLUSIVE` | Triggers a full table rewrite and exclusive lock while populating values. |
| `LG017` | MEDIUM | mysql | `METADATA LOCK` | Specify ALGORITHM=INSTANT or INPLACE and LOCK=NONE to prevent silent table copies. |
| `LG018` | MEDIUM | postgres, mysql | `ACCESS EXCLUSIVE` | Combining multiple DDL actions in one ALTER TABLE compounds lock duration and blast radius. |

---

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup and how to add new rules.

## License

MIT — see [LICENSE](LICENSE).
