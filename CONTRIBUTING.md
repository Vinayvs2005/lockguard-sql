# Contributing to lockguard-sql

Thanks for helping make database deployments safer for everyone!

## Principles

- **Zero runtime dependencies**: Keep `src/lockguard/` strictly Python stdlib so `lockguard-sql` installs instantly and works in any CI runner.
- **High signal, low noise**: Every rule should prevent a real production outage or rolling-deploy failure, and provide an actionable expand-and-contract rewrite.
- **Offline first**: Never require a live database connection, Django, or Alembic to analyze migrations.

## Local Development

```bash
python3 -m pip install -e .
python3 -m unittest discover -s tests -v
lockguard check examples/safe_postgres.sql
lockguard rewrite examples/unsafe_postgres.sql
```

## Adding a Rule

1. Register metadata in `RULE_CATALOG` inside `src/lockguard/rules.py`.
2. Add detection + `RewritePhase` SQL generation inside `evaluate_statement` or `evaluate_file_level_rules`.
3. Add positive and negative test cases in `tests/test_lockguard.py`.
4. Run `lockguard rules --format markdown` to update the README rule table.
