"""Configuration loader supporting ``.lockguard.toml`` and ``pyproject.toml``."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


@dataclass
class LockGuardConfig:
    dialect: str = "postgres"
    pg_version: int = 15
    fail_on: str = "high"
    require_lock_timeout: bool = True
    include_down: bool = False
    disable_rules: list[str] = field(default_factory=list)
    ignore_paths: list[str] = field(default_factory=list)
    ignore_tables: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LockGuardConfig":
        cfg = cls()
        if "dialect" in data:
            dialect = str(data["dialect"]).lower()
            if dialect not in {"postgres", "mysql"}:
                raise ValueError(f"Unsupported dialect {dialect!r}. Use 'postgres' or 'mysql'.")
            cfg.dialect = dialect
        if "pg_version" in data:
            cfg.pg_version = int(data["pg_version"])
        if "fail_on" in data:
            cfg.fail_on = str(data["fail_on"]).lower()
        if "require_lock_timeout" in data:
            cfg.require_lock_timeout = bool(data["require_lock_timeout"])
        if "include_down" in data:
            cfg.include_down = bool(data["include_down"])
        if "disable_rules" in data:
            cfg.disable_rules = [str(r).upper() for r in data["disable_rules"]]
        if "ignore_paths" in data:
            cfg.ignore_paths = [str(p) for p in data["ignore_paths"]]
        if "ignore_tables" in data:
            cfg.ignore_tables = [str(t) for t in data["ignore_tables"]]
        return cfg


DEFAULT_CONFIG_TEMPLATE = """# lockguard-sql configuration
# Docs: https://github.com/Vinayvs2005/lockguard-sql

dialect = "postgres"          # "postgres" or "mysql"
pg_version = 15               # Target PostgreSQL major version
fail_on = "high"              # "low", "medium", "high", "critical", or "none"
require_lock_timeout = true   # Warn when DDL omits SET lock_timeout (PG)
include_down = false          # Set true to also scan rollback/down sections

# Disable specific rules globally (prefer inline `-- lockguard: ignore LG001 reason: ...`)
disable_rules = []

# Glob patterns to skip during directory scans
ignore_paths = []

# Tiny static lookup tables where table locks are acceptable
ignore_tables = []
"""


def _parse_minimal_toml(text: str) -> dict[str, Any]:
    """Tiny fallback parser for flat TOML configs on Python 3.10."""
    data: dict[str, Any] = {}
    in_section = True
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line[1:-1].strip() in {"tool.lockguard", "lockguard"}
            continue
        if not in_section or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if val.lower() in {"true", "false"}:
            data[key] = val.lower() == "true"
        elif val.isdigit():
            data[key] = int(val)
        elif val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            if not inner:
                data[key] = []
            else:
                data[key] = [item.strip().strip('"').strip("'") for item in inner.split(",") if item.strip()]
        else:
            data[key] = val.strip('"').strip("'")
    return data


def _read_toml(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    if tomllib is not None:
        return tomllib.loads(raw)
    return _parse_minimal_toml(raw)


def load_config(config_path: str | None = None, start_dir: Path | None = None) -> LockGuardConfig:
    """Load config from explicit path, ``.lockguard.toml``, or ``pyproject.toml``."""
    if config_path:
        path = Path(config_path)
        if not path.is_file():
            raise FileNotFoundError(f"Config file not found: {config_path}")
        parsed = _read_toml(path)
        if path.name == "pyproject.toml":
            parsed = parsed.get("tool", {}).get("lockguard", {})
        return LockGuardConfig.from_dict(parsed)

    root = (start_dir or Path.cwd()).resolve()
    candidates = [root, *root.parents]
    for directory in candidates:
        lg_file = directory / ".lockguard.toml"
        if lg_file.is_file():
            return LockGuardConfig.from_dict(_read_toml(lg_file))
        pyproject = directory / "pyproject.toml"
        if pyproject.is_file():
            parsed = _read_toml(pyproject)
            section = parsed.get("tool", {}).get("lockguard")
            if isinstance(section, dict):
                return LockGuardConfig.from_dict(section)
    return LockGuardConfig()
