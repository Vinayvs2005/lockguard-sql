"""Comment-aware, quote-aware SQL statement splitter and normalizer."""

from __future__ import annotations

import re

from .models import Statement, Suppression

_IGNORE_RE = re.compile(
    r"lockguard\s*:\s*(?:ignore|disable)(?:\s+([A-Za-z0-9_,\s*-]+?))?(?:\s+(?:reason|--)\s*:?\s*(.*))?$",
    re.IGNORECASE,
)

_DOLLAR_TAG_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")

_DOWN_MARKER_RE = re.compile(
    r"^\s*--\s*(?:\+goose\s+down|migrate\s*:\s*down|rollback|down\s+migration)\b",
    re.IGNORECASE,
)
_UP_MARKER_RE = re.compile(
    r"^\s*--\s*(?:\+goose\s+up|migrate\s*:\s*up|up\s+migration)\b",
    re.IGNORECASE,
)

_BEGIN_RE = re.compile(r"^(?:BEGIN(?:\s+(?:WORK|TRANSACTION))?|START\s+TRANSACTION)\b", re.IGNORECASE)
_END_TX_RE = re.compile(r"^(?:COMMIT|END|ROLLBACK|ABORT)(?:\s+(?:WORK|TRANSACTION))?\b", re.IGNORECASE)


def parse_suppression_comment(comment_text: str, line: int) -> Suppression | None:
    """Parse a ``lockguard: ignore ...`` directive inside a SQL comment."""
    # Strip trailing block comment delimiter if present.
    cleaned = comment_text.strip()
    if cleaned.endswith("*/"):
        cleaned = cleaned[:-2].strip()
    match = _IGNORE_RE.search(cleaned)
    if not match:
        return None
    raw_rules = (match.group(1) or "").strip()
    reason = (match.group(2) or "").strip()
    if not raw_rules:
        return Suppression(line=line, rules=frozenset({"ALL"}), reason=reason)

    rules: set[str] = set()
    for token in re.split(r"[\s,]+", raw_rules):
        tok = token.strip().upper()
        if not tok:
            continue
        if tok in {"ALL", "*"} or re.match(r"^LG\d{3}$", tok):
            rules.add(tok)
        else:
            # If the user omitted "reason:" before prose, treat remainder as reason.
            if not reason:
                reason = raw_rules[raw_rules.upper().find(tok):].strip()
            break
    if not rules:
        rules.add("ALL")
    return Suppression(line=line, rules=frozenset(rules), reason=reason)


def normalize_sql(sql: str) -> str:
    """Collapse whitespace outside string literals for predictable rule matching."""
    out: list[str] = []
    i = 0
    n = len(sql)
    in_ws = False
    while i < n:
        ch = sql[i]
        # Single-quoted string
        if ch == "'":
            if in_ws and out:
                out.append(" ")
            in_ws = False
            start = i
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(sql[start:i])
            continue
        # Double-quoted identifier
        if ch == '"':
            if in_ws and out:
                out.append(" ")
            in_ws = False
            start = i
            i += 1
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(sql[start:i])
            continue
        # Dollar-quoted string
        if ch == "$":
            m = _DOLLAR_TAG_RE.match(sql, i)
            if m:
                tag = m.group(0)
                if in_ws and out:
                    out.append(" ")
                in_ws = False
                end = sql.find(tag, m.end())
                if end == -1:
                    out.append(sql[i:])
                    break
                out.append(sql[i : end + len(tag)])
                i = end + len(tag)
                continue
        if ch.isspace():
            in_ws = True
            i += 1
            continue
        if in_ws and out:
            out.append(" ")
        in_ws = False
        out.append(ch)
        i += 1
    return "".join(out).strip()


def split_sql_statements(
    sql_text: str,
    *,
    source_kind: str = "sql",
    include_down: bool = False,
) -> list[Statement]:
    """Split SQL text into statements while preserving line numbers and pragmas.

    Handles single-line comments (``--``), nested/standard block comments (``/* */``),
    single-quoted strings with ``''`` escapes, backslash escapes inside MySQL strings,
    double-quoted identifiers, backtick identifiers, and PostgreSQL dollar-quoted strings.
    """
    statements: list[Statement] = []
    file_suppressions: list[Suppression] = []
    pending_suppressions: list[Suppression] = []
    suppressions_by_line: dict[int, list[Suppression]] = {}

    buf: list[str] = []
    stmt_start_line: int | None = None
    line = 1
    i = 0
    n = len(sql_text)
    in_tx = False
    in_down = False
    saw_first_statement = False

    def flush(end_line: int) -> None:
        nonlocal buf, stmt_start_line, pending_suppressions, in_tx, saw_first_statement
        raw = "".join(buf).strip()
        buf = []
        if not raw:
            stmt_start_line = None
            return
        start = stmt_start_line if stmt_start_line is not None else end_line
        stmt_start_line = None
        norm = normalize_sql(raw)
        if not norm:
            return
        saw_first_statement = True

        # Collect suppressions: file-level, immediately preceding, and inline on statement lines.
        collected: list[Suppression] = list(file_suppressions)
        collected.extend(pending_suppressions)
        pending_suppressions = []
        for ln in range(start, end_line + 1):
            if ln in suppressions_by_line:
                collected.extend(suppressions_by_line.pop(ln))

        starts_tx = bool(_BEGIN_RE.match(norm))
        ends_tx = bool(_END_TX_RE.match(norm))
        effective_in_tx = in_tx and not starts_tx

        if not (in_down and not include_down):
            statements.append(
                Statement(
                    raw=raw,
                    normalized=norm,
                    line=start,
                    end_line=end_line,
                    source_kind=source_kind,
                    in_transaction=effective_in_tx,
                    is_down=in_down,
                    suppressions=collected,
                )
            )
        if starts_tx:
            in_tx = True
        elif ends_tx:
            in_tx = False

    def record_suppression(sup: Suppression, on_code_line: bool) -> None:
        nonlocal saw_first_statement
        if "FILE" in sup.reason.upper() and not saw_first_statement:
            file_suppressions.append(sup)
        elif not saw_first_statement and buf == [] and not on_code_line:
            # Top-of-file ignore-all comment applies to the next statement (or entire file if "file" in comment).
            pending_suppressions.append(sup)
        elif on_code_line or stmt_start_line is not None:
            suppressions_by_line.setdefault(sup.line, []).append(sup)
        else:
            pending_suppressions.append(sup)

    while i < n:
        ch = sql_text[i]
        nxt = sql_text[i + 1] if i + 1 < n else ""

        # Single-line comment: --
        if ch == "-" and nxt == "-":
            comment_start_line = line
            end = sql_text.find("\n", i)
            if end == -1:
                comment_text = sql_text[i + 2 :]
                i = n
            else:
                comment_text = sql_text[i + 2 : end]
                i = end  # Let newline handling advance line counter
            full_line_comment = "--" + comment_text
            if _DOWN_MARKER_RE.match(full_line_comment):
                in_down = True
            elif _UP_MARKER_RE.match(full_line_comment):
                in_down = False
            elif "lockguard-ignore-file" in comment_text.lower():
                parsed = parse_suppression_comment(comment_text, comment_start_line)
                if parsed is not None:
                    file_suppressions.append(parsed)
                else:
                    file_suppressions.append(Suppression(line=comment_start_line, rules=frozenset({"ALL"})))
            else:
                parsed = parse_suppression_comment(comment_text, comment_start_line)
                if parsed is not None:
                    record_suppression(parsed, on_code_line=bool("".join(buf).strip()))
            continue

        # Block comment: /* ... */
        if ch == "/" and nxt == "*":
            comment_start_line = line
            end = sql_text.find("*/", i + 2)
            if end == -1:
                comment_text = sql_text[i + 2 :]
                line += comment_text.count("\n")
                i = n
            else:
                comment_text = sql_text[i + 2 : end]
                line += comment_text.count("\n")
                i = end + 2
            parsed = parse_suppression_comment(comment_text, comment_start_line)
            if parsed is not None:
                record_suppression(parsed, on_code_line=bool("".join(buf).strip()))
            continue

        # Single-quoted string literal
        if ch == "'":
            if stmt_start_line is None:
                stmt_start_line = line
            start = i
            i += 1
            while i < n:
                c = sql_text[i]
                if c == "\n":
                    line += 1
                if c == "\\" and i + 1 < n and sql_text[i + 1] in ("'", "\\"):
                    i += 2
                    continue
                if c == "'":
                    if i + 1 < n and sql_text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            buf.append(sql_text[start:i])
            continue

        # Double-quoted or backtick-quoted identifier
        if ch in ('"', "`"):
            quote = ch
            if stmt_start_line is None:
                stmt_start_line = line
            start = i
            i += 1
            while i < n:
                c = sql_text[i]
                if c == "\n":
                    line += 1
                if c == quote:
                    if i + 1 < n and sql_text[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            buf.append(sql_text[start:i])
            continue

        # PostgreSQL dollar-quoted string
        if ch == "$":
            m = _DOLLAR_TAG_RE.match(sql_text, i)
            if m:
                if stmt_start_line is None:
                    stmt_start_line = line
                tag = m.group(0)
                end = sql_text.find(tag, m.end())
                if end == -1:
                    chunk = sql_text[i:]
                    line += chunk.count("\n")
                    buf.append(chunk)
                    i = n
                else:
                    chunk = sql_text[i : end + len(tag)]
                    line += chunk.count("\n")
                    buf.append(chunk)
                    i = end + len(tag)
                continue

        # Statement terminator
        if ch == ";":
            flush(line)
            i += 1
            continue

        if ch == "\n":
            line += 1
            if stmt_start_line is not None:
                buf.append(ch)
            i += 1
            continue

        if not ch.isspace() and stmt_start_line is None:
            stmt_start_line = line
        if stmt_start_line is not None:
            buf.append(ch)
        i += 1

    flush(line)
    return statements
