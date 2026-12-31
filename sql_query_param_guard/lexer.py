"""Pure-Python SQL lexer handling quotes, escape sequences, comments, placeholders, and operators."""

from __future__ import annotations

from dataclasses import dataclass

SQL_KEYWORDS = frozenset(
    {
        "SELECT",
        "FROM",
        "WHERE",
        "INSERT",
        "INTO",
        "VALUES",
        "UPDATE",
        "SET",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "UNION",
        "ALL",
        "AND",
        "OR",
        "NOT",
        "TRUE",
        "FALSE",
        "NULL",
        "IS",
        "IN",
        "LIKE",
        "ORDER",
        "BY",
        "GROUP",
        "LIMIT",
        "OFFSET",
        "JOIN",
        "LEFT",
        "RIGHT",
        "INNER",
        "ON",
        "AS",
        "WAITFOR",
        "DELAY",
        "EXEC",
        "EXECUTE",
        "DECLARE",
        "HAVING",
    }
)


@dataclass(frozen=True)
class SqlToken:
    kind: str  # KEYWORD, IDENT, STRING, NUMBER, COMMENT, PLACEHOLDER, OP, SEMI, PUNCT, ERROR
    value: str
    upper: str
    offset: int
    has_backslash_escape: bool = False


def tokenize_sql(sql: str) -> list[SqlToken]:
    """Lex a SQL string into typed tokens, preserving comments and flagging quote/escape anomalies."""
    tokens: list[SqlToken] = []
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue

        # Line comments: -- ... or # ...
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or ch == "#":
            start = i
            end = sql.find("\n", i)
            if end == -1:
                end = n
            val = sql[start:end]
            tokens.append(SqlToken("COMMENT", val, val.upper(), start))
            i = end
            continue

        # Block comments: /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            start = i
            end = sql.find("*/", i + 2)
            if end == -1:
                val = sql[start:]
                tokens.append(SqlToken("ERROR", val, "UNTERMINATED_COMMENT", start))
                break
            val = sql[start : end + 2]
            tokens.append(SqlToken("COMMENT", val, val.upper(), start))
            i = end + 2
            continue

        # Single-quoted string literals (tracking backslash quote escapes vs ANSI '')
        if ch == "'":
            start = i
            i += 1
            saw_backslash_quote = False
            closed = False
            while i < n:
                c = sql[i]
                if c == "\\" and i + 1 < n and sql[i + 1] == "'":
                    saw_backslash_quote = True
                    i += 2
                    continue
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            val = sql[start:i]
            if not closed:
                tokens.append(SqlToken("ERROR", val, "UNTERMINATED_STRING", start, saw_backslash_quote))
            else:
                tokens.append(SqlToken("STRING", val, val.upper(), start, saw_backslash_quote))
            continue

        # Double-quoted or backtick identifiers
        if ch in ('"', "`"):
            quote = ch
            start = i
            i += 1
            closed = False
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            val = sql[start:i]
            if not closed:
                tokens.append(SqlToken("ERROR", val, "UNTERMINATED_IDENT", start))
            else:
                tokens.append(SqlToken("IDENT", val, val.upper(), start))
            continue

        # Bind placeholders: ?, %s, %(name)s, :name, $1
        if ch == "?":
            tokens.append(SqlToken("PLACEHOLDER", "?", "?", i))
            i += 1
            continue
        if ch == "%" and i + 1 < n and sql[i + 1] == "s":
            tokens.append(SqlToken("PLACEHOLDER", "%s", "%S", i))
            i += 2
            continue
        if ch == ":" and i + 1 < n and (sql[i + 1].isalpha() or sql[i + 1] == "_"):
            start = i
            i += 2
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            val = sql[start:i]
            tokens.append(SqlToken("PLACEHOLDER", val, val.upper(), start))
            continue
        if ch == "$" and i + 1 < n and sql[i + 1].isdigit():
            start = i
            i += 2
            while i < n and sql[i].isdigit():
                i += 1
            val = sql[start:i]
            tokens.append(SqlToken("PLACEHOLDER", val, val.upper(), start))
            continue

        # Semicolon
        if ch == ";":
            tokens.append(SqlToken("SEMI", ";", ";", i))
            i += 1
            continue

        # Two-char operators
        if i + 1 < n and sql[i : i + 2] in ("!=", "<>", "<=", ">=", "||"):
            op = sql[i : i + 2]
            tokens.append(SqlToken("OP", op, op, i))
            i += 2
            continue

        if ch in ("=", "<", ">", "+", "-", "*", "/"):
            tokens.append(SqlToken("OP", ch, ch, i))
            i += 1
            continue

        if ch in ("(", ")", ",", "."):
            tokens.append(SqlToken("PUNCT", ch, ch, i))
            i += 1
            continue

        # Numbers (including 0x... hex literals)
        if ch.isdigit():
            start = i
            if ch == "0" and i + 1 < n and sql[i + 1] in ("x", "X"):
                i += 2
                while i < n and sql[i] in "0123456789abcdefABCDEF":
                    i += 1
            else:
                i += 1
                while i < n and (sql[i].isdigit() or sql[i] == "."):
                    i += 1
            val = sql[start:i]
            tokens.append(SqlToken("NUMBER", val, val.upper(), start))
            continue

        # Identifiers / Keywords
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            val = sql[start:i]
            up = val.upper()
            kind = "KEYWORD" if up in SQL_KEYWORDS else "IDENT"
            tokens.append(SqlToken(kind, val, up, start))
            continue

        tokens.append(SqlToken("PUNCT", ch, ch, i))
        i += 1

    return tokens
