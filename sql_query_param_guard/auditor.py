"""SQL injection lexer auditor and Python AST static query-parameterization verifier."""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from typing import Any

from .lexer import SqlToken, tokenize_sql

_DB_EXEC_METHODS = frozenset(
    {"execute", "executemany", "executescript", "raw", "fetch", "fetchrow", "fetchval", "fetchall", "query"}
)
_SQL_START_WORDS = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WITH ", "MERGE ", "DROP ", "ALTER ", "CREATE ")
_TIMING_FUNCS = frozenset({"SLEEP", "PG_SLEEP", "BENCHMARK", "DBMS_LOCK"})


@dataclass
class SqlFinding:
    code: str
    severity: str
    location: str
    message: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SqlAuditReport:
    ok: bool
    mode: str
    items_audited: int
    findings: list[SqlFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "mode": self.mode,
            "items_audited": self.items_audited,
            "finding_codes": sorted({f.code for f in self.findings}),
            "findings": [f.to_dict() for f in self.findings],
        }


def audit_sql_query(sql: str, *, allow_union: bool = False) -> SqlAuditReport:
    """Audit a SQL statement via lexer tokens for stacked queries, UNION/comments, tautologies, sleep, and quote escapes."""
    tokens = tokenize_sql(sql)
    findings: list[SqlFinding] = []
    code_tokens: list[SqlToken] = []

    for tok in tokens:
        if tok.kind == "ERROR":
            findings.append(
                SqlFinding(
                    "SQL_QUOTE_ESCAPE_BYPASS",
                    "critical",
                    f"offset:{tok.offset}",
                    f"Unterminated SQL token ({tok.upper}): quote-escape or truncation anomaly",
                )
            )
            continue
        if tok.kind == "STRING" and tok.has_backslash_escape:
            findings.append(
                SqlFinding(
                    "SQL_QUOTE_ESCAPE_BYPASS",
                    "critical",
                    f"offset:{tok.offset}",
                    "Non-standard backslash-escaped quote inside SQL string literal (ANSI/MySQL differential bypass)",
                )
            )
        if tok.kind == "COMMENT":
            # Inline /**/ comment smuggling or trailing -- / # comment truncation
            findings.append(
                SqlFinding(
                    "SQL_UNION_OR_COMMENT_SMUGGLING",
                    "high",
                    f"offset:{tok.offset}",
                    f"SQL comment token {tok.value!r} detected inside runtime query (comment smuggling / truncation risk)",
                )
            )
            continue
        code_tokens.append(tok)

    n = len(code_tokens)
    for idx, tok in enumerate(code_tokens):
        # 1. Stacked queries: ';' followed by any subsequent non-comment token
        if tok.kind == "SEMI" and idx + 1 < n:
            findings.append(
                SqlFinding(
                    "SQL_STACKED_QUERY",
                    "critical",
                    f"offset:{tok.offset}",
                    f"Stacked SQL statement after ';' starting with {code_tokens[idx + 1].value!r}",
                )
            )

        # 2. UNION SELECT smuggling
        if not allow_union and tok.kind == "KEYWORD" and tok.upper == "UNION":
            next_idx = idx + 1
            if next_idx < n and code_tokens[next_idx].upper == "ALL":
                next_idx += 1
            if next_idx < n and code_tokens[next_idx].upper == "SELECT":
                findings.append(
                    SqlFinding(
                        "SQL_UNION_OR_COMMENT_SMUGGLING",
                        "critical",
                        f"offset:{tok.offset}",
                        "Unexpected UNION SELECT clause detected in query",
                    )
                )

        # 3. Tautology predicates: OR 1=1, OR 'a'='a', OR TRUE
        if tok.kind == "KEYWORD" and tok.upper == "OR" and idx + 1 < n:
            t1 = code_tokens[idx + 1]
            if t1.kind == "KEYWORD" and t1.upper == "TRUE":
                findings.append(
                    SqlFinding(
                        "SQL_TAUTOLOGY_PREDICATE",
                        "critical",
                        f"offset:{tok.offset}",
                        "Boolean tautology predicate 'OR TRUE' detected",
                    )
                )
            elif idx + 3 < n:
                t2 = code_tokens[idx + 2]
                t3 = code_tokens[idx + 3]
                if t2.kind == "OP" and t2.value == "=":
                    if t1.kind in ("NUMBER", "STRING") and t3.kind == t1.kind and t1.value == t3.value:
                        findings.append(
                            SqlFinding(
                                "SQL_TAUTOLOGY_PREDICATE",
                                "critical",
                                f"offset:{tok.offset}",
                                f"Constant equality tautology 'OR {t1.value}={t3.value}' detected",
                            )
                        )

        # 4. Blind timing / sleep primitives: SLEEP(), PG_SLEEP(), BENCHMARK(), WAITFOR DELAY
        if tok.upper in _TIMING_FUNCS:
            if idx + 1 < n and code_tokens[idx + 1].value in ("(", "."):
                findings.append(
                    SqlFinding(
                        "SQL_BLIND_TIMING_PRIMITIVE",
                        "critical",
                        f"offset:{tok.offset}",
                        f"Blind time-based SQL primitive '{tok.value}' detected",
                    )
                )
        if tok.kind == "KEYWORD" and tok.upper == "WAITFOR" and idx + 1 < n and code_tokens[idx + 1].upper == "DELAY":
            findings.append(
                SqlFinding(
                    "SQL_BLIND_TIMING_PRIMITIVE",
                    "critical",
                    f"offset:{tok.offset}",
                    "Blind time-based SQL primitive 'WAITFOR DELAY' detected",
                )
            )

    return SqlAuditReport(ok=len(findings) == 0, mode="sql", items_audited=1, findings=findings)


def _extract_constant_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _looks_like_sql_fragment(text: str) -> bool:
    up = text.lstrip().upper()
    return up.startswith(_SQL_START_WORDS) or "SELECT " in up or " WHERE " in up


def _classify_dynamic_sql_expr(node: ast.AST, tainted_vars: dict[str, tuple[str, int]]) -> tuple[str, str] | None:
    """Return (finding_code, description) if AST expression constructs SQL via unsafe interpolation."""
    if isinstance(node, ast.JoinedStr):
        # f-string with at least one FormattedValue
        has_var = any(isinstance(v, ast.FormattedValue) for v in node.values)
        static_text = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        if has_var and _looks_like_sql_fragment(static_text):
            return "AST_SQL_FSTRING_INTERPOLATION", "SQL query built via Python f-string interpolation"
        return None

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left_s = _extract_constant_str(node.left)
        if left_s is not None and _looks_like_sql_fragment(left_s):
            return "AST_SQL_PERCENT_INTERPOLATION", "SQL query built via Python '%' string formatting"
        return None

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        base_s = _extract_constant_str(node.func.value)
        if base_s is not None and _looks_like_sql_fragment(base_s):
            return "AST_SQL_FORMAT_INTERPOLATION", "SQL query built via str.format() interpolation"
        return None

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        # Check if concatenation involves a SQL literal and at least one non-constant expression
        parts: list[ast.AST] = []

        def _flatten(expr: ast.AST) -> None:
            if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
                _flatten(expr.left)
                _flatten(expr.right)
            else:
                parts.append(expr)

        _flatten(node)
        has_non_const = any(_extract_constant_str(p) is None for p in parts)
        joined_const = "".join(_extract_constant_str(p) or "" for p in parts)
        if has_non_const and _looks_like_sql_fragment(joined_const):
            return "AST_SQL_CONCAT_INTERPOLATION", "SQL query built via '+' string concatenation"
        return None

    if isinstance(node, ast.Name) and node.id in tainted_vars:
        code, src_line = tainted_vars[node.id]
        return code, f"Tainted SQL variable '{node.id}' (constructed at line {src_line}) passed to DB execute sink"

    return None


def audit_python_source(source: str, *, filename: str = "<memory>") -> SqlAuditReport:
    """Statically audit Python source via ast for unparameterized SQL execution sinks and variable taint."""
    findings: list[SqlFinding] = []
    tree = ast.parse(source, filename=filename)
    calls_audited = 0

    def _audit_block(stmts: list[ast.stmt], parent_taint: dict[str, tuple[str, int]]) -> None:
        nonlocal calls_audited
        tainted = dict(parent_taint)

        for stmt in stmts:
            # Track local variable assignments that construct dynamic SQL strings
            if isinstance(stmt, ast.Assign):
                classified = _classify_dynamic_sql_expr(stmt.value, tainted)
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if classified is not None:
                            tainted[target.id] = (classified[0], stmt.lineno)
                        else:
                            tainted.pop(target.id, None)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                classified = _classify_dynamic_sql_expr(stmt.value, tainted)
                if classified is not None:
                    tainted[stmt.target.id] = (classified[0], stmt.lineno)
                else:
                    tainted.pop(stmt.target.id, None)

            # Inspect nested function bodies with fresh local scope
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _audit_block(stmt.body, {})
                continue
            if isinstance(stmt, ast.ClassDef):
                _audit_block(stmt.body, {})
                continue

            # Inspect all DB execution calls inside this statement
            for node in ast.walk(stmt):
                if isinstance(node, ast.Call):
                    func_name = None
                    if isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr
                    elif isinstance(node.func, ast.Name):
                        func_name = node.func.id
                    if func_name in _DB_EXEC_METHODS and node.args:
                        calls_audited += 1
                        sql_arg = node.args[0]
                        classified = _classify_dynamic_sql_expr(sql_arg, tainted)
                        if classified is not None:
                            code, msg = classified
                            findings.append(
                                SqlFinding(
                                    code=code,
                                    severity="critical",
                                    location=f"{filename}:{node.lineno}",
                                    message=f"{func_name}(): {msg}",
                                    detail={"sink": func_name, "line": node.lineno},
                                )
                            )
                        else:
                            # If static literal SQL, also run SQL lexer audit on the literal!
                            const_sql = _extract_constant_str(sql_arg)
                            if const_sql is not None:
                                sub_rep = audit_sql_query(const_sql)
                                for f in sub_rep.findings:
                                    findings.append(
                                        SqlFinding(
                                            code=f.code,
                                            severity=f.severity,
                                            location=f"{filename}:{node.lineno}",
                                            message=f"{func_name}(): {f.message}",
                                            detail={"sink": func_name, "line": node.lineno},
                                        )
                                    )

    _audit_block(tree.body, {})
    return SqlAuditReport(ok=len(findings) == 0, mode="python-ast", items_audited=calls_audited, findings=findings)
