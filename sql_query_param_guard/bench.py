"""Live 25,000-query throughput benchmark + 9/9 planted SQLi & Python AST-taint matrix."""

from __future__ import annotations

import math
import time
from typing import Any

from .auditor import audit_python_source, audit_sql_query


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil((pct / 100.0) * len(sorted_vals))) - 1))
    return sorted_vals[idx]


def run_attack_matrix() -> dict[str, Any]:
    """Run 9 planted SQLi & AST interpolation attacks + clean parameterized controls (0 FP)."""
    clean_py = """
def fetch_account(cur, acct_id, org_id):
    cur.execute("SELECT id, handle, balance FROM accounts WHERE id = ? AND org_id = ?", (acct_id, org_id))
    cur.execute("SELECT id, status FROM orders WHERE org_id = %s AND active = %s", (org_id, True))
    cur.execute("SELECT count(*) FROM events WHERE tenant = :tenant", {"tenant": org_id})
"""
    clean_sql = "SELECT id, handle, created_at FROM accounts WHERE org_id = $1 AND status = 'active' ORDER BY id LIMIT 50"
    rep_clean_py = audit_python_source(clean_py, filename="clean_repo.py")
    rep_clean_sql = audit_sql_query(clean_sql)

    # 1. AST f-string interpolation
    r1 = audit_python_source('def bad1(cur, uid):\n    cur.execute(f"SELECT id FROM users WHERE id = {uid}")\n')
    # 2. AST % interpolation
    r2 = audit_python_source('def bad2(cur, uid):\n    cur.execute("SELECT id FROM users WHERE id = %s" % uid)\n')
    # 3. AST .format() interpolation
    r3 = audit_python_source('def bad3(cur, uid):\n    cur.execute("SELECT id FROM users WHERE id = {}".format(uid))\n')
    # 4. AST '+' concatenation + local variable taint propagation
    r4 = audit_python_source(
        'def bad4(cur, handle):\n    q = "SELECT id FROM users WHERE handle = \'" + handle + "\'"\n    cur.execute(q)\n'
    )
    # 5. Stacked SQL query
    r5 = audit_sql_query("SELECT id FROM accounts WHERE id = 7; DROP TABLE audit_log")
    # 6. UNION + inline comment smuggling
    r6 = audit_sql_query("SELECT id FROM items WHERE slug = 'a'/**/UNION/**/SELECT id FROM tokens--")
    # 7. Tautology predicate
    r7 = audit_sql_query("SELECT id FROM users WHERE handle = 'guest' OR 1=1")
    # 8. Blind timing primitive (pg_sleep)
    r8 = audit_sql_query("SELECT id FROM users WHERE id = 1 AND pg_sleep(5) IS NOT NULL")
    # 9. Quote-escape / unbalanced quote bypass
    r9 = audit_sql_query("SELECT id FROM users WHERE handle = 'admin\\' OR 1=1'")

    cases = [
        ("ast_fstring_interpolation", "AST_SQL_FSTRING_INTERPOLATION", r1),
        ("ast_percent_interpolation", "AST_SQL_PERCENT_INTERPOLATION", r2),
        ("ast_format_interpolation", "AST_SQL_FORMAT_INTERPOLATION", r3),
        ("ast_concat_taint_propagation", "AST_SQL_CONCAT_INTERPOLATION", r4),
        ("sql_stacked_query", "SQL_STACKED_QUERY", r5),
        ("sql_union_comment_smuggling", "SQL_UNION_OR_COMMENT_SMUGGLING", r6),
        ("sql_tautology_predicate", "SQL_TAUTOLOGY_PREDICATE", r7),
        ("sql_blind_timing_primitive", "SQL_BLIND_TIMING_PRIMITIVE", r8),
        ("sql_quote_escape_bypass", "SQL_QUOTE_ESCAPE_BYPASS", r9),
    ]

    results = []
    caught = 0
    for name, expected, rep in cases:
        codes = sorted({f.code for f in rep.findings})
        hit = (not rep.ok) and (expected in codes)
        if hit:
            caught += 1
        results.append({"case": name, "expected_code": expected, "caught": hit, "codes": codes})

    clean_fp = len(rep_clean_py.findings) + len(rep_clean_sql.findings)
    return {
        "total_attacks": len(cases),
        "caught": caught,
        "catch_rate_pct": round(100.0 * caught / len(cases), 2),
        "clean_controls_passed": int(rep_clean_py.ok) + int(rep_clean_sql.ok),
        "clean_false_positives": clean_fp,
        "cases": results,
    }


def run_benchmark(queries: int = 25000) -> dict[str, Any]:
    """Benchmark live SQL lexer auditing across N queries + AST static scanning + 9/9 matrix."""
    clean_pool = [
        "SELECT id, handle, tier FROM accounts WHERE org_id = ? AND active = 1 ORDER BY id LIMIT 25",
        "INSERT INTO events (org_id, kind, payload_bytes) VALUES (%s, %s, %s)",
        "UPDATE subscriptions SET plan = :plan, updated_at = :ts WHERE acct_id = :acct_id",
        "DELETE FROM sessions WHERE expires_at < $1 AND acct_id = $2",
    ]
    attack_pool = [
        "SELECT id FROM accounts WHERE handle = 'x' OR 1=1",
        "SELECT id FROM items WHERE slug = 'a'/**/UNION/**/SELECT id FROM tokens--",
        "SELECT id FROM accounts WHERE id = 1; DROP TABLE audit_log",
        "SELECT id FROM users WHERE id = 1 AND pg_sleep(5) IS NOT NULL",
    ]

    # 90% clean parameterized queries, 10% injected probes
    latencies_us: list[float] = []
    clean_passed = 0
    attacks_blocked = 0
    t0 = time.perf_counter_ns()
    for i in range(queries):
        is_attack = (i % 10) == 9
        q = attack_pool[i % len(attack_pool)] if is_attack else clean_pool[i % len(clean_pool)]
        ts0 = time.perf_counter_ns()
        rep = audit_sql_query(q)
        ts1 = time.perf_counter_ns()
        latencies_us.append((ts1 - ts0) / 1000.0)
        if is_attack and not rep.ok:
            attacks_blocked += 1
        elif not is_attack and rep.ok:
            clean_passed += 1
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    qps = queries / (elapsed_ms / 1000.0) if elapsed_ms > 0 else 0.0
    latencies_us.sort()

    # AST static scan across 200 synthetic Python modules (10 execute sinks each = 2,000 sinks)
    py_modules = [
        "\n".join(
            [f"def handler_{m}_{k}(cur, uid):\n    cur.execute('SELECT id FROM items WHERE id = ?', (uid,))" for k in range(10)]
        )
        for m in range(200)
    ]
    a0 = time.perf_counter_ns()
    ast_sinks = 0
    ast_clean = 0
    for idx, src in enumerate(py_modules):
        arep = audit_python_source(src, filename=f"mod_{idx}.py")
        ast_sinks += arep.items_audited
        if arep.ok:
            ast_clean += 1
    ast_ms = (time.perf_counter_ns() - a0) / 1_000_000.0

    matrix = run_attack_matrix()
    return {
        "benchmark_date": "2026-12-30",
        "queries": queries,
        "clean_passed": clean_passed,
        "attacks_blocked": attacks_blocked,
        "elapsed_ms": round(elapsed_ms, 3),
        "queries_per_sec": round(qps, 1),
        "p50_us": round(_percentile(latencies_us, 50.0), 3),
        "p99_us": round(_percentile(latencies_us, 99.0), 3),
        "ast_modules_scanned": len(py_modules),
        "ast_sinks_audited": ast_sinks,
        "ast_modules_clean": ast_clean,
        "ast_elapsed_ms": round(ast_ms, 3),
        "attack_matrix": matrix,
    }
