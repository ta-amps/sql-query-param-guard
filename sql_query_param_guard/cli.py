"""CLI for sql-query-param-guard: audit-sql, audit-py, matrix, and bench."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .auditor import audit_python_source, audit_sql_query
from .bench import run_attack_matrix, run_benchmark


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sql-query-param-guard",
        description="Pure-Python SQL lexer and AST static query-parameterization auditor.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sql = sub.add_parser("audit-sql", help="Audit a SQL query string (exit 0 clean, 2 findings)")
    p_sql.add_argument("--query", required=True, help="SQL query string")
    p_sql.add_argument("--allow-union", action="store_true")
    p_sql.add_argument("--json", action="store_true")

    p_py = sub.add_parser("audit-py", help="Statically audit a Python source file for unparameterized SQL sinks")
    p_py.add_argument("path", type=Path, help="Path to Python source file")
    p_py.add_argument("--json", action="store_true")

    p_mat = sub.add_parser("matrix", help="Run the 9/9 planted SQLi & AST-taint verification matrix")
    p_mat.add_argument("--json", action="store_true")

    p_bench = sub.add_parser("bench", help="Benchmark live SQL auditing across N queries + AST scan + 9/9 matrix")
    p_bench.add_argument("--queries", type=int, default=25000)
    p_bench.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "audit-sql":
        rep = audit_sql_query(args.query, allow_union=args.allow_union)
        if args.json:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(f"{'PASS' if rep.ok else f'FAIL ({len(rep.findings)} findings)'}")
        return 0 if rep.ok else 2

    if args.cmd == "audit-py":
        rep = audit_python_source(args.path.read_text(encoding="utf-8"), filename=args.path.name)
        if args.json:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(f"{'PASS' if rep.ok else f'FAIL ({len(rep.findings)} findings)'}: sinks={rep.items_audited}")
        return 0 if rep.ok else 2

    if args.cmd == "matrix":
        res = run_attack_matrix()
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Caught {res['caught']}/{res['total_attacks']} ({res['catch_rate_pct']}%) | FP={res['clean_false_positives']}")
        return 0 if res["caught"] == res["total_attacks"] and res["clean_false_positives"] == 0 else 2

    if args.cmd == "bench":
        res = run_benchmark(queries=args.queries)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"{res['queries']} SQL audits in {res['elapsed_ms']} ms ({res['queries_per_sec']} q/s, p99={res['p99_us']} us)")
        return 0

    return 1
