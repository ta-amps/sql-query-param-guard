"""Unit tests for sql-query-param-guard."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sql_query_param_guard import audit_python_source, audit_sql_query, tokenize_sql
from sql_query_param_guard.bench import run_attack_matrix, run_benchmark
from sql_query_param_guard.cli import main as cli_main


class TestSqlQueryParamGuard(unittest.TestCase):
    def test_lexer_preserves_placeholders_and_ansi_quotes(self) -> None:
        toks = tokenize_sql("SELECT id FROM users WHERE note = 'it''s ok' AND id = :uid AND org = $1")
        kinds = [t.kind for t in toks]
        self.assertIn("STRING", kinds)
        self.assertEqual(kinds.count("PLACEHOLDER"), 2)
        self.assertNotIn("ERROR", kinds)

    def test_clean_parameterized_python_and_sql_pass(self) -> None:
        src = """
def load_orders(cur, org_id, limit):
    q = "SELECT id, total FROM orders WHERE org_id = %s ORDER BY id LIMIT %s"
    cur.execute(q, (org_id, limit))
"""
        rep = audit_python_source(src, filename="orders.py")
        self.assertTrue(rep.ok)
        self.assertEqual(rep.items_audited, 1)
        self.assertEqual(rep.findings, [])

    def test_blind_timing_waitfor_and_sleep(self) -> None:
        r_wait = audit_sql_query("SELECT id FROM orders WHERE id = 1; WAITFOR DELAY '0:0:5'")
        codes = {f.code for f in r_wait.findings}
        self.assertIn("SQL_STACKED_QUERY", codes)
        self.assertIn("SQL_BLIND_TIMING_PRIMITIVE", codes)

        r_sleep = audit_sql_query("SELECT id FROM orders WHERE id = 1 AND SLEEP(3)")
        self.assertIn("SQL_BLIND_TIMING_PRIMITIVE", {f.code for f in r_sleep.findings})

    def test_attack_matrix_catches_all_nine_with_zero_fp(self) -> None:
        res = run_attack_matrix()
        self.assertEqual(res["total_attacks"], 9)
        self.assertEqual(res["caught"], 9)
        self.assertEqual(res["catch_rate_pct"], 100.0)
        self.assertEqual(res["clean_controls_passed"], 2)
        self.assertEqual(res["clean_false_positives"], 0)

    def test_cli_exit_codes_and_bench_smoke(self) -> None:
        buf_ok = io.StringIO()
        with redirect_stdout(buf_ok):
            rc_ok = cli_main(["audit-sql", "--query", "SELECT id FROM items WHERE id = ?", "--json"])
        self.assertEqual(rc_ok, 0)

        buf_bad = io.StringIO()
        with redirect_stdout(buf_bad):
            rc_bad = cli_main(["audit-sql", "--query", "SELECT id FROM items WHERE id = 1 OR 1=1", "--json"])
        self.assertEqual(rc_bad, 2)
        self.assertIn("SQL_TAUTOLOGY_PREDICATE", json.loads(buf_bad.getvalue())["finding_codes"])

        with tempfile.TemporaryDirectory() as td:
            pyf = Path(td) / "bad.py"
            pyf.write_text('def f(cur, x):\n    cur.execute(f"SELECT * FROM t WHERE id = {x}")\n', encoding="utf-8")
            buf_py = io.StringIO()
            with redirect_stdout(buf_py):
                rc_py = cli_main(["audit-py", str(pyf), "--json"])
            self.assertEqual(rc_py, 2)
            self.assertIn("AST_SQL_FSTRING_INTERPOLATION", json.loads(buf_py.getvalue())["finding_codes"])

        bench = run_benchmark(queries=500)
        self.assertEqual(bench["clean_passed"] + bench["attacks_blocked"], 500)
        self.assertGreater(bench["queries_per_sec"], 0.0)


if __name__ == "__main__":
    unittest.main()
