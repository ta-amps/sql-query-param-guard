"""Module entrypoint for `python3 -m sql_query_param_guard`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
