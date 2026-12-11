"""Runs one user script in an isolated interpreter (`python -I -m morpheus.scriptrunner <script.py>`)."""
from __future__ import annotations

import builtins
import json
import keyword
import os
import sys
import traceback
from pathlib import Path

from .process import read_secrets, write_exit_file

SCRIPTAPI_DIR = str(Path(__file__).resolve().parent / "scriptapi")
RESERVED = {"job_id", "init_job_id", "project_id", "run_id", "server_id", "params", "user_key", "zoneapi",
            "__name__", "__file__", "__builtins__"}


def build_globals(ctx: dict, script_path: str) -> dict:
    if SCRIPTAPI_DIR not in sys.path:
        sys.path.insert(0, SCRIPTAPI_DIR)
    import zoneapi  # noqa: E402

    g: dict = {"__name__": "__main__", "__file__": script_path, "__builtins__": builtins, "zoneapi": zoneapi}
    for name in zoneapi.__all__:
        g[name] = getattr(zoneapi, name)
    params = ctx.get("params") if isinstance(ctx.get("params"), dict) else {}
    params = {k: v for k, v in params.items() if k != "user_key" and not k.startswith("zoneapi_user")}
    for k, v in params.items():
        if isinstance(k, str) and k.isidentifier() and not keyword.iskeyword(k) and k not in RESERVED:
            g[k] = v
    g.update({
        "job_id": ctx.get("job_id"),
        "init_job_id": ctx.get("init_job_id"),
        "project_id": ctx.get("project_id"),
        "run_id": ctx.get("run_id"),
        "server_id": ctx.get("server_id"),
        "params": params,
    })
    return g


def run_script(script_path: str, ctx: dict) -> int:
    code_text = Path(script_path).read_text(encoding="utf-8")
    g = build_globals(ctx, script_path)
    try:
        code = compile(code_text, ctx.get("script_name") or script_path, "exec")
    except SyntaxError:
        traceback.print_exc(limit=0)
        return 1
    try:
        exec(code, g)  # runs in this dedicated subprocess, never in the worker
    except SystemExit as e:
        c = e.code
        if c is None or c == 0 or c is False:
            return 0
        if isinstance(c, int):
            return c if 0 < c < 256 else 1
        print(c, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("[morpheus] script interrupted", file=sys.stderr)
        return 130
    except BaseException:
        traceback.print_exc()
        return 1
    return 0


def main(argv: list[str]) -> int:
    exit_file = os.environ.get("MORPHEUS_EXIT_FILE")  # set when run without morpheus.wrap (tests)
    os.environ.update(read_secrets())  # API key + user key, before zoneapi reads the environment
    code = 1
    try:
        if not argv:
            print("usage: python -I -m morpheus.scriptrunner <script.py>", file=sys.stderr)
            code = 2
            return code
        ctx = {}
        ctx_path = os.environ.get("MORPHEUS_SCRIPT_CTX")
        if ctx_path:
            with open(ctx_path) as f:
                ctx = json.load(f)
        code = run_script(argv[0], ctx)
        return code
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        write_exit_file(exit_file, code)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
