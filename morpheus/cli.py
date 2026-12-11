from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import VERSION_STRING


def _bootstrap_update_guard() -> int | None:
    from .config import detect_home
    from .update import guard

    try:
        res = guard.on_startup(detect_home())
    except Exception as e:  # the guard must never prevent startup
        print(f"update guard error: {e}", file=sys.stderr)
        return None
    if res == "rolled_back":
        print("morpheus: crash loop after update - rolled back to previous release, restarting", file=sys.stderr)
        return 0
    return None


def cmd_run(args) -> int:
    rc = _bootstrap_update_guard()
    if rc is not None:
        return rc
    from . import log as mlog
    from .config import load_settings, secret_values
    from .redact import Redactor
    from .update import guard
    from .worker import Worker, self_check

    s = load_settings()
    if args.capacity:
        s.capacity = args.capacity
    redactor = Redactor(secret_values())
    mlog.setup(s.log_dir, "DEBUG" if args.verbose else s.log_level, redactor)
    problems = self_check(s)
    if problems:
        import logging
        for p in problems:
            logging.getLogger("morpheus").error("self-check: %s", p)
        if guard.self_check_failed(s.home, "; ".join(problems)):
            logging.getLogger("morpheus").error("rolled back to previous release")
            return 0
        if not s.api_url or not s.api_key:
            return 78  # EX_CONFIG; the service manager retries after its restart delay
    w = Worker(s, redactor=redactor)
    return w.run()


def cmd_selfcheck(args) -> int:
    from .config import load_settings
    from .worker import self_check

    problems = self_check(load_settings())
    for p in problems:
        print(f"FAIL {p}")
    if not problems:
        print(f"OK {VERSION_STRING}")
    return 1 if problems else 0


def cmd_version(args) -> int:
    print(VERSION_STRING)
    return 0


def cmd_test_tool(args) -> int:
    from . import events, process, tools
    from .config import load_settings, secret_values
    from .redact import Redactor
    from .validate import ValidationError

    s = load_settings()
    if not args.dry:
        print("only --dry is supported locally (real jobs come from the dashboard)", file=sys.stderr)
        return 2
    try:
        module = tools.load(args.slug)
    except KeyError:
        print(f"unknown tool {args.slug!r}; known: {', '.join(tools.slugs())}", file=sys.stderr)
        return 2
    try:
        raw = json.loads(args.params or "{}")
    except json.JSONDecodeError as e:
        print(f"params: invalid JSON: {e}", file=sys.stderr)
        return 2
    try:
        params = module.validate(raw)
    except ValidationError as e:
        print(f"invalid parameters: {e}", file=sys.stderr)
        return 2
    timeout = args.timeout or int(module.default_timeout(params))
    redact = Redactor(secret_values())
    tmp = Path(tempfile.mkdtemp(prefix="morpheus-test-"))
    job_file = tmp / "job.json"
    job_file.write_text(json.dumps({"id": 0, "project_id": None, "run_id": None, "params": raw,
                                    "timeout_seconds": timeout, "tool_slug": args.slug}))
    exit_file = tmp / "exit"
    from .jobs import split_secrets, tool_env

    env, secrets = split_secrets(tool_env(args.slug, s))  # same restricted environment as real jobs
    env.update({"MORPHEUS_JOB_FILE": str(job_file), "MORPHEUS_EXIT_FILE": str(exit_file)})
    ev_r, ev_w = os.pipe()  # the event channel, as in the worker (job output is never parsed for events)
    sec_r = process.secrets_pipe(secrets)
    env.update({events.EVENT_FD_ENV: str(ev_w), process.SECRETS_FD_ENV: str(sec_r)})
    state: dict = {}
    if args.state:
        state = json.loads(args.state)
        env["MORPHEUS_TOOL_STATE"] = json.dumps(state)
    t0 = time.time()
    proc = subprocess.Popen([sys.executable, "-I", "-X", "utf8", "-u", "-m", tools.module_name(args.slug)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, start_new_session=True,
                            text=True, encoding="utf-8", errors="replace", bufsize=1, pass_fds=(ev_w, sec_r),
                            cwd=str(s.state_dir) if s.state_dir.is_dir() else None)
    os.close(ev_w)
    os.close(sec_r)
    stats: dict[str, int] = {}
    stopped = None

    def on_signal(signum, frame):
        nonlocal stopped
        stopped = "interrupted"
        process.signal_group(proc.pid, signal.SIGTERM)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    import threading

    def watchdog():
        nonlocal stopped
        while proc.poll() is None:
            if time.time() - t0 > timeout:
                stopped = "timeout"
                process.terminate_group(proc.pid, 10, proc)
                return
            time.sleep(0.5)

    threading.Thread(target=watchdog, daemon=True).start()

    def output():
        assert proc.stdout is not None
        for line in proc.stdout:
            print(f"│ {redact(line.rstrip(chr(10)))}", file=sys.stderr, flush=True)

    t_out = threading.Thread(target=output, daemon=True)
    t_out.start()
    for line in os.fdopen(ev_r, "r", encoding="utf-8", errors="replace"):
        line = line.rstrip("\n")
        try:
            ev = events.parse_line(line)
        except events.EventError as e:
            print(f"[bad event] {e}", file=sys.stderr)
            continue
        if ev is None:
            print("[bad event] not an event line", file=sys.stderr)
            continue
        t = ev["type"]
        stats[t] = stats.get(t, 0) + 1
        if t == "assets":
            for a in ev["assets"]:
                stats[f"asset:{a['type']}"] = stats.get(f"asset:{a['type']}", 0) + 1
            stats["edges"] = stats.get("edges", 0) + len(ev["edges"])
        elif t == "findings":
            stats["finding"] = stats.get("finding", 0) + len(ev["findings"])
        elif t == "state":
            state = ev["data"]
        print(json.dumps(ev, ensure_ascii=False), flush=True)
    t_out.join(timeout=15)
    try:
        rc = proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.signal_group(proc.pid, signal.SIGKILL)
        rc = proc.wait()
    code = process.read_exit_file(exit_file)
    code = rc if code is None else code
    if stopped and hasattr(module, "cleanup") and state:
        print(f"running cleanup hook ({stopped})", file=sys.stderr)
        env["MORPHEUS_TOOL_STATE"] = json.dumps(state)
        env.pop(events.EVENT_FD_ENV, None)
        sec_r = process.secrets_pipe(secrets)
        env[process.SECRETS_FD_ENV] = str(sec_r)
        subprocess.run([sys.executable, "-I", "-u", "-m", tools.module_name(args.slug), "--cleanup"], env=env,
                       timeout=120, pass_fds=(sec_r,))
        os.close(sec_r)
    dur = time.time() - t0
    summary = ", ".join(f"{k}={v}" for k, v in sorted(stats.items()))
    print(f"── {args.slug}: exit {code}{' (' + stopped + ')' if stopped else ''} in {dur:.1f}s; {summary}",
          file=sys.stderr)
    for p in tmp.iterdir():
        p.unlink()
    tmp.rmdir()
    return int(code or 0) if not stopped else 1


def cmd_doctor(args) -> int:
    from .doctor import run_doctor

    return run_doctor(verbose=args.verbose)


def cmd_mcp(args) -> int:
    from .mcp_server import main as mcp_main

    return mcp_main()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="morpheus", description=f"{VERSION_STRING} - Hypnus job worker")
    ap.add_argument("--version", action="version", version=VERSION_STRING)
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("run", help="run the worker (started by the service manager)")
    p.add_argument("--capacity", type=int, default=0, help="override MORPHEUS_CAPACITY")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_run)
    from .setup import add_parsers as add_setup_parsers
    add_setup_parsers(sub)
    from .service import add_parser as add_service_parser
    add_service_parser(sub)
    p = sub.add_parser("doctor", help="check configuration, API, tools, Acunetix, ARTEX")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_doctor)
    p = sub.add_parser("test-tool", help="run a native tool locally and print its events as JSON lines")
    p.add_argument("slug")
    p.add_argument("params", nargs="?", default="{}")
    p.add_argument("--dry", action="store_true", help="print events instead of calling the API (required)")
    p.add_argument("--timeout", type=int, default=0)
    p.add_argument("--state", help="tool state JSON (resume/cleanup testing)")
    p.set_defaults(fn=cmd_test_tool)
    p = sub.add_parser("selfcheck", help="startup self-check (used after updates)")
    p.set_defaults(fn=cmd_selfcheck)
    p = sub.add_parser("version")
    p.set_defaults(fn=cmd_version)
    p = sub.add_parser("mcp", help="MCP server (stdio) for report texts, needs: uv run --with mcp")
    p.set_defaults(fn=cmd_mcp)
    args = ap.parse_args(argv)
    if not getattr(args, "fn", None):
        ap.print_help()
        return 2
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
