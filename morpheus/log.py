from __future__ import annotations

import json
import logging
import logging.handlers
import sys
import time
from pathlib import Path

from .redact import Redactor

COLORS = {"DEBUG": "\033[90m", "INFO": "\033[36m", "WARNING": "\033[33m", "ERROR": "\033[31m", "CRITICAL": "\033[41m"}
RESET = "\033[0m"


class RedactFilter(logging.Filter):
    def __init__(self, redactor: Redactor):
        super().__init__()
        self.redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        red = self.redactor(msg)
        if red != msg:
            record.msg, record.args = red, ()
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        d = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(record.created)) + f".{int(record.msecs):03d}",
             "level": record.levelname.lower(), "logger": record.name, "thread": record.threadName,
             "msg": record.getMessage()}
        if record.exc_info:
            d["exc"] = self.formatException(record.exc_info)
        return json.dumps(d, ensure_ascii=False)


class ConsoleFormatter(logging.Formatter):
    def __init__(self, color: bool):
        super().__init__()
        self.color = color

    def format(self, record: logging.LogRecord) -> str:
        ts = time.strftime("%H:%M:%S", time.localtime(record.created))
        name = record.name.removeprefix("morpheus.") if record.name != "morpheus" else "main"
        lvl = record.levelname[0]
        msg = record.getMessage()
        if record.exc_info:
            msg += "\n" + self.formatException(record.exc_info)
        if self.color:
            c = COLORS.get(record.levelname, "")
            return f"\033[90m{ts}{RESET} {c}{lvl}{RESET} \033[35m{name:<8}{RESET} {msg}"
        return f"{ts} {lvl} {name:<8} {msg}"


def setup(log_dir: Path | None, level: str = "INFO", redactor: Redactor | None = None, console: bool = True) -> None:
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    root.setLevel(logging.DEBUG)
    flt = RedactFilter(redactor) if redactor else None
    if console:
        ch = logging.StreamHandler(sys.stderr)
        ch.setLevel(getattr(logging, level, logging.INFO))
        ch.setFormatter(ConsoleFormatter(sys.stderr.isatty()))
        if flt:
            ch.addFilter(flt)
        root.addHandler(ch)
    if log_dir:
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(log_dir / "morpheus.jsonl", maxBytes=10 * 1024 * 1024,
                                                      backupCount=5, encoding="utf-8")
            fh.setLevel(logging.DEBUG if level == "DEBUG" else logging.INFO)
            fh.setFormatter(JsonFormatter())
            if flt:
                fh.addFilter(flt)
            root.addHandler(fh)
        except OSError as e:
            print(f"warning: cannot write logs to {log_dir}: {e}", file=sys.stderr)
    for noisy in ("urllib3", "requests", "filelock"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
