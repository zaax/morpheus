"""web.screenshot - httpx headless screenshots -> JPEG thumbnail in url/host asset metadata (screenshot)."""
from __future__ import annotations

import base64
import io
import sys
import time

from .. import bins
from ..config import env_int
from ..targets import policy_for
from ..validate import Exclusions, ValidationError, as_list, explicit_scope, target_url_or_host
from . import parsers
from .base import ToolContext, run_cli
from .common import host_type, job_timeout, tempdir, write_list

SLUG = "web.screenshot"
DESCRIPTION = "Screenshots of web pages (httpx + system Chrome) -> thumbnail in the url asset metadata"
PARAMS = {"targets": "list of URLs or hosts (max 500)", "exclude": "optional hosts", "scope": "optional explicit IPs/CIDRs"}
RESUMABLE = False
SCANNER = "httpx"
THUMB_WIDTH = 480
MAX_BYTES = 60_000


def validate(params: dict) -> dict:
    targets = []
    for i, t in enumerate(as_list(params.get("targets"), "targets", 500)):
        targets.append(target_url_or_host(t, f"targets[{i}]"))
    if not targets:
        raise ValidationError("targets: at least one URL or host required")
    excl = [str(x) for x in as_list(params.get("exclude"), "exclude", 1000)]
    Exclusions(excl)
    return {"targets": list(dict.fromkeys(targets)), "exclude": excl, "scope": explicit_scope(params.get("scope"))}


def default_timeout(params: dict) -> int:
    return 1800


def thumbnail(png: bytes, width: int = THUMB_WIDTH, max_bytes: int = MAX_BYTES) -> str | None:
    """data:image/jpeg;base64 thumbnail (Pillow), or the PNG itself when small enough."""
    try:
        from PIL import Image
    except ImportError:
        return "data:image/png;base64," + base64.b64encode(png).decode() if len(png) <= max_bytes else None
    try:
        im = Image.open(io.BytesIO(png))
        im.load()
    except Exception:
        return None
    if im.mode not in ("RGB", "L"):
        bg = Image.new("RGB", im.size, (255, 255, 255))
        bg.paste(im.convert("RGBA"), mask=im.convert("RGBA").split()[-1])
        im = bg
    for w in (width, width * 3 // 4, width // 2):
        small = im.resize((w, round(im.height * w / im.width)), Image.LANCZOS) if im.width > w else im
        small = small.crop((0, 0, small.width, min(small.height, round(small.width * 0.75))))
        for q in (70, 55, 40, 30):
            buf = io.BytesIO()
            small.save(buf, "JPEG", quality=q, optimize=True, progressive=True)
            if buf.tell() <= max_bytes:
                return "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode()
    return None


def run(ctx: ToolContext) -> int:
    p = ctx.params
    excl = Exclusions(p["exclude"])
    targets = [t for t in p["targets"] if not excl.value(t)]
    targets = policy_for(p["targets"], p.get("scope")).filter_hosts(targets, ctx.log)
    if not targets:
        ctx.log("[scope] no target left")
        return 2
    if not bins.find_chrome():
        ctx.log("no Chrome/Chromium found (set MORPHEUS_BIN_CHROME)")
        return 1
    ctx.log(f"web.screenshot: {len(targets)} target(s)")
    ctx.progress("screenshot", 0, f"{len(targets)} targets")
    shots = 0
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    with tempdir() as wd:
        def on_item(item: dict):
            nonlocal shots
            r = parsers.parse_httpx(item)
            path = item.get("screenshot_path")
            if not r or not path or excl.url(r["url"]):
                return
            try:
                with open(path, "rb") as f:
                    png = f.read()
            except OSError:
                return
            thumb = thumbnail(png)
            if not thumb:
                ctx.log(f"  {r['url']}: screenshot too large, skipped")
                return
            meta = {"screenshot": thumb, "screenshot_at": now, "status_code": r["status_code"], "title": r["title"]}
            ctx.asset("url", r["url"], status="verified", metadata=meta, source=SCANNER)
            host = r["host"]
            if host:
                ht = host_type(host)
                ctx.asset(ht, host, status="verified", metadata={"screenshot": thumb, "screenshot_at": now}, source=SCANNER)
                ctx.edge((ht, host), ("url", r["url"]), "serves")
            shots += 1
            ctx.log(f"  {r['status_code']} {r['url']}  [{r['title'] or ''}] {len(thumb) // 1024} KB")
            ctx.flush()
            ctx.progress("screenshot", min(99, shots * 100 // max(1, len(targets))), f"{shots} screenshots")

        lst = write_list(wd, "in.txt", targets)
        argv = [bins.require("httpx"), "-l", lst, "-json", "-silent", "-nc", "-duc", "-title", "-sc", "-ss",
                "-system-chrome", "-no-screenshot-full-page", "-esb", "-ehb", "-srd", wd,
                "-st", str(env_int("MORPHEUS_SCREENSHOT_TIMEOUT", 20)), "-timeout", "10", "-retries", "1",
                "-t", str(env_int("MORPHEUS_SCREENSHOT_THREADS", 4))]
        rc = ctx.run_jsonl(argv, timeout=job_timeout(ctx, 1800), on_item=on_item, label="httpx")
    ctx.progress("screenshot", 100, f"{shots} screenshots", ctx.counts)
    ctx.log(f"done: {shots} screenshot(s)")
    return 0 if rc in (0, -9) or shots else 1


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
