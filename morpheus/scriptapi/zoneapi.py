"""zoneapi: the API available to dashboard scripts."""
from __future__ import annotations

import base64
import json
import os
import random
import sys
import time

import requests

__all__ = [
    "set_user_key", "api", "get_job_info", "get_project_info", "add_project_asset", "get_project_assets",
    "server_list", "project_list", "tools_list", "checklist_list", "run_tool", "get_checklist_info",
    "add_checklist_category", "update_checklist_category", "delete_checklist_category", "add_checklist_item",
    "update_checklist_item", "delete_checklist_item", "toggle_checklist_item", "wait_for_job_completion",
    "run_tool_and_wait", "bulk_add_assets", "update_checklist_item_findings", "create_checklist",
    "init_job", "add_assets", "upsert_findings", "log", "wait_for_job", "job_output", "context",
]

api_host = (os.getenv("MORPHEUS_API_URL") or "").rstrip("/")
api_key = os.getenv("MORPHEUS_API_KEY") or ""
_user_key = os.getenv("MORPHEUS_USER_KEY") or os.getenv("ZONE_USER_KEY") or None
_session = requests.Session()

TIMEOUT = (5, 60)
DONE_STATUSES = {"done", "error", "cancelled", "completed", "failed"}


def _load_context() -> dict:
    path = os.getenv("MORPHEUS_SCRIPT_CTX")
    if path:
        try:
            with open(path) as f:
                return json.load(f)
        except (OSError, ValueError):
            pass
    return {}


context: dict = _load_context()


def set_user_key(user_key):
    """Set the user API key for subsequent requests (normally already set by Morpheus)."""
    global _user_key
    _user_key = user_key


def log(*parts, sep=" "):
    """Print a timestamped line to the job output (works like print)."""
    print(f"[{time.strftime('%H:%M:%S')}] " + sep.join(str(p) for p in parts), flush=True)


def api(path="", input=None, debug=False, retries=3):
    """POST to the Zone API (/hacker/<path>)."""
    if not _user_key:
        print("Error: User key not set. Call set_user_key() first.", file=sys.stderr)
        return False
    if not api_host:
        print("Error: API host not configured.", file=sys.stderr)
        return False
    url = f"{api_host}/hacker/{path.lstrip('/')}"
    headers = {"Content-Type": "application/json", "Origin": api_host, "X-Api-Key": api_key, "X-User-Key": _user_key}
    if debug:
        print(f"[DEBUG] API Request: POST {url}")
        if input:
            print(f"[DEBUG] Input: {json.dumps(input)[:200]}")
    # Base64 envelope: Cloudflare's WAF blocks bodies with attack-looking text (same as morpheus.api)
    raw = json.dumps(input or {}, ensure_ascii=False).encode("utf-8")
    body = json.dumps({"_b64": base64.b64encode(raw).decode("ascii")})
    last = None
    for attempt in range(max(1, retries)):
        try:
            r = _session.post(url, headers=headers, data=body, timeout=TIMEOUT, allow_redirects=False)
            if 200 <= r.status_code < 300:
                try:
                    return r.json()
                except ValueError:
                    return {} if not r.content else False
            last = f"HTTP {r.status_code}: {r.text[:200]}"
            if debug:
                print(f"[DEBUG] Attempt {attempt + 1}: {last}")
            if 400 <= r.status_code < 500 and r.status_code != 429:
                break
        except requests.RequestException as e:
            last = f"{type(e).__name__}: {e}"
            if debug:
                print(f"[DEBUG] Attempt {attempt + 1} exception: {last}")
        if attempt < retries - 1:
            time.sleep(min(30, 2 ** attempt + random.random()))
    if debug:
        print(f"[DEBUG] API call failed: {last}")
    return False


def _unwrap(res):
    """Some endpoints wrap the payload in {"data" """
    if isinstance(res, dict) and "data" in res and isinstance(res["data"], (dict, list)) and len(res) <= 3:
        return res["data"]
    return res


def get_job_info(job_id, debug=False):
    return api(f"job/{job_id}", debug=debug)


def get_project_info(project_id):
    return api(f"project/{project_id}")


def add_project_asset(project_id, asset_type, value, description=None, status=None, tags=None, metadata=None):
    data = {"project_id": project_id, "asset_type": asset_type, "value": value}
    if description:
        data["description"] = description
    if status:
        data["status"] = status
    if tags:
        data["tags"] = tags
    if metadata:
        data["metadata"] = metadata
    return api("addProjectAsset", data)


def get_project_assets(project_id):
    return api(f"projectAssets/{project_id}")


def server_list():
    return api("serverList")


def project_list():
    return api("projectList")


def tools_list():
    return api("toolsList")


def checklist_list(project_id):
    return api(f"checklistList/{project_id}")


def run_tool(tool, project_id_or_params=None, parameters=None):
    if isinstance(project_id_or_params, dict) or project_id_or_params is None:
        params = project_id_or_params
        project_id = context.get("project_id")
    else:
        project_id = project_id_or_params
        params = parameters
    data = {"project_id": project_id}
    if isinstance(tool, int) or (isinstance(tool, str) and tool.isdigit()):
        data["tool_id"] = int(tool)
    else:
        data["tool_slug"] = str(tool)
    if params:
        data["parameters"] = params
    if context.get("run_id"):
        data["run_id"] = context["run_id"]
    return api("runTool", data)


def get_checklist_info(checklist_id):
    return api(f"checklistInfo/{checklist_id}")


def add_checklist_category(checklist_id, name):
    return api("addChecklistCategory", {"checklist_id": checklist_id, "name": name})


def update_checklist_category(checklist_id, category_id, name):
    return api("updateChecklistCategory", {"checklist_id": checklist_id, "category_id": category_id, "name": name})


def delete_checklist_category(checklist_id, category_id):
    return api("deleteChecklistCategory", {"checklist_id": checklist_id, "category_id": category_id})


def add_checklist_item(checklist_id, category_id, name):
    return api("addChecklistItem", {"checklist_id": checklist_id, "category_id": category_id, "name": name})


def update_checklist_item(checklist_id, category_id, item_id, item_data):
    return api("updateChecklistItem", {"checklist_id": checklist_id, "category_id": category_id,
                                       "item_id": item_id, "data": item_data})


def delete_checklist_item(checklist_id, category_id, item_id):
    return api("deleteChecklistItem", {"checklist_id": checklist_id, "category_id": category_id, "item_id": item_id})


def toggle_checklist_item(checklist_id, category_id, item_id):
    return api("toggleChecklistItem", {"checklist_id": checklist_id, "category_id": category_id, "item_id": item_id})


def _job_status(info) -> str:
    info = _unwrap(info)
    if isinstance(info, dict):
        return str(info.get("status") or "").lower()
    return ""


def wait_for_job_completion(job_id, timeout=300, check_interval=5):
    """Wait until a job is done/error/cancelled."""
    deadline = time.time() + timeout
    failures = 0
    while time.time() < deadline:
        info = get_job_info(job_id)
        if not info:
            failures += 1
            if failures >= 5:
                return False
        else:
            failures = 0
            if _job_status(info) in DONE_STATUSES:
                return _unwrap(info)
        time.sleep(check_interval)
    return False


wait_for_job = wait_for_job_completion


def run_tool_and_wait(tool_id, project_id=None, parameters=None, timeout=300):
    """Run a tool and wait until its job is finished."""
    if isinstance(project_id, dict):
        parameters, project_id = project_id, None
    result = run_tool(tool_id, project_id if project_id is not None else context.get("project_id"), parameters)
    result = _unwrap(result)
    if not result or not isinstance(result, dict) or "job_id" not in result:
        return False
    return wait_for_job_completion(result["job_id"], timeout)


def bulk_add_assets(project_id, assets):
    return [add_project_asset(project_id, a["type"], a["value"], a.get("description")) for a in assets]


def update_checklist_item_findings(checklist_id, category_id, item_id, findings, status="completed"):
    return update_checklist_item(checklist_id, category_id, item_id,
                                 {"findings": findings, "status": status, "completed": True})


def create_checklist(project_id, name):
    return api("createChecklist", {"project_id": project_id, "name": name})


def job_output(job_id):
    """Output + status + params of any job you can view (POST /hacker/jobOutput/{id})."""
    return _unwrap(api(f"jobOutput/{job_id}"))


def init_job():
    """The job that triggered this script."""
    jid = context.get("init_job_id")
    if not jid:
        return None
    return job_output(jid)


def add_assets(assets, edges=None, project_id=None):
    """Upsert assets (+ edges) in bulk."""
    assets = list(assets or [])
    edges = list(edges or [])
    total = {"created": 0, "updated": 0, "edges": 0, "ids": {}}
    pid = project_id or context.get("project_id")
    if not assets and not edges:
        return total
    i = j = 0
    while i < len(assets) or j < len(edges):
        chunk_a, chunk_e = assets[i:i + 1000], edges[j:j + 2000]
        i += len(chunk_a)
        j += len(chunk_e)
        for a in chunk_a:
            a.setdefault("source", "script")
        res = api("assetsBulk", {"project_id": pid, "job_id": context.get("job_id"), "run_id": context.get("run_id"),
                                 "assets": chunk_a, "edges": chunk_e})
        if not res:
            return False
        for k in ("created", "updated", "edges"):
            total[k] += int(res.get(k) or 0)
        total["ids"].update(res.get("ids") or {})
    return total


def upsert_findings(checklist_name, findings, project_id=None):
    """Create/update checklist items by key."""
    findings = list(findings or [])
    total = {"checklist_id": None, "created": 0, "updated": 0}
    pid = project_id or context.get("project_id")
    for i in range(0, max(1, len(findings)), 200):
        chunk = findings[i:i + 200]
        for f in chunk:
            f.setdefault("scanner", "script")
            f.setdefault("status", "pending")
        res = api("findingsUpsert", {"project_id": pid, "job_id": context.get("job_id"), "run_id": context.get("run_id"),
                                     "checklist": {"name": checklist_name}, "findings": chunk})
        if not res:
            return False
        total["checklist_id"] = res.get("checklist_id", total["checklist_id"])
        total["created"] += int(res.get("created") or 0)
        total["updated"] += int(res.get("updated") or 0)
    return total
