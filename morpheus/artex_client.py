from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import requests

TERMINAL = {"done", "failed", "timeout"}


class ArtexError(Exception):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status


class ArtexAuthError(ArtexError):
    pass


def _state_dir() -> Path:
    d = os.environ.get("MORPHEUS_STATE_DIR")
    if d:
        return Path(d)
    from .config import detect_home
    return detect_home() / "state"


class ArtexClient:
    def __init__(self, base_url: str | None = None, password: str | None = None, username: str | None = None,
                 session: requests.Session | None = None, token_file: Path | None = None):
        self.base = (base_url or os.environ.get("ARTEX_URL") or "http://127.0.0.1:8787").rstrip("/")
        self.password = password if password is not None else os.environ.get("ARTEX_PASSWORD", "")
        self.username = username or os.environ.get("ARTEX_USERNAME") or "ARTEX"
        self.s = session or requests.Session()
        self.s.headers.setdefault("Accept", "application/json")
        self.token_file = token_file or (_state_dir() / "artex_token.json")
        self.login_backoff = int(os.environ.get("ARTEX_LOGIN_BACKOFF", "1800"))
        self._token: str | None = None

    def _load_token(self) -> str | None:
        try:
            data = json.loads(self.token_file.read_text())
        except (OSError, ValueError):
            return None
        if data.get("base") == self.base and data.get("token") and data.get("exp", 0) > time.time() + 300:
            return data["token"]
        return None

    def _save(self, data: dict) -> None:
        try:
            self.token_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.token_file.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
            os.replace(tmp, self.token_file)
        except OSError:
            pass

    def _login_blocked_until(self) -> float:
        try:
            data = json.loads(self.token_file.read_text())
            if data.get("base") == self.base:
                return float(data.get("login_failed_until", 0))
        except (OSError, ValueError):
            pass
        return 0.0

    def login(self) -> str:
        if not self.password:
            raise ArtexAuthError("ARTEX_PASSWORD not set")
        blocked = self._login_blocked_until()
        if blocked > time.time():
            raise ArtexAuthError(f"ARTEX login disabled after a failed attempt (retry in {int(blocked - time.time())}s)")
        try:
            r = self.s.post(f"{self.base}/api/auth/login", json={"username": self.username, "password": self.password},
                            timeout=(5, 20), allow_redirects=False)
        except requests.RequestException as e:
            raise ArtexError(f"ARTEX unreachable: {type(e).__name__}") from None
        if r.status_code == 200:
            tok = (r.json() or {}).get("token")
            if not tok:
                raise ArtexError("ARTEX login returned no token")
            self._token = tok
            self._save({"base": self.base, "token": tok, "exp": time.time() + 6 * 86400})
            return tok
        if r.status_code in (400, 401, 403, 429):
            until = time.time() + self.login_backoff
            if r.status_code == 429:
                ra = r.headers.get("Retry-After", "")
                until = time.time() + max(self.login_backoff, int(ra) if ra.isdigit() else 0)
            self._save({"base": self.base, "login_failed_until": until})
            raise ArtexAuthError(f"ARTEX login failed: HTTP {r.status_code} {_err(r)}", r.status_code)
        raise ArtexError(f"ARTEX login: HTTP {r.status_code} {_err(r)}", r.status_code)

    def token(self) -> str:
        if not self._token:
            self._token = self._load_token() or self.login()
        return self._token

    def req(self, method: str, path: str, *, params: dict | None = None, body: Any = None, _retry: bool = True) -> Any:
        tok = self.token()
        try:
            r = self.s.request(method, f"{self.base}{path}", params=params, json=body,
                               headers={"Authorization": f"Bearer {tok}"}, timeout=(5, 30), allow_redirects=False)
        except requests.RequestException as e:
            raise ArtexError(f"ARTEX unreachable: {type(e).__name__}") from None
        if r.status_code == 401 and _retry:
            # token expired / password changed: one fresh login (not a loop)
            self._token = None
            self._save({"base": self.base})
            self._token = self.login()
            return self.req(method, path, params=params, body=body, _retry=False)
        if r.status_code >= 400:
            raise ArtexError(f"ARTEX {method} {path}: HTTP {r.status_code} {_err(r)}", r.status_code)
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError:
            raise ArtexError(f"ARTEX {method} {path}: invalid JSON") from None

    def health(self) -> bool:
        try:
            r = self.s.get(f"{self.base}/api/health", timeout=(3, 5), allow_redirects=False)
            return r.status_code < 500
        except requests.RequestException:
            return False

    def profiles(self) -> list[dict]:
        res = self.req("GET", "/api/llm/profiles")
        items = res.get("profiles") if isinstance(res, dict) else res
        return items if isinstance(items, list) else []

    def create_task(self, body: dict) -> dict:
        return self.req("POST", "/api/tasks", body=body)

    def add_scope(self, task_id: str, kind: str, value: str, reason: str) -> dict:
        return self.req("POST", f"/api/tasks/{task_id}/scope", body={"kind": kind, "value": value, "reason": reason})

    def task(self, task_id: str) -> dict:
        return self.req("GET", f"/api/tasks/{task_id}")

    def tokens_by_model(self, task_id: str) -> list[dict]:
        res = self.req("GET", "/api/llm/records/by-model", params={"task": task_id})
        return (res or {}).get("models") or []

    def pause(self, task_id: str) -> None:
        try:
            self.req("POST", f"/api/tasks/{task_id}/control", body={"action": "pause"})
        except ArtexError as e:
            if e.status != 409:  # already paused / terminal
                raise

    def resume_planning(self, task_id: str) -> dict:
        return self.req("POST", f"/api/tasks/{task_id}/control", body={"action": "resume_planning"})

    def intents(self, task_id: str, limit: int = 500) -> list[dict]:
        res = self.req("GET", "/api/exploration/intents", params={"task": task_id, "limit": limit})
        items = res.get("items") if isinstance(res, dict) else res
        return items if isinstance(items, list) else []

    def goals(self, task_id: str) -> list[dict]:
        return (self.req("GET", f"/api/tasks/{task_id}/goals") or {}).get("goals") or []

    def edit_goal(self, task_id: str, goal_id: str, text: str, vulnclass: str = "") -> dict:
        return self.req("PATCH", f"/api/tasks/{task_id}/goals/{goal_id}", body={"text": text, "vulnclass": vulnclass})

    def constraints(self, task_id: str) -> list[dict]:
        return (self.req("GET", f"/api/tasks/{task_id}/constraints") or {}).get("constraints") or []

    def add_constraint(self, task_id: str, kind: str, text: str) -> dict:
        return self.req("POST", f"/api/tasks/{task_id}/constraints", body={"kind": kind, "text": text})

    def tool_calls(self, exploration_id: str) -> int:
        stats = (self.req("GET", "/api/commands/stats", params={"task": exploration_id}) or {}).get("stats") or []
        return sum(int(s.get("total") or 0) for s in stats)

    def asset_count(self, task_id: str) -> int:
        res = self.req("GET", "/api/assets/counts", params={"task_id": task_id})
        return sum(int(v or 0) for v in res.values()) if isinstance(res, dict) else 0

    def node_count(self, task_id: str, kind: str) -> int:
        res = self.req("GET", "/api/exploration/nodes", params={"task": task_id, "kind": kind, "size": 1})
        return int((res or {}).get("total") or 0)

    def resume(self, task_id: str) -> dict:
        return self.req("POST", f"/api/tasks/{task_id}/control", body={"action": "resume"})

    def scope(self, task_id: str) -> list[dict]:
        return (self.req("GET", f"/api/tasks/{task_id}/scope") or {}).get("scope") or []

    def intent_activity(self, task_id: str, intent_id: str, since: int = 0, limit: int = 500) -> dict:
        return self.req("GET", "/api/exploration/activity",
                        params={"task": task_id, "intent": intent_id, "since": since, "limit": limit}) or {}

    def message_intent(self, task_id: str, intent_id: str, message: str, request_id: str) -> dict:
        return self.req("POST", f"/api/tasks/{task_id}/intents/{intent_id}/messages",
                        body={"message": message, "request_id": request_id})

    def settings(self) -> dict:
        return self.req("GET", "/api/settings") or {}

    def put_settings(self, body: dict) -> dict:
        return self.req("PUT", "/api/settings", body=body)

    def tools(self) -> list[dict]:
        res = self.req("GET", "/api/tools")
        items = res.get("tools") if isinstance(res, dict) else res
        return items if isinstance(items, list) else []

    def update_tool(self, key: str, body: dict) -> dict:
        return self.req("PUT", f"/api/tools/{key}", body=body)

    def agent(self, key: str) -> dict:
        return self.req("GET", f"/api/agents/{key}") or {}

    def save_prompt(self, key: str, template: str, note: str) -> dict:
        return self.req("PUT", f"/api/agents/{key}/prompt", body={"template": template, "note": note})

    def delete(self, task_id: str) -> None:
        self.req("DELETE", f"/api/tasks/{task_id}", body={})

    def findings(self, task_id: str, limit: int = 200) -> list[dict]:
        out: list[dict] = []
        page = 1
        while page <= 100:
            res = self.req("GET", "/api/exploration/findings",
                           params={"task_id": task_id, "page": page, "limit": limit})
            items = (res or {}).get("items") or []
            out.extend(items)
            total = int((res or {}).get("total") or 0)
            if not items or len(out) >= total:
                break
            page += 1
        return out

    def finding(self, finding_id: str) -> dict:
        return self.req("GET", f"/api/exploration/findings/{finding_id}")

    def assets(self, task_id: str, limit: int = 200, max_items: int = 5000) -> list[dict]:
        out: list[dict] = []
        offset = 0
        while len(out) < max_items:
            res = self.req("GET", "/api/assets", params={"task_id": task_id, "limit": limit, "offset": offset})
            items = (res or {}).get("assets") or []
            out.extend(items)
            total = int((res or {}).get("total") or 0)
            if not items or len(out) >= total:
                break
            offset += len(items)
        return out


def _err(r: requests.Response) -> str:
    try:
        j = r.json()
        if isinstance(j, dict) and j.get("error"):
            return str(j["error"])[:200]
    except ValueError:
        pass
    return (r.text or "")[:200]
