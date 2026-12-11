"""Authenticated-session support for web.audit.

Populates the scan's requests.Session with a logged-in identity so every check runs against the authenticated
surface, and exposes the session's tokens to the JWT check. Five schemes: a login form (with CSRF-token carry),
a bearer token, HTTP basic, a raw Cookie header, or an arbitrary request header.

Credentials are secrets. They are registered with the redactor on construction, are never logged, and never
reach finding evidence. The login step reports only pass/fail and counts, never the values it sent.
"""
from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from ..base import ToolContext
from ...redact import register_secrets
from .client import Client, parse_cookie
from .html import parse_page

AUTH_TYPES = ("form", "bearer", "basic", "cookie", "header")
JWT_PREFIX = "eyJ"


class Auth:
    def __init__(self, cfg: dict):
        self.type: str = cfg["auth_type"]
        self.login_url: str = cfg.get("login_url", "")
        self.username: str = cfg.get("username", "")
        self.password: str = cfg.get("password", "")
        self.username_field: str = cfg.get("username_field") or "username"
        self.password_field: str = cfg.get("password_field") or "password"
        self.extra: dict = cfg.get("extra") or {}
        self.marker: str = cfg.get("success_marker", "")
        self.token: str = cfg.get("token", "")
        self.cookie: str = cfg.get("cookie", "")
        self.header_name: str = cfg.get("header_name", "")
        self.header_value: str = cfg.get("header_value", "")
        self.logins = 0
        self.max_logins = 3
        register_secrets(self.password, self.token, self.cookie, self.header_value,
                         *(str(v) for v in self.extra.values()))

    def identity_markers(self) -> list[str]:
        """Strings that mark content belonging to the logged-in principal (never a secret)."""
        out = [m for m in (self.username, self.marker) if m and len(m) >= 3]
        return list(dict.fromkeys(out))

    def _apply_static(self, c: Client) -> None:
        if self.type == "bearer" and self.token:
            c.session.headers["Authorization"] = f"Bearer {self.token}"
        elif self.type == "basic" and self.username:
            c.session.auth = (self.username, self.password)
        elif self.type == "cookie" and self.cookie:
            c.session.headers["Cookie"] = self.cookie
        elif self.type == "header" and self.header_name:
            c.session.headers[self.header_name] = self.header_value

    def login(self, c: Client, ctx: ToolContext) -> bool:
        """Populate the client's session. Returns whether the session looks authenticated."""
        self.logins += 1
        if self.type != "form":
            self._apply_static(c)
            ok = self._verify(c)
            ctx.log(f"  auth: {self.type} session {'established' if ok else 'applied (unverified)'}")
            return ok or not self.marker
        return self._form_login(c, ctx)

    def _form_login(self, c: Client, ctx: ToolContext) -> bool:
        page = c.get(self.login_url, follow=True)
        if not page.status:
            ctx.log(f"  auth: login page unreachable ({page.error})")
            return False
        action, method, fields = self._form_fields(page.text, page.final_url or self.login_url)
        fields = {k: v for k, v in fields.items()}
        fields[self.username_field] = self.username
        fields[self.password_field] = self.password
        for k, v in self.extra.items():
            fields[k] = v
        body = "&".join(f"{_q(k)}={_q(str(v))}" for k, v in fields.items())
        if method == "GET":
            r = c.get(action + ("&" if "?" in action else "?") + body, follow=True)
        else:
            r = c.request("POST", action, headers={"Content-Type": "application/x-www-form-urlencoded"},
                          data=body, follow=True)
        ok = r.status and r.status < 400 and self._verify(c, r)
        ctx.log(f"  auth: form login {'succeeded' if ok else 'did not confirm a session'} "
                f"(status {r.status or 'no response'})")
        return bool(ok)

    def _form_fields(self, html: str, base: str) -> tuple[str, str, dict]:
        """Action URL, method and hidden/default fields (CSRF token carried) of the login form."""
        pg = parse_page(html)
        form = next((f for f in pg.forms if f["password"]), pg.forms[0] if pg.forms else None)
        if not form:
            return self.login_url, "POST", {}
        action = urljoin(base, form["action"] or base).split("#")[0]
        method = (form["method"] or "post").upper()
        fields = {k: v for k, v in form["fields"].items()}
        return action, method if method in ("GET", "POST") else "POST", fields

    def _verify(self, c: Client, resp=None) -> bool:
        if self.marker:
            if resp is not None and resp.status and self.marker in resp.text:
                return True
            probe = c.get(self.login_url or c_root(c), follow=True)
            return bool(probe.status and self.marker in probe.text)
        return True

    def logged_in(self, text: str) -> bool:
        """Whether a response still shows the authenticated principal (only meaningful with a marker)."""
        return self.marker in text if self.marker else True

    def maintain(self, c: Client, ctx: ToolContext, text: str) -> bool:
        """Re-login if the marker shows the session expired, bounded by max_logins."""
        if not self.marker or self.logged_in(text) or self.logins >= self.max_logins:
            return False
        ctx.log("  auth: session marker absent, re-authenticating")
        return self.login(c, ctx)

    def session_tokens(self, c: Client) -> list[tuple[str, str]]:
        """(value, where) for JWT-looking strings held by the session: Authorization bearer and cookies."""
        out: list[tuple[str, str]] = []
        auth_hdr = c.session.headers.get("Authorization", "")
        if JWT_PREFIX in auth_hdr:
            out.append((auth_hdr, "session Authorization header"))
        try:
            for ck in c.session.cookies:
                if JWT_PREFIX in (ck.value or ""):
                    out.append((ck.value, f"session cookie {ck.name}"))
        except Exception:
            pass
        if self.type == "cookie" and JWT_PREFIX in self.cookie:
            for part in self.cookie.split(";"):
                pc = parse_cookie(part.strip())
                if JWT_PREFIX in pc["value"]:
                    out.append((pc["value"], f"session cookie {pc['name']}"))
        return out


def _q(s: str) -> str:
    from urllib.parse import quote
    return quote(s, safe="")


def c_root(c: Client) -> str:
    for r in c.responses:
        p = urlsplit(r.url)
        return f"{p.scheme}://{p.netloc}/"
    return ""
