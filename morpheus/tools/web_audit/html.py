"""HTML page parser: scripts, resources, links, forms and meta tags."""
from __future__ import annotations

import re
from html.parser import HTMLParser

SCRIPT_LINK = re.compile(r"[\"'](/[A-Za-z0-9_\-./]*\?[^\"'\s<>{}]{1,300})[\"']")


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts: list[tuple[str, bool]] = []
        self.styles: list[tuple[str, bool]] = []
        self.resources: list[tuple[str, str]] = []
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.meta_charset = False
        self.meta_referrer = ""
        self.meta_csp = ""
        self.generator = ""
        self.inline: list[str] = []
        self._form: dict | None = None
        self._script: list[str] | None = None
        self._select: str | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        for k, v in a.items():
            if k.startswith("on") and v:
                self.inline.append(v)
        if tag == "script" and not a.get("src") and a.get("type", "text/javascript").lower() in (
                "", "text/javascript", "application/javascript", "module"):
            self._script = []
        if tag == "script" and a.get("src"):
            self.scripts.append((a["src"], "integrity" in a))
            self.resources.append(("script", a["src"]))
        if tag == "script" and a.get("data-main"):
            # RequireJS entry point: the module it names is a script, though it sits in data-main, not src.
            self.scripts.append((a["data-main"], False))
            self.resources.append(("script", a["data-main"]))
        elif tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower()
            if "stylesheet" in rel:
                self.styles.append((a["href"], "integrity" in a))
                self.resources.append(("stylesheet", a["href"]))
            elif "icon" in rel or "preload" in rel:
                self.resources.append(("link", a["href"]))
        elif tag in ("img", "iframe", "video", "audio", "source", "embed", "track") and a.get("src"):
            self.resources.append((tag, a["src"]))
        elif tag == "object" and a.get("data"):
            self.resources.append((tag, a["data"]))
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "meta":
            if "charset" in a:
                self.meta_charset = True
            he = a.get("http-equiv", "").lower()
            if he == "content-type" and "charset" in a.get("content", "").lower():
                self.meta_charset = True
            if he == "content-security-policy":
                self.meta_csp = a.get("content", "")
            name = a.get("name", "").lower()
            if name == "referrer":
                self.meta_referrer = a.get("content", "").strip().lower()
            elif name == "generator":
                self.generator = a.get("content", "")
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "password": False,
                          "file": False, "inputs": [], "fields": {}, "id": a.get("id", "")}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            typ = a.get("type", "").lower()
            if typ == "password":
                self._form["password"] = True
            if typ == "file":
                self._form["file"] = True
            name = a.get("name")
            if name and typ not in ("submit", "button", "image", "reset", "file", "checkbox", "radio"):
                self._form["fields"].setdefault(name, a.get("value", ""))
                if tag == "select":
                    self._select = name
            if name and typ not in ("hidden", "submit", "password", "file", "checkbox", "radio"):
                self._form["inputs"].append(name)
        elif tag == "option" and self._form is not None and self._select and not self._form["fields"].get(self._select):
            self._form["fields"][self._select] = a.get("value", "")

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None
        elif tag == "script" and self._script is not None:
            if "".join(self._script).strip():
                self.inline.append("".join(self._script))
            self._script = None


def parse_page(text: str) -> PageParser:
    p = PageParser()
    try:
        p.feed(text)
        p.close()
    except Exception:
        pass
    return p


def script_links(pg: PageParser) -> list[str]:
    """Same-site paths with a query string that inline scripts carry as string literals."""
    out = []
    for code in pg.inline:
        out += [m.group(1).replace("\\/", "/") for m in SCRIPT_LINK.finditer(code)]
    return out[:50]
