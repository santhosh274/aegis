"""Bounded same-origin web discovery for lab targets.

Read-only: GET requests only, stays under the session base path, skips
logout/setup. Returns ScannerManager records (kind/value) like the nmap
adapter, so Monitor normalization needs no changes.
"""
from __future__ import annotations

import urllib.parse
from html.parser import HTMLParser

SKIP_SUFFIXES = ("logout.php", "setup.php")


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
        elif tag == "input" and self._form is not None and a.get("name"):
            self._form["inputs"].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class WebDiscoveryAdapter:
    name = "web_crawler"

    def __init__(self, session, max_pages: int = 25):
        self.session = session
        self.max_pages = max_pages

    def discover(self) -> list[dict[str, str]]:
        base = self.session.base_url
        queue = [base]
        seen: set[str] = set()
        records: list[dict[str, str]] = []
        while queue and len(seen) < self.max_pages:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            path = urllib.parse.urlparse(url).path
            html = self.session.get(url[len(base):] or "index.php")
            records.append({"kind": "web_endpoint", "value": path})
            parser = _PageParser()
            parser.feed(html)
            for form in parser.forms:
                action = urllib.parse.urljoin(url, form["action"] or url)
                params = ",".join(form["inputs"])
                records.append({
                    "kind": "web_form",
                    "value": f"{form['method'].upper()} {urllib.parse.urlparse(action).path} params=[{params}]",
                })
            for href in parser.links:
                nxt = urllib.parse.urljoin(url, href)
                nxt = nxt.split("#")[0].split("?")[0]
                if not nxt.startswith(base):
                    continue
                if nxt.endswith(SKIP_SUFFIXES) or nxt.endswith((".css", ".js", ".png", ".jpg", ".gif", ".ico")):
                    continue
                if nxt not in seen and nxt not in queue:
                    queue.append(nxt)
        unique = {(r["kind"], r["value"]): r for r in records}
        return list(unique.values())
