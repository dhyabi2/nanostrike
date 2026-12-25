#!/usr/bin/env python3
"""Generic HTML form-parameter extractor.

Fetches a page and prints, for every <form> on it, a parameterised target that
injection tools can consume — regardless of whether the form's action is a real
URL, "#", or empty (cases link/JS crawlers miss). Output, one per line:

    GET  <absolute-url-with-?params>
    POST <absolute-action-url>\t<body=params>

Parameters are every named <input>/<select>/<textarea>; default values are kept
when present (a submit button's name/value is preserved so the form validates).

Entirely target-agnostic: it parses whatever forms exist. Auth/UA come from the
generic NANOSTRIKE_COOKIE / NANOSTRIKE_USER_AGENT env vars. Usage:

    form-params <url> [<url> ...]
"""
import os, sys, urllib.request, urllib.parse, ssl
from html.parser import HTMLParser

UA = os.environ.get("NANOSTRIKE_USER_AGENT",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
COOKIE = os.environ.get("NANOSTRIKE_COOKIE", "")
# A harmless default value for params with none, so the request is well-formed.
FILLER = os.environ.get("NANOSTRIKE_FORM_FILLER", "1")


class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []          # list of dict(action, method, fields=[(name,value)])
        self.cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.cur = {"action": a.get("action", ""),
                        "method": (a.get("method") or "get").lower(),
                        "fields": []}
        elif tag in ("input", "select", "textarea") and self.cur is not None:
            name = a.get("name")
            if not name:
                return
            typ = (a.get("type") or "").lower()
            if typ in ("reset",):
                return
            val = a.get("value", "")
            self.cur["fields"].append((name, val))

    def handle_endtag(self, tag):
        if tag == "form" and self.cur is not None:
            self.forms.append(self.cur)
            self.cur = None


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    if COOKIE:
        req.add_header("Cookie", COOKIE)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return r.read().decode("utf-8", "replace")


def emit(page_url, form):
    action = form["action"].strip()
    # Resolve the action against the page URL. "#" / "" => the page itself.
    if action in ("", "#") or action.startswith("#"):
        target = page_url
    else:
        target = urllib.parse.urljoin(page_url, action)
    pairs = [(n, v if v != "" else FILLER) for (n, v) in form["fields"]]
    if not pairs:
        return
    body = urllib.parse.urlencode(pairs)
    if form["method"] == "post":
        print(f"POST {target}\t{body}")
    else:
        sep = "&" if urllib.parse.urlparse(target).query else "?"
        print(f"GET {target}{sep}{body}")


def main():
    seen = set()
    for url in sys.argv[1:]:
        try:
            html = fetch(url)
        except Exception:
            continue
        p = Forms()
        try:
            p.feed(html)
        except Exception:
            pass
        for form in p.forms:
            try:
                before = len(seen)
                import io
                buf = io.StringIO()
                # capture emit output to dedupe
                import contextlib
                with contextlib.redirect_stdout(buf):
                    emit(url, form)
                line = buf.getvalue().strip()
                if line and line not in seen:
                    seen.add(line)
                    print(line)
            except Exception:
                continue


if __name__ == "__main__":
    main()
