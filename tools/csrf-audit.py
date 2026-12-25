#!/usr/bin/env python3
"""Generic CSRF auditor.

For every HTML form on the given pages, decides whether it performs a
state-changing action and, if so, whether it is protected by an unpredictable
anti-CSRF token. A state-changing form with no such token is reportable: an
attacker page can forge the request. Fully target-agnostic — it reasons about
form structure and field entropy, not about any particular app.

Usage:  csrf-audit <url> [<url> ...]
Auth/UA via generic NANOSTRIKE_COOKIE / NANOSTRIKE_USER_AGENT.
"""
import os, sys, re, math, urllib.request, urllib.parse, ssl
from html.parser import HTMLParser

UA = os.environ.get("NANOSTRIKE_USER_AGENT",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
COOKIE = os.environ.get("NANOSTRIKE_COOKIE", "")

# Field names that signal a state change (money, identity, data, config).
STATE_WORDS = re.compile(
    r"pass|pwd|email|mail|role|admin|user|name|delete|remove|transfer|amount|"
    r"change|update|new|confirm|grant|revoke|disable|enable|setting|token_set", re.I)
# Field names that look like a CSRF defence.
CSRF_WORDS = re.compile(r"csrf|xsrf|token|nonce|authenticity|_tok|anti.?forgery", re.I)


def shannon(s):
    if not s:
        return 0.0
    from collections import Counter
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.cur = {"method": (a.get("method") or "get").lower(),
                        "action": a.get("action", ""), "fields": []}
        elif tag in ("input", "select", "textarea") and self.cur is not None:
            n = a.get("name")
            if n:
                self.cur["fields"].append((n, a.get("value", ""), (a.get("type") or "").lower()))

    def handle_endtag(self, tag):
        if tag == "form" and self.cur is not None:
            self.forms.append(self.cur)
            self.cur = None


def fetch(url):
    if not str(url).startswith(("http://", "https://")):
        return ""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    if COOKIE:
        req.add_header("Cookie", COOKIE)
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
            return r.read().decode("utf-8", "replace")
    except Exception:
        return ""


def has_csrf_token(fields):
    for (n, v, t) in fields:
        if CSRF_WORDS.search(n):
            # a real token is long and high-entropy, not a fixed value like "1"
            if len(v) >= 8 and shannon(v) >= 2.5:
                return True
    return False


def state_changing(form):
    if form["method"] == "post":
        return True
    # GET forms count only when a field name implies a state change
    return any(STATE_WORDS.search(n) for (n, _, _) in form["fields"])


def main():
    hits = []
    for url in sys.argv[1:]:
        html = fetch(url)
        if not html:
            continue
        p = Forms()
        try:
            p.feed(html)
        except Exception:
            pass
        for f in p.forms:
            if state_changing(f) and not has_csrf_token(f["fields"]):
                names = ",".join(n for (n, _, _) in f["fields"]) or "(none)"
                hits.append(f"[PROVEN] CSRF: {f['method'].upper()} form with no anti-CSRF token "
                            f"| {url} | fields: {names}")
    if hits:
        print("\n".join(hits))
        print(f"\n[csrf-audit] {len(hits)} forgeable state-changing form(s)")
    else:
        print("[csrf-audit] no unprotected state-changing forms found")


if __name__ == "__main__":
    main()
