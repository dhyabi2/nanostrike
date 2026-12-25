#!/usr/bin/env python3
"""Generic weak-session-token auditor.

Samples the Set-Cookie tokens an endpoint issues across several fresh requests
and flags any whose values are predictable: sequential, integer/short, low
entropy, or a decodable counter/timestamp. Target-agnostic — it analyses the
token values themselves, not any particular application.

Usage:  session-audit <url> [<url> ...]
Env:    NANOSTRIKE_SESSION_SAMPLES (default 6), generic NANOSTRIKE_COOKIE / _USER_AGENT.
"""
import os, sys, re, math, base64, binascii, urllib.request, ssl
from http.cookies import SimpleCookie

UA = os.environ.get("NANOSTRIKE_USER_AGENT",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
COOKIE = os.environ.get("NANOSTRIKE_COOKIE", "")
N = int(os.environ.get("NANOSTRIKE_SESSION_SAMPLES", "6"))


def shannon(s):
    if not s:
        return 0.0
    from collections import Counter
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def issue(url, method):
    if not str(url).startswith(("http://", "https://")):
        return []
    req = urllib.request.Request(url, data=(b"" if method == "POST" else None),
                                 headers={"User-Agent": UA}, method=method)
    if COOKIE:
        req.add_header("Cookie", COOKIE)
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
            return r.headers.get_all("Set-Cookie") or []
    except Exception as e:
        try:
            return e.headers.get_all("Set-Cookie") or []
        except Exception:
            return []


def cookies_from(raws):
    out = {}
    for raw in raws:
        c = SimpleCookie()
        try:
            c.load(raw)
        except Exception:
            continue
        for k, m in c.items():
            out[k] = m.value
    return out


def collect(url):
    series = {}  # (method, name) -> [values in order]
    for method in ("POST", "GET"):
        # Phase 1 (cheap): two requests. Only a cookie whose value is ISSUED here
        # and CHANGES between the two is worth deep-sampling — that is what a
        # session/token cookie looks like. This avoids spending N requests on
        # every page (most issue no rotating token at all).
        a = cookies_from(issue(url, method))
        b = cookies_from(issue(url, method))
        rotating = [k for k in a if k in b and a[k] != b[k]]
        if not rotating:
            continue
        for k in rotating:
            series[(method, k)] = [a[k], b[k]]
        # Phase 2: take the remaining samples only for the rotating cookies.
        for _ in range(max(0, N - 2)):
            cur = cookies_from(issue(url, method))
            for k in rotating:
                if k in cur:
                    series[(method, k)].append(cur[k])
    return series


def decode_int(v):
    """Return an int if v is (or decodes to) a small counter/timestamp."""
    if re.fullmatch(r"\d{1,12}", v):
        return int(v)
    for dec in (lambda x: base64.b64decode(x + "=" * (-len(x) % 4)),
                lambda x: binascii.unhexlify(x)):
        try:
            d = dec(v).decode("utf-8", "replace")
            if re.fullmatch(r"\d{1,12}", d):
                return int(d)
        except Exception:
            pass
    return None


def verdict(name, values):
    uniq = [v for i, v in enumerate(values) if v not in values[:i]]
    if len(uniq) < 2:
        return None
    ints = [decode_int(v) for v in uniq]
    if all(i is not None for i in ints):
        diffs = {b - a for a, b in zip(ints, ints[1:])}
        if len(diffs) == 1:
            return f"sequential/predictable (step {diffs.pop()}, values {uniq[:4]})"
        return f"numeric/guessable (values {uniq[:4]})"
    avglen = sum(len(v) for v in uniq) / len(uniq)
    avgent = sum(shannon(v) for v in uniq) / len(uniq)
    if avglen < 16 or avgent < 2.6:
        return f"low-entropy token (len~{avglen:.0f}, entropy~{avgent:.1f})"
    return None


def main():
    hits = []
    for url in sys.argv[1:]:
        for (method, name), vals in collect(url).items():
            v = verdict(name, vals)
            if v:
                hits.append(f"[PROVEN] Weak session token '{name}' ({method}): {v} | {url}")
    if hits:
        print("\n".join(sorted(set(hits))))
        print(f"\n[session-audit] {len(set(hits))} weak session token(s)")
    else:
        print("[session-audit] no weak session tokens observed")


if __name__ == "__main__":
    main()
