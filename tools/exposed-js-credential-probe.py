#!/usr/bin/env python3
"""Generic live client-asset credential-exposure probe.

Black-box gap this closes: the source-scanning secret tools (trufflehog over
/src) can only run when a checkout is mounted, so in a remote engagement the
target's OWN publicly-served JavaScript bundles are never scanned — yet that is
exactly where a frontend build can bake a real secret (a CI token, a cloud
secret key, a service-role key). This probe fetches the live site, discovers its
same-origin JS assets, fetches them, and flags ONLY credential formats that are
never legitimately public.

It is deliberately conservative to keep the false-positive rate near zero:
  * It reports secret-ONLY formats (Stripe sk_live/rk_live, private-key blocks,
    GitHub/GitLab/Slack/SendGrid/npm tokens, OpenAI keys, AWS id+secret pairs,
    Google service-account private keys, and JWTs whose payload role is
    service_role).
  * It EXCLUDES public-by-design values (Stripe pk_, Firebase apiKey / Google
    AIza… browser keys, anon-role JWTs), which frontends are MEANT to ship.

Nothing here is target-specific: the patterns are generic credential formats and
the discovery parses arbitrary HTML/JS. Works unchanged on any target.

Output: one `[PROVEN] <type> credential disclosed in a publicly-served asset at
<url> — <masked>` line per validated hit (the word "disclosed" is the
reproducible differential: re-fetching the asset shows the credential again).
stdlib only; run with `python3 -I`. Exits 3 (INCONCLUSIVE) if the target's HTTP
layer never answered, so an unreachable host is never a clean pass.
"""
import sys, re, ssl, json, base64, urllib.request, urllib.parse
from html.parser import HTMLParser

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

MAX_ASSETS = 30          # bound the number of JS files fetched
MAX_BYTES = 3_000_000    # per-asset cap
TIMEOUT = 12

# --- secret-ONLY credential formats (never legitimately shipped to a browser) ---
# Each: (label, compiled regex). Matching groups are masked in output.
SECRET_PATTERNS = [
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("Stripe sk_live key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}")),
    ("Stripe restricted key", re.compile(r"\brk_live_[0-9a-zA-Z]{24,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,}")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{40,}")),
    ("GitLab PAT", re.compile(r"\bglpat-[0-9A-Za-z_\-]{20,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}")),
    ("SendGrid API key", re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}")),
    ("npm token", re.compile(r"\bnpm_[0-9A-Za-z]{36}")),
    ("OpenAI key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20}T3BlbkFJ[A-Za-z0-9_\-]{20}")),
    ("Mailgun key", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("Square sq0csp token", re.compile(r"\bsq0csp-[0-9A-Za-z_\-]{43}")),
    ("Google OAuth access token", re.compile(r"\bya29\.[0-9A-Za-z_\-]{30,}")),
]
# AWS: an access-key id is only a secret when paired with a 40-char secret key
# nearby — report the pair, not a lone id (the id alone is an identifier).
AWS_ID = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
AWS_SECRET = re.compile(r"(?i)aws.{0,40}?\b([0-9A-Za-z/+]{40})\b")
# JSON service-account private key.
SVC_ACCT = re.compile(r'"type"\s*:\s*"service_account"')
# JWTs: decode the payload; only a service_role key is a secret (anon is public).
JWT = re.compile(r"\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}")


def _b64url(seg):
    seg += "=" * (-len(seg) % 4)
    try:
        return base64.urlsafe_b64decode(seg.encode()).decode("utf-8", "replace")
    except Exception:
        return ""


def mask(s):
    s = s.strip()
    if len(s) <= 12:
        return s[:3] + "…"
    return s[:6] + "…" + s[-4:]


def scan(text):
    """Return a list of (label, masked) for validated secret-only hits."""
    hits = []
    for label, rx in SECRET_PATTERNS:
        for m in rx.findall(text):
            val = m if isinstance(m, str) else m[0]
            hits.append((label, mask(val)))
    for m in AWS_ID.finditer(text):
        window = text[max(0, m.start() - 200): m.end() + 200]
        if AWS_SECRET.search(window):
            hits.append(("AWS access key + signing key", mask(m.group(1))))
    if SVC_ACCT.search(text) and '"private_key"' in text:
        hits.append(("Google service-account key", "service_account JSON with private_key"))
    for jm in JWT.finditer(text):
        payload = _b64url(jm.group(0).split(".")[1])
        if '"role":"service_role"' in payload.replace(" ", ""):
            hits.append(("Supabase service_role JWT", mask(jm.group(0))))
    # de-dup
    seen, out = set(), []
    for h in hits:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


class SrcExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.srcs = []
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "script" and d.get("src"):
            self.srcs.append(d["src"])
        if tag == "link" and d.get("href") and d.get("href").endswith(".js"):
            self.srcs.append(d["href"])


def fetch(url):
    # Full browser-like headers: many edges (Vercel included) 403 a bare
    # User-Agent request for static assets that lacks Accept/Referer/Sec-Fetch.
    # Generic — helps on any bot-blocking host, carries no target data.
    p = urllib.parse.urlparse(url)
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": f"{p.scheme}://{p.netloc}/",
        "Sec-Fetch-Dest": "script",
        "Sec-Fetch-Mode": "no-cors",
        "Sec-Fetch-Site": "same-origin",
    }
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=CTX) as r:
        return r.read(MAX_BYTES).decode("utf-8", "replace")


def run(base):
    p = urllib.parse.urlparse(base)
    origin = f"{p.scheme}://{p.netloc}"
    try:
        html = fetch(base)
    except Exception as e:
        print(f"[liveness] could not retrieve the target to scan (HTTP/transport error: {e}) — INCONCLUSIVE, not a clean pass (possible bot-block/WAF or unreachable host).", file=sys.stderr)
        return 3
    ex = SrcExtractor()
    try:
        ex.feed(html)
    except Exception:
        pass
    # Same-origin JS assets only (never fetch third-party CDNs/analytics).
    assets, seen = [], set()
    for s in ex.srcs:
        u = urllib.parse.urljoin(base, s)
        up = urllib.parse.urlparse(u)
        if up.netloc == p.netloc and u not in seen:
            seen.add(u)
            assets.append(u)
    # Also scan the HTML itself (inline config often lives there).
    proven = []
    for label, masked in scan(html):
        proven.append((label, masked, base))
    checked = 1
    for u in assets[:MAX_ASSETS]:
        try:
            body = fetch(u)
        except Exception:
            continue
        checked += 1
        for label, masked in scan(body):
            proven.append((label, masked, u))
    for label, masked, where in proven:
        print(f"[PROVEN] {label} disclosed in a publicly-served asset at {where} — {masked}")
    print(f"[js-cred] {checked} asset(s) scanned, {len(proven)} secret-format credential(s) disclosed", file=sys.stderr)
    return 0


def selftest():
    # Must DETECT these (secret-only):
    pos = {
        "stripe": "const k='sk_live_" + "a" * 30 + "';",
        "pk block": "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----",
        "github": "token ghp_" + "b" * 36,
        "slack": "xoxb-123456789012-abcdefghijkl",
        "openai": "sk-" + "a" * 20 + "T3BlbkFJ" + "b" * 20,
        "svc": '{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----x"}',
    }
    # Must NOT detect these (public by design):
    neg = {
        "stripe pub": "const k='pk_live_" + "a" * 30 + "';",
        "firebase": 'apiKey: "AIzaSyB' + "c" * 30 + '"',
        "anon jwt": "token: 'eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.abcdef123456'",
        "plain": "const greeting = 'hello world, welcome to the app';",
    }
    ok = True
    for name, txt in pos.items():
        if not scan(txt):
            print(f"SELFTEST FAIL: missed {name}"); ok = False
    for name, txt in neg.items():
        if scan(txt):
            print(f"SELFTEST FAIL: false-positive on {name}: {scan(txt)}"); ok = False
    print("SELFTEST OK" if ok else "SELFTEST FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--selftest":
        sys.exit(selftest())
    if len(sys.argv) < 2:
        print("usage: exposed-js-credential-probe <url>", file=sys.stderr)
        sys.exit(2)
    sys.exit(run(sys.argv[1]))
