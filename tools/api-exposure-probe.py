#!/usr/bin/env python3
"""Generic excessive-data-exposure / sensitive-field probe (OWASP API3).

An endpoint that returns secrets to an UNAUTHENTICATED caller -- password hashes,
tokens, API keys, card numbers -- is broken object-property-level authorization.
It is detectable generically and NON-DESTRUCTIVELY: fetch each discovered endpoint
with no credentials and look, in the JSON it returns, for field names that are
NEVER meant to be public.

The discriminator is deliberately narrow (password/secret/token/api_key/ssn/
card/cvv/private_key/...), not merely "email", so an intentionally public record
(a product, a profile name) does not trip it. The field list is universal; nothing
here names a target.

Method:
  1. Endpoints come from discovery (crawl + OpenAPI spec paths) passed as args.
  2. GET each (no Authorization header, and WITHOUT the engagement cookie -- we are
     testing the UNAUTHENTICATED view).
  3. If the JSON contains a secret-looking field with a non-empty value, that is
     excessive data exposure. Report the path and the field name (never the value).

Read-only (GET only); skips endpoints whose path implies a state change.

Usage:
    api-exposure-probe <seed-url> [<discovered-url> ...]
"""
import os, sys, re, json, urllib.request, urllib.parse, ssl

UA = os.environ.get("NANOSTRIKE_USER_AGENT",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAX_ENDPOINTS = int(os.environ.get("NANOSTRIKE_EXPOSURE_ENDPOINTS", "60"))

_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE

# Field names that must never be exposed to an anonymous caller. Narrow on purpose.
SECRET_KEYS = {
    "password", "passwd", "pwd", "pass", "passwordhash", "password_hash", "pwhash",
    # NOTE: bare "hash" is intentionally NOT here — it is overwhelmingly a
    # non-secret integrity value (content hash, git SHA, ETag, verifiable-ledger
    # block hash) that this probe must not flag, per the "never meant to be
    # public" / "deliberately narrow" contract above. Password hashes are still
    # caught by the password_hash/passwordhash/pwhash entries on the line above.
    "secret", "token", "auth_token", "access_token", "refresh_token",
    "apikey", "api_key", "apitoken", "api_token", "privatekey", "private_key",
    "secretkey", "secret_key", "ssn", "socialsecurity", "creditcard", "credit_card",
    "cardnumber", "card_number", "cvv", "cvc", "pin", "totp", "totpsecret",
    "totp_secret", "sessionsecret", "clientsecret", "client_secret", "otp",
}
# Value shapes that mark a secret regardless of the field name. These are
# well-known, provider-agnostic secret formats (the same heuristics gitleaks /
# trufflehog use); none names a target. A leak often hides behind an innocuous
# key ("sql", "config"), so matching the VALUE catches what a key-name list misses.
VALUE_SECRET_RES = [
    # URI with embedded credentials: postgres://, mysql://, mongodb://, redis://,
    # amqp://, ftp://, http(s):// ... with user:pass@
    ("uri-credentials", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]{1,64}:[^/\s@]{1,80}@")),
    ("google-api-key",  re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("google-oauth-token", re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}")),
    ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack-token",     re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("github-token",    re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b")),
    ("private-key-pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    # keyword = long-opaque-value  (e.g. "CODECLIMATE_REPO_TOKEN=62ab...")
    ("secret-assignment", re.compile(
        r"(?i)(?:secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|"
        r"auth[_-]?token|passwd|password)[\"']?\s*[=:]\s*[^\s\"']{12,}")),
]

# Keys whose value shape also marks a secret even if the name is generic.
JWT_VALUE_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.")
DESTRUCTIVE = re.compile(r"(create|update|edit|delete|remove|drop|reset|logout|"
                         r"register|login|upload|import)", re.I)


def get(url):
    # Unauthenticated on purpose: no cookie, no Authorization.
    r = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=12, context=_SSL) as resp:
            return resp.status, resp.read(262144).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(131072).decode("utf-8", "replace")
        except Exception:
            return e.code, ""
    except Exception:
        return 0, ""


def find_secret(obj, depth=0):
    """Return (key, 'value') of the first secret-looking field, else None."""
    if depth > 6:
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = re.sub(r"[^a-z0-9]", "", str(k).lower())
            if kl in SECRET_KEYS and isinstance(v, (str, int)) and str(v).strip():
                return (k, "secret-field-name")
            if isinstance(v, str):
                if JWT_VALUE_RE.search(v):
                    return (k, "jwt")
                for label, rx in VALUE_SECRET_RES:
                    if rx.search(v):
                        return (k, label)
            hit = find_secret(v, depth + 1)
            if hit:
                return hit
    elif isinstance(obj, list):
        for v in obj[:50]:
            hit = find_secret(v, depth + 1)
            if hit:
                return hit
    return None


def main():
    if len(sys.argv) < 2:
        print("usage: api-exposure-probe <seed-url> [<url> ...]", file=sys.stderr)
        return 2
    seed = sys.argv[1]
    if not re.match(r"^https?://", seed):
        seed = "http://" + seed
    extra = sys.argv[2:]

    base = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(seed))
    # Build the unauthenticated GET target set from discovery.
    urls, seen = [], set()
    for u in [seed] + extra:
        if not re.match(r"^https?://", u):
            continue
        pr = urllib.parse.urlparse(u)
        if "{" in pr.path or "}" in pr.path:      # templated -> skip (no id to fill)
            continue
        if DESTRUCTIVE.search(pr.path):
            continue
        key = pr.path
        if key in seen:
            continue
        seen.add(key)
        urls.append("%s://%s%s" % (pr.scheme, pr.netloc, pr.path))
    urls = urls[:MAX_ENDPOINTS]
    print("[exposure] %d unauthenticated GET target(s)" % len(urls), file=sys.stderr)

    proven = 0
    for u in urls:
        st, body = get(u)
        if st != 200 or not body:
            continue
        try:
            obj = json.loads(body)
        except Exception:
            continue
        hit = find_secret(obj)
        if hit:
            k, kind = hit
            path = urllib.parse.urlparse(u).path
            print("[PROVEN] Excessive data exposure: GET %s returned a secret field "
                  "%r (%s) to an UNAUTHENTICATED request" % (path, k, kind))
            proven += 1

    print("[exposure] %d endpoint(s) checked, %d exposure(s) proven" % (len(urls), proven),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
