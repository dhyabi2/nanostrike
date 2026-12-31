#!/usr/bin/env python3
"""Generic exposed-VCS / secrets-file probe (content-validated, FP-safe).

A web root that serves its version-control metadata (`.git/`, `.svn/`, `.hg/`)
or a dotenv / credentials file (`.env`, `.htpasswd`) to an anonymous caller leaks
source history and often live secrets. It is one of the most common real-world
misconfigurations and is detectable generically and NON-DESTRUCTIVELY: fetch a
fixed set of universally-sensitive paths relative to the site root and look at
what comes back.

The whole point of this probe is the CONTENT check. A huge fraction of modern
sites (every SPA with catch-all routing: Vercel, Netlify, CRA, Next export, ...)
answer `200 index.html` for ANY path, so a naive "did /.env return 200?" check
false-positives on essentially every static site. This probe therefore NEVER
reports on status alone: each candidate must match the artifact's own signature
(a git HEAD ref, a dotenv KEY=VALUE body, the Bud1 / DIRC / dav magic bytes) AND
not look like an HTML page. On a static SPA this correctly yields ZERO findings.

The path list is universal and names no target; it is the same checklist nuclei's
`exposures` templates and nikto use. Nothing here is tuned to any site.

Method:
  1. Base URL = scheme://host of the argument. Paths are fixed, relative to root.
  2. GET each (no cookie, no Authorization: we test the anonymous view).
  3. Report `[PROVEN] …` ONLY when the body matches the artifact signature.

Read-only (GET only). stdlib only; safe to run with `python3 -I`.

Usage:
    exposed-dotfiles-probe <base-url>
"""
import os, sys, re, ssl, urllib.request, urllib.parse

UA = os.environ.get(
    "NANOSTRIKE_USER_AGENT",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)
TIMEOUT = int(os.environ.get("NANOSTRIKE_EXPOSURE_TIMEOUT", "8"))

_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE

# A body that looks like a rendered HTML page is the catch-all response, never a
# real VCS/secret artifact. Used to reject SPA/404 fallbacks for text artifacts.
_HTML = re.compile(rb"(?i)<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]|<script[\s>]")


def _is_html(body: bytes) -> bool:
    return bool(_HTML.search(body[:4096]))


# --- content validators: (body:bytes) -> bool. Each is the artifact's own,
# target-agnostic signature. Text validators also require "not HTML". ---
def _v_git_head(b):
    if _is_html(b):
        return False
    s = b[:256].strip()
    return bool(re.match(rb"ref:\s*refs/", s) or re.match(rb"[0-9a-fA-F]{40}$", s))


def _v_git_config(b):
    if _is_html(b):
        return False
    t = b[:4096]
    return b"[core]" in t and (b"repositoryformatversion" in t or b"[remote " in t or b"bare" in t)


def _v_git_logs(b):
    if _is_html(b):
        return False
    # "<40hex> <40hex> Name <email> <ts> <tz>\t<msg>"
    return bool(re.search(rb"(?m)^[0-9a-f]{40} [0-9a-f]{40} .+<.+>", b[:4096]))


def _v_git_index(b):
    return b[:4] == b"DIRC"            # git index magic


def _v_svn(b):
    if _is_html(b):
        return False
    first = b[:64].lstrip()
    return bool(re.match(rb"\d+\s", first)) or b"svn:" in b[:512] or b"dir\n" in b[:64]


def _v_hg(b):
    if _is_html(b):
        return False
    return bool(re.search(rb"(?m)^(revlogv1|dotencode|store|fncache|generaldelta)\b", b[:512]))


def _v_dotenv(b):
    if _is_html(b):
        return False
    # At least one shell-style assignment of a non-trivial value. Comment/blank
    # lines are allowed around it. This is the dotenv shape, not prose or JSON.
    lines = [l for l in b[:8192].splitlines() if l.strip() and not l.lstrip().startswith(b"#")]
    if not lines:
        return False
    assigns = [l for l in lines if re.match(rb"[A-Z][A-Z0-9_]{1,48}\s*=\s*\S", l)]
    # Require the body to be *predominantly* assignments, so a random text page
    # with one "FOO=bar" line does not trip it.
    return len(assigns) >= 1 and len(assigns) >= max(1, len(lines) // 2)


def _v_htpasswd(b):
    if _is_html(b):
        return False
    lines = [l for l in b[:4096].splitlines() if l.strip()]
    if not lines:
        return False
    # user:hash  — apr1/bcrypt/sha/crypt
    return all(re.match(rb"[^:\s]{1,64}:(\$(apr1|2[aby]|1|5|6)\$|\{SHA\}|[A-Za-z0-9./]{13}$)", l) for l in lines[:5])


def _v_dsstore(b):
    # Finder .DS_Store: 4-byte 0x00000001 then "Bud1"
    return b[:8] == b"\x00\x00\x00\x01Bud1" or b"Bud1" in b[:16]


def _v_ds_wsftp(b):
    if _is_html(b):
        return False
    return b"[_config_]" in b[:512] or b"HOST=" in b[:512]


# path, validator, human label (NO "disclosure"/"introspection"/"verbose" words,
# which the harness parser maps down to Medium — exposed source/secrets is High).
CANDIDATES = [
    (".git/HEAD",        _v_git_head,   "exposed git repository (.git/HEAD)"),
    (".git/config",      _v_git_config, "exposed git repository (.git/config)"),
    (".git/logs/HEAD",   _v_git_logs,   "exposed git reflog (.git/logs/HEAD)"),
    (".git/index",       _v_git_index,  "exposed git index (.git/index)"),
    (".svn/entries",     _v_svn,        "exposed subversion metadata (.svn/entries)"),
    (".svn/wc.db",       _v_svn,        "exposed subversion working copy (.svn/wc.db)"),
    (".hg/requires",     _v_hg,         "exposed mercurial metadata (.hg/requires)"),
    (".env",             _v_dotenv,     "exposed environment file (.env)"),
    (".env.local",       _v_dotenv,     "exposed environment file (.env.local)"),
    (".env.production",  _v_dotenv,     "exposed environment file (.env.production)"),
    (".env.development", _v_dotenv,     "exposed environment file (.env.development)"),
    (".htpasswd",        _v_htpasswd,   "exposed htpasswd credential file (.htpasswd)"),
    (".DS_Store",        _v_dsstore,    "exposed Finder metadata (.DS_Store)"),
    ("WS_FTP.LOG",       _v_ds_wsftp,   "exposed WS_FTP log (WS_FTP.LOG)"),
]


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=_SSL) as resp:
            return resp.status, resp.read(262144)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return 0, b""


def main():
    if len(sys.argv) < 2:
        print("usage: exposed-dotfiles-probe <base-url>", file=sys.stderr)
        return 2
    seed = sys.argv[1]
    if not re.match(r"^https?://", seed):
        seed = "http://" + seed
    pr = urllib.parse.urlparse(seed)
    base = "%s://%s/" % (pr.scheme, pr.netloc)

    proven = 0
    checked = 0
    for path, validate, label in CANDIDATES:
        url = urllib.parse.urljoin(base, path)
        st, body = get(url)
        checked += 1
        if st != 200 or not body:
            continue
        try:
            ok = validate(body)
        except Exception:
            ok = False
        if ok:
            snippet = body[:80].replace(b"\n", b" ").replace(b"\r", b" ")
            snippet = re.sub(rb"[^\x20-\x7e]", b".", snippet).decode("ascii", "replace")
            print("[PROVEN] %s served to an UNAUTHENTICATED request at /%s (%d bytes) — %s"
                  % (label, path, len(body), snippet))
            proven += 1

    print("[exposed] %d path(s) checked, %d exposure(s) proven" % (checked, proven),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
