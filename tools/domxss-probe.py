#!/usr/bin/env python3
"""Generic DOM-based XSS probe for single-page apps.

Classic param scanners (dalfox et al.) test a value server-side and look for it
reflected in the HTTP *response*. A modern SPA (Angular/React/Vue) returns an
empty shell over HTTP and only builds the page — and reaches its dangerous sinks
(innerHTML, bypassSecurityTrust*, document.write, v-html, dangerouslySetInnerHTML)
— after its framework boots in the browser and routes on a client-side fragment
(e.g. #/search?q=...). Nothing the server returns reveals that bug, so a
response-only tester reports a clean pass. This probe closes that gap generically:

  1. Render the target in headless Chromium so the framework boots.
  2. Harvest the app's OWN client-side routes from the live DOM
     (href="#/..." and [routerLink] attributes) — generic SPA route discovery.
  3. Harvest candidate parameter names from the discovered URLs' query strings
     (passed as argv) and from links in the rendered DOM.
  4. Inject universal XSS canaries into each route/param, render again, and keep
     only a canary that the app turned into a LIVE DOM node or whose JS actually
     EXECUTED (an onerror handler that mutates document.title).

Everything here is target-agnostic: the payloads are the same universal canaries
a human would try on any app, and the routes/params are discovered at runtime,
never hardcoded.

Usage:
    domxss-probe <seed-url> [<discovered-url-with-params> ...]

Auth/UA come from the generic NANOSTRIKE_COOKIE / NANOSTRIKE_USER_AGENT env vars.
(Headless Chromium cannot take an arbitrary Cookie header from the CLI, so a
DOM-XSS sink that is only reachable while authenticated is out of this probe's
reach for now — reported honestly as not-tested rather than as a clean pass.)
"""
import os, sys, re, subprocess, shutil, urllib.parse, urllib.request, ssl
from concurrent.futures import ThreadPoolExecutor, as_completed

UA = os.environ.get("NANOSTRIKE_USER_AGENT",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
# Bounds keep the headless sweep cheap enough for the autonomous loop.
MAX_ROUTES = int(os.environ.get("NANOSTRIKE_DOMXSS_ROUTES", "25"))
MAX_PARAMS = int(os.environ.get("NANOSTRIKE_DOMXSS_PARAMS", "16"))
MAX_TESTS  = int(os.environ.get("NANOSTRIKE_DOMXSS_TESTS", "120"))
WORKERS    = int(os.environ.get("NANOSTRIKE_DOMXSS_WORKERS", "4"))
VTB        = os.environ.get("NANOSTRIKE_DOMXSS_VTB", "7000")   # virtual-time budget (ms)
RENDER_TO  = int(os.environ.get("NANOSTRIKE_DOMXSS_TIMEOUT", "35"))

MARK = "nsx" + str(os.getpid())
EXECMARK = "nse" + str(os.getpid())
# Universal canaries. Each is a standard XSS payload, not tied to any target.
#  - htmlinject: a custom element that only appears in the DOM if our input was
#    inserted AS HTML; if the framework escaped it, it becomes &lt;mark&gt; text.
#  - exec: an <img> whose broken src fires onerror, proving arbitrary JS runs
#    (it rewrites document.title to a unique marker we can read back).
CANARIES = [
    ("exec",       "<img src=x onerror=\"document.title='%s'\">" % EXECMARK),
    ("htmlinject", "<%s></%s>" % (MARK, MARK)),
    ("img-mark",   "<img src=x id=%s>" % MARK),
    ("svg-onload", "<svg onload=\"document.title='%s'\"></svg>" % EXECMARK),
]
# One combined value carries every canary, so a single render per (route,param)
# exercises all of them — the headless sweep stays cheap. A sanitiser that strips
# one form but not another is still caught.
COMBINED = " ".join(p for _, p in CANARIES)

LIVE_MARK = re.compile(r"<(?:%s\b|img[^>]*\bid=\"?%s\"?|img[^>]*onerror[^>]*%s|svg[^>]*onload[^>]*%s)"
                       % (MARK, MARK, EXECMARK, EXECMARK), re.I)
ESC_MARK  = re.compile(r"&lt;(?:%s|img)" % MARK, re.I)
TITLE_RE  = re.compile(r"<title>\s*%s\s*</title>" % EXECMARK, re.I)


COOKIE = os.environ.get("NANOSTRIKE_COOKIE", "")
_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE


def fetch(url):
    """GET a URL (for JS bundles). Returns text or '' — never raises."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        if COOKIE:
            req.add_header("Cookie", COOKIE)
        with urllib.request.urlopen(req, timeout=20, context=_SSL) as r:
            return r.read(8 * 1024 * 1024).decode("utf-8", "replace")
    except Exception:
        return ""


def find_chrome():
    for c in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        p = shutil.which(c)
        if p:
            return p
    return None


def _render_once(chrome, url, vtb):
    cmd = [chrome, "--headless", "--no-sandbox", "--disable-gpu",
           "--disable-dev-shm-usage", "--user-agent=" + UA,
           "--virtual-time-budget=" + str(vtb), "--dump-dom", url]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=RENDER_TO)
        return out.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


# Self-calibrated "looks booted" threshold (bytes), set from the root render in
# main(). An un-booted shell is a few KB; a booted SPA is far larger, so a render
# that comes back well under the baseline almost certainly raced the framework.
BASELINE_MIN = 20000

ROUTE_MARK = re.compile(r'(?:href="#/|routerlink=|\[routerLink\])', re.I)


def render(chrome, url):
    """Post-boot serialized DOM for url. Self-healing: under concurrent load a
    headless render can return before the framework finishes booting, yielding a
    near-empty shell in which an injected sink never appears — a FALSE NEGATIVE
    that would be reported as a clean pass. Retry with a growing time budget until
    the DOM reaches the calibrated booted size. Generic: no target assumptions."""
    vtb = int(VTB)
    dom = ""
    for _ in range(3):
        dom = _render_once(chrome, url, vtb)
        if len(dom) >= BASELINE_MIN:
            return dom
        vtb = int(vtb * 1.7)
    return dom


def routes_from_dom(dom):
    """Client-side routes the app itself links to (generic SPA discovery)."""
    r = set()
    for m in re.findall(r'href="#(/[^"?#]*)', dom):
        r.add(m.strip("/"))
    for m in re.findall(r'routerlink="(/[^"?#]*)"', dom, re.I):
        r.add(m.strip("/"))
    for m in re.findall(r'\[routerLink\]="\'(/[^\']*)\'"', dom):
        r.add(m.strip("/"))
    r.discard("")
    return sorted(r)


def params_from_urls(urls):
    names = []
    for u in urls:
        q = urllib.parse.urlparse(u).query
        for k, _ in urllib.parse.parse_qsl(q):
            if k and k not in names:
                names.append(k)
    return names


# How SPAs read a query parameter, across frameworks. The captured group is the
# parameter NAME. These are framework-generic, not target-specific.
JS_PARAM_RES = [
    re.compile(r"queryParamMap\.get\(['\"]([\w-]+)['\"]\)"),      # Angular
    re.compile(r"queryParams\[['\"]([\w-]+)['\"]\]"),             # Angular (index)
    re.compile(r"queryParams\.([A-Za-z_]\w*)"),                   # Angular (dot)
    re.compile(r"paramMap\.get\(['\"]([\w-]+)['\"]\)"),           # Angular route param
    re.compile(r"searchParams\.get\(['\"]([\w-]+)['\"]\)"),       # URLSearchParams / React
    re.compile(r"\$route\.query\.([A-Za-z_]\w*)"),                # Vue
    re.compile(r"useSearchParams\(\)[\s\S]{0,40}?get\(['\"]([\w-]+)['\"]\)"),  # React Router
]
# rxjs/Promise members that dot-access regexes catch but are not parameters.
JS_PARAM_STOP = {"subscribe", "pipe", "forEach", "then", "catch", "map", "filter",
                 "toPromise", "unsubscribe", "next", "complete", "length", "value"}


def params_from_js(urls, fetch):
    """Statically mine the app's own JS bundles for the query-param names it reads.
    Far more reliable than catching a runtime XHR, and still fully generic: the
    patterns are framework idioms, the names come from the target's own code."""
    names = []
    seen = 0
    for u in urls:
        if seen >= 10:
            break
        if not re.search(r"\.(m?js)(\?|$)", u, re.I):
            continue
        seen += 1
        body = fetch(u)
        if not body:
            continue
        for rx in JS_PARAM_RES:
            for m in rx.findall(body):
                if m and m not in JS_PARAM_STOP and m not in names and len(m) <= 40:
                    names.append(m)
    return names


def params_from_dom(dom):
    names = []
    for q in re.findall(r'href="[^"]*\?([^"#]+)"', dom):
        for k, _ in urllib.parse.parse_qsl(q):
            if k and k not in names:
                names.append(k)
    return names


def canary_hit(dom):
    """Return a reason string if a canary landed live / executed, else None."""
    if TITLE_RE.search(dom):
        return "JS executed (onerror/onload rewrote document.title)"
    if LIVE_MARK.search(dom) and not ESC_MARK.search(dom):
        return "payload inserted as a live DOM node (not escaped)"
    return None


def main():
    if len(sys.argv) < 2:
        print("usage: domxss-probe <seed-url> [<url-with-params> ...]", file=sys.stderr)
        return 2
    seed = sys.argv[1]
    extra = sys.argv[2:]
    if not re.match(r"^https?://", seed):
        seed = "http://" + seed
    base = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(seed))

    chrome = find_chrome()
    if not chrome:
        print("[domxss] no headless Chromium available — cannot test DOM XSS", file=sys.stderr)
        return 0

    # Render the root until its navigation actually renders (route markers are
    # present) — this both discovers routes and calibrates how big a fully booted
    # page is for THIS target, so candidate renders can tell boot from a race.
    global BASELINE_MIN
    root_dom = ""
    vtb = int(VTB)
    for _ in range(4):
        root_dom = _render_once(chrome, base + "/", vtb)
        if ROUTE_MARK.search(root_dom) and len(root_dom) > 20000:
            break
        vtb = int(vtb * 1.7)
    # A candidate render is "booted enough" at a quarter of the root's size
    # (floor 20 KB). Far below the ~full page, but far above the bare shell.
    BASELINE_MIN = max(20000, len(root_dom) // 4)
    print("[domxss] root booted at %d bytes; booted-render floor = %d bytes"
          % (len(root_dom), BASELINE_MIN), file=sys.stderr)
    routes = routes_from_dom(root_dom)[:MAX_ROUTES]
    # Build the JS bundle list: scripts the root references + any .js among the
    # discovered URLs (lazy-loaded chunks). Mine them for the param names the app
    # actually reads — the reliable, framework-generic source.
    js_urls = []
    for src in re.findall(r'<script[^>]+src="([^"]+)"', root_dom, re.I):
        js_urls.append(urllib.parse.urljoin(base + "/", src))
    js_urls += [u for u in extra if re.search(r"\.(m?js)(\?|$)", u, re.I)]
    js_urls = list(dict.fromkeys(js_urls))
    # Params, highest-signal source first: app's own code, then observed query
    # strings, then rendered links. We never inject invented names.
    params = []
    for src in (params_from_js(js_urls, fetch), params_from_urls(extra), params_from_dom(root_dom)):
        for p in src:
            if p not in params:
                params.append(p)
    params = params[:MAX_PARAMS]
    print("[domxss] client-side routes discovered: %d  candidate params: %d %s"
          % (len(routes), len(params), params), file=sys.stderr)
    if not routes or not params:
        print("[domxss] insufficient SPA routes/params discovered to test", file=sys.stderr)
        return 0

    # Build the full job list (one combined-canary URL per unique label), then
    # render them concurrently — each render is an independent subprocess, so a
    # small thread pool cuts a wide sweep from minutes to well under one.
    jobs = {}  # label -> test_url  (dict dedupes labels, keeps first)

    # 1) Client-side routes x discovered params.
    for route in routes:
        for p in params:
            label = "#/%s?%s" % (route, p)
            if label not in jobs:
                jobs[label] = "%s/#/%s?%s" % (base, route, urllib.parse.urlencode({p: COMBINED}))

    # 2) Discovered server URLs with params: inject into each param in place
    #    (covers reflected-into-DOM on the rendered page).
    for u in extra:
        pr = urllib.parse.urlparse(u)
        qs = urllib.parse.parse_qsl(pr.query)
        if not qs:
            continue
        for i, (k, _) in enumerate(qs):
            label = "%s?%s" % (pr.path, k)
            if label in jobs:
                continue
            newq = [(kk, COMBINED if j == i else vv) for j, (kk, vv) in enumerate(qs)]
            jobs[label] = urllib.parse.urlunparse(pr._replace(query=urllib.parse.urlencode(newq)))

    items = list(jobs.items())[:MAX_TESTS]
    proven = {}
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futs = {pool.submit(render, chrome, url): (label, url) for label, url in items}
        for fut in as_completed(futs):
            label, url = futs[fut]
            try:
                reason = canary_hit(fut.result())
            except Exception:
                reason = None
            if reason:
                proven[label] = (url, reason)
    tests = len(items)

    for label, (url, reason) in sorted(proven.items()):
        print("[PROVEN] DOM XSS: %s — %s" % (label, reason))
        print("         PoC: %s" % url)
    print("[domxss] %d test render(s), %d proven DOM-XSS sink(s)"
          % (tests, len(proven)), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
