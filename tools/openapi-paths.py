#!/usr/bin/env python3
"""Generic OpenAPI / Swagger endpoint discovery.

SPA front-ends hide their API in JS bundles; classic/documented APIs instead
publish a machine-readable contract (OpenAPI / Swagger). This helper fetches that
contract from the conventional locations, parses its `paths`, and prints absolute
endpoint URLs -- one per line -- for the injection/auth/IDOR probes to consume,
exactly the way they consume crawl output. It complements JS-bundle mining so the
same probes work on both SPA and documented-API targets.

Nothing here is target-specific: the spec locations are OpenAPI/Swagger
conventions, and every path comes from the target's OWN published contract.

For each spec path it emits the path with templated segments (`/{id}`,
`/{username}`) stripped, so a login path stays intact for the auth probes while an
object path collapses to its collection for the IDOR probe (which re-appends ids
itself).

Usage:
    openapi-paths <base-url>        # prints absolute endpoint URLs
"""
import os, sys, re, json, urllib.request, urllib.parse, ssl

UA = os.environ.get("NANOSTRIKE_USER_AGENT",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
COOKIE = os.environ.get("NANOSTRIKE_COOKIE", "")

_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE

SPEC_PATHS = [
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/v2/api-docs",
    "/v3/api-docs", "/api-docs", "/api/openapi.json", "/api/swagger.json",
    "/api/v1/openapi.json", "/openapi/v1.json", "/docs/openapi.json",
    "/apispec_1.json", "/swagger/doc.json", "/q/openapi",
    # NestJS convention: SwaggerModule serves the JSON spec at "<ui-path>-json"
    # (default UI path "swagger" -> "/swagger-json", "api" -> "/api-json").
    # Generic framework paths, not target-specific.
    "/swagger-json", "/api-json", "/swagger/json", "/api/swagger-json",
]


def fetch(url):
    r = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    if COOKIE:
        r.add_header("Cookie", COOKIE)
    try:
        with urllib.request.urlopen(r, timeout=15, context=_SSL) as resp:
            return resp.status, resp.read(8 * 1024 * 1024).decode("utf-8", "replace")
    except Exception:
        return 0, ""


def base_path_from_spec(spec):
    # OpenAPI 3 servers[].url, or Swagger 2 basePath.
    try:
        servers = spec.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            u = servers[0].get("url", "")
            p = urllib.parse.urlparse(u).path if "://" in u else u
            return p.rstrip("/")
    except Exception:
        pass
    bp = spec.get("basePath")
    return bp.rstrip("/") if isinstance(bp, str) else ""


def strip_templates(path):
    # Drop templated segments: /users/v1/{username} -> /users/v1 ; keep literals.
    segs = [s for s in path.split("/") if s and not (s.startswith("{") and s.endswith("}"))]
    return "/" + "/".join(segs) if segs else "/"


def main():
    if len(sys.argv) < 2:
        print("usage: openapi-paths <base-url>", file=sys.stderr)
        return 2
    base = sys.argv[1]
    if not re.match(r"^https?://", base):
        base = "http://" + base
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(base))

    spec = None
    for sp in SPEC_PATHS:
        st, body = fetch(origin + sp)
        if st == 200 and body.lstrip()[:1] == "{":
            try:
                j = json.loads(body)
            except Exception:
                continue
            if isinstance(j, dict) and ("paths" in j) and (
                    "openapi" in j or "swagger" in j or isinstance(j.get("paths"), dict)):
                spec = j
                print("[openapi] spec at %s (%d paths)" % (sp, len(j.get("paths", {}))),
                      file=sys.stderr)
                break
    if not spec:
        print("[openapi] no OpenAPI/Swagger spec found", file=sys.stderr)
        return 0

    bp = base_path_from_spec(spec)
    seen = set()
    for raw in spec.get("paths", {}).keys():
        full = (bp + raw) if raw.startswith("/") else (bp + "/" + raw)
        for variant in (full, strip_templates(full)):
            path = re.sub(r"/{2,}", "/", variant if variant.startswith("/") else "/" + variant)
            u = origin + path
            if u not in seen:
                seen.add(u)
                print(u)
    return 0


if __name__ == "__main__":
    sys.exit(main())
