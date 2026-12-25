#!/usr/bin/env python3
"""Generic GraphQL security probe.

GraphQL is a single-endpoint, self-describing API: a POST with a JSON `query`.
It fails in ways REST scanners never see, and all of them are discoverable from
the schema the server hands you:

  1. ENDPOINT DISCOVERY -- find the GraphQL endpoint by POSTing a tiny query to
     the conventional paths (/graphql, /api/graphql, /graphiql, /query, ...) and
     recognising a GraphQL response shape. No hardcoded path.
  2. INTROSPECTION ENABLED -- a production server that answers `__schema` leaks
     its entire API (types, every query/mutation, every argument). Finding +
     the map used to drive everything below.
  3. FIELD SUGGESTION ENABLED -- "Did you mean ...?" on a misspelled field leaks
     valid field names even with introspection off.
  4. RESOLVER INJECTION (schema-driven) -- for each QUERY field's String
     argument, inject universal, NON-DESTRUCTIVE payloads and detect:
       * OS command injection: `;echo <MARK>` / `&& echo <MARK>` / `| echo <MARK>`
         -- a benign echo whose MARK appears in the result (differential vs a
         benign baseline) proves the arg reaches a shell.
       * SQL injection: a single quote that yields a SQL-engine error signature.

Safety: injection is attempted ONLY on read (Query) fields, and any field whose
name implies a state change (create/update/delete/burn/import/upload/reset/...) is
skipped -- so the probe never mutates or destroys data. Payloads are a benign echo
and a quote; nothing runs a harmful command.

Field names, arguments, and types are ALL taken from the live schema at runtime;
nothing here is specific to a target.

Usage:
    graphql-probe <seed-url> [<discovered-url> ...]
"""
import os, sys, re, json, random, string, urllib.request, urllib.parse, ssl

UA = os.environ.get("NANOSTRIKE_USER_AGENT",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
COOKIE = os.environ.get("NANOSTRIKE_COOKIE", "")
MAX_FIELDS = int(os.environ.get("NANOSTRIKE_GQL_FIELDS", "40"))

_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE

# Conventional GraphQL endpoint paths (generic, not target-specific).
GQL_PATHS = ["/graphql", "/api/graphql", "/graphiql", "/v1/graphql", "/v2/graphql",
             "/query", "/gql", "/api/gql", "/api", "/graphql/console", "/index.php?graphql"]
# Field-name verbs that imply a state change -> never inject (non-destructive).
DESTRUCTIVE = re.compile(r"(create|update|edit|delete|remove|drop|burn|reset|purge|"
                         r"truncate|wipe|import|upload|insert|save|add|set|register|"
                         r"login|logout|revoke|grant)", re.I)
SQL_ERR = re.compile(r"(SQL syntax|SQLITE|sqlite3\.|unrecognized token|syntax error at or near|"
                     r"near \"|ORA-\d|psql:|mysql_|pg_query|OperationalError|"
                     r"ProgrammingError|quoted string not properly terminated)", re.I)


def mark():
    return "NSM" + "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(8))


def gql(url, query):
    data = json.dumps({"query": query}).encode()
    r = urllib.request.Request(url, data=data, method="POST",
                               headers={"User-Agent": UA, "Content-Type": "application/json",
                                        "Accept": "application/json"})
    if COOKIE:
        r.add_header("Cookie", COOKIE)
    try:
        with urllib.request.urlopen(r, timeout=20, context=_SSL) as resp:
            return resp.status, resp.read(262144).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(262144).decode("utf-8", "replace")
        except Exception:
            return e.code, ""
    except Exception:
        return 0, ""


def looks_graphql(status, body):
    if not body:
        return False
    low = body.lower()
    return ('"data"' in low or '"errors"' in low) and \
           ("__schema" in low or "cannot query" in low or "must provide" in low or
            "syntax error" in low or '"data":' in low or "graphql" in low)


INTROSPECTION = """
{ __schema {
  queryType { name } mutationType { name }
  types { name kind fields { name
    type { ...tr }
    args { name type { ...tr } } } } } }
fragment tr on __Type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
"""


def discover_endpoint(seed, extra):
    base = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(seed))
    cands = []
    # Any discovered URL whose path mentions graphql/gql goes first.
    for u in extra:
        if re.search(r"(graphql|/gql)", u, re.I) and re.match(r"^https?://", u):
            cands.append(u)
    # The seed itself if it already points at a GraphQL path.
    if re.search(r"(graphql|/gql)", seed, re.I):
        cands.append(seed)
    cands += [base + p for p in GQL_PATHS]
    seen = set()
    for u in cands:
        if u in seen:
            continue
        seen.add(u)
        st, body = gql(u, "{__typename}")
        if looks_graphql(st, body):
            return u
    return None


def unwrap(tref):
    """Return (kind, name) of the underlying named type, unwrapping NON_NULL/LIST."""
    while tref:
        if tref.get("name"):
            return tref.get("kind"), tref.get("name")
        tref = tref.get("ofType")
    return None, None


def is_object_like(tref):
    k, _ = unwrap(tref)
    return k in ("OBJECT", "INTERFACE", "UNION")


def arg_default(tref, inject_value=None):
    """A benign literal for an argument, by its underlying scalar type."""
    k, name = unwrap(tref)
    if inject_value is not None:
        return '"%s"' % inject_value.replace("\\", "\\\\").replace('"', '\\"')
    n = (name or "").lower()
    if k == "SCALAR":
        if n in ("int", "long"):
            return "1"
        if n in ("float", "decimal"):
            return "1.0"
        if n == "boolean":
            return "true"
        return '"1"'           # String / ID / unknown scalar
    if k == "ENUM":
        return "null"
    return "null"


def build_query(field, string_arg, payload):
    """Build a minimal, valid query for `field`, injecting `payload` into the
    argument named `string_arg` and giving every other arg a benign default."""
    parts = []
    for a in field.get("args", []):
        if a["name"] == string_arg:
            parts.append("%s:%s" % (a["name"], arg_default(a["type"], payload)))
        else:
            parts.append("%s:%s" % (a["name"], arg_default(a["type"])))
    argstr = ("(" + ",".join(parts) + ")") if parts else ""
    sel = "{__typename}" if is_object_like(field["type"]) else ""
    return "{ %s%s%s }" % (field["name"], argstr, sel)


def main():
    if len(sys.argv) < 2:
        print("usage: graphql-probe <seed-url> [<url> ...]", file=sys.stderr)
        return 2
    seed = sys.argv[1]
    if not re.match(r"^https?://", seed):
        seed = "http://" + seed
    extra = sys.argv[2:]

    ep = discover_endpoint(seed, extra)
    if not ep:
        print("[graphql] no GraphQL endpoint found — no claim", file=sys.stderr)
        return 0
    path = urllib.parse.urlparse(ep).path or ep
    print("[graphql] endpoint: %s" % ep, file=sys.stderr)

    proven = 0

    # 2. Introspection.
    st, body = gql(ep, INTROSPECTION)
    schema = None
    try:
        j = json.loads(body)
        schema = j.get("data", {}).get("__schema")
    except Exception:
        schema = None
    if schema and schema.get("types"):
        print("[PROVEN] GraphQL introspection enabled: %s exposes full schema "
              "(%d types) — entire API surface disclosed" % (path, len(schema["types"])))
        proven += 1
    else:
        print("[graphql] introspection disabled or unavailable", file=sys.stderr)

    # Resolve the Query type's fields (used for suggestion near-miss + injection).
    qname = (schema or {}).get("queryType", {}).get("name") if schema else None
    qfields = []
    for t in (schema or {}).get("types", []):
        if t.get("name") == qname and t.get("fields"):
            qfields = t["fields"]
            break

    # 3. Field suggestion. A server that suggests names answers a NEAR-MISS of a
    # real field with "Did you mean". Derive the near-miss from a known field when
    # we have the schema (generic), else from a generic guess.
    near = []
    if qfields:
        real = qfields[0]["name"]
        near = [real[:-1], real[:-2] + ("x" if len(real) > 2 else ""), real + "x"]
    near += ["usr", "serch", "quer"]
    for nm in near:
        if not nm:
            continue
        _, body = gql(ep, "{ %s }" % nm)
        if re.search(r"did you mean", body, re.I):
            print("[PROVEN] GraphQL field suggestion enabled: %s returns \"Did you mean\" "
                  "hints — leaks valid field names even with introspection off" % path)
            proven += 1
            break

    # 4. Schema-driven resolver injection (Query fields only, non-destructive).
    tested = 0
    for field in qfields:
        if tested >= MAX_FIELDS:
            break
        fname = field["name"]
        if DESTRUCTIVE.search(fname):
            continue
        string_args = [a for a in field.get("args", [])
                       if (unwrap(a["type"])[1] or "").lower() in ("string", "id")]
        if not string_args:
            continue
        for a in string_args:
            tested += 1
            # baseline (benign) — MARK must NOT appear.
            mk = mark()
            _, base_body = gql(ep, build_query(field, a["name"], "x" + mk.lower()))
            # OS command injection (benign echo of MARK).
            hit = None
            for sep in (";echo " + mk, "&& echo " + mk, "| echo " + mk):
                _, b = gql(ep, build_query(field, a["name"], sep))
                if mk in b and mk not in base_body:
                    hit = sep
                    break
            if hit:
                print("[PROVEN] GraphQL OS command injection: field %s(%s:) ran an "
                      "injected shell command (marker echoed via %r)"
                      % (fname, a["name"], hit.split()[0]))
                proven += 1
                continue
            # SQL injection (error-based).
            _, b = gql(ep, build_query(field, a["name"], "'"))
            if SQL_ERR.search(b) and not SQL_ERR.search(base_body):
                print("[PROVEN] GraphQL SQL injection: field %s(%s:) returned a SQL-engine "
                      "error on a single quote" % (fname, a["name"]))
                proven += 1

    print("[graphql] %d field/arg(s) injection-tested, %d issue(s) proven total"
          % (tested, proven), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
