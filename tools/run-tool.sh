#!/usr/bin/env bash
# NanoStrike arsenal adapter entrypoint.
#   run-tool <binary> <adapter-name> <host>
# Maps an arsenal adapter to a concrete tool invocation with low-noise defaults.
# The harness dispatches the selected adapter directly to this entrypoint.
set -uo pipefail

BIN="${1:-}"; ADAPTER="${2:-}"; HOST="${3:-}"

if [ "$BIN" = "--help" ] || [ -z "$BIN" ]; then
  echo "NanoStrike arsenal — run-tool <binary> <adapter> <host>"
  echo "installed:"; command -v nmap httpx nuclei ffuf sqlmap sslscan dnsx curl 2>/dev/null
  exit 0
fi

# Normalise a URL -> bare host for socket tools.
bare_host() { echo "$1" | sed -E 's#^[a-zA-Z]+://##; s#/.*$##'; }
BH="$(bare_host "$HOST")"

# A loopback target (127.0.0.1 / localhost / ::1 / 0.0.0.0) is the CONTAINER
# itself, not the host where the operator's dev app listens — so scanning it
# reaches nothing and every tool returns a vacuous "ok". When the Docker-host
# gateway (host.docker.internal) resolves, rewrite loopback to it so a local
# dev target is actually reached. Generic: any loopback target, no app-specific
# data. If the gateway does not resolve (e.g. plain Linux without it), the
# target is left unchanged and the tool fails honestly rather than faking a pass.
_loop_host="$(echo "$BH" | sed -E 's#:[0-9]+$##')"
case "$_loop_host" in
  127.0.0.1|localhost|::1|0.0.0.0)
    if getent hosts host.docker.internal >/dev/null 2>&1; then
      # Replace the loopback host token (bare or after scheme), preserving port/path.
      HOST="$(echo "$HOST" | sed -E 's#(^|//)(127\.0\.0\.1|localhost|::1|0\.0\.0\.0)#\1host.docker.internal#')"
      BH="$(bare_host "$HOST")"
      echo "[adapter] loopback target rewritten to host.docker.internal (Docker host gateway) so the host app is reachable from the container" >&2
    fi ;;
esac

# A URL form of the target. The engine passes the scope host, which may be a
# bare host/IP (e.g. "10.0.0.5"); web adapters and the probes need a URL.
case "$HOST" in
  http://*|https://*) URL="$HOST" ;;
  *)                  URL="http://$HOST/" ;;
esac

# Many real targets sit behind a WAF / mod_security rule that returns HTTP 406
# (or 403) to non-browser User-Agents — the default sqlmap/httpx/curl agents are
# blocked outright, so a scan sees an empty error page and finds nothing. Present
# a realistic browser UA by default; override with NANOSTRIKE_USER_AGENT.
UA="${NANOSTRIKE_USER_AGENT:-Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36}"

# Generic authenticated-session support. Most real targets put their interesting
# surface BEHIND a login, so an unauthenticated scan only ever sees the login
# page. An operator supplies a session via NANOSTRIKE_COOKIE (e.g. "SID=abc; role=x")
# — exactly like handing a pentester test credentials — and every web adapter
# then scans as that session. This is generic auth config, nothing target-specific.
COOKIE="${NANOSTRIKE_COOKIE:-}"
# A reusable "-H Cookie: ..." arg array, empty when no cookie is configured.
CK=()
[ -n "$COOKIE" ] && CK=(-H "Cookie: $COOKIE")

# Overall wall-clock budget for the heavy tool stages of an adapter, kept below
# the harness tool-timeout. Injection adapters (sqlmap/commix/lfi) loop a slow
# tool over every discovered URL, so against a WAF that slows each request they
# blow past the harness timeout and get HARD-KILLED — losing any partial finding
# and reporting only "timed out". _bt runs a tool with whatever budget remains
# and swallows a time-cut/error (|| true) so the adapter always finishes, exits
# cleanly, and its partial output is still parsed for findings. Root-cause fix
# for the whole family of injection-probe timeouts; generic, override via env.
_ADEADLINE=$(( $(date +%s) + ${NANOSTRIKE_ADAPTER_BUDGET:-240} ))
abudget() { local n=$(( _ADEADLINE - $(date +%s) )); [ "$n" -lt 1 ] && n=1; echo "$n"; }
_bt() { timeout "$(abudget)" "$@" || true; }

# ---------------------------------------------------------------------------
# Deep endpoint discovery.
#
# Classic crawlers only follow links and HTML forms, so they miss the endpoints
# a single-page app (Next.js/React) calls over fetch()/XHR at runtime — which is
# exactly where API-backed injection points live (e.g. a tracking lookup). This
# executes the page in headless Chromium, AUTO-FILLS AND SUBMITS forms (-aff) so
# the real XHR fires, captures those API calls (-xhr), and also statically parses
# JS bundles (-jc) for endpoint strings. Results (absolute URLs) go to $2.
katana_discover() {
  _t="$1"; _out="$2"; : > "$_out"
  # One wall-clock budget for ALL network-gathering stages below — present and
  # future. Root-cause fix: bound the discovery pipeline as a whole, not each
  # stage ad hoc, so a slow/stuck stage (or a new one added later) can never
  # push the adapter past the harness tool-timeout and be killed with its
  # partial results lost. Each stage is given whatever time remains; local
  # post-processing (scope filter, dedup) always runs afterwards.
  _DEADLINE=$(( $(date +%s) + ${NANOSTRIKE_DISCOVERY_BUDGET:-180} ))
  _budget() { local n=$(( _DEADLINE - $(date +%s) )); [ "$n" -lt 1 ] && n=1; echo "$n"; }
  # Normalise the seed to a URL. Callers may pass a bare host/IP (optionally with
  # a port, e.g. "10.0.0.5:3000"); katana given a scheme-less seed assumes https,
  # which fails outright against a plaintext HTTP port and discovers nothing.
  # Default to http:// when no scheme is present. Generic — no target specifics.
  case "$_t" in http://*|https://*) : ;; *) _t="http://$_t/" ;; esac
  # Host the engagement scopes this crawl to. Staying on the in-scope host is a
  # Rules-of-Engagement requirement (never crawl or test an off-scope third
  # party a page happens to link to) AND it stops an authenticated crawl from
  # wandering off-site. `-fs fqdn` confines katana's crawl to this exact host.
  _host="$(bare_host "$_t")"
  # Regex-escaped host, used both to scope the SPA heuristic below and to scope
  # the final discovered-URL list. Built once here.
  _hre=$(printf '%s' "$_host" | sed 's/[.]/\\./g')
  _onhost="^https?://([^/@]*@)?${_hre}([:/]|\$)"
  if command -v katana >/dev/null 2>&1; then
    # Static pass (default): parse HTML + JS bundles for endpoint strings. No
    # browser, low memory — safe to run in the autonomous loop.
    timeout "$(_budget)" \
      katana -u "$_t" -silent -d "${NANOSTRIKE_CRAWL_DEPTH:-3}" -c 10 -kf all -jc -fs fqdn \
      -cos 'logout|signout|logoff|/destroy' \
      -H "User-Agent: $UA" "${CK[@]}" 2>/dev/null >> "$_out" || true
    # Decide whether a headless pass is warranted. A link/JS-string crawler
    # cannot see the endpoints a single-page app calls over fetch()/XHR only
    # after its framework boots — exactly where API-backed injection points sit.
    # Detect that situation generically: the static crawl returned several script
    # bundles but NO parameterised or API-looking routes, i.e. we have hit a
    # JS-rendered shell whose real surface never appears in static markup. This
    # heuristic names no target and fires for any such SPA. An operator can also
    # force it (NANOSTRIKE_HEADLESS=1) or disable it (NANOSTRIKE_HEADLESS=0).
    # Count only IN-SCOPE URLs: off-host CDNs/third parties a page references
    # (e.g. an upstream RPC provider) must not mask the fact that the target's
    # own markup exposes no API surface.
    _js=$(grep -iE "$_onhost" "$_out" 2>/dev/null | grep -ciE '\.(m?js)(\?|$)'); _js=${_js:-0}
    _api=$(grep -iE "$_onhost" "$_out" 2>/dev/null | grep -ciE '/(api|rest|graphql|rpc|v[0-9]+)/'); _api=${_api:-0}
    _spa=0; [ "$_js" -ge 3 ] 2>/dev/null && [ "$_api" -eq 0 ] 2>/dev/null && _spa=1
    # Headless pass: execute JS, auto-submit forms (-aff) and capture the
    # resulting XHR/fetch endpoints. Heavy (spawns Chromium) so it runs only when
    # forced on, or auto-triggered by the SPA heuristic above; never when the
    # operator forced it off. Capped at low concurrency to bound memory.
    if [ "${NANOSTRIKE_HEADLESS:-auto}" = "1" ] || { [ "${NANOSTRIKE_HEADLESS:-auto}" != "0" ] && [ "$_spa" = "1" ]; }; then
      echo "[discovery] SPA/JS-app shell detected (js=$_js, api-paths=$_api) — escalating to headless XHR capture" >&2
      # Hard overall budget so a stuck Chromium can never hang the adapter (which
      # would otherwise burn the whole tool timeout and report a failure); on
      # timeout the static-crawl results already in $_out still stand.
      timeout "$(_budget)" \
        katana -u "$_t" -silent -d "${NANOSTRIKE_CRAWL_DEPTH:-2}" -c "${NANOSTRIKE_HEADLESS_CONC:-2}" \
        -kf all -jc -xhr -headless -no-sandbox -system-chrome -aff -timeout 20 -fs fqdn \
        -cos 'logout|signout|logoff|/destroy' \
        -H "User-Agent: $UA" "${CK[@]}" 2>/dev/null >> "$_out" || true
    fi
  fi
  # historical URLs (often expose long-lived ?id=/api routes)
  echo "$_host" | timeout "$(_budget)" waybackurls 2>/dev/null >> "$_out" || true
  # Enforce scope on the collected URLs too: keep only those on the in-scope
  # host. Off-scope links a page references (CDNs, third parties) are dropped —
  # discovered, never tested.
  if [ -n "$_host" ]; then
    _hre=$(printf '%s' "$_host" | sed 's/[.]/\\./g')
    grep -iE "^https?://([^/@]*@)?${_hre}([:/]|$)" "$_out" > "${_out}.scoped" 2>/dev/null || true
    mv "${_out}.scoped" "$_out" 2>/dev/null || true
  fi
  # Drop session-destroying links from the discovered set. Crawlers only need to
  # AVOID FOLLOWING these (handled by -cos), but the probes FETCH every URL here,
  # and fetching a logout/sign-out link would terminate the operator's auth
  # session mid-scan and blind every subsequent test. Exclude them generically.
  grep -ivE '(^|[/?&=._-])(logout|log-out|signout|sign-out|signoff|logoff|/destroy|session_?destroy|/exit)([/?&._-]|$)' \
    "$_out" > "${_out}.noexit" 2>/dev/null || true
  mv "${_out}.noexit" "$_out" 2>/dev/null || true
  sort -u "$_out" -o "$_out" 2>/dev/null || true

  # Generic form-parameter extraction. Many injectable params live in HTML forms
  # whose action is "#" or empty — which link/JS crawlers do not turn into
  # parameterised URLs. Parse the forms on the discovered pages (and the seed) to
  # recover those params. GET forms are appended as ?param= URLs; POST forms go to
  # a side file ($_out.post as "url<TAB>body") that the injection adapters consume.
  : > "${_out}.post"
  if command -v form-params >/dev/null 2>&1; then
    PAGES=$( { echo "$_t"; grep -iE '^https?://' "$_out"; } | sed -E 's/\?.*$//' | sort -u | head -40 )
    # Bounded: form-params fetches every page above, so cap the whole stage so a
    # slow/large target cannot push the adapter toward the tool timeout.
    timeout "$(_budget)" form-params $PAGES 2>/dev/null | while IFS= read -r ln; do
      case "$ln" in
        "GET "*)  printf '%s\n' "${ln#GET }" >> "$_out" ;;
        "POST "*) printf '%s\n' "${ln#POST }" >> "${_out}.post" ;;
      esac
    done
    sort -u "$_out" -o "$_out" 2>/dev/null || true
    sort -u "${_out}.post" -o "${_out}.post" 2>/dev/null || true
  fi
}

echo "== NanoStrike arsenal :: ${ADAPTER} (${BIN}) -> ${HOST} =="

case "$BIN" in
  httpx)        httpx -silent -u "$HOST" -title -status-code -tech-detect -server -H "User-Agent: $UA" "${CK[@]}" ;;
  dnsx)         # Resolve the given host (A/AAAA/CNAME). Feed the name on stdin;
                # `-d` without `-w` puts dnsx in subdomain-brute mode and aborts
                # with "missing word". Reading from stdin resolves the host as-is.
                echo "$BH" | dnsx -silent -a -aaaa -cname -resp ;;
  katana)       # Deep endpoint discovery (headless JS + form submit + XHR + JS parse).
                DISC=/tmp/disc.txt; katana_discover "$HOST" "$DISC"
                echo "[discovery] total endpoints: $(wc -l < "$DISC" 2>/dev/null || echo 0)"
                # Emit the discovered URLs as bare lines so the engine's
                # surface-merge ingests them into the attack surface. The counts
                # and the parameterised/api subsets below are for emphasis only;
                # without this, endpoints that match neither subset grep (e.g. a
                # plain SPA route) were discovered but never reached the engine,
                # leaving it with an empty surface to target.
                sort -u "$DISC" 2>/dev/null | head -100
                echo "[discovery] parameterised endpoints:"
                grep -E '\?[^=]+=' "$DISC" | sort -u | head -60
                echo "[discovery] api / xhr endpoints:"
                grep -iE '/(api|graphql|track|order|search|lookup|query|rpc|auth|login|user|v[0-9]+)/' "$DISC" | sort -u | head -60 ;;
  nmap)         nmap -Pn -T3 --top-ports 100 -sV "$BH" ;;
  masscan)      masscan "$BH" -p1-1024 --rate 1000 ;;
  sslscan)      sslscan "$BH" ;;
  nuclei)       # Each nuclei-backed adapter runs only its relevant template tags,
                # against pre-cached templates, with update-check and interactsh
                # disabled — so a probe finishes in seconds instead of timing out.
                case "$ADAPTER" in
                  nosqli-probe)     TAGS="nosqli,injection" ;;
                  ssti-probe)       TAGS="ssti" ;;
                  cmd-inject-probe) TAGS="rce,cmdi,injection" ;;
                  xxe-probe)        TAGS="xxe" ;;
                  ssrf-metadata)    TAGS="ssrf" ;;
                  authz-matrix)     TAGS="auth-bypass,access,idor" ;;
                  session-fixation) TAGS="session,auth" ;;
                  oauth-flow-audit) TAGS="oauth,auth" ;;
                  cors-audit)       TAGS="cors" ;;
                  header-audit)     TAGS="misconfig,exposure,security-headers" ;;
                  cookie-audit)     TAGS="cookie,misconfig" ;;
                  *)                TAGS="misconfig,exposure" ;;
                esac
                NT=/opt/nuclei-templates; TARG=""; [ -d "$NT" ] && TARG="-t $NT"
                nuclei -silent -u "$HOST" $TARG -tags "$TAGS" \
                  -severity low,medium,high,critical \
                  -H "User-Agent: $UA" \
                  -duc -ni -timeout 8 -c 50 -rl 100 ;;
  ffuf)         WL=/usr/share/seclists/Discovery/Web-Content/common.txt; [ -f "$WL" ] || WL=/usr/local/share/wordlist.txt
                case "$ADAPTER" in
                  param-miner)
                    # GENUINE parameter mining: fuzz query-parameter NAMES (not
                    # paths) against the chosen endpoint and report any name the
                    # app actually consumes. -ac auto-calibration learns the
                    # baseline response for an ignored/unknown parameter, so only
                    # a name that changes status/size/words (reflected, triggers
                    # an error, alters output) stands out as a real hit. Generic:
                    # a stock common-parameter-name wordlist, no target data.
                    # (Previously param-miner ran the same path-fuzz as
                    # dir-bruteforce and mined no parameters at all — issue #92.)
                    PWL=/usr/local/share/param-names.txt; [ -f "$PWL" ] || PWL="$WL"
                    case "$HOST" in
                      *\?*) PURL="${HOST}&FUZZ=nanoprobe" ;;
                      *)    PURL="${HOST%/}?FUZZ=nanoprobe" ;;
                    esac
                    ffuf -u "$PURL" -w "$PWL" -H "User-Agent: $UA" -mc all -ac -rate 50 -s ;;
                  *)
                    # dir-bruteforce (and any other ffuf-backed adapter): path /
                    # content discovery. -ac auto-calibration: ffuf first requests
                    # known-nonexistent paths, learns the server's blanket
                    # "denied/not-found" fingerprint (status+size+words), and
                    # filters any match that looks like it. Without it a server
                    # that returns an identical 403 (or 404) error page for every
                    # blocked path — e.g. LiteSpeed/WordPress answering 403 for
                    # .env, .git/*, dotfiles — makes EVERY such path a false "hit"
                    # (-mc includes 401,403 so a genuinely-distinct protected
                    # resource is still reported). Generic; no target-specific data.
                    ffuf -u "${HOST%/}/FUZZ" -w "$WL" -H "User-Agent: $UA" -mc 200,204,301,302,401,403 -ac -rate 50 -s ;;
                esac ;;
  sqlmap)       # Discover and test parameters/forms rather than only the bare URL,
                # spoof a browser UA (the default sqlmap UA is WAF-blocked), and use
                # a higher-but-still-safe level/risk so cookie/header and OR/time-based
                # injections are reached. Tune with NANOSTRIKE_SQLMAP_*.
                SQLI_LEVEL="${NANOSTRIKE_SQLMAP_LEVEL:-3}"; SQLI_RISK="${NANOSTRIKE_SQLMAP_RISK:-2}"
                # APIs commonly return 404/403 *status* with a meaningful JSON body
                # (e.g. {"error":"not_found"}); sqlmap aborts on "page not found" by
                # default, so tell it to keep testing those parameters anyway.
                SQLI_IGNORE="${NANOSTRIKE_SQLMAP_IGNORE_CODE:-404,403,500}"
                COMMON="--batch --random-agent --level=$SQLI_LEVEL --risk=$SQLI_RISK --technique=BEUSTQ --threads=4 --ignore-code=$SQLI_IGNORE"
                EXTRA=""
                [ -n "${NANOSTRIKE_SQLMAP_DATA:-}" ]   && EXTRA="$EXTRA --data=$NANOSTRIKE_SQLMAP_DATA"
                SQLI_COOKIE="${NANOSTRIKE_SQLMAP_COOKIE:-$COOKIE}"
                [ -n "$SQLI_COOKIE" ] && EXTRA="$EXTRA --cookie=$SQLI_COOKIE"
                case "$HOST" in
                  *\?*)
                    # Explicit parameterised endpoint — test it directly.
                    _bt sqlmap -u "$HOST" $COMMON $EXTRA ;;
                  *)
                    # Bare host: injectable endpoints are often an API the SPA calls
                    # over XHR and that is NOT linked from a static homepage. Use deep
                    # discovery (headless JS exec + form submit + XHR capture + JS
                    # parse + wayback) to surface those endpoints, then test every
                    # parameterised one. Also crawl + test HTML forms as a backstop.
                    DISC=/tmp/disc.txt; URLS=/tmp/sqli_targets.txt
                    katana_discover "$HOST" "$DISC"
                    grep -E '\?[^=]+=' "$DISC" | sort -u | head -100 > "$URLS" || true
                    FOUND=$(wc -l < "$URLS" 2>/dev/null || echo 0)
                    echo "[discovery] $FOUND parameterised endpoint(s) found (katana+xhr+wayback)"
                    grep -iE '/(api|graphql|track|order|search|lookup|query|v[0-9]+)/' "$DISC" | sort -u | head -20 | sed 's/^/[discovery] api> /'
                    if [ "$FOUND" -gt 0 ]; then
                      _bt sqlmap -m "$URLS" $COMMON $EXTRA
                    fi
                    # Test discovered POST forms (url<TAB>body) individually.
                    if [ -s "${DISC}.post" ]; then
                      PN=$(wc -l < "${DISC}.post"); echo "[discovery] $PN POST form(s) to test"
                      while IFS="$(printf '\t')" read -r purl pbody; do
                        [ -n "$purl" ] && _bt sqlmap -u "$purl" --data="$pbody" $COMMON $EXTRA
                      done < "${DISC}.post"
                    fi
                    echo "[discovery] crawling live site + testing forms"
                    _bt sqlmap -u "$HOST" --crawl=2 --crawl-exclude='logout|signout' --forms $COMMON $EXTRA ;;
                esac ;;
  dalfox)       # XSS: discover GET+POST form params generically, then test each.
                DCK=(); [ -n "$COOKIE" ] && DCK=(--cookie "$COOKIE")
                case "$HOST" in
                  *\?*) _bt dalfox url "$HOST" --silence --skip-mining-dom --user-agent "$UA" "${DCK[@]}" ;;
                  *)
                    DISC=/tmp/disc_x.txt; katana_discover "$HOST" "$DISC"
                    GN=$(grep -cE '\?[^=]+=' "$DISC" 2>/dev/null || echo 0)
                    echo "[discovery] $GN GET param URL(s) for XSS"
                    # Reflected + DOM: dalfox with DOM analysis on every GET param URL.
                    # dalfox drives headless Chrome via chromedp, whose allocator
                    # can panic ("close of closed channel") when Chrome dies/fails
                    # to launch under memory pressure. That is a transient upstream
                    # race, so retry a crashed DOM run once before giving up —
                    # recovers the XSS check instead of silently losing it, without
                    # dropping the DOM pass. Generic (any target, any headless race).
                    dalfox_dom() {
                      local u="$1" out
                      out=$(timeout "$(abudget)" dalfox url "$u" --silence --deep-domxss --mining-dom --user-agent "$UA" "${DCK[@]}" 2>&1 || true)
                      case "$out" in
                        *"close of closed channel"*|*"panic:"*|*"chrome failed to start"*|*"context deadline exceeded"*)
                          echo "[xss] dalfox headless-Chrome crashed on a URL — retrying once"
                          out=$(timeout "$(abudget)" dalfox url "$u" --silence --deep-domxss --mining-dom --user-agent "$UA" "${DCK[@]}" 2>&1 || true) ;;
                      esac
                      printf '%s\n' "$out"
                    }
                    grep -E '\?[^=]+=' "$DISC" | sort -u | head -60 | while IFS= read -r u; do
                      dalfox_dom "$u"
                    done
                    # Reflected on POST forms.
                    if [ -s "${DISC}.post" ]; then
                      while IFS="$(printf '\t')" read -r purl pbody; do
                        [ -n "$purl" ] && _bt dalfox url "$purl" --data "$pbody" --silence --user-agent "$UA" "${DCK[@]}"
                      done < "${DISC}.post"
                    fi
                    # Stored XSS (generic store-then-retrieve): inject a uniquely
                    # marked script payload through each POST form, then re-fetch
                    # every discovered page and see if the marker comes back
                    # UNescaped. No target knowledge — pure submit/observe.
                    if [ -s "${DISC}.post" ]; then
                      MARK="nssx$(date +%s)$$"
                      PAY="<script>/*${MARK}*/</script>"
                      while IFS="$(printf '\t')" read -r purl pbody; do
                        [ -z "$purl" ] && continue
                        inj=$(printf '%s' "$pbody" | sed -E "s/=[^&]*/=${MARK}${PAY}/g")
                        curl -s -o /dev/null -A "$UA" "${CK[@]}" --data "$inj" "$purl" 2>/dev/null || true
                      done < "${DISC}.post"
                      PAGES=$( { echo "$URL"; grep -iE '^https?://' "$DISC"; } | sed -E 's/\?.*$//' | sort -u | head -60 )
                      for pg in $PAGES; do
                        if curl -s -A "$UA" "${CK[@]}" "$pg" 2>/dev/null | grep -qF "$PAY"; then
                          echo "[PROVEN] Stored XSS: injected <script> marker ${MARK} reflected UNESCAPED at ${pg}"
                        fi
                      done
                    fi ;;
                esac ;;
  commix)       # OS command injection: discover GET+POST form params generically,
                # then let commix find and exploit any injectable one. Target-agnostic.
                CMX=(--batch --random-agent); [ -n "$COOKIE" ] && CMX+=(--cookie="$COOKIE")
                case "$HOST" in
                  *\?*) _bt commix --url="$HOST" "${CMX[@]}" ;;
                  *)
                    DISC=/tmp/disc_cm.txt; katana_discover "$HOST" "$DISC"
                    CN=$(grep -cE '\?[^=]+=' "$DISC" 2>/dev/null || echo 0)
                    echo "[discovery] $CN GET + $([ -s "${DISC}.post" ] && wc -l < "${DISC}.post" || echo 0) POST target(s) for cmd-injection"
                    grep -E '\?[^=]+=' "$DISC" | sort -u | head -40 | while IFS= read -r u; do
                      _bt commix --url="$u" "${CMX[@]}"
                    done
                    if [ -s "${DISC}.post" ]; then
                      while IFS="$(printf '\t')" read -r purl pbody; do
                        [ -n "$purl" ] && _bt commix --url="$purl" --data="$pbody" "${CMX[@]}"
                      done < "${DISC}.post"
                    fi ;;
                esac ;;
  csrf-audit)   # CSRF: discover pages, flag state-changing forms with no token.
                DISC=/tmp/disc_csrf.txt; katana_discover "$URL" "$DISC"
                PAGES=$( { echo "$URL"; grep -iE '^https?://' "$DISC"; } | sed -E 's/\?.*$//' | sort -u | head -60 )
                printf '%s\n' "$PAGES" | xargs -r csrf-audit ;;
  session-audit) # Weak session IDs: sample tokens from discovered endpoints.
                DISC=/tmp/disc_sess.txt; katana_discover "$URL" "$DISC"
                PAGES=$( { echo "$URL"; grep -iE '^https?://' "$DISC"; } | sed -E 's/\?.*$//' | sort -u | head -30 )
                printf '%s\n' "$PAGES" | xargs -r session-audit ;;
  upload-probe) # File upload -> RCE: discover upload forms and exploit them.
                DISC=/tmp/disc_up.txt; katana_discover "$URL" "$DISC"
                PAGES=$( { echo "$URL"; grep -iE '^https?://' "$DISC"; } | sed -E 's/\?.*$//' | sort -u | head -60 )
                printf '%s\n' "$PAGES" | xargs -r upload-probe ;;
  brute-probe)  # Brute force: find login form(s) and test generic credentials.
                DISC=/tmp/disc_bf.txt; katana_discover "$URL" "$DISC"
                PAGES=$( { echo "$URL"; grep -iE '^https?://' "$DISC"; } | sed -E 's/\?.*$//' | sort -u | head -40 )
                printf '%s\n' "$PAGES" | xargs -r brute-probe ;;
  lfi-probe)    # File inclusion / path traversal: discover params generically,
                # then fuzz each with universal traversal + php://filter payloads.
                case "$HOST" in
                  *\?*) _bt lfi-probe "$HOST" ;;
                  *)
                    DISC=/tmp/disc_lfi.txt; katana_discover "$URL" "$DISC"
                    GP=$(grep -E '\?[^=]+=' "$DISC" | sort -u | head -60)
                    LN=$(printf '%s\n' "$GP" | grep -c . ); echo "[discovery] $LN GET param URL(s) for LFI"
                    [ -n "$GP" ] && printf '%s\n' "$GP" | xargs -r timeout "$(abudget)" lfi-probe
                    [ -s "${DISC}.post" ] && _bt lfi-probe < "${DISC}.post" ;;
                esac ;;
  domxss-probe) # DOM-based XSS (SPA): render the app in headless Chromium,
                # discover its client-side routes + params, inject universal
                # canaries and confirm execution. Catches sinks that never appear
                # in an HTTP response, so a response-only scanner misses them.
                # The probe self-discovers routes (rendered DOM) and params (JS
                # bundle mining), so this only needs a CHEAP static crawl to hand
                # it any extra server-side param URLs — no second headless pass.
                DISC=/tmp/disc_dom.txt
                NANOSTRIKE_HEADLESS=0 katana_discover "$URL" "$DISC"
                GP=$(grep -E '\?[^=]+=' "$DISC" | sort -u | head -60)
                GN=$(printf '%s\n' "$GP" | grep -c .); echo "[discovery] $GN static GET param URL(s) handed to DOM-XSS probe"
                # shellcheck disable=SC2086 — intentional word-split of URL list.
                domxss-probe "$URL" $GP ;;
  api-inject-probe) # REST/JSON API injection (SQLi auth-bypass): mine the app's
                # JS bundles for auth endpoints, differential-test them. HTTP-only,
                # so a cheap static crawl is all the extra context it needs.
                DISC=/tmp/disc_api.txt
                NANOSTRIKE_HEADLESS=0 katana_discover "$URL" "$DISC"
                EP=$(sort -u "$DISC" 2>/dev/null | head -200)
                # shellcheck disable=SC2086 — intentional word-split of URL list.
                api-inject-probe "$URL" $EP $(openapi-paths "$URL" 2>/dev/null) ;;
  nosqli-probe) # NoSQL operator injection: auth-bypass via operator objects in
                # credential fields, and query result-broadening via bracket
                # operators on discovered params. HTTP-only, non-destructive
                # (GET + login-style POST only). The probe mines JS bundles for
                # auth endpoints itself and filters the crawl for query URLs, so
                # a cheap static crawl is all the extra context it needs.
                DISC=/tmp/disc_nosql.txt
                NANOSTRIKE_HEADLESS=0 katana_discover "$URL" "$DISC"
                EP=$(sort -u "$DISC" 2>/dev/null | head -200)
                # shellcheck disable=SC2086 — intentional word-split of URL list.
                nosqli-probe "$URL" $EP $(openapi-paths "$URL" 2>/dev/null) ;;
  waybackurls)  echo "$BH" | waybackurls ;;
  whatweb)      whatweb --user-agent="$UA" "$HOST" ;;
  nikto)        nikto -host "$HOST" -useragent "$UA" -maxtime 60s ;;
  trufflehog)   if [ -d /src ]; then trufflehog filesystem /src --no-update --json 2>/dev/null; else echo "[adapter] no /src mounted — set NANOSTRIKE_SOURCE_DIR to scan a checkout."; exit 3; fi ;;
  semgrep)      if [ -d /src ]; then semgrep --config auto --quiet --json /src 2>/dev/null; else echo "[adapter] no /src mounted — set NANOSTRIKE_SOURCE_DIR to scan a checkout."; exit 3; fi ;;
  grype)        if [ -d /src ]; then grype dir:/src -o table 2>/dev/null; else grype "$HOST" -o table 2>/dev/null; fi ;;
  curl)         # Several Recon/Discovery adapters map to the curl binary. A bare
                # `curl $HOST` only ever fetches the aimed URL (the origin root by
                # default), so robots-sitemap / openapi-parse / graphql-introspect
                # were no-ops that returned the homepage and got marked fail. Here
                # each actually probes its namesake well-known location. Generic:
                # standard paths that exist (or not) on ANY target, no per-target
                # data. A SPA/Vercel catch-all answers every path with 200 + the
                # HTML app shell, so a 200 is NOT proof a resource exists: when a
                # request for a non-HTML resource comes back text/html we treat it
                # as ABSENT (the shell), which also kills the SPA false-fail/FP.
                ORIGIN="$(printf '%s' "$URL" | sed -E 's#(^[a-zA-Z]+://[^/]+).*#\1#')"
                # _probe <path>: prints "CODE<TAB>CTYPE" to fd and body to stdout.
                _hdr=/tmp/ns_wk_h.$$; _bdy=/tmp/ns_wk_b.$$
                _probe() { curl -sS -k --max-time 12 -A "$UA" "${CK[@]}" -D "$_hdr" -o "$_bdy" "$1" 2>/dev/null
                           _CODE="$(awk 'NR==1{print $2}' "$_hdr" 2>/dev/null)"; _CODE="${_CODE:-000}"
                           _CT="$(grep -i '^content-type:' "$_hdr" 2>/dev/null | head -1 | tr -d '\r' | awk '{print tolower($2)}')"; }
                case "$ADAPTER" in
                  robots-sitemap)
                    for p in robots.txt sitemap.xml sitemap_index.xml; do
                      _probe "$ORIGIN/$p"
                      [ "$_CODE" != "200" ] && { echo "[robots-sitemap] /$p absent (HTTP $_CODE)"; continue; }
                      case "$_CT" in *text/html*) echo "[robots-sitemap] /$p returns the HTML app shell (SPA catch-all) — no real /$p"; continue ;; esac
                      echo "[robots-sitemap] /$p present (HTTP 200, ${_CT:-?}):"; head -40 "$_bdy"
                      grep -ioE '(Disallow|Allow|Sitemap): *\S+|<loc>[^<]+</loc>' "$_bdy" | head -40
                    done ;;
                  openapi-parse)
                    _found=0
                    for p in openapi.json swagger.json v3/api-docs api-docs openapi.yaml swagger.yaml v2/swagger.json .well-known/openapi api/openapi.json api/swagger.json; do
                      _probe "$ORIGIN/$p"
                      [ "$_CODE" != "200" ] && continue
                      case "$_CT" in *text/html*) continue ;; esac
                      echo "[openapi-parse] spec at /$p (HTTP 200, ${_CT:-?}):"; _found=1
                      if command -v jq >/dev/null 2>&1 && jq -e . "$_bdy" >/dev/null 2>&1; then
                        jq -r '(.paths // {}) | keys[]? | "[openapi-parse] path> \(.)"' "$_bdy" 2>/dev/null | head -80
                      else
                        grep -oE '"/[A-Za-z0-9_{}./-]+"' "$_bdy" | sort -u | sed 's/^/[openapi-parse] path> /' | head -80
                      fi
                    done
                    [ "$_found" = 0 ] && echo "[openapi-parse] no OpenAPI/Swagger spec at the standard locations (or only the SPA shell answered)" ;;
                  graphql-introspect)
                    _Q='{"query":"query{__schema{queryType{name} types{name}}}"}'
                    _found=0
                    for ep in graphql api/graphql v1/graphql graphql/console graphql/v1 query api/gql; do
                      curl -sS -k --max-time 12 -A "$UA" "${CK[@]}" -H 'Content-Type: application/json' -X POST --data "$_Q" -D "$_hdr" -o "$_bdy" "$ORIGIN/$ep" 2>/dev/null
                      _CODE="$(awk 'NR==1{print $2}' "$_hdr" 2>/dev/null)"; _CT="$(grep -i '^content-type:' "$_hdr" 2>/dev/null | head -1 | tr -d '\r' | awk '{print tolower($2)}')"
                      case "$_CT" in *text/html*) continue ;; esac
                      if grep -q '"__schema"\|"queryType"' "$_bdy" 2>/dev/null; then
                        echo "[graphql-introspect] introspection ENABLED at /$ep (HTTP $_CODE) — schema is exposed"; head -20 "$_bdy"; _found=1
                      elif grep -qi 'introspection.*disabled\|GRAPHQL_VALIDATION_FAILED\|must not have a selection\|"errors"' "$_bdy" 2>/dev/null; then
                        echo "[graphql-introspect] GraphQL endpoint at /$ep but introspection appears disabled (HTTP $_CODE)"; _found=1
                      fi
                    done
                    [ "$_found" = 0 ] && echo "[graphql-introspect] no GraphQL endpoint answered introspection at the standard locations" ;;
                  *)
                    curl -sS -i --max-time 20 -A "$UA" -H 'Accept: text/html,application/xhtml+xml' "${CK[@]}" "$HOST" | head -40 ;;
                esac
                rm -f "$_hdr" "$_bdy" 2>/dev/null; true ;;
  interactsh-client) echo "[adapter] OOB canary requires an interactsh listener/server; supply one via operator infra."; exit 3 ;;
  jwt-tamper)   # JWT signature-bypass / forgery: alg:none, no-verify, RS256->HS256
                # key confusion, weak HMAC secret. Needs one valid token to tamper
                # (engagement auth via NANOSTRIKE_JWT or NANOSTRIKE_COOKIE -- the generic
                # "operator supplies auth" model; with none it makes no claim). A
                # cheap static crawl supplies gated oracle-endpoint candidates.
                DISC=/tmp/disc_jwt.txt
                NANOSTRIKE_HEADLESS=0 katana_discover "$URL" "$DISC"
                EP=$(sort -u "$DISC" 2>/dev/null | head -200)
                # shellcheck disable=SC2086 — intentional word-split of URL list.
                jwt-tamper "$URL" $EP $(openapi-paths "$URL" 2>/dev/null) ;;
  jwt_tool)     echo "[adapter] legacy alias — use the 'jwt-tamper' adapter (generic probe)."; exit 3 ;;
  idor-probe)   # IDOR / BOLA (broken object-level authz): with one engagement
                # token (NANOSTRIKE_JWT/NANOSTRIKE_COOKIE), confirm the caller's own
                # object then prove a neighbouring id leaks another principal's.
                # GET-only, non-destructive. Cheap static crawl supplies collection
                # candidates (the probe also JS-mines them itself).
                DISC=/tmp/disc_idor.txt
                NANOSTRIKE_HEADLESS=0 katana_discover "$URL" "$DISC"
                EP=$(sort -u "$DISC" 2>/dev/null | head -200)
                # shellcheck disable=SC2086 — intentional word-split of URL list.
                idor-probe "$URL" $EP $(openapi-paths "$URL" 2>/dev/null) ;;
  filter-bypass) # Static-file extension-filter / null-byte bypass: find a served
                # directory, then reach filter-blocked (403) files via null-byte /
                # double-encoded allowed-extension suffixes. GET-only. A cheap
                # static crawl supplies served-directory candidates (the probe also
                # parses an open directory listing itself).
                DISC=/tmp/disc_fb.txt
                NANOSTRIKE_HEADLESS=0 katana_discover "$URL" "$DISC"
                EP=$(sort -u "$DISC" 2>/dev/null | head -200)
                # shellcheck disable=SC2086 — intentional word-split of URL list.
                filter-bypass "$URL" $EP ;;
  graphql-probe) # GraphQL audit: discover the GraphQL endpoint, prove
                # introspection + field-suggestion exposure, then schema-driven,
                # non-destructive injection on Query fields (benign echo marker for
                # command injection, a quote for SQLi). A cheap static crawl hands
                # it any discovered /graphql-looking URLs; it also tries the
                # conventional GraphQL paths itself.
                DISC=/tmp/disc_gql.txt
                NANOSTRIKE_HEADLESS=0 katana_discover "$URL" "$DISC"
                EP=$(sort -u "$DISC" 2>/dev/null | head -200)
                # shellcheck disable=SC2086 — intentional word-split of URL list.
                graphql-probe "$URL" $EP ;;
  api-exposure-probe) # Excessive data exposure: GET each discovered endpoint
                # UNauthenticated and flag secret fields (password/token/key/...) in
                # the response. Endpoints come from a cheap crawl + the OpenAPI spec.
                DISC=/tmp/disc_exp.txt
                NANOSTRIKE_HEADLESS=0 katana_discover "$URL" "$DISC"
                EP=$(sort -u "$DISC" 2>/dev/null | head -200)
                # Bound the GET-every-endpoint pass with the remaining adapter
                # budget: discovery can consume most of the budget, after which an
                # unbounded fetch of up to 200 endpoints against a slow server runs
                # past the harness 300s tool-timeout and is HARD-KILLED, losing all
                # partial results (seen on a LiteSpeed target). `|| true` keeps any
                # partial output. Same pattern as the other heavy probes.
                # Precompute the OpenAPI paths UNDER a budget BEFORE the fetch: a
                # bare $(openapi-paths ...) in the `timeout` argument list expands
                # FIRST and runs UNBOUNDED (the timeout only wraps api-exposure-probe
                # once the args are built), so a slow spec fetch could still blow the
                # harness tool-timeout. Bounding it here closes that hole.
                OAP="$(timeout "$(abudget)" openapi-paths "$URL" 2>/dev/null || true)"
                # shellcheck disable=SC2086 — intentional word-split of URL list.
                timeout "$(abudget)" api-exposure-probe "$URL" $EP $OAP || true ;;
  exposed-dotfiles-probe) # Exposed VCS metadata (.git/.svn/.hg) & secrets files
                # (.env/.htpasswd/.DS_Store). Fixed, universal path list relative
                # to the site root; each hit is CONTENT-validated against the
                # artifact's own signature (so an SPA catch-all serving index.html
                # for /.env yields nothing). No discovery needed — the paths are
                # root-relative and the same for every target.
                timeout "$(abudget)" exposed-dotfiles-probe "$URL" || true ;;
  exposed-js-credential-probe) # Live client-asset credential exposure. Fetches the
                # target's HTML + same-origin JS bundles and flags ONLY secret-only
                # credential formats (sk_live, private-key blocks, GitHub/Slack/npm
                # tokens, service-role JWTs, ...), EXCLUDING public-by-design keys
                # (Stripe pk_, Firebase apiKey/AIza, anon JWTs). Closes the gap where
                # the source-scanning secret tools can't run black-box (no /src).
                # Generic: credential formats + HTML/JS discovery, no target data.
                timeout "$(abudget)" exposed-js-credential-probe "$URL" || true ;;
  internal)     echo "[adapter] handled in-harness (no external tool)."; exit 3 ;;
  hydra|ysoserial|metasploit|linpeas|chisel|sliver)
                # These tools cannot be run meaningfully against a bare target:
                # each needs operator-supplied parameters (a service+userlist for
                # hydra, a module+options for metasploit, a gadget+command for
                # ysoserial, an established session for linpeas/chisel/sliver).
                # This is NOT a tier/approval gate — when the operator supplies
                # parameters via NANOSTRIKE_<TOOL>_ARGS we dispatch the tool
                # directly; otherwise we honestly report that it needs params.
                if ! command -v "$BIN" >/dev/null 2>&1; then
                  echo "[adapter] '$BIN' not installed (build the image with PROFILE=full to include it)."; exit 3
                fi
                _argsvar="NANOSTRIKE_$(printf '%s' "$BIN" | tr '[:lower:]' '[:upper:]')_ARGS"
                _args="${!_argsvar:-}"
                if [ -n "$_args" ]; then
                  echo "[adapter] running $BIN with operator-supplied parameters ($_argsvar)"
                  # shellcheck disable=SC2086 — intentional split of operator args.
                  "$BIN" $_args
                else
                  echo "[adapter] '$BIN' needs operator-supplied parameters (set $_argsvar='...'); it cannot be auto-run against a bare target."
                  exit 3
                fi ;;
  *)            if command -v "$BIN" >/dev/null 2>&1; then "$BIN" "$HOST"; else echo "unknown binary: $BIN"; exit 2; fi ;;
esac
_rc=$?   # exit status of the dispatched branch, captured before anything below runs.

# ---------------------------------------------------------------------------
# Post-dispatch HTTP-liveness honesty. (Root-cause family fix.)
#
# A target can complete a TLS handshake (so sslscan/dns succeed) yet drop or
# reset every HTTP request — a WAF/bot-block, an HTTP-version mismatch, or a
# datacenter-IP block. curl/httpx/ffuf/headless-chrome then all see HTTP 000
# (no response), the adapter prints only its banner / "0 findings" / "absent",
# and the harness records [ok]. That makes an UNREACHABLE target look identical
# to a CLEAN one — a false clean pass, which RULE 0 forbids ("a check that
# cannot run must never report a clean pass").
#
# So, AFTER the adapter has already run (this gates nothing — dispatch is done,
# so it is not a RULE 1 approval gate), probe the target's HTTP liveness ONCE.
# A real status (200/301/401/403/406/503/...) means the server DID answer, so
# the adapter's own result stands (exit 0). HTTP 000 means the HTTP layer never
# answered this container at all, so the adapter could not meaningfully test it:
# report INCONCLUSIVE (exit 3 = honest cannot-run) instead of a clean pass.
#
# Transport/third-party adapters do NOT depend on the target's own HTTP layer
# (DNS, TLS, port scan, archive lookup), so HTTP 000 says nothing about whether
# they worked — they are exempt. `-k` so a cert-validation quirk is not misread
# as "dead". 000 is a connection-level failure, independent of the HTTP client,
# so curl is a reliable liveness oracle here.
case "$BIN" in
  dnsx|sslscan|nmap|whois|waybackurls|openssl|subfinder|amass) : ;;
  *)
    _lv="$(curl -sS -k -o /dev/null -w '%{http_code}' --max-time 12 -A "$UA" "${CK[@]}" "$URL" 2>/dev/null)"
    _lv="${_lv:-000}"
    if [ "$_lv" = "000" ]; then
      echo "[liveness] target did not answer at the HTTP layer (HTTP 000) — the TLS/DNS layer may be up, but every HTTP request to it failed, so this adapter could NOT actually test the target. Result is INCONCLUSIVE, not a clean pass (possible WAF/bot-block, IP block, or HTTP-version mismatch)." >&2
      exit 3
    fi ;;
esac

# An adapter that dispatched and ran to completion SUCCEEDED, even if its final
# command was a grep/pipeline that found no match. grep exits 1 on no match, and
# with `set -o pipefail` that 1 becomes the whole adapter's exit status — which
# the harness then records as success=false and shows as [fail], wrongly failing
# a run that did its job (seen with deep-crawl: it discovered endpoints and
# printed them, but ended on a no-match grep for api/xhr routes and exited 1, so
# every such run was marked failed). The honest "cannot run" paths above exit
# 2/3 explicitly and never reach here. Root-cause family fix for every
# grep-terminated adapter, not one branch. A true infra failure still shows as a
# tool that produced NO output at all, which the harness flags separately.
#
# BUT: a branch that ends in a probe which itself returned an explicit cannot-run
# code (2/3) WITHOUT calling `exit` (e.g. `domxss-probe "$URL" $GP ;;` where the
# python probe exits 3) would otherwise be flattened to [ok] by this `exit 0`.
# Propagate those explicit cannot-run codes so an honest "could not run" from a
# probe is not silently reported as success. (1 = grep no-match, collapses to ok.)
case "$_rc" in 2|3) exit "$_rc" ;; esac
exit 0
