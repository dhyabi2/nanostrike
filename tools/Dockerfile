# NanoStrike Arsenal — the offensive toolset, containerized.
#
# The harness dispatches tools directly; this image governs HOW they run: a
# disposable container with the arsenal tools installed.
#
# Default (lean, fast, Debian base — proves real execution end to end):
#   docker build -t nanostrike/arsenal:latest tools/
# Full (complete Kali arsenal — large):
#   docker build --build-arg BASE=kalilinux/kali-rolling --build-arg PROFILE=full \
#                -t nanostrike/arsenal:latest tools/
#
# Launched by the server with --cap-add NET_RAW --cap-add NET_ADMIN (what raw
# scanners need); NANOSTRIKE_ARSENAL_PRIVILEGED=1 adds --privileged. Resource
# ceilings + optional egress proxy are applied by the server (BPMN ExecTool).

ARG BASE=debian:stable-slim
FROM ${BASE}

ARG PROFILE=default
ENV DEBIAN_FRONTEND=noninteractive

# Lean, high-signal toolset available on both Debian and Kali.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget git jq dnsutils nmap openssl python3 python3-pip python3-venv golang-go \
      sslscan sqlmap \
 && rm -rf /var/lib/apt/lists/*

# Full Kali metapackages + heavy tools only when PROFILE=full (needs Kali BASE).
RUN if [ "$PROFILE" = "full" ]; then \
      apt-get update && apt-get install -y --no-install-recommends \
        sqlmap nikto hydra wfuzz whatweb sslscan masscan seclists \
        kali-tools-web kali-tools-information-gathering \
        kali-tools-vulnerability kali-tools-passwords kali-tools-exploitation \
      && rm -rf /var/lib/apt/lists/* ; \
    fi

# Go-based ProjectDiscovery + web tools used by the default (safe) adapters.
ENV GOBIN=/usr/local/bin GOPATH=/root/go GOFLAGS=-buildvcs=false
# Install each tool with retries and VERIFY it landed. A transient failure
# (network / OOM during the big nuclei build) must never silently ship a broken
# image, so the build fails loudly if any required binary is missing. GOBIN puts
# the binaries in /usr/local/bin, runnable by the non-root runtime user.
RUN set -eux; \
    for mod in \
      github.com/projectdiscovery/httpx/cmd/httpx@latest \
      github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
      github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
      github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest \
      github.com/projectdiscovery/katana/cmd/katana@latest \
      github.com/ffuf/ffuf/v2@latest \
      github.com/hahwul/dalfox/v2@latest \
      github.com/tomnomnom/waybackurls@latest ; do \
      n=0; until go install "$mod"; do n=$((n+1)); [ "$n" -ge 3 ] && exit 1; sleep 5; done ; \
    done ; \
    for b in httpx dnsx nuclei interactsh-client katana ffuf dalfox waybackurls ; do \
      command -v "$b" >/dev/null || { echo "MISSING BINARY: $b" >&2; exit 1; } ; \
    done ; \
    rm -rf /root/go/pkg /root/.cache 2>/dev/null || true

# Headless Chromium so katana can execute JavaScript and capture the XHR/fetch
# API endpoints that SPAs (Next.js, React) call at runtime — the endpoints a
# link-and-form crawler can never see. This is what lets the engine discover an
# API-backed injection point (e.g. a tracking lookup) without being told the URL.
# Install chromium and let its own Depends pull the right runtime libs (package
# names differ across Debian releases — e.g. libasound2 -> libasound2t64 on
# trixie — so don't pin them by hand).
RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium fonts-liberation \
 && rm -rf /var/lib/apt/lists/*
ENV KATANA_CHROME_PATH=/usr/bin/chromium

# Pre-install nuclei templates into a fixed, world-readable path so adapters
# never fetch ~10k templates from GitHub at run time (disposable containers
# otherwise re-download every run and time out). Runtime passes -t <dir> -duc.
RUN nuclei -ut -ud /opt/nuclei-templates 2>&1 | tail -3 ; \
    chmod -R a+rX /opt/nuclei-templates 2>/dev/null || true ; \
    echo "nuclei templates cached: $(find /opt/nuclei-templates -name '*.yaml' 2>/dev/null | wc -l)"

# Whitebox + supply-chain scanners (operate on a mounted /src or image).
RUN go install github.com/anchore/grype/cmd/grype@latest 2>/dev/null || true && \
    go install github.com/trufflesecurity/trufflehog/v3@latest 2>/dev/null || true && \
    rm -rf /root/go/pkg /root/.cache 2>/dev/null || true

# semgrep (static taint analysis) — isolated in its own venv so its transitive
# deps (notably `mcp`/`httpx[cli]`) never drop a Python `httpx` console script
# into /usr/local/bin and shadow the Go ProjectDiscovery httpx the adapters use.
RUN python3 -m venv /opt/semgrep-venv && \
    /opt/semgrep-venv/bin/pip install --no-cache-dir semgrep 2>/dev/null || true && \
    ln -sf /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep 2>/dev/null || true

# jwt_tool (ticarpi) — requires an operator-supplied token at run time.
RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/jwt_tool 2>/dev/null && \
    pip install --no-cache-dir --break-system-packages pycryptodomex termcolor cprint requests 2>/dev/null || true ; \
    printf '#!/bin/sh\nexec python3 /opt/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool && \
    chmod +x /usr/local/bin/jwt_tool || true

# commix — generic command-injection discovery + exploitation (any param/form/
# cookie/header). Target-agnostic, like sqlmap but for OS command injection.
RUN git clone --depth 1 https://github.com/commixproject/commix /opt/commix 2>/dev/null && \
    printf '#!/bin/sh\nexec python3 /opt/commix/commix.py "$@"\n' > /usr/local/bin/commix && \
    chmod +x /usr/local/bin/commix || true

# Real content-discovery wordlist so ffuf dir-bruteforce actually finds paths.
# Pull SecLists' well-known common.txt (~4.7k entries) at build; a 14-word stub
# is appended as a guaranteed fallback if the download is unavailable offline.
RUN ( curl -sSfL --max-time 60 \
        https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt \
        -o /usr/local/share/wordlist.txt 2>/dev/null \
      || curl -sSfL --max-time 60 \
        https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-words.txt \
        -o /usr/local/share/wordlist.txt 2>/dev/null \
      || : ) ; \
    printf 'admin\nlogin\napi\nrobots.txt\n.git/\n.env\nbackup\nconfig\ntest\nstatus\nhealth\nadmin.php\nindex.php\nwp-login.php\nadministrator\ndashboard\nwp-admin\nwp-login.php\nportal\nmanage\npanel\nauth/login\nuser/login\napi/admin\n' >> /usr/local/share/wordlist.txt ; \
    sort -u -o /usr/local/share/wordlist.txt /usr/local/share/wordlist.txt ; \
    echo "wordlist entries: $(wc -l < /usr/local/share/wordlist.txt)"

# trufflehog — the official installer is more reliable than `go install v3@`.
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
      | sh -s -- -b /usr/local/bin 2>/dev/null || true

# Reinstall ProjectDiscovery httpx LAST: the pip `mcp`/`httpx[cli]` dependency
# (pulled in by semgrep) drops a Python `httpx` console script into
# /usr/local/bin that otherwise shadows the Go scanner the adapters expect.
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    httpx -version 2>&1 | head -1 ; \
    rm -rf /root/go/pkg /root/.cache 2>/dev/null || true

COPY form-params.py /usr/local/bin/form-params
COPY lfi-probe.py /usr/local/bin/lfi-probe
COPY csrf-audit.py /usr/local/bin/csrf-audit
COPY session-audit.py /usr/local/bin/session-audit
COPY upload-probe.py /usr/local/bin/upload-probe
COPY brute-probe.py /usr/local/bin/brute-probe
COPY domxss-probe.py /usr/local/bin/domxss-probe
COPY api-inject-probe.py /usr/local/bin/api-inject-probe
COPY nosqli-probe.py /usr/local/bin/nosqli-probe
COPY jwt-tamper.py /usr/local/bin/jwt-tamper
COPY idor-probe.py /usr/local/bin/idor-probe
COPY filter-bypass.py /usr/local/bin/filter-bypass
COPY graphql-probe.py /usr/local/bin/graphql-probe
COPY openapi-paths.py /usr/local/bin/openapi-paths
COPY api-exposure-probe.py /usr/local/bin/api-exposure-probe
COPY exposed-dotfiles-probe.py /usr/local/bin/exposed-dotfiles-probe
COPY exposed-js-credential-probe.py /usr/local/bin/exposed-js-credential-probe
RUN chmod +x /usr/local/bin/form-params /usr/local/bin/lfi-probe \
      /usr/local/bin/csrf-audit /usr/local/bin/session-audit \
      /usr/local/bin/upload-probe /usr/local/bin/brute-probe \
      /usr/local/bin/domxss-probe /usr/local/bin/api-inject-probe \
      /usr/local/bin/nosqli-probe /usr/local/bin/jwt-tamper \
      /usr/local/bin/idor-probe /usr/local/bin/filter-bypass \
      /usr/local/bin/graphql-probe /usr/local/bin/openapi-paths \
      /usr/local/bin/api-exposure-probe /usr/local/bin/exposed-dotfiles-probe \
      /usr/local/bin/exposed-js-credential-probe
# Generic parameter-name wordlist for param-miner (fuzzes query-param NAMES, not
# paths). Stock common HTTP parameter names only — no target-specific data.
COPY param-names.txt /usr/local/share/param-names.txt
COPY run-tool.sh /usr/local/bin/run-tool
RUN chmod +x /usr/local/bin/run-tool

# Debian ships a system group named `operator`; reuse it (-g) so useradd succeeds.
RUN useradd -m -s /bin/bash -g operator runner
USER runner
WORKDIR /home/runner

ENTRYPOINT ["run-tool"]
CMD ["--help"]
