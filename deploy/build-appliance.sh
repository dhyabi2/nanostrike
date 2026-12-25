#!/usr/bin/env bash
# Build an OFFLINE, portable NanoStrike bundle: the server + arsenal images saved to
# a tarball plus everything needed to run them on any Docker host, including an
# air-gapped one. The result is a single directory (and .tgz) you can copy to a
# VM, a laptop, or an isolated network and bring up with one command.
#
#   ./deploy/build-appliance.sh
#   scp deploy/dist/nanostrike-bundle.tgz operator@host:
#   # on the host:
#   tar xzf nanostrike-bundle.tgz && cd nanostrike-bundle && ./run.sh
#
# This packages the product so it "runs in any place" without rebuilding from
# source and without pulling from a registry.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/deploy/dist"
BUNDLE="$DIST/nanostrike-bundle"
SERVER_IMG="nanostrike/server:latest"
ARSENAL_IMG="nanostrike/arsenal:latest"

echo "==> Building images (server + arsenal)"
docker compose -f "$ROOT/docker-compose.yml" build server
docker compose -f "$ROOT/docker-compose.yml" --profile build build arsenal

echo "==> Assembling bundle at $BUNDLE"
rm -rf "$BUNDLE"
mkdir -p "$BUNDLE"

echo "==> Saving images to a portable tar (this is the large step)"
docker save "$SERVER_IMG" "$ARSENAL_IMG" | gzip > "$BUNDLE/images.tar.gz"

# Compose file + a thin launcher. We ship a compose that LOADS the saved images
# rather than building, so the target host needs no source and no registry.
cp "$ROOT/docker-compose.yml" "$BUNDLE/docker-compose.yml"
cp -a "$ROOT/deploy" "$BUNDLE/deploy"

cat > "$BUNDLE/run.sh" <<'LAUNCH'
#!/usr/bin/env bash
# Load the bundled images and start the NanoStrike control plane. Works offline.
set -euo pipefail
cd "$(dirname "$0")"
echo "==> Loading images (offline)"
gunzip -c images.tar.gz | docker load
mkdir -p config audit
echo "==> Starting control plane on :3333 (auth auto-enabled; token -> config/security.json)"
echo "    For TLS:  NANOSTRIKE_DOMAIN=your.host docker compose --profile tls up -d caddy server"
docker compose up -d server
echo
echo "==> Up. Bearer token:"
( sleep 2; docker compose logs server 2>/dev/null | grep -A2 '\[auth\] generated' || true )
echo "    (also saved in ./config/security.json)"
echo "    Open http://<host>:3333  — paste the token at the login prompt."
LAUNCH
chmod +x "$BUNDLE/run.sh"

cat > "$BUNDLE/README.txt" <<'TXT'
NanoStrike offline bundle
======================
Prereqs on the target host: Docker Engine + the compose plugin, and a Docker
socket the server can use to spawn arsenal containers.

  ./run.sh                 # loads images, starts the server on :3333

The server requires a bearer token (auth is on by default because it binds all
interfaces). The token is printed by run.sh and saved to config/security.json.
Set your own first by exporting NANOSTRIKE_API_TOKEN before run.sh, or editing the
compose environment.

LLM key: set NANOGPT_API_KEY in the compose environment, mount config/llm.json,
or paste it into the in-app Settings screen after logging in.

TLS: NANOSTRIKE_DOMAIN=your.host docker compose --profile tls up -d caddy server
TXT

echo "==> Compressing bundle"
mkdir -p "$DIST"
tar czf "$DIST/nanostrike-bundle.tgz" -C "$DIST" nanostrike-bundle

echo
echo "Done:"
echo "  dir:    $BUNDLE"
echo "  tar:    $DIST/nanostrike-bundle.tgz"
echo "Copy the .tgz anywhere with Docker and run ./run.sh inside it."
