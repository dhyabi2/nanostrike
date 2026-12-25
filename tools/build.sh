#!/usr/bin/env bash
# Build the NanoStrike arsenal image.
#   ./tools/build.sh            # practical default toolset
#   ./tools/build.sh full       # full Kali metapackages (large, GBs)
set -euo pipefail
cd "$(dirname "$0")"

PROFILE="${1:-default}"
IMAGE="${NANOSTRIKE_ARSENAL_IMAGE:-nanostrike/arsenal:latest}"

if [ "$PROFILE" = "full" ]; then
  BASE="kalilinux/kali-rolling"
else
  BASE="debian:stable-slim"
fi

echo "building $IMAGE (profile: $PROFILE, base: $BASE) ..."
docker build --build-arg "PROFILE=$PROFILE" --build-arg "BASE=$BASE" -t "$IMAGE" .
echo "done. Test:  docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN $IMAGE run-tool httpx http-probe https://example.com"
