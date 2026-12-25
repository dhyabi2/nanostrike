#!/usr/bin/env bash
# NanoStrike launcher — builds the server (release) if needed, runs it, opens the UI.
set -euo pipefail
cd "$(dirname "$0")"

PORT="${NANOSTRIKE_PORT:-3333}"

if [ ! -f config/llm.json ] && [ -z "${NANOGPT_API_KEY:-}" ] && [ -z "${LLM_API_KEY:-}" ]; then
  echo "note: no LLM key found. Copy config/llm.example.json -> config/llm.json and add a key"
  echo "      for any OpenAI-compatible provider, set it in the Settings UI, or export LLM_API_KEY."
  echo "      The harness runs in deterministic fallback mode without one."
fi

if [ ! -x target/release/nanostrike ]; then
  echo "building release server..."
  cargo build --release
fi

URL="http://127.0.0.1:${PORT}"
( sleep 1.2; command -v open >/dev/null && open "$URL" || true ) &

echo "NanoStrike → ${URL}"
exec target/release/nanostrike
