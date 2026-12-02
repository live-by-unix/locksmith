#!/bin/sh
# Locksmith GUI launcher — starts locksmith-core and opens the web dashboard.
# Works on Linux and macOS. Ctrl-C in this terminal stops the server.
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN=""
for c in "$DIR/locksmith-core" "$DIR/../locksmith-core" "$DIR/../../target/release/locksmith-core" "$DIR/../../target/debug/locksmith-core"; do
    [ -x "$c" ] && BIN="$c" && break
done
[ -n "$BIN" ] || { echo "locksmith-core binary not found next to this script" >&2; exit 1; }

PORT="${LOCKSMITH_GUI_PORT:-7845}"
ADDR="127.0.0.1:$PORT"

# Random API token for this session.
if command -v openssl >/dev/null 2>&1; then
    TOKEN=$(openssl rand -hex 16)
elif command -v uuidgen >/dev/null 2>&1; then
    TOKEN=$(uuidgen | tr -d '-' | tr 'A-F' 'a-f')
else
    TOKEN=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
fi

URL="http://$ADDR/?token=$TOKEN"
echo "Locksmith GUI: $URL"
echo "(keep this terminal open; Ctrl-C to stop)"

# Open the browser once the server has had a moment to bind.
( sleep 2
  if command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL"
  elif command -v open >/dev/null 2>&1; then open "$URL"
  else echo "Open $URL in your browser"; fi
) &

exec "$BIN" --api-addr "$ADDR" --api-token "$TOKEN" "$@"
