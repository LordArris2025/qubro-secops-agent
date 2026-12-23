#!/bin/bash
# Start the app and open it in Google Chrome when it is ready.
#   bash run.sh           live mode (Nebius + Tavily), dry-run
#   bash run.sh replay    no API calls, dry-run
# PORT, DRY_RUN can be overridden, e.g.  PORT=8001 bash run.sh
# Stop with Ctrl+C.
set -euo pipefail
cd "$(dirname "$0")"

PORT="${PORT:-8000}"
URL="http://localhost:$PORT"
case "${1:-live}" in
  live)   export REPLAY_MODE=false ;;
  replay) export REPLAY_MODE=true ;;
  *)      echo "usage: bash run.sh [live|replay]" >&2; exit 2 ;;
esac
export DRY_RUN="${DRY_RUN:-true}"

open_browser() {
  if command -v open >/dev/null 2>&1; then
    open -a "Google Chrome" "$URL" 2>/dev/null || open "$URL"
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$URL"
  else
    echo "Open $URL in your browser."
  fi
}

if curl -s -o /dev/null --max-time 1 "$URL/healthz"; then
  echo "A server is already running on port $PORT. Stop it first (Ctrl+C in its Terminal) to restart." >&2
  exit 1
fi

# Wait in the background until the server answers, then open the page once.
( for _ in $(seq 1 60); do
    sleep 0.5
    if curl -s -o /dev/null --max-time 1 "$URL/healthz"; then open_browser; exit 0; fi
  done
  echo "Server did not answer within 30 s; open $URL yourself." ) &

echo "Mode: REPLAY_MODE=$REPLAY_MODE DRY_RUN=$DRY_RUN   $URL"
exec python -m uvicorn app.main:app --port "$PORT"
