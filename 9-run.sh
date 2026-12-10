#!/usr/bin/env bash
# One command to see the whole thing.
#
#   ./run.sh            the demo, and you approve or deny the held call
#   ./run.sh --auto     the demo with no prompts
#   ./run.sh --test     the test suite
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  echo "first run: creating .venv and installing the MCP SDK (about 30 seconds)"
  python3 -m venv .venv
  ./.venv/bin/pip install -q --upgrade pip
  ./.venv/bin/pip install -q -r requirements.txt
fi

case "${1:-}" in
  --test) exec ./.venv/bin/python -m pytest -q test_bouncer.py ;;
  *)      exec ./.venv/bin/python agent.py "$@" ;;
esac
