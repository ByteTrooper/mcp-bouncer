#!/usr/bin/env bash
# One command to see the whole thing.
#
#   bash run.sh            the demo, and you approve or deny each held call
#   bash run.sh --auto     the demo with no prompts
#   bash run.sh --ui       the company scenario: web UI and API on http://127.0.0.1:8080
#   bash run.sh --test     the test suite
set -euo pipefail
cd "$(dirname "$0")"

# A venv that exists but cannot import the SDK is worse than none: every later
# run dies with a confusing ImportError. Check it actually works, then rebuild.
if [ ! -x .venv/bin/python ] || ! ./.venv/bin/python -c 'import mcp' >/dev/null 2>&1; then
  echo "setting up .venv and installing the MCP SDK (about 30 seconds)"
  rm -rf .venv
  python3 -m venv .venv
  ./.venv/bin/pip install -q --upgrade pip
  ./.venv/bin/pip install -q -r requirements.txt
  ./.venv/bin/python -c 'import mcp' >/dev/null 2>&1 || {
    echo "install failed: check the network, or run python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt yourself" >&2
    exit 1
  }
fi

case "${1:-}" in
  --test) exec ./.venv/bin/python -m pytest -q test_bouncer.py test_company.py ;;
  --ui)   exec ./.venv/bin/python api.py ;;
  *)      exec ./.venv/bin/python agent.py "$@" ;;
esac
