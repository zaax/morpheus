#!/bin/sh
# Stop and remove the background service. Running jobs keep running in their own process groups.
set -eu
HOME_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PY="$HOME_DIR/current/.venv/bin/python"
[ -x "$PY" ] || { echo "no release installed" >&2; exit 1; }
MORPHEUS_HOME="$HOME_DIR" exec "$PY" -I -m morpheus service uninstall "$@"
