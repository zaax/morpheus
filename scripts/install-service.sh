#!/bin/sh
# Install and start the background service: launchd on macOS, systemd --user on Linux/WSL, else prints how to run in
# the foreground. Run scripts/bootstrap.sh first. Extra arguments go to `morpheus service install` (--manager ...).
set -eu
HOME_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PY="$HOME_DIR/current/.venv/bin/python"
[ -x "$PY" ] || { echo "no release installed - run scripts/bootstrap.sh first" >&2; exit 1; }
MORPHEUS_HOME="$HOME_DIR" exec "$PY" -I -m morpheus service install "$@"
