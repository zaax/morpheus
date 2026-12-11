#!/bin/sh
# Run the worker in the foreground for systems without a service manager. Restarts it when it exits (after an update
# the worker exits so the new release starts). Stop with Ctrl-C.
set -u
HOME_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export MORPHEUS_HOME="$HOME_DIR" PYTHONUNBUFFERED=1
trap 'exit 0' INT TERM
while :; do
  PY="$HOME_DIR/current/.venv/bin/python"
  [ -x "$PY" ] || { echo "no release installed - run scripts/bootstrap.sh first" >&2; exit 1; }
  (cd "$HOME_DIR" && "$PY" -I -u -m morpheus run)
  echo "worker exited ($?), restarting in 10s" >&2
  sleep 10
done
