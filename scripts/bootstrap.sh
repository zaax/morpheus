#!/bin/sh
# Create the first release from the working tree: releases/<version>/ and the `current` symlink.
set -eu
HOME_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HOME_DIR"
UV="$(command -v uv || echo "$HOME/.local/bin/uv")"
VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' morpheus/__init__.py)"
[ -n "$VERSION" ] || { echo "cannot read version" >&2; exit 1; }
REL="releases/$VERSION"
if [ -d "$REL" ] && [ "${FORCE:-0}" != "1" ]; then
  echo "$REL already exists (bump the version, or FORCE=1 to rebuild it - stop the service first)" >&2
  exit 1
fi
mkdir -p releases state
TMP="releases/.tmp-$VERSION-$$"
rm -rf "$TMP"; mkdir -p "$TMP"
tar --exclude='__pycache__' --exclude='*.pyc' -cf - morpheus pyproject.toml uv.lock README.md .python-version | tar -xf - -C "$TMP"
rm -rf "$REL"
mv "$TMP" "$REL"
# dependencies only, no build backend; the package goes on sys.path via a .pth like the updater does
(cd "$REL" && "$UV" sync --frozen --no-dev --no-install-project --quiet)
SP="$(ls -d "$REL"/.venv/lib/python3.*/site-packages)"
echo "$(cd "$REL" && pwd -P)" > "$SP/_morpheus_release.pth"
MORPHEUS_HOME="$HOME_DIR" "$REL/.venv/bin/python" -I -m morpheus selfcheck
"$REL/.venv/bin/python" - "$REL" <<'PY'
import os, sys
tmp = ".current.tmp"
if os.path.lexists(tmp):
    os.unlink(tmp)
os.symlink(sys.argv[1], tmp)
os.replace(tmp, "current")
PY
echo "current -> $(readlink current)"
chmod 600 .env 2>/dev/null || true
