#!/bin/sh
# Build, sign and publish a release to GitHub Releases.
# Usage: scripts/release.sh <version> [--notes "text"] [--no-upload] [--allow-dirty]
set -eu
HOME_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HOME_DIR"
RELEASE_CONFIG="${MORPHEUS_RELEASE_CONFIG:-$HOME/.config/morpheus/release.env}"
# shellcheck disable=SC1090
[ -f "$RELEASE_CONFIG" ] && . "$RELEASE_CONFIG"
VERSION="${1:-}"; shift || true
NOTES=""; UPLOAD=1; DIRTY_OK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --notes) NOTES="$2"; shift 2 ;;
    --no-upload) UPLOAD=0; shift ;;
    --allow-dirty) DIRTY_OK=1; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "usage: $0 <x.y.z> [--notes text] [--no-upload] [--allow-dirty]" >&2; exit 2; }
KEY="${MORPHEUS_RELEASE_KEY:-$HOME/.config/morpheus/release_ed25519}"
[ -f "$KEY" ] || { echo "no signing key at $KEY - run scripts/gen-release-key.sh" >&2; exit 1; }
PKG_V="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' morpheus/__init__.py)"
PRJ_V="$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -1)"
[ "$PKG_V" = "$VERSION" ] && [ "$PRJ_V" = "$VERSION" ] || {
  echo "version mismatch: morpheus/__init__.py=$PKG_V pyproject.toml=$PRJ_V, wanted $VERSION (bump both, run uv lock)" >&2; exit 1; }
UV="$(command -v uv || echo "$HOME/.local/bin/uv")"
"$UV" lock --check --quiet || { echo "uv.lock out of date - run uv lock" >&2; exit 1; }
# only what a worker needs to install and run itself
FILES="morpheus pyproject.toml uv.lock .python-version README.md LICENSE service .env.example scripts/bootstrap.sh
  scripts/install-service.sh scripts/uninstall-service.sh scripts/run-foreground.sh"
for f in $FILES; do [ -e "$f" ] || { echo "missing release file $f" >&2; exit 1; }; done
if [ "$DIRTY_OK" != "1" ] && [ -n "$(git status --porcelain -- $FILES 2>/dev/null)" ]; then
  echo "uncommitted changes in the release files - commit first (or --allow-dirty for a test build)" >&2; exit 1
fi
grep -q "ENCRYPTED PRIVATE KEY" "$KEY" || { echo "$KEY is not encrypted - run: uv run python -m morpheus.update.sign encrypt $KEY" >&2; exit 1; }
PASS="${MORPHEUS_RELEASE_PASSPHRASE:-}"
# optional macOS convenience: the login Keychain item morpheus-release
if [ -z "$PASS" ] && [ "$(uname -s)" = "Darwin" ] && command -v security >/dev/null 2>&1; then
  PASS="$(security find-generic-password -s morpheus-release -a "$(id -un)" -w 2>/dev/null || true)"
fi
if [ -z "$PASS" ] && [ -t 0 ]; then
  printf "release key passphrase: " >&2; stty -echo; IFS= read -r PASS || true; stty echo; echo >&2
fi
[ -n "$PASS" ] || { echo "no release key passphrase (MORPHEUS_RELEASE_PASSPHRASE or a terminal prompt)" >&2; exit 1; }

OUT="dist/$VERSION"
STAGE="dist/.stage-$VERSION"
rm -rf "$OUT" "$STAGE"; mkdir -p "$OUT" "$STAGE"
tar --exclude='__pycache__' --exclude='*.pyc' --exclude='.DS_Store' -cf - $FILES | tar -xf - -C "$STAGE"
TARBALL="$OUT/morpheus-$VERSION.tar.gz"
if [ "$(uname -s)" = "Darwin" ]; then
  COPYFILE_DISABLE=1 tar --no-mac-metadata -czf "$TARBALL" -C "$STAGE" $FILES   # no AppleDouble files
else
  tar -czf "$TARBALL" -C "$STAGE" $FILES
fi
rm -rf "$STAGE"
if command -v sha256sum >/dev/null 2>&1; then SHA="$(sha256sum "$TARBALL" | cut -d' ' -f1)"
else SHA="$(shasum -a 256 "$TARBALL" | cut -d' ' -f1)"; fi
SIZE="$(wc -c < "$TARBALL" | tr -d ' ')"
# passphrase via stdin (printf is a shell builtin): never on a command line or in a child's environment
printf '%s\n' "$PASS" | env -u MORPHEUS_RELEASE_PASSPHRASE "$UV" run --quiet python -m morpheus.update.sign \
  --passphrase-stdin manifest "$KEY" "$OUT/manifest.json" "$VERSION" "$SHA" "$SIZE" "$NOTES" \
  >/dev/null || { echo "signing failed" >&2; exit 1; }
PASS=""
echo "built $TARBALL"
echo "sha256 $SHA"
if [ "$UPLOAD" != "1" ]; then echo "upload skipped (--no-upload)"; exit 0; fi
REPO="${MORPHEUS_RELEASE_REPO:-zaax/morpheus}"
TAG="v$VERSION"
command -v gh >/dev/null 2>&1 || { echo "gh CLI not installed" >&2; exit 1; }
gh repo view "$REPO" --json name >/dev/null || { echo "repo $REPO not found or gh not logged in" >&2; exit 1; }
if gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
  gh release upload "$TAG" "$TARBALL" "$OUT/manifest.json" --repo "$REPO" --clobber
else
  gh release create "$TAG" "$TARBALL" "$OUT/manifest.json" --repo "$REPO" --title "$TAG" \
    --notes "${NOTES:-Morpheus $VERSION}" --target "$(git rev-parse HEAD)"
fi
echo "https://github.com/$REPO/releases/tag/$TAG"
