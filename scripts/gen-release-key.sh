#!/bin/sh
# Create the encrypted release signing key (maintainers only). The passphrase comes from MORPHEUS_RELEASE_PASSPHRASE
# or is generated and printed once: store it in your password manager. On macOS it is also stored in the login
# Keychain (item morpheus-release), which scripts/release.sh reads as a convenience.
set -eu
HOME_DIR="$(cd "$(dirname "$0")/.." && pwd)"
KEY="${MORPHEUS_RELEASE_KEY:-$HOME/.config/morpheus/release_ed25519}"
if [ -f "$KEY" ]; then echo "key exists: $KEY"; exit 0; fi
cd "$HOME_DIR"
GENERATED=0
PASS="${MORPHEUS_RELEASE_PASSPHRASE:-}"
if [ -z "$PASS" ]; then PASS="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 40)"; GENERATED=1; fi
printf '%s\n' "$PASS" | env -u MORPHEUS_RELEASE_PASSPHRASE uv run --quiet python -m morpheus.update.sign \
  --passphrase-stdin genkey "$KEY" morpheus/update/release_pubkey.txt
if [ "$(uname -s)" = "Darwin" ] && command -v security >/dev/null 2>&1; then
  # via `security -i` (stdin) so the passphrase never appears on a command line
  printf 'add-generic-password -U -s morpheus-release -a %s -T "" -w %s\n' "$(id -un)" "$PASS" | security -i >/dev/null
  echo "passphrase stored in the login Keychain as morpheus-release"
elif [ "$GENERATED" = "1" ]; then
  echo "passphrase (shown once, store it safely; release.sh reads MORPHEUS_RELEASE_PASSPHRASE or prompts):"
  echo "$PASS"
fi
echo "commit morpheus/update/release_pubkey.txt (public key) - never the private key"
