#!/bin/sh
# Refresh the bundled Retire.js vulnerability database used by web.audit (web.components.vulnerable_js_libraries).
# The file is downloaded at commit time and shipped offline; it is never fetched during a scan.
# Run from the repository root, review the diff, then commit.
set -eu
DEST="morpheus/tools/web_audit/data/jsrepository.json"
URL="https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository.json"
TMP="$(mktemp)"
curl -fsSL "$URL" -o "$TMP"
python3 -I -c "import json,sys; json.load(open(sys.argv[1]))" "$TMP"
mv "$TMP" "$DEST"
echo "updated $DEST ($(wc -c < "$DEST") bytes)"
