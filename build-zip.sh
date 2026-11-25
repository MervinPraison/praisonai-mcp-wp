#!/bin/bash
#
# Build a clean WordPress.org Plugin Directory submission ZIP using .distignore.
#
# Usage:
#   ./build-zip.sh

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

VERSION=$(grep -m1 "Version:" praisonai-mcp.php | sed 's/.*Version:[[:space:]]*//' | tr -d '[:space:]')
if [[ -z "$VERSION" ]]; then
    echo "Error: Could not detect version from praisonai-mcp.php"
    exit 1
fi

SLUG="praisonai-mcp"
DIST_DIR="$SCRIPT_DIR/dist"
STAGE_DIR="$DIST_DIR/$SLUG"
ZIP_FILE="$DIST_DIR/${SLUG}-${VERSION}.zip"

echo "Building WordPress.org submission package: ${SLUG}-${VERSION}.zip"

rm -rf "$STAGE_DIR" "$ZIP_FILE"
mkdir -p "$STAGE_DIR"

# Sync plugin files strictly honoring .distignore
rsync -av --delete --exclude-from="$SCRIPT_DIR/.distignore" "$SCRIPT_DIR/" "$STAGE_DIR/" >/dev/null

# Verify zero hidden files or shell scripts leaked into package
HIDDEN_COUNT=$(find "$STAGE_DIR" -name '.*' | wc -l | tr -d ' ')
SH_COUNT=$(find "$STAGE_DIR" -name '*.sh' | wc -l | tr -d ' ')
if [[ "$HIDDEN_COUNT" -ne 0 ]] || [[ "$SH_COUNT" -ne 0 ]]; then
    echo "Error: Found hidden files ($HIDDEN_COUNT) or shell scripts ($SH_COUNT) in staged package!"
    exit 1
fi

(cd "$DIST_DIR" && zip -rq "$ZIP_FILE" "$SLUG")
rm -rf "$STAGE_DIR"

echo "Built clean package: $ZIP_FILE ($(du -h "$ZIP_FILE" | cut -f1))"
