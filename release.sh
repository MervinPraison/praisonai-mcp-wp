#!/bin/bash
#
# Release script for PraisonAI MCP Server WordPress Plugin
# Mirrors ~/seo-wordpress/release.sh with added privacy email check, automated tests, and clean ZIP packaging.
#
# Usage:
#   ./release.sh           # Release current version (commit, tag, push, GitHub Release -> WordPress.org SVN)
#   ./release.sh --dry-run # Preview without making changes

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

DRY_RUN=false
if [[ "$1" == "--dry-run" ]]; then
    DRY_RUN=true
    echo "DRY RUN MODE - No changes will be made"
fi

# Privacy guard: ensure git user.email is NOT a personal email address
GIT_EMAIL=$(git config user.email || true)
if [[ -z "$GIT_EMAIL" ]] || [[ "$GIT_EMAIL" != *"@users.noreply.github.com"* && "$GIT_EMAIL" != *"@users.noreply.gitlab.com"* ]]; then
    echo "Error: git user.email ('$GIT_EMAIL') is not a GitHub/GitLab noreply address."
    echo "Configure repo-local privacy email first:"
    echo "  git config user.email '454862+MervinPraison@users.noreply.github.com'"
    exit 1
fi

# Auto-detect version from praisonai-mcp.php (single source of truth)
VERSION=$(grep -m1 "Version:" praisonai-mcp.php | sed 's/.*Version:[[:space:]]*//' | tr -d '[:space:]')
if [[ -z "$VERSION" ]]; then
    echo "Error: Could not detect version from praisonai-mcp.php"
    exit 1
fi

TAG="v$VERSION"
BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "main")

echo ""
echo "Releasing PraisonAI MCP Server"
echo "  Version: $VERSION"
echo "  Tag:     $TAG"
echo "  Branch:  $BRANCH"
echo "  Author:  $(git config user.name) <$GIT_EMAIL>"
echo ""

# 1. Lint PHP & JS and run automated test suite
echo "Running PHP lint, JS check, and automated tests..."
find . -maxdepth 4 -name '*.php' -not -path './dist/*' -not -path './vendor/*' -print0 | xargs -0 -n1 php -l >/dev/null
node --check assets/js/admin.js
php tests/run-tests.php

# 2. Build clean WordPress.org ZIP artifact
./build-zip.sh

# 3. Sync version to readme.txt
echo "Syncing version to readme.txt..."
if [[ "$DRY_RUN" == false ]]; then
    sed -i '' "s/^Stable tag:.*/Stable tag: $VERSION/" readme.txt
fi

# 4. Commit changes if any
if git diff --quiet && git diff --cached --quiet; then
    echo "No file changes to commit."
else
    echo "Committing changes..."
    if [[ "$DRY_RUN" == false ]]; then
        git add -A
        git commit -m "Release $TAG"
    fi
fi

# 5. Create tag & push to GitHub
echo "Creating tag $TAG and pushing to origin..."
if [[ "$DRY_RUN" == false ]]; then
    git tag -a "$TAG" -m "Release $TAG"
    git push origin "$BRANCH"
    git push origin "$TAG"
fi

# 6. Create GitHub release with clean ZIP attached
echo "Creating GitHub Release..."
if [[ "$DRY_RUN" == false ]] && command -v gh >/dev/null 2>&1; then
    gh release create "$TAG" \
        "dist/praisonai-mcp-${VERSION}.zip" \
        --title "PraisonAI MCP Server $TAG" \
        --notes "Release $TAG — 100% Free & Open-Source Enterprise WordPress MCP Server." \
        --latest
fi

echo ""
echo "Done: PraisonAI MCP Server $TAG"
echo "The GitHub Action will automatically deploy to WordPress.org SVN once SVN_USERNAME & SVN_PASSWORD secrets are configured."
