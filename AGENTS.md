# PraisonAI MCP Server - Agent Instructions

Instructions for AI agents working on `praisonai-mcp`.

## 1. Project Structure

```
praisonai-mcp-wp/
├── praisonai-mcp.php           # Main plugin file (single source of truth for Version)
├── uninstall.php               # Clean uninstall handler
├── readme.txt                  # WordPress.org readme
├── includes/                   # Core MCP server, OAuth 2.1, RBAC, DLP, HITL, Snapshots, Audit, CLI
│   └── tools/                  # Modular Tool_Provider implementations
├── admin/                      # WP Admin dashboard & OAuth consent UI
├── assets/                     # Vanilla CSS & JS (zero external CDN dependencies)
├── tests/                      # Standalone PHP test suite
└── .github/workflows/          # WordPress.org SVN deployment workflow
```

## 2. Version Management

**Single Source of Truth:** `praisonai-mcp.php` header `Version:` and `PRAISONAI_MCP_VERSION` constant.

## 3. Security & Coding Standards

- Every PHP file must guard direct access with `if ( ! defined( 'ABSPATH' ) ) { exit; }`.
- All custom SQL queries must use `$wpdb->prepare()` with typed placeholders.
- All WP Admin forms and AJAX handlers must check nonces (`check_admin_referer` / `check_ajax_referer`) AND capabilities (`current_user_can`).
- Never use `innerHTML`, `outerHTML`, `document.write`, `alert()`, `confirm()`, or `prompt()` in `assets/js/admin.js`.
- Never store plaintext OAuth tokens, PATs, or hardcoded secrets.
- Always run `php tests/run-tests.php` and `php -l` across all PHP files before committing.

## 4. Release Process

```bash
./release.sh --dry-run
./release.sh
```
