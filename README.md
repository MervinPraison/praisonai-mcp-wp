# PraisonAI MCP (`praisonai-mcp`)

**100% Free & Open-Source (GPLv2+) Enterprise Model Context Protocol (MCP) Server for WordPress** by [Mervin Praison](https://praison.com/).

Turns any WordPress site into a zero-trust, enterprise-governed MCP server for **Claude.ai**, **Claude Desktop**, **Claude Code**, **ChatGPT**, **Grok / xAI**, **Cursor**, **VS Code / GitHub Copilot**, **Windsurf**, **Gemini CLI**, **n8n**, and **PraisonAI Agents** — with every enterprise security & governance feature unlocked for free.

## What Makes PraisonAI MCP Unique?

1. **Tamper-Evident Cryptographic Hash-Chained Audit Log**: Every MCP execution is linked via HMAC-SHA256 (`prev_hash` → `entry_hash`) with 1-click integrity verification in WP Admin and `wp praisonai-mcp verify-audit`.
2. **Universal `_dry_run: true` Simulation Mode**: Preview any mutating tool call through full RBAC, WordPress capabilities, and Prompt Injection Guard without touching the database.
3. **Anti-Tool-Poisoning SHA-256 Schema Fingerprints**: Deterministic SHA-256 hashes per tool definition (including imported WordPress 6.9+ Abilities API tools) to catch tool tampering.
4. **OAuth 2.1 + Refresh Token Replay Detection (Section 4.3.1)**: Mandatory PKCE (`S256`), RFC 9728/8414 discovery, DCR, CIMD (optional, off by default), token-family revocation on refresh replay, brute-force IP lockout, and `REDIRECT_HTTP_AUTHORIZATION` header support.
5. **10-Client Guided Onboarding Wizard + 1-Click Deep Links + Live 5-Point Self-Test**: 1-click Cursor & VS Code installers, complete Grok/xAI setup (Web, CLI, TOML, API), scoped permission presets, and live Security Posture Score (0–100, Grade A+).
6. **All Enterprise Governance 100% Free Forever**: Outbound DLP/PII masking, HITL approvals with admin email alerts, Prompt Injection Guard + `[UNTRUSTED_DATA]` markers, Read-Only & Drafts-Only Safe Modes, 72-Hour Undo Snapshots, Persistent Site Brand Voice Memory (`wordpress://site/brand-guidelines`), and bidirectional WordPress 6.9+ Abilities API + WP-CLI STDIO (`wp praisonai-mcp serve`).

## Key Features (All 100% Free)

- **Full MCP Protocol (`2025-06-18` / `2025-03-26` / `2024-11-05`)**: Streamable HTTP (`/wp-json/praisonai-mcp/v1/mcp`), SSE compatibility, WP-CLI STDIO (`wp praisonai-mcp serve`), Tools, Resources, Resource Templates, and Prompts.
- **Self-Hosted OAuth 2.1 Server**: Mandatory PKCE (`S256`), RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration (DCR), Client ID Metadata Documents (CIMD, optional, off by default), RFC 8707 Resource Indicators, RFC 7009 Revocation, Scoped Personal Access Tokens (PATs), and AI Agent Registry.
- **Enterprise Governance**:
  - Granular Per-Tool & Per-Role RBAC + WordPress core capability enforcement + Read-Only Safe Mode.
  - **DLP / PII Masking**: Automatically redacts emails, phone numbers, Luhn-verified credit cards, SSNs, Bearer tokens, and API secrets before data leaves WordPress.
  - **Human-in-the-Loop (HITL) Approval Queue**: Pauses high-risk mutations (post deletions, WooCommerce refunds, and allowlisted non-sensitive option updates) for explicit WP Admin approval.
  - **Prompt Injection Guard**: Detects injection payloads on input and wraps untrusted visitor content (comments/forms) in `[UNTRUSTED_DATA]` markers.
  - **72-Hour Undo / Rollback Snapshots**: Captures pre-mutation state automatically with 1-click rollback in WP Admin or via `snapshot_restore`.
  - **Rate Limiting, IP CIDR Filtering & Immutable Audit Trail** with CSV export.
- **Deep WordPress Ecosystem Tools**:
  - Core Content, CPTs, Taxonomies, Post Meta, Safe SSRF-checked Media Upload, HMAC-signed Expiring Draft Preview Links.
  - **Block-by-Block Gutenberg Editor** + automatic multi-plugin Cache Flushing.
  - **Unified SEO Suite**: Native **Praison AI SEO (`aiseo`)**, **Praison SEO WordPress (`seo-wordpress`)**, Yoast SEO, Rank Math, AIOSEO, SEOPress + on-page/bulk SEO audits.
  - **WooCommerce**, **Elementor**, **ACF**, **Contact Form 7 / WPForms / Gravity Forms / Fluent Forms**.
  - **Read-Only Governed REST API Proxy** (GET-only with administrative endpoints blocked) + **No Remote Site Administration** (plugin/theme/user-role administration excluded by design) + opt-in **WordPress 6.9+ Abilities API** bridge (off by default, REST-exposed `show_in_rest => true` abilities only).

## Quickstart

### Claude Desktop / Cursor / Windsurf / VS Code

```json
{
  "mcpServers": {
    "wordpress-praisonai": {
      "url": "https://your-site.com/wp-json/praisonai-mcp/v1/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_PERSONAL_ACCESS_TOKEN"
      }
    }
  }
}
```

### PraisonAI Python Agent

```python
from praisonaiagents import Agent, MCP

agent = Agent(
    instructions="Manage WordPress posts and optimize SEO safely.",
    tools=MCP(
        "https://your-site.com/wp-json/praisonai-mcp/v1/mcp",
        headers={"Authorization": "Bearer YOUR_PERSONAL_ACCESS_TOKEN"},
    ),
)
agent.start("Audit the SEO score of our latest 5 posts and suggest improvements")
```

### WP-CLI STDIO Transport

```bash
wp praisonai-mcp serve --user=admin
```

## Running Automated Tests

```bash
php tests/run-tests.php
```

## License

GPLv2 or later — free forever.
