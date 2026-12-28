=== PraisonAI MCP ===
Contributors: mervinpraison
Tags: mcp, model context protocol, ai, oauth, woocommerce
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.8
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

100% free open-source MCP server for WordPress with OAuth 2.1, DLP masking, HITL approvals, 72h undo, and hash-chained audit logs.

== Description ==

**PraisonAI MCP (`praisonai-mcp`)** turns any WordPress site into a zero-trust, enterprise-grade **Model Context Protocol (MCP)** server — completely free and open source under GPLv2+, with zero paywalls and no external SaaS gateway required.

Connect AI assistants and coding agents — including **Claude.ai**, **Claude Desktop**, **Claude Code**, **ChatGPT**, **Grok / xAI**, **Cursor**, **VS Code / GitHub Copilot**, **Windsurf**, **Gemini CLI**, **n8n**, and **PraisonAI Agents** — directly to your WordPress site with strict security and governance controls.

= Key capabilities (100% free & self-hosted) =

**PraisonAI MCP** includes the following on your own WordPress host (no PraisonAI cloud account required):

1. **Tamper-Evident HMAC-SHA256 Hash-Chained Audit Log**: Every MCP execution is cryptographically linked (`prev_hash` → `entry_hash`) with 1-click integrity verification in WP Admin and WP-CLI (`wp praisonai-mcp verify-audit`).
2. **Universal `_dry_run: true` Simulation Mode**: Preview any mutating tool call through full RBAC, WordPress capabilities, and Prompt Injection Guard without touching the database.
3. **Anti-Tool-Poisoning SHA-256 Fingerprints**: Deterministic SHA-256 hashes per tool definition (including imported WordPress 6.9+ Abilities API tools) to detect unexpected tool schema tampering.
4. **Full Self-Hosted OAuth 2.1 + Replay Detection**: Mandatory PKCE (`S256`), RFC 9728/8414 discovery, DCR, optional CIMD (off by default), OAuth 2.1 Section 4.3.1 refresh-token family revocation on replay, brute-force IP lockout, and `REDIRECT_HTTP_AUTHORIZATION` header resilience.
5. **10-Client Guided Onboarding Wizard + Live 5-Point Self-Test**: 1-click Cursor & VS Code deep-link installers, Grok / xAI Web+CLI+API support, scoped permission presets, live Security Posture Score (0–100), and built-in MCP Playground.
6. **Complete Enterprise Governance Free Forever**: Outbound DLP/PII masking, Human-in-the-Loop (HITL) approval queue, Prompt Injection Guard with `[UNTRUSTED_DATA]` markers, Read-Only & Drafts-Only Safe Modes, 72-Hour Undo Rollback Snapshots, Persistent Site Brand Voice Memory (`wordpress://site/brand-guidelines`), and bidirectional WordPress 6.9+ Abilities API + WP-CLI STDIO (`wp praisonai-mcp serve`).

= Effortless 10-Client Integration & Onboarding =

* **Guided 3-Step Connect AI Wizard**: Select your AI client, pick a permission preset (`Read-Only Analyst`, `Content & SEO Editor`, `WooCommerce Manager`, or `Governed Editorial & Ops`), mint a scoped token, and copy ready-to-use configs — including 1-click install deep links for Cursor and VS Code and complete setup for Grok / xAI, Claude, ChatGPT, Windsurf, Gemini CLI, and PraisonAI.
* **Live 5-Point Connection Self-Test**: Verifies REST reachability, pretty permalinks, OAuth 2.1 RFC 9728 discovery, `Authorization` header passthrough, and live MCP JSON-RPC `initialize` + `tools/list` handshakes right inside WP Admin.
* **Built-In MCP Playground**: Test JSON-RPC 2.0 requests and `_dry_run: true` simulations directly from your dashboard.

= Enterprise Security & Governance (100% Free) =

* **Self-Hosted OAuth 2.1 Server**: Mandatory PKCE (`S256`), RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`), RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration (DCR), optional Client ID Metadata Documents (CIMD, off by default), RFC 8707 Resource Indicators, RFC 7009 Token Revocation, and OAuth 2.1 Refresh Token Replay Detection.
* **No Remote Site Administration**: Plugin activation/deactivation, theme switching, user role/account mutations, and mutating REST proxy writes are excluded by design — remote MCP access stays focused on content, blocks, WooCommerce, SEO, forms, cache flushing, read-only diagnostics, and a strict allowlist of 17 non-sensitive display/editorial options.
* **Scoped Personal Access Tokens (PATs) & AI Agent Registry**: Tokens are SHA-256 hashed at rest, always expire, and revoke automatically on user logout, password reset, deletion, or role change.
* **Granular Role-Based Access Control (RBAC)**: Toggle individual MCP tools globally or per WordPress role, backed by WordPress core capabilities, **Read-Only Safe Mode**, **Drafts-Only Safe Mode**, and anti-tool-poisoning SHA-256 schema fingerprints.
* **DLP / PII Masking Engine**: Automatically masks emails, phone numbers, Luhn-verified credit cards, SSNs, Bearer tokens, and API secrets before outbound payloads reach AI models.
* **Human-in-the-Loop (HITL) Approval Queue**: Pause high-risk actions (post deletions, WooCommerce refunds, non-sensitive option updates) for explicit administrator approval with optional admin email alerts.
* **Prompt Injection & Payload Guard**: Blocks prompt/PHP injection payloads on input and wraps untrusted visitor content (comments, form entries) in `[UNTRUSTED_DATA]` boundary markers.
* **72-Hour Undo / Rollback Snapshots**: Automatically captures pre-change snapshots before mutations so you can undo any AI edit in one click or via `snapshot_restore`.
* **Tamper-Evident Cryptographic Audit Chain**: Every audit record is linked via an HMAC-SHA256 hash chain verifiable in WP Admin or via `wp praisonai-mcp verify-audit`, with CSV export.
* **Rate Limiting, Brute-Force Lockout & IP CIDR Filtering**: Per-client rate limits, automatic temporary IP lockout on failed auth attempts, strict CORS origin allowlists, and JSON payload size DoS caps.

= Full MCP Protocol & WordPress Ecosystem Tools =

* **Streamable HTTP & WP-CLI STDIO Transports**: Full MCP specification support for Tools, Resources (`wordpress://...`), Resource Templates, and Prompts, plus `wp praisonai-mcp serve`.
* **WordPress 6.9+ Abilities API Bridge**: Optional (off by default); when enabled by an administrator, imports only REST-exposed (`show_in_rest => true`) WordPress core/plugin Abilities as governed MCP tools with strict capability and HITL checks. Exporting MCP tools back into Abilities is also optional and off by default.
* **Block-by-Block Gutenberg Editor**: Parse, update, insert, and delete individual Gutenberg blocks without rewriting whole pages, with automatic multi-plugin cache flushing and HMAC-signed expiring draft preview links.
* **Site Brand Voice & AI Guidelines**: Persistent editorial guidelines shared with every connected AI client via `initialize.instructions` and `wordpress://site/brand-guidelines`.
* **Unified Multi-Plugin SEO Suite**: First-class native integration for **Praison AI SEO (`aiseo`)**, **Praison SEO WordPress (`seo-wordpress`)**, **Yoast SEO**, **Rank Math**, **AIOSEO**, and **SEOPress** — plus automated on-page and bulk SEO audits.
* **WooCommerce**: Products, bulk price adjustments, orders, status updates, HITL-gated refunds, coupons, and store analytics.
* **Page Builders, ACF & Forms**: Elementor surgical widget editing, Advanced Custom Fields (ACF), Contact Form 7, WPForms, Gravity Forms, and Fluent Forms.
* **Read-Only Governed REST API Proxy & Safe Developer Tools**: Policy-controlled read-only `GET` REST discovery/invocation (administrative endpoints blocked), post revisions, WP-Cron inspection, read-only DB table overview, and optional opt-in (disabled by default) DLP-masked `debug.log` tailing.

== External services ==

PraisonAI MCP Server is 100% self-hosted and does **not** send site usage, analytics, or telemetry to PraisonAI or any third-party service. All OAuth tokens, snapshots, and audit logs stay in your own WordPress database. Outbound HTTP requests occur **only** in the two explicit, user-initiated cases below:

1. **OAuth 2.1 Client ID Metadata Documents (CIMD)** — **disabled by default**. Only when a site administrator explicitly enables CIMD under **PraisonAI MCP → Security** and signs in to authorize an OAuth client whose `client_id` is an `https://` URL will WordPress issue a standard HTTP `GET` request (no redirects, 64 KB cap, strict SSRF protection) to that client’s metadata JSON URL.
   * **Data transmitted**: Standard HTTP `GET` request headers only (your server’s IP address and the WordPress default `User-Agent`). No WordPress user data, site content, credentials, or telemetry are sent.
   * **Third-party terms & privacy**: The target host is selected by the connecting OAuth client and approved by the site administrator; use of that host is governed by the respective third-party provider’s own terms of service and privacy policy.
2. **Media Sideloading (`upload_media_from_url`)** — **only on explicit tool call** by an authenticated, authorized user with media upload permissions. WordPress issues a standard HTTP `GET` request (up to 2 HTTPS-only SSRF-revalidated redirects, strict SSRF checks, MIME allowlist, 10 MB cap) to download the requested public `https://` image or document URL into the WordPress Media Library.
   * **Data transmitted**: Standard HTTP `GET` request headers only (your server’s IP address and the WordPress default `User-Agent`). No WordPress user data or credentials are sent.
   * **Third-party terms & privacy**: The target media URL is chosen explicitly by the authorized caller; access to that URL is governed by the target host’s terms of service and privacy policy.

== Installation ==

1. Upload the `praisonai-mcp` folder to `/wp-content/plugins/` or install via **Plugins → Add New → Upload Plugin**.
2. Activate the plugin through the **Plugins** menu in WordPress.
3. Open **PraisonAI MCP** in your WordPress Admin sidebar and follow the 3-step **Connect AI** wizard (pick a client → choose a permission preset → run the live self-test).

== Frequently Asked Questions ==

= Is any feature paywalled or locked behind a Pro tier? =

No. Every single feature — including OAuth 2.1, DLP/PII masking, HITL approvals, Prompt Injection Guard, Tamper-Evident Audit Hash Chains, 72-hour Undo Snapshots, WooCommerce, Elementor, SEO, and Governed REST API — is 100% free and GPLv2+ open source.

= How do I connect Claude, ChatGPT, Grok, Cursor, or VS Code? =

Open **PraisonAI MCP → Connect AI** in WordPress Admin, select your AI client card, choose a permission preset, click **Generate Scoped Token & Pre-Fill All Configs** (or use automatic OAuth 2.1 for Claude.ai, ChatGPT, and Grok Connectors), and click **Run Live Self-Test** to verify your connection.

= Does it work with Praison SEO WordPress and Praison AI SEO? =

Yes. `praisonai-mcp` automatically detects and integrates natively with `aiseo` (`_aiseo_*` meta keys) and `seo-wordpress` (`zeo_*` meta keys), as well as Yoast SEO, Rank Math, AIOSEO, and SEOPress.

== Screenshots ==

1. Connect AI 3-Step Onboarding Wizard with 10-client selector (Claude, ChatGPT, Grok, Cursor, VS Code, Windsurf, Gemini CLI, PraisonAI) and Live 5-Point Self-Test.
2. Tools & RBAC Governance Matrix with module filters, SHA-256 anti-poisoning fingerprints, and Human-in-the-Loop toggles.
3. Security Posture Audit (0-100 Score & Grade A+) with DLP Masking, Prompt Injection Guard, Brute-Force Lockout, and Brand Voice Memory.
4. Tamper-Evident HMAC-SHA256 Hash-Chained Audit Log with 1-click integrity verification and CSV export.
5. Interactive JSON-RPC 2.0 MCP Playground with Tool Picker and Dry-Run simulation.

== Changelog ==

= 1.0.8 =
* **OAuth Consent, Token & Revocation Hardening**: Guarded all `$_GET` and `$_POST` scalar/integer reads in `Admin` with `is_scalar()` checks (preventing PHP 8 `TypeError` on array query params like `?resource[]=a`), strictly validated and canonicalized RFC 8707 `resource` on consent, token, and refresh endpoints (rejecting `javascript:` and malformed targets with `400`), stripped CR/LF/NUL bytes prior to consent redirects, added brute-force lockout protection and paired access-token revocation on `/oauth/revoke`, and scoped `remove_user_from_blog` token revocation to the target Multisite blog table.
* **CPT Scope Guards, Safe Mode & SSRF Hardening**: Added a shared CPT access guard across core content, Gutenberg block, resource, and snapshot restore paths (blocking FSE templates, WooCommerce orders/coupons, forms, and ACF field-group CPTs, and requiring `mcp:woocommerce` scope for `product` access/restore), enforced Drafts-Only Safe Mode on `woo_update_order_status`, excluded sub-site tables for non-super-admins on Multisite blog 1 in `db_list_tables`, extended REST security headers across all `/praisonai-mcp/v1/*` routes, sanitized HTTP request headers and reflected error identifiers, and blocked IPv6 6to4 (`2002::/16`) and Teredo (`2001::/32`) SSRF transition CIDRs.
* **WPCS & Plugin Check Cleanliness**: Resolved all remaining short ternaries, Yoda conditions, and bare `phpcs:ignore` comments with zero `InputNotSanitized` suppressions.

= 1.0.7 =
* **Strict OAuth & Admin Input Sanitization**: Sanitized OAuth `resource` (`sanitize_text_field()` + `esc_url_raw()`, storing only the validated canonical MCP endpoint URL), sanitized OAuth `redirect_uri` and RBAC `role_modes` early at input boundaries, and removed all `InputNotSanitized` PHPCS suppressions across the plugin.

= 1.0.6 =
* **Zero `__return_true` REST Routes**: Replaced `'__return_true'` callbacks on all 6 OAuth 2.1 discovery, authorization, registration, token, and revocation REST routes with dedicated `permission_callback` methods (`check_oauth_public_permissions()` and `check_dcr_permissions()`) enforcing server enabled state, OAuth 2.1 toggle, DCR toggle, and IP access rules before route handlers run.
* **Upload Staging & Documentation Polish**: Guaranteed temporary media file cleanup in `upload_media_from_url()` even on staging errors or exceptions, and aligned `README.md` and code comments with MCP `2025-11-25` Streamable HTTP transport.

= 1.0.5 =
* **MCP `2025-11-25` Streamable HTTP & OAuth 2.1 Conformance**: Added `2025-11-25` protocol support alongside `2025-06-18`, enforced `405 Method Not Allowed` on `GET /mcp`, returned 0-byte `202`/`204` responses for JSON-RPC notifications, validated `MCP-Protocol-Version` headers, added RFC 7591 `client_secret_expires_at` on confidential DCR responses, enforced RFC 8707 `resource` indicator validation, and emitted `403` `WWW-Authenticate` `insufficient_scope` step-up headers when a valid token lacks required tool scopes.
* **Security, Parsing & Scope Hardening**: Added a pre-auth JSON payload size DoS guard before body parsing, enforced strict scalar and integer argument parsing across all MCP tools, added a `comment_type` guard on `moderate_comment`, matched OAuth consent screen scopes against each client's intersected `allowed_scopes`, and hardened UTC-safe expiry comparisons across tokens, approvals, and snapshots.
* **SEO, Undo, Multisite & Admin Polish**: Added native All in One SEO (AIOSEO) meta support, fixed 72-hour Undo snapshot restore for force-deleted posts, registered the `wpmu_drop_tables` filter so deleting Multisite sub-sites removes all 5 plugin tables cleanly, avoided unsafe `flush_rewrite_rules()` inside `switch_to_blog()`, quoted Grok TOML server keys for non-ASCII site titles, and styled `.pmcp-pill--warning`, `.pmcp-pill--rate_limited`, HITL argument details, and OAuth consent scope lists.

= 1.0.4 =
* **WordPress 7.2 REST & Auth Hardening**: Memoized `/mcp` and `/diagnostics` `permission_callback` evaluation across `WP_REST_Server` multi-pass dispatch so failed auth attempts are counted once, `WP_Error` responses safely emit RFC 9728 `WWW-Authenticate` and `Retry-After` headers, and strict CORS Origin enforcement overrides core wildcard reflection on `/praisonai-mcp/v1` routes.
* **OAuth 2.1, CIMD & SSRF Hardening**: Disabled CIMD fetching on unauthenticated `/oauth/token` requests, gated new CIMD metadata resolution to signed-in administrators (cached in transients on GET, persisted only on POST approval, zero redirects, 64 KB cap), added a strict OAuth redirect URI sanitizer preserving IDE deep links (`cursor://`, `vscode://`, `claude://`), restricted cookie+nonce playground auth to `manage_options`, hardened SSRF IP/CIDR validation (blocking CGNAT, multicast, NAT64, and malformed `/0` CIDRs), and added Multisite membership checks and user-removal/password-reset token revocation hooks.
* **Abilities Bridge & HITL Atomic Safety**: Made WordPress 6.9+ Abilities import opt-in (off by default) and restricted to `show_in_rest => true` abilities with capability and destructive-HITL enforcement; made HITL approval claiming and rejection atomic with stale-execution recovery and audit logging.
* **Tool, Meta, Blocks, WooCommerce & Undo Hardening**: Hardened `update_post_meta` and `acf_update_field` against slashed protected-key bypasses, restricted `update_site_option` with strict per-key validation across 17 non-sensitive display/editorial options, blocked sensitive WP 7.2 / WooCommerce / revision routes in the read-only Governed REST proxy, defaulted `read_debug_log` to disabled (opt-in), scoped `forms_get_entries` to `mcp:admin`, hardened Gutenberg block writes (`wp_slash`, `attrs` sanitization) and WooCommerce per-object capability checks, and fixed plain-string/JSON handling in 72h Undo snapshot restores.
* **Upgrade Migration, Multisite, Uninstall & Admin Polish**: Bumped DB schema version to `1.2.0` to automatically migrate legacy v1.0.0–v1.0.3 settings/RBAC policies, added network-wide Multisite activation/deactivation/`wp_initialize_site` and full Multisite `uninstall.php` cleanup, moved OAuth consent security headers and page `$title` initialization to `load-{$hook}`, prevented admin JS/nonce exposure on the consent screen, tightened CSV audit export formula neutralization, and bundled the full verbatim GPLv2 `LICENSE`.

= 1.0.3 =
* Moved `/mcp` REST authentication, IP filtering, and brute-force lockout checks into a dedicated `permission_callback` while preserving RFC 9728 `WWW-Authenticate` discovery headers on 401 responses.
* Blocked non-editors from reading published password-protected posts via `resources/read`, `get_post`, and `list_posts`.
* Removed all remote site administration tools (`toggle_plugin`, `update_user_role`, `delete_user`, `flush_rewrite_rules`) and restricted the Governed REST API proxy to read-only `GET` requests with core administrative endpoints permanently blocked.
* Tested and verified with WordPress 7.2.

= 1.0.2 =
* OAuth authorize flow defers CIMD client resolution until after WordPress login (no external fetch on unauthenticated authorize requests).
* Security posture dashboard includes safe-defaults check for CIMD and remote admin opt-in settings.

= 1.0.1 =
* CIMD and remote site administration tools are now off by default; Abilities export is off by default.
* HITL approvals re-check RBAC and show full tool arguments; confidential OAuth clients must authenticate on token refresh.
* Site option MCP tool uses a strict allowlist; recent-posts resource respects per-post read capabilities.

= 1.0.0 =
* Initial release of PraisonAI MCP Server for WordPress.
* Added Streamable HTTP & WP-CLI STDIO MCP server (Tools, Resources, Resource Templates, Prompts, `_dry_run` simulation).
* Added 3-step 10-client Connect AI onboarding wizard with 1-click Cursor/VS Code deep links, Grok/xAI support, and live 5-point self-test.
* Added Self-Hosted OAuth 2.1 (PKCE S256, RFC 9728, RFC 8414, DCR, CIMD, Replay Detection, PATs, AI Agent Registry).
* Added Granular RBAC, Read-Only & Drafts-Only Safe Modes, DLP/PII Masking, Prompt Injection Guard, HITL Approval Queue, 72-Hour Undo Snapshots, Brute-Force Lockout, Security Posture Score, and Tamper-Evident Hash-Chained Audit Logs.
* Added Core Content, Revisions, Block-by-Block Editor, Expiring Preview Links, Cache Flushing, Praison AI SEO & Praison SEO / Yoast / Rank Math / SEOPress, WooCommerce, Elementor, ACF, Forms, Governed REST Proxy, Safe Dev Diagnostics, and WordPress 6.9+ Abilities API Bridge.

== Upgrade Notice ==

= 1.0.8 =
Security and WPCS hardening: scalar-guarded OAuth/admin inputs, canonical RFC 8707 resource validation, refresh-token revocation cascade, CPT & WooCommerce scope guards, Multisite blog-scoped revocation & table isolation, and IPv6 6to4/Teredo SSRF blocking.

= 1.0.6 =
Replaced all remaining __return_true OAuth REST route callbacks with dedicated permission_callback checks (server enabled, OAuth/DCR toggles, IP rules) and guaranteed temporary file cleanup on media upload errors.

= 1.0.5 =
MCP 2025-11-25 Streamable HTTP & OAuth 2.1 conformance (RFC 7591/8707/step-up 403), pre-auth JSON DoS guard, strict tool argument validation, native AIOSEO meta support, force-delete snapshot restore, Multisite wpmu_drop_tables cleanup, and UTC-safe expiry checks.

= 1.0.4 =
Comprehensive security and stability hardening for WordPress 7.2, OAuth 2.1/CIMD/CORS/SSRF, atomic HITL execution, opt-in Abilities Bridge & debug.log reading, automatic v1.0.x option/RBAC migration, and Multisite lifecycle support.

= 1.0.3 =
Security hardening: proper REST permission_callback, password-protected post checks, removal of remote site administration tools, and WordPress 7.2 compatibility.

= 1.0.2 =
OAuth authorize requests no longer resolve CIMD metadata before login.

= 1.0.1 =
Hardening for WordPress.org review: safer defaults for CIMD, remote admin tools, and Abilities export.

= 1.0.0 =
Initial public release of PraisonAI MCP Server (100% Free & Open Source).
