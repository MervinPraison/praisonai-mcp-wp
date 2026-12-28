<?php
/**
 * Modern, Accessible WP Admin Dashboard & 10-Client Onboarding Wizard for PraisonAI MCP Server.
 *
 * @package PraisonAI_MCP
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Template variables injected by PraisonAI_MCP\Admin\Admin::render_dashboard().
 *
 * @var array<string, mixed>              $settings
 * @var array<string, mixed>              $rbac
 * @var array<string, array<string,mixed>> $tools
 * @var array<string, mixed>              $stats
 * @var array<string, mixed>              $posture
 * @var array<int, array<string, mixed>>  $approvals
 * @var array<int, array<string, mixed>>  $snapshots
 * @var array<int, array<string, mixed>>  $audit_logs
 * @var array<int, array<string, mixed>>  $oauth_clients
 * @var array<int, array<string, mixed>>  $active_tokens
 * @var string                            $mcp_endpoint
 * @var array<string, array<string,mixed>> $wp_roles
 * @var array<string, int>                $modules
 * @var array<string, bool>               $integrations
 * @var string                            $active_tab
 */
call_user_func(
	static function ( $settings, $rbac, $tools, $stats, $posture, $approvals, $snapshots, $audit_logs, $oauth_clients, $active_tokens, $mcp_endpoint, $wp_roles, $modules, $integrations, $active_tab ) {

$tabs = array(
	'overview'   => __( 'Connect AI', 'praisonai-mcp' ),
	/* translators: %d: number of registered MCP tools */
	'tools'      => sprintf( __( 'Tools & RBAC (%d)', 'praisonai-mcp' ), count( $tools ) ),
	'agents'     => __( 'OAuth & Tokens', 'praisonai-mcp' ),
	/* translators: %d: security posture score out of 100 */
	'security'   => sprintf( __( 'Security (%d/100)', 'praisonai-mcp' ), (int) $posture['score'] ),
	/* translators: %d: number of pending HITL approvals */
	'approvals'  => sprintf( __( 'HITL Queue (%d)', 'praisonai-mcp' ), (int) $stats['pending_hitl'] ),
	'snapshots'  => __( '72h Undo', 'praisonai-mcp' ),
	'audit'      => __( 'Audit Chain', 'praisonai-mcp' ),
	'playground' => __( 'Playground', 'praisonai-mcp' ),
);

$clients_catalog = array(
	array( 'id' => 'claude_web',     'name' => 'Claude.ai',         'badge' => 'OAuth 2.1',      'tag' => 'Web & Mobile' ),
	array( 'id' => 'claude_desktop', 'name' => 'Claude Desktop',    'badge' => 'JSON Config',    'tag' => 'macOS / Win' ),
	array( 'id' => 'claude_code',    'name' => 'Claude Code',       'badge' => '1-Line CLI',     'tag' => 'Terminal' ),
	array( 'id' => 'chatgpt',        'name' => 'ChatGPT',           'badge' => 'OAuth 2.1',      'tag' => 'Connectors' ),
	array( 'id' => 'grok',           'name' => 'Grok / xAI',        'badge' => 'Web + CLI + API','tag' => 'xAI MCP' ),
	array( 'id' => 'cursor',         'name' => 'Cursor',            'badge' => '1-Click Install','tag' => 'AI IDE' ),
	array( 'id' => 'vscode',         'name' => 'VS Code / Copilot', 'badge' => '1-Click Install','tag' => 'IDE' ),
	array( 'id' => 'windsurf',       'name' => 'Windsurf',          'badge' => 'JSON Config',    'tag' => 'AI IDE' ),
	array( 'id' => 'gemini_cli',     'name' => 'Gemini CLI',        'badge' => 'JSON Config',    'tag' => 'Google AI' ),
	array( 'id' => 'praisonai',      'name' => 'PraisonAI / n8n',   'badge' => 'SDK + CLI',      'tag' => 'Agents & API' ),
);

$scope_presets = array(
	array(
		'id'     => 'readonly',
		'name'   => __( 'Read-Only Analyst', 'praisonai-mcp' ),
		'scopes' => 'mcp:read',
		'desc'   => __( 'Safe auditing, analytics, and content inspection — zero writes.', 'praisonai-mcp' ),
	),
	array(
		'id'     => 'editor',
		'name'   => __( 'Content & SEO Editor', 'praisonai-mcp' ),
		'scopes' => 'mcp:read mcp:write mcp:seo',
		'desc'   => __( 'Draft posts, block-by-block editing, previews, and Praison/Yoast/RankMath SEO.', 'praisonai-mcp' ),
	),
	array(
		'id'     => 'woocommerce',
		'name'   => __( 'WooCommerce Manager', 'praisonai-mcp' ),
		'scopes' => 'mcp:read mcp:woocommerce',
		'desc'   => __( 'Products, pricing, inventory, orders, coupons (refunds stay HITL-gated).', 'praisonai-mcp' ),
	),
	array(
		'id'     => 'admin',
		'name'   => __( 'Governed Editorial & Ops', 'praisonai-mcp' ),
		'scopes' => 'mcp:read mcp:write mcp:seo mcp:woocommerce mcp:rest mcp:admin',
		'desc'   => __( 'Broad governed access across content, SEO, WooCommerce & read-only diagnostics (no remote site admin).', 'praisonai-mcp' ),
	),
);
?>
<div class="wrap pmcp-wrap">
	<!-- Modern SaaS-Grade Hero Header -->
	<header class="pmcp-hero">
		<div class="pmcp-hero-main">
			<div class="pmcp-brand-row">
				<span class="pmcp-logo" aria-hidden="true">AI</span>
				<div>
					<h1>
						<?php esc_html_e( 'PraisonAI MCP Server', 'praisonai-mcp' ); ?>
						<span class="pmcp-badge pmcp-badge--free"><?php esc_html_e( '100% Free · GPLv2+', 'praisonai-mcp' ); ?></span>
						<span class="pmcp-badge pmcp-badge--ver">v<?php echo esc_html( PRAISONAI_MCP_VERSION ); ?></span>
					</h1>
					<p class="pmcp-subtitle">
						<?php esc_html_e( 'Connect Claude, ChatGPT, Grok, Cursor, VS Code, Windsurf, Gemini CLI & PraisonAI to WordPress in 30 seconds — protected by OAuth 2.1, DLP Masking, Prompt Guard, HITL Approvals, 72h Undo & Cryptographic Audit Chain.', 'praisonai-mcp' ); ?>
					</p>
				</div>
			</div>
		</div>
		<div class="pmcp-hero-actions">
			<div class="pmcp-status-pill <?php echo ! empty( $settings['enabled'] ) ? 'is-online' : 'is-offline'; ?>">
				<span class="pmcp-dot" aria-hidden="true"></span>
				<?php
				if ( empty( $settings['enabled'] ) ) {
					esc_html_e( 'Server Disabled', 'praisonai-mcp' );
				} elseif ( ! empty( $settings['read_only_mode'] ) ) {
					esc_html_e( 'Read-Only Safe Mode', 'praisonai-mcp' );
				} elseif ( ! empty( $settings['drafts_only_mode'] ) ) {
					esc_html_e( 'Drafts-Only Mode', 'praisonai-mcp' );
				} else {
					esc_html_e( 'Live · Governed MCP', 'praisonai-mcp' );
				}
				?>
			</div>
			<button type="button" id="pmcp-header-selftest" class="button button-primary">
				<?php esc_html_e( 'Run Live Self-Test', 'praisonai-mcp' ); ?>
			</button>
		</div>
	</header>

	<?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only settings saved notice flag. ?>
	<?php if ( ! empty( $_GET['saved'] ) ) : ?>
		<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'PraisonAI MCP settings saved.', 'praisonai-mcp' ); ?></p></div>
	<?php endif; ?>

	<!-- KPI Strip -->
	<section class="pmcp-kpi-grid" aria-label="<?php esc_attr_e( 'Server Metrics', 'praisonai-mcp' ); ?>">
		<article class="pmcp-kpi-card pmcp-kpi-card--accent">
			<span class="pmcp-kpi-label"><?php esc_html_e( 'Security Posture Score', 'praisonai-mcp' ); ?></span>
			<div class="pmcp-kpi-row">
				<strong class="pmcp-kpi-value"><?php echo esc_html( (string) $posture['score'] ); ?>/100</strong>
				<span class="pmcp-grade-badge"><?php echo esc_html( $posture['grade'] ); ?></span>
			</div>
		</article>
		<article class="pmcp-kpi-card">
			<span class="pmcp-kpi-label"><?php esc_html_e( 'Governed MCP Tools', 'praisonai-mcp' ); ?></span>
			<div class="pmcp-kpi-row">
				<strong class="pmcp-kpi-value"><?php echo esc_html( (string) count( $tools ) ); ?></strong>
				<span class="pmcp-kpi-meta">
					<?php
					/* translators: %d: number of active tool modules */
					printf( esc_html__( '%d modules', 'praisonai-mcp' ), count( $modules ) );
					?>
				</span>
			</div>
		</article>
		<article class="pmcp-kpi-card">
			<span class="pmcp-kpi-label"><?php esc_html_e( '24h Requests / Blocked', 'praisonai-mcp' ); ?></span>
			<div class="pmcp-kpi-row">
				<strong class="pmcp-kpi-value"><?php echo esc_html( (string) $stats['requests_24h'] ); ?></strong>
				<span class="pmcp-kpi-meta">
					<?php
					/* translators: %d: number of blocked requests in the last 24 hours */
					printf( esc_html__( '%d blocked', 'praisonai-mcp' ), (int) $stats['blocked_24h'] );
					?>
				</span>
			</div>
		</article>
		<article class="pmcp-kpi-card">
			<span class="pmcp-kpi-label"><?php esc_html_e( 'Pending HITL Approvals', 'praisonai-mcp' ); ?></span>
			<div class="pmcp-kpi-row">
				<strong class="pmcp-kpi-value"><?php echo esc_html( (string) $stats['pending_hitl'] ); ?></strong>
				<span class="pmcp-kpi-meta"><?php echo ! empty( $posture['audit_chain']['valid'] ) ? esc_html__( 'Audit Chain Intact', 'praisonai-mcp' ) : esc_html__( 'Check Audit Chain!', 'praisonai-mcp' ); ?></span>
			</div>
		</article>
	</section>

	<!-- Accessible Single-Row Scrollable Tablist -->
	<div class="pmcp-tabs" data-pmcp-tabs>
		<div class="pmcp-tablist" role="tablist" focusgroup="tablist nomemory" aria-label="<?php esc_attr_e( 'PraisonAI MCP navigation', 'praisonai-mcp' ); ?>">
			<?php foreach ( $tabs as $slug => $label ) : ?>
				<?php $selected = ( $active_tab === $slug ); ?>
				<button
					type="button"
					role="tab"
					id="pmcp-tab-<?php echo esc_attr( $slug ); ?>"
					class="pmcp-tab"
					data-tab="<?php echo esc_attr( $slug ); ?>"
					aria-selected="<?php echo $selected ? 'true' : 'false'; ?>"
					<?php echo $selected ? 'focusgroupstart tabindex="0"' : 'tabindex="-1"'; ?>
				>
					<?php echo esc_html( $label ); ?>
				</button>
			<?php endforeach; ?>
		</div>

		<!-- TAB 1: 3-STEP INTERACTIVE ONBOARDING & 10-CLIENT INTEGRATION WIZARD -->
		<div role="tabpanel" id="pmcp-panel-overview" aria-labelledby="pmcp-tab-overview" <?php echo 'overview' === $active_tab ? '' : 'hidden="until-found"'; ?>>
			<div class="pmcp-panel-inner">
				<!-- Endpoint Banner -->
				<div class="pmcp-endpoint-bar pmcp-mb">
					<div class="pmcp-endpoint-info">
						<span class="pmcp-endpoint-label"><?php esc_html_e( 'Your Live Streamable HTTP MCP Endpoint', 'praisonai-mcp' ); ?></span>
						<code id="pmcp-endpoint-url"><?php echo esc_html( $mcp_endpoint ); ?></code>
					</div>
					<div class="pmcp-endpoint-btns">
						<button type="button" class="button button-secondary" data-copy-target="pmcp-endpoint-url"><?php esc_html_e( 'Copy Endpoint', 'praisonai-mcp' ); ?></button>
						<button type="button" class="button button-secondary" id="pmcp-copy-oauth-url"><?php esc_html_e( 'Copy OAuth Discovery URL', 'praisonai-mcp' ); ?></button>
					</div>
				</div>

				<!-- Step 1: Client Picker Grid -->
				<section class="pmcp-wizard-step pmcp-mb">
					<div class="pmcp-step-head">
						<span class="pmcp-step-num">1</span>
						<div>
							<h2><?php esc_html_e( 'Choose Your AI Client or Platform', 'praisonai-mcp' ); ?></h2>
							<p class="description"><?php esc_html_e( 'Select any external AI app, IDE, or agent framework to generate exact, copy-ready integration instructions.', 'praisonai-mcp' ); ?></p>
						</div>
					</div>
					<div class="pmcp-client-grid" role="group" aria-label="<?php esc_attr_e( 'AI Client selector', 'praisonai-mcp' ); ?>">
						<?php foreach ( $clients_catalog as $idx => $client_item ) : ?>
							<button
								type="button"
								class="pmcp-client-card <?php echo 0 === $idx ? 'is-active' : ''; ?>"
								data-client-pick="<?php echo esc_attr( $client_item['id'] ); ?>"
								aria-pressed="<?php echo 0 === $idx ? 'true' : 'false'; ?>"
							>
								<span class="pmcp-client-name"><?php echo esc_html( $client_item['name'] ); ?></span>
								<span class="pmcp-client-meta">
									<span class="pmcp-pill pmcp-pill--soft"><?php echo esc_html( $client_item['badge'] ); ?></span>
									<span><?php echo esc_html( $client_item['tag'] ); ?></span>
								</span>
							</button>
						<?php endforeach; ?>
					</div>
				</section>

				<!-- Step 2: Access Preset & Instant Credential Minting -->
				<section class="pmcp-wizard-step pmcp-mb">
					<div class="pmcp-step-head">
						<span class="pmcp-step-num">2</span>
						<div>
							<h2><?php esc_html_e( 'Pick Permission Preset & Credential Mode', 'praisonai-mcp' ); ?></h2>
							<p class="description"><?php esc_html_e( 'OAuth 2.1 works out-of-the-box for Claude.ai, ChatGPT & Grok Connectors. For IDEs, CLI & APIs, mint a scoped token in one click to pre-fill every snippet below.', 'praisonai-mcp' ); ?></p>
						</div>
					</div>
					<div class="pmcp-preset-grid">
						<?php foreach ( $scope_presets as $p_idx => $preset ) : ?>
							<button
								type="button"
								class="pmcp-preset-card <?php echo 1 === $p_idx ? 'is-active' : ''; ?>"
								data-preset-scopes="<?php echo esc_attr( $preset['scopes'] ); ?>"
								data-preset-name="<?php echo esc_attr( $preset['name'] ); ?>"
								aria-pressed="<?php echo 1 === $p_idx ? 'true' : 'false'; ?>"
							>
								<strong><?php echo esc_html( $preset['name'] ); ?></strong>
								<span class="pmcp-preset-desc"><?php echo esc_html( $preset['desc'] ); ?></span>
								<code><?php echo esc_html( $preset['scopes'] ); ?></code>
							</button>
						<?php endforeach; ?>
					</div>
					<div class="pmcp-wizard-action-bar">
						<button type="button" id="pmcp-wizard-mint-token" class="button button-primary button-large">
							<?php esc_html_e( 'Generate Scoped Token & Pre-Fill All Configs', 'praisonai-mcp' ); ?>
						</button>
						<span id="pmcp-wizard-token-status" class="pmcp-inline-status" aria-live="polite">
							<?php esc_html_e( 'Currently showing placeholder token — click to generate a live SHA-256-hashed token.', 'praisonai-mcp' ); ?>
						</span>
					</div>
				</section>

				<!-- Step 3: Live Generated Integration Guide + Self-Test -->
				<section class="pmcp-wizard-step pmcp-mb">
					<div class="pmcp-step-head">
						<span class="pmcp-step-num">3</span>
						<div>
							<h2 id="pmcp-guide-title"><?php esc_html_e( 'Connect Claude.ai (Web & Mobile)', 'praisonai-mcp' ); ?></h2>
							<p id="pmcp-guide-subtitle" class="description"></p>
						</div>
					</div>
					<div class="pmcp-integration-layout">
						<div class="pmcp-card">
							<ol id="pmcp-guide-steps" class="pmcp-steps-list"></ol>
							<div id="pmcp-guide-deeplink-wrap" class="pmcp-deeplink-wrap" hidden>
								<a id="pmcp-guide-deeplink" href="#" class="button button-primary button-large"></a>
							</div>
							<div class="pmcp-code-header">
								<span id="pmcp-guide-code-label" class="pmcp-code-label"></span>
								<button type="button" class="button button-small" data-copy-target="pmcp-guide-snippet"><?php esc_html_e( 'Copy Config', 'praisonai-mcp' ); ?></button>
							</div>
							<pre id="pmcp-guide-snippet" class="pmcp-code"></pre>

							<div id="pmcp-guide-alt-wrap" hidden>
								<div class="pmcp-code-header">
									<span id="pmcp-guide-alt-label" class="pmcp-code-label"></span>
									<button type="button" class="button button-small" data-copy-target="pmcp-guide-alt-snippet"><?php esc_html_e( 'Copy Alternative', 'praisonai-mcp' ); ?></button>
								</div>
								<pre id="pmcp-guide-alt-snippet" class="pmcp-code"></pre>
							</div>
						</div>

						<div class="pmcp-card">
							<h3><?php esc_html_e( 'Live Connection Self-Test & Diagnostics', 'praisonai-mcp' ); ?></h3>
							<p class="description"><?php esc_html_e( 'Verify REST reachability, OAuth 2.1 discovery, Authorization header passthrough, and live MCP JSON-RPC handshake right now.', 'praisonai-mcp' ); ?></p>
							<button type="button" id="pmcp-run-selftest" class="button button-secondary pmcp-mb">
								<?php esc_html_e( 'Test Live MCP Connection', 'praisonai-mcp' ); ?>
							</button>
							<ul id="pmcp-selftest-list" class="pmcp-check-list" aria-live="polite">
								<li><?php esc_html_e( 'Click "Test Live MCP Connection" to run 5 live endpoint checks.', 'praisonai-mcp' ); ?></li>
							</ul>
						</div>
					</div>
				</section>

				<!-- Auto-Detected WordPress Ecosystem Integrations -->
				<section class="pmcp-card">
					<h3><?php esc_html_e( 'Auto-Detected WordPress Ecosystem Integrations', 'praisonai-mcp' ); ?></h3>
					<div class="pmcp-integrations-row">
						<?php foreach ( $integrations as $int_name => $is_active ) : ?>
							<span class="pmcp-int-chip <?php echo $is_active ? 'is-active' : 'is-inactive'; ?>">
								<?php echo $is_active ? '● ' : '○ '; ?><?php echo esc_html( $int_name ); ?>
							</span>
						<?php endforeach; ?>
					</div>
				</section>
			</div>
		</div>

		<!-- TAB 2: TOOLS & RBAC -->
		<div role="tabpanel" id="pmcp-panel-tools" aria-labelledby="pmcp-tab-tools" <?php echo 'tools' === $active_tab ? '' : 'hidden="until-found"'; ?>>
			<div class="pmcp-panel-inner">
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="praisonai_mcp_save_rbac" />
					<?php wp_nonce_field( 'praisonai_mcp_save_rbac_action', 'praisonai_mcp_rbac_nonce' ); ?>

					<div class="pmcp-toolbar">
						<input type="search" id="pmcp-tool-filter" class="regular-text" placeholder="<?php esc_attr_e( 'Search tools by name, module, or description…', 'praisonai-mcp' ); ?>" aria-label="<?php esc_attr_e( 'Filter tools', 'praisonai-mcp' ); ?>" />
						<button type="submit" class="button button-primary"><?php esc_html_e( 'Save RBAC & Tool Policy', 'praisonai-mcp' ); ?></button>
					</div>

					<div class="pmcp-module-pills pmcp-mb" role="group" aria-label="<?php esc_attr_e( 'Filter by module', 'praisonai-mcp' ); ?>">
						<button type="button" class="pmcp-mod-pill is-active" data-module-filter="all">
							<?php
							/* translators: %d: total number of registered tools */
							printf( esc_html__( 'All (%d)', 'praisonai-mcp' ), count( $tools ) );
							?>
						</button>
						<?php foreach ( $modules as $mod_slug => $mod_count ) : ?>
							<button type="button" class="pmcp-mod-pill" data-module-filter="<?php echo esc_attr( $mod_slug ); ?>">
								<?php echo esc_html( $mod_slug . ' (' . $mod_count . ')' ); ?>
							</button>
						<?php endforeach; ?>
					</div>

					<section class="pmcp-card pmcp-mb">
						<h2><?php esc_html_e( 'WordPress Role Policies', 'praisonai-mcp' ); ?></h2>
						<div class="pmcp-role-grid">
							<?php foreach ( $wp_roles as $role_slug => $role_info ) : ?>
								<?php $mode = $rbac['role_policies'][ $role_slug ]['mode'] ?? ( 'administrator' === $role_slug ? 'all' : 'allowlist' ); ?>
								<label class="pmcp-role-item">
									<span><?php echo esc_html( $role_info['name'] ); ?></span>
									<select name="role_modes[<?php echo esc_attr( $role_slug ); ?>]">
										<option value="all" <?php selected( $mode, 'all' ); ?>><?php esc_html_e( 'All Enabled Tools (bounded by WP caps)', 'praisonai-mcp' ); ?></option>
										<option value="allowlist" <?php selected( $mode, 'allowlist' ); ?>><?php esc_html_e( 'Curated Allowlist Only', 'praisonai-mcp' ); ?></option>
										<option value="denylist" <?php selected( $mode, 'denylist' ); ?>><?php esc_html_e( 'All Except Denylist', 'praisonai-mcp' ); ?></option>
									</select>
								</label>
							<?php endforeach; ?>
						</div>
					</section>

					<div tabindex="0" role="region" aria-labelledby="pmcp-tools-caption" class="pmcp-table-wrapper">
						<table class="pmcp-table pmcp-table--tools">
							<caption id="pmcp-tools-caption"><?php esc_html_e( 'Registered MCP Tools, Anti-Poisoning Fingerprints & HITL Governance', 'praisonai-mcp' ); ?></caption>
							<thead>
								<tr>
									<th scope="col"><?php esc_html_e( 'Tool Name', 'praisonai-mcp' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Module', 'praisonai-mcp' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Scope / Capability / Hash', 'praisonai-mcp' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Enabled', 'praisonai-mcp' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Require HITL', 'praisonai-mcp' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Schema', 'praisonai-mcp' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $tools as $tool ) : ?>
									<?php
									$t_name   = (string) $tool['name'];
									$enabled  = ! in_array( $t_name, (array) ( $rbac['disabled_tools'] ?? array() ), true );
									$hitl     = in_array( $t_name, (array) ( $rbac['hitl_tools'] ?? array() ), true );
									$mod_name = (string) ( $tool['module'] ?? 'core' );
									$fp       = \PraisonAI_MCP\RBAC::compute_tool_fingerprint( $tool );
									?>
									<tr data-tool-row data-module="<?php echo esc_attr( $mod_name ); ?>" data-search="<?php echo esc_attr( strtolower( $t_name . ' ' . $mod_name . ' ' . ( $tool['description'] ?? '' ) ) ); ?>">
										<th scope="row">
											<code><?php echo esc_html( $t_name ); ?></code>
											<?php if ( ! empty( $tool['annotations']['readOnlyHint'] ) ) : ?>
												<span class="pmcp-pill pmcp-pill--success">READ</span>
											<?php elseif ( ! empty( $tool['annotations']['destructiveHint'] ) ) : ?>
												<span class="pmcp-pill pmcp-pill--error">HIGH-RISK</span>
											<?php else : ?>
												<span class="pmcp-pill pmcp-pill--soft">WRITE</span>
											<?php endif; ?>
											<div class="pmcp-cell-sub"><?php echo esc_html( $tool['description'] ?? '' ); ?></div>
										</th>
										<td><span class="pmcp-pill"><?php echo esc_html( $mod_name ); ?></span></td>
										<td>
											<code><?php echo esc_html( $tool['scope'] ?? 'mcp:read' ); ?></code> / <code><?php echo esc_html( $tool['capability'] ?? 'read' ); ?></code>
											<div class="pmcp-cell-sub">SHA-256: <code><?php echo esc_html( $fp ); ?></code></div>
										</td>
										<td><input type="checkbox" name="enabled_tools[]" value="<?php echo esc_attr( $t_name ); ?>" <?php checked( $enabled ); ?> aria-label="<?php echo esc_attr( 'Enable ' . $t_name ); ?>" /></td>
										<td><input type="checkbox" name="hitl_tools[]" value="<?php echo esc_attr( $t_name ); ?>" <?php checked( $hitl ); ?> aria-label="<?php echo esc_attr( 'Require HITL for ' . $t_name ); ?>" /></td>
										<td>
											<button
												type="button"
												class="button button-small"
												data-schema-btn
												data-tool-name="<?php echo esc_attr( $t_name ); ?>"
												data-tool-schema="<?php echo esc_attr( wp_json_encode( $tool['inputSchema'] ?? array(), JSON_PRETTY_PRINT ) ); ?>"
											>
												<?php esc_html_e( 'Schema', 'praisonai-mcp' ); ?>
											</button>
										</td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				</form>
			</div>
		</div>

		<!-- TAB 3: OAUTH 2.1 CLIENTS & TOKENS -->
		<div role="tabpanel" id="pmcp-panel-agents" aria-labelledby="pmcp-tab-agents" <?php echo 'agents' === $active_tab ? '' : 'hidden="until-found"'; ?>>
			<div class="pmcp-panel-inner">
				<section class="pmcp-card pmcp-mb">
					<h2><?php esc_html_e( 'Create Scoped Personal Access Token (PAT)', 'praisonai-mcp' ); ?></h2>
					<p class="description"><?php esc_html_e( 'Tokens are SHA-256 hashed at rest, bound to this MCP server resource, and automatically revoked on logout, password reset, or role change.', 'praisonai-mcp' ); ?></p>
					<form id="pmcp-create-pat-form" class="pmcp-inline-form">
						<label>
							<span><?php esc_html_e( 'Label', 'praisonai-mcp' ); ?></span>
							<input type="text" name="label" required placeholder="Grok / Cursor / PraisonAI" />
						</label>
						<label>
							<span><?php esc_html_e( 'Scopes', 'praisonai-mcp' ); ?></span>
							<input type="text" name="scopes" value="mcp:read mcp:write mcp:seo mcp:woocommerce" />
						</label>
						<label>
							<span><?php esc_html_e( 'Expiry (days)', 'praisonai-mcp' ); ?></span>
							<input type="number" name="days" value="90" min="1" max="365" />
						</label>
						<button type="submit" class="button button-primary"><?php esc_html_e( 'Generate Token', 'praisonai-mcp' ); ?></button>
					</form>
				</section>

				<div tabindex="0" role="region" aria-labelledby="pmcp-clients-caption" class="pmcp-table-wrapper pmcp-mb">
					<table class="pmcp-table pmcp-table--clients">
						<caption id="pmcp-clients-caption"><?php esc_html_e( 'AI Agent Registry (OAuth 2.1 Clients — DCR & CIMD)', 'praisonai-mcp' ); ?></caption>
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'Agent / Client Name', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Client ID', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Registration', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Status', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Action', 'praisonai-mcp' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php if ( empty( $oauth_clients ) ) : ?>
								<tr><td colspan="5"><?php esc_html_e( 'No OAuth 2.1 clients connected yet. Claude.ai, ChatGPT, and Grok Connectors using DCR or CIMD appear here automatically.', 'praisonai-mcp' ); ?></td></tr>
							<?php else : ?>
								<?php foreach ( $oauth_clients as $c ) : ?>
									<tr>
										<th scope="row"><?php echo esc_html( $c['client_name'] ); ?></th>
										<td><code><?php echo esc_html( $c['client_id'] ); ?></code></td>
										<td><span class="pmcp-pill"><?php echo esc_html( strtoupper( $c['registration_type'] ) ); ?></span></td>
										<td><?php echo ! empty( $c['is_active'] ) ? esc_html__( 'Active', 'praisonai-mcp' ) : esc_html__( 'Revoked', 'praisonai-mcp' ); ?></td>
										<td>
											<?php if ( ! empty( $c['is_active'] ) ) : ?>
												<button type="button" class="button button-small" data-revoke-client="<?php echo esc_attr( $c['client_id'] ); ?>"><?php esc_html_e( 'Revoke', 'praisonai-mcp' ); ?></button>
											<?php endif; ?>
										</td>
									</tr>
								<?php endforeach; ?>
							<?php endif; ?>
						</tbody>
					</table>
				</div>

				<div tabindex="0" role="region" aria-labelledby="pmcp-tokens-caption" class="pmcp-table-wrapper">
					<table class="pmcp-table pmcp-table--tokens">
						<caption id="pmcp-tokens-caption"><?php esc_html_e( 'Issued Access Tokens & PATs (Hashed at Rest)', 'praisonai-mcp' ); ?></caption>
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'Prefix / Label', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Type', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Scopes', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Expires (UTC)', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Action', 'praisonai-mcp' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php if ( empty( $active_tokens ) ) : ?>
								<tr><td colspan="5"><?php esc_html_e( 'No tokens issued yet.', 'praisonai-mcp' ); ?></td></tr>
							<?php else : ?>
								<?php foreach ( $active_tokens as $t ) : ?>
									<tr>
										<th scope="row"><code><?php echo esc_html( $t['token_prefix'] . '…' ); ?></code> <?php echo esc_html( $t['label'] ); ?></th>
										<td><span class="pmcp-pill"><?php echo esc_html( strtoupper( $t['token_type'] ) ); ?></span></td>
										<td><code><?php echo esc_html( $t['scopes'] ); ?></code></td>
										<td><?php echo esc_html( $t['expires_at'] ); ?></td>
										<td>
											<?php if ( empty( $t['revoked_at'] ) ) : ?>
												<button type="button" class="button button-small" data-revoke-token="<?php echo esc_attr( (string) $t['id'] ); ?>"><?php esc_html_e( 'Revoke', 'praisonai-mcp' ); ?></button>
											<?php else : ?>
												<span><?php esc_html_e( 'Revoked', 'praisonai-mcp' ); ?></span>
											<?php endif; ?>
										</td>
									</tr>
								<?php endforeach; ?>
							<?php endif; ?>
						</tbody>
					</table>
				</div>
			</div>
		</div>

		<!-- TAB 4: SECURITY POSTURE & GOVERNANCE -->
		<div role="tabpanel" id="pmcp-panel-security" aria-labelledby="pmcp-tab-security" <?php echo 'security' === $active_tab ? '' : 'hidden="until-found"'; ?>>
			<div class="pmcp-panel-inner">
				<section class="pmcp-card pmcp-mb">
					<h2>
						<?php
						/* translators: 1: numeric security score out of 100, 2: letter grade */
						printf( esc_html__( 'Live Security Posture Audit: %1$d/100 (Grade %2$s)', 'praisonai-mcp' ), (int) $posture['score'], esc_html( $posture['grade'] ) );
						?>
					</h2>
					<div class="pmcp-posture-grid">
						<?php foreach ( $posture['checks'] as $chk ) : ?>
							<div class="pmcp-posture-item <?php echo $chk['passed'] ? 'is-pass' : 'is-warn'; ?>">
								<strong><?php echo $chk['passed'] ? '✓ ' : '! '; ?><?php echo esc_html( $chk['label'] ); ?></strong>
								<span><?php echo esc_html( $chk['tip'] ); ?></span>
							</div>
						<?php endforeach; ?>
					</div>
				</section>

				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="praisonai_mcp_save_settings" />
					<?php wp_nonce_field( 'praisonai_mcp_save_settings_action', 'praisonai_mcp_settings_nonce' ); ?>

					<div class="pmcp-card-grid">
						<section class="pmcp-card">
							<h2><?php esc_html_e( 'Execution Profile & Authentication', 'praisonai-mcp' ); ?></h2>
							<label class="pmcp-check"><input type="checkbox" name="enabled" value="1" <?php checked( ! empty( $settings['enabled'] ) ); ?> /> <?php esc_html_e( 'Enable PraisonAI MCP Server', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="read_only_mode" value="1" <?php checked( ! empty( $settings['read_only_mode'] ) ); ?> /> <?php esc_html_e( 'Read-Only Safe Mode (blocks all writes globally)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="drafts_only_mode" value="1" <?php checked( ! empty( $settings['drafts_only_mode'] ) ); ?> /> <?php esc_html_e( 'Drafts-Only Safe Mode (forces posts to draft & blocks destructive actions)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="oauth_enabled" value="1" <?php checked( ! empty( $settings['oauth_enabled'] ) ); ?> /> <?php esc_html_e( 'Self-Hosted OAuth 2.1 + PKCE (S256) Server', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="oauth_allow_dcr" value="1" <?php checked( ! empty( $settings['oauth_allow_dcr'] ) ); ?> /> <?php esc_html_e( 'Allow Dynamic Client Registration (RFC 7591)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="oauth_allow_cimd" value="1" <?php checked( ! empty( $settings['oauth_allow_cimd'] ) ); ?> /> <?php esc_html_e( 'Allow Client ID Metadata Documents (CIMD) — off by default; fetches external JSON only after an administrator is signed in', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="allow_pat" value="1" <?php checked( ! empty( $settings['allow_pat'] ) ); ?> /> <?php esc_html_e( 'Allow Scoped Personal Access Tokens (PAT)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="allow_app_passwords" value="1" <?php checked( ! empty( $settings['allow_app_passwords'] ) ); ?> /> <?php esc_html_e( 'Allow WordPress Application Passwords fallback', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="abilities_bridge_enabled" value="1" <?php checked( ! empty( $settings['abilities_bridge_enabled'] ) ); ?> /> <?php esc_html_e( 'Import REST-exposed WordPress 6.9+ Abilities into MCP tools (opt-in, off by default)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="abilities_bridge_export_enabled" value="1" <?php checked( ! empty( $settings['abilities_bridge_export_enabled'] ) ); ?> /> <?php esc_html_e( 'Export MCP tools into WordPress Abilities API (off by default)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="auto_flush_cache" value="1" <?php checked( ! empty( $settings['auto_flush_cache'] ) ); ?> /> <?php esc_html_e( 'Auto-flush page & object caches after AI edits', 'praisonai-mcp' ); ?></label>
						</section>

						<section class="pmcp-card">
							<h2><?php esc_html_e( 'DLP / PII Masking & Prompt Injection Guard', 'praisonai-mcp' ); ?></h2>
							<label class="pmcp-check"><input type="checkbox" name="dlp_enabled" value="1" <?php checked( ! empty( $settings['dlp_enabled'] ) ); ?> /> <?php esc_html_e( 'Enable Outbound DLP / PII Masking', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="dlp_mask_emails" value="1" <?php checked( ! empty( $settings['dlp_mask_emails'] ) ); ?> /> <?php esc_html_e( 'Mask Email Addresses (j***@domain.com)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="dlp_mask_phones" value="1" <?php checked( ! empty( $settings['dlp_mask_phones'] ) ); ?> /> <?php esc_html_e( 'Mask Phone Numbers (***-***-1234)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="dlp_mask_cards" value="1" <?php checked( ! empty( $settings['dlp_mask_cards'] ) ); ?> /> <?php esc_html_e( 'Mask Credit Card Numbers (Luhn-verified)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="dlp_mask_ssn" value="1" <?php checked( ! empty( $settings['dlp_mask_ssn'] ) ); ?> /> <?php esc_html_e( 'Mask SSNs (***-**-1234)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="dlp_mask_secrets" value="1" <?php checked( ! empty( $settings['dlp_mask_secrets'] ) ); ?> /> <?php esc_html_e( 'Mask API Keys, Bearer Tokens & Private Keys', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-field">
								<span><?php esc_html_e( 'Prompt Injection Guard Mode', 'praisonai-mcp' ); ?></span>
								<select name="prompt_guard_mode">
									<option value="block" <?php selected( $settings['prompt_guard_mode'], 'block' ); ?>><?php esc_html_e( 'Block suspicious requests', 'praisonai-mcp' ); ?></option>
									<option value="warn" <?php selected( $settings['prompt_guard_mode'], 'warn' ); ?>><?php esc_html_e( 'Warn & log only', 'praisonai-mcp' ); ?></option>
									<option value="off" <?php selected( $settings['prompt_guard_mode'], 'off' ); ?>><?php esc_html_e( 'Off', 'praisonai-mcp' ); ?></option>
								</select>
							</label>
							<label class="pmcp-check"><input type="checkbox" name="prompt_guard_wrap_untrusted" value="1" <?php checked( ! empty( $settings['prompt_guard_wrap_untrusted'] ) ); ?> /> <?php esc_html_e( 'Wrap untrusted visitor content (comments/forms) in [UNTRUSTED_DATA]', 'praisonai-mcp' ); ?></label>
						</section>

						<section class="pmcp-card">
							<h2><?php esc_html_e( 'HITL Approvals, 72h Undo & Brand Voice Memory', 'praisonai-mcp' ); ?></h2>
							<label class="pmcp-check"><input type="checkbox" name="hitl_enabled" value="1" <?php checked( ! empty( $settings['hitl_enabled'] ) ); ?> /> <?php esc_html_e( 'Enable Human-in-the-Loop (HITL) Approval Queue', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-check"><input type="checkbox" name="hitl_notify_email" value="1" <?php checked( ! empty( $settings['hitl_notify_email'] ) ); ?> /> <?php esc_html_e( 'Email Site Admin when HITL approval is requested', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'HITL Expiry (hours)', 'praisonai-mcp' ); ?></span><input type="number" name="hitl_expiry_hours" value="<?php echo esc_attr( (string) $settings['hitl_expiry_hours'] ); ?>" min="1" max="168" /></label>
							<label class="pmcp-check"><input type="checkbox" name="snapshots_enabled" value="1" <?php checked( ! empty( $settings['snapshots_enabled'] ) ); ?> /> <?php esc_html_e( 'Capture Automatic Undo Snapshots Before Writes', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'Snapshot Retention (hours)', 'praisonai-mcp' ); ?></span><input type="number" name="snapshot_retention_hours" value="<?php echo esc_attr( (string) $settings['snapshot_retention_hours'] ); ?>" min="1" max="720" /></label>
							<label class="pmcp-check"><input type="checkbox" name="audit_log_enabled" value="1" <?php checked( ! empty( $settings['audit_log_enabled'] ) ); ?> /> <?php esc_html_e( 'Enable Tamper-Evident Hash-Chained Audit Log', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'Audit Retention (days)', 'praisonai-mcp' ); ?></span><input type="number" name="audit_retention_days" value="<?php echo esc_attr( (string) $settings['audit_retention_days'] ); ?>" min="1" max="365" /></label>
							<label class="pmcp-field">
								<span><?php esc_html_e( 'Site Brand Voice & AI Guidelines (shared with every connected AI)', 'praisonai-mcp' ); ?></span>
								<textarea name="brand_guidelines" rows="3" placeholder="<?php esc_attr_e( 'Example: Write in concise British English, always save new posts as draft, target primary SEO keywords in H2s…', 'praisonai-mcp' ); ?>"><?php echo esc_textarea( $settings['brand_guidelines'] ?? '' ); ?></textarea>
							</label>
						</section>

						<section class="pmcp-card">
							<h2><?php esc_html_e( 'Rate Limits, Brute-Force Lockout & Governed REST', 'praisonai-mcp' ); ?></h2>
							<label class="pmcp-field"><span><?php esc_html_e( 'Rate Limit (requests per minute)', 'praisonai-mcp' ); ?></span><input type="number" name="rate_limit_rpm" value="<?php echo esc_attr( (string) $settings['rate_limit_rpm'] ); ?>" min="1" max="10000" /></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'Brute-Force Lockout Threshold (failed auths)', 'praisonai-mcp' ); ?></span><input type="number" name="brute_force_max_attempts" value="<?php echo esc_attr( (string) ( $settings['brute_force_max_attempts'] ?? 10 ) ); ?>" min="3" max="100" /></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'Brute-Force Lockout Duration (minutes)', 'praisonai-mcp' ); ?></span><input type="number" name="brute_force_lockout_minutes" value="<?php echo esc_attr( (string) ( $settings['brute_force_lockout_minutes'] ?? 15 ) ); ?>" min="1" max="1440" /></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'Max JSON-RPC Request Bytes (DoS Cap)', 'praisonai-mcp' ); ?></span><input type="number" name="max_request_bytes" value="<?php echo esc_attr( (string) ( $settings['max_request_bytes'] ?? 524288 ) ); ?>" min="16384" max="5242880" /></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'IP Allowlist (CIDR/IP)', 'praisonai-mcp' ); ?></span><textarea name="ip_allowlist" rows="2"><?php echo esc_textarea( $settings['ip_allowlist'] ); ?></textarea></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'IP Denylist (CIDR/IP)', 'praisonai-mcp' ); ?></span><textarea name="ip_denylist" rows="2"><?php echo esc_textarea( $settings['ip_denylist'] ); ?></textarea></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'Strict CORS Origins (never wildcard)', 'praisonai-mcp' ); ?></span><textarea name="cors_allowed_origins" rows="2" placeholder="https://claude.ai&#10;https://chatgpt.com&#10;https://grok.com"><?php echo esc_textarea( $settings['cors_allowed_origins'] ); ?></textarea></label>
							<label class="pmcp-check"><input type="checkbox" name="governed_rest_enabled" value="1" <?php checked( ! empty( $settings['governed_rest_enabled'] ) ); ?> /> <?php esc_html_e( 'Enable Governed REST API Proxy (read-only GET; administrative endpoints blocked)', 'praisonai-mcp' ); ?></label>
							<label class="pmcp-field"><span><?php esc_html_e( 'Allowed REST Namespaces', 'praisonai-mcp' ); ?></span><input type="text" name="governed_rest_namespaces" value="<?php echo esc_attr( $settings['governed_rest_namespaces'] ); ?>" /></label>
							<label class="pmcp-check"><input type="checkbox" name="delete_data_on_uninstall" value="1" <?php checked( ! empty( $settings['delete_data_on_uninstall'] ) ); ?> /> <?php esc_html_e( 'Delete all plugin tables & settings on uninstall', 'praisonai-mcp' ); ?></label>
						</section>
					</div>

					<p class="submit"><button type="submit" class="button button-primary button-large"><?php esc_html_e( 'Save Security & Governance Settings', 'praisonai-mcp' ); ?></button></p>
				</form>
			</div>
		</div>

		<!-- TAB 5: HITL APPROVALS -->
		<div role="tabpanel" id="pmcp-panel-approvals" aria-labelledby="pmcp-tab-approvals" <?php echo 'approvals' === $active_tab ? '' : 'hidden="until-found"'; ?>>
			<div class="pmcp-panel-inner">
				<div tabindex="0" role="region" aria-labelledby="pmcp-approvals-caption" class="pmcp-table-wrapper">
					<table class="pmcp-table pmcp-table--approvals">
						<caption id="pmcp-approvals-caption"><?php esc_html_e( 'Human-in-the-Loop (HITL) High-Risk Execution Queue', 'praisonai-mcp' ); ?></caption>
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'Tool', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Agent / User', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Arguments', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Status', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Decision', 'praisonai-mcp' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php if ( empty( $approvals ) ) : ?>
								<tr><td colspan="5"><?php esc_html_e( 'No approval requests in queue.', 'praisonai-mcp' ); ?></td></tr>
							<?php else : ?>
								<?php foreach ( $approvals as $a ) : ?>
									<tr>
										<th scope="row"><code><?php echo esc_html( $a['tool_name'] ); ?></code></th>
										<td><?php echo esc_html( $a['client_id'] . ' (#' . $a['user_id'] . ')' ); ?></td>
										<td>
											<?php
											$decoded_hitl_args = json_decode( (string) $a['arguments_json'], true );
											$hitl_args         = is_array( $decoded_hitl_args ) ? $decoded_hitl_args : array();
											unset( $hitl_args['_pmcp_auth_scopes'] );
											$hitl_json = wp_json_encode( $hitl_args, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT );
											?>
											<details class="pmcp-approval-args">
												<summary><?php esc_html_e( 'View full arguments', 'praisonai-mcp' ); ?></summary>
												<pre class="pmcp-code-block"><code><?php echo esc_html( (string) $hitl_json ); ?></code></pre>
											</details>
										</td>
										<td><span class="pmcp-pill pmcp-pill--<?php echo esc_attr( $a['status'] ); ?>"><?php echo esc_html( strtoupper( $a['status'] ) ); ?></span></td>
										<td>
											<?php if ( 'pending' === $a['status'] ) : ?>
												<button type="button" class="button button-primary button-small" data-approval-action="approve" data-approval-id="<?php echo esc_attr( $a['approval_uuid'] ); ?>"><?php esc_html_e( 'Approve & Run', 'praisonai-mcp' ); ?></button>
												<button type="button" class="button button-secondary button-small" data-approval-action="reject" data-approval-id="<?php echo esc_attr( $a['approval_uuid'] ); ?>"><?php esc_html_e( 'Reject', 'praisonai-mcp' ); ?></button>
											<?php else : ?>
												<span><?php echo esc_html( ! empty( $a['reviewed_at'] ) ? $a['reviewed_at'] : $a['expires_at'] ); ?></span>
											<?php endif; ?>
										</td>
									</tr>
								<?php endforeach; ?>
							<?php endif; ?>
						</tbody>
					</table>
				</div>
			</div>
		</div>

		<!-- TAB 6: 72-HOUR UNDO SNAPSHOTS -->
		<div role="tabpanel" id="pmcp-panel-snapshots" aria-labelledby="pmcp-tab-snapshots" <?php echo 'snapshots' === $active_tab ? '' : 'hidden="until-found"'; ?>>
			<div class="pmcp-panel-inner">
				<div tabindex="0" role="region" aria-labelledby="pmcp-snapshots-caption" class="pmcp-table-wrapper">
					<table class="pmcp-table pmcp-table--snapshots">
						<caption id="pmcp-snapshots-caption"><?php esc_html_e( '72-Hour Undo / Rollback Snapshots', 'praisonai-mcp' ); ?></caption>
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'Tool', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Entity', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Captured (UTC)', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Expires (UTC)', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Restore', 'praisonai-mcp' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php if ( empty( $snapshots ) ) : ?>
								<tr><td colspan="5"><?php esc_html_e( 'No active rollback snapshots.', 'praisonai-mcp' ); ?></td></tr>
							<?php else : ?>
								<?php foreach ( $snapshots as $s ) : ?>
									<tr>
										<th scope="row"><code><?php echo esc_html( $s['tool_name'] ); ?></code></th>
										<td><?php echo esc_html( $s['entity_type'] . ' #' . $s['entity_id'] ); ?></td>
										<td><?php echo esc_html( $s['created_at'] ); ?></td>
										<td><?php echo esc_html( $s['expires_at'] ); ?></td>
										<td>
											<button type="button" class="button button-secondary button-small" data-restore-snapshot="<?php echo esc_attr( $s['snapshot_uuid'] ); ?>">
												<?php echo ! empty( $s['restored_at'] ) ? esc_html__( 'Restore Again', 'praisonai-mcp' ) : esc_html__( 'Undo / Restore', 'praisonai-mcp' ); ?>
											</button>
										</td>
									</tr>
								<?php endforeach; ?>
							<?php endif; ?>
						</tbody>
					</table>
				</div>
			</div>
		</div>

		<!-- TAB 7: TAMPER-EVIDENT HASH-CHAINED AUDIT LOGS -->
		<div role="tabpanel" id="pmcp-panel-audit" aria-labelledby="pmcp-tab-audit" <?php echo 'audit' === $active_tab ? '' : 'hidden="until-found"'; ?>>
			<div class="pmcp-panel-inner">
				<div class="pmcp-toolbar">
					<button type="button" id="pmcp-verify-chain-btn" class="button button-primary">
						<?php esc_html_e( 'Verify Cryptographic Hash Chain', 'praisonai-mcp' ); ?>
					</button>
					<a class="button button-secondary" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=praisonai_mcp_export_audit' ), 'praisonai_mcp_export_audit_action' ) ); ?>">
						<?php esc_html_e( 'Export Audit Log (CSV)', 'praisonai-mcp' ); ?>
					</a>
					<span id="pmcp-chain-result" class="pmcp-inline-status" aria-live="polite"></span>
				</div>
				<div tabindex="0" role="region" aria-labelledby="pmcp-audit-caption" class="pmcp-table-wrapper">
					<table class="pmcp-table pmcp-table--audit">
						<caption id="pmcp-audit-caption"><?php esc_html_e( 'Tamper-Evident HMAC-SHA256 Hash-Chained Audit Trail', 'praisonai-mcp' ); ?></caption>
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'Time (UTC)', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Tool / Method', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Agent / User', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Status', 'praisonai-mcp' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Chain Hash / Latency', 'praisonai-mcp' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php if ( empty( $audit_logs ) ) : ?>
								<tr><td colspan="5"><?php esc_html_e( 'No MCP requests logged yet.', 'praisonai-mcp' ); ?></td></tr>
							<?php else : ?>
								<?php foreach ( $audit_logs as $log ) : ?>
									<?php
									$log_label = ! empty( $log['tool_name'] ) ? $log['tool_name'] : $log['method'];
									$log_hash  = substr( (string) ( $log['entry_hash'] ?? '' ), 0, 12 );
									?>
									<tr>
										<th scope="row"><?php echo esc_html( $log['created_at'] ); ?></th>
										<td><code><?php echo esc_html( $log_label ); ?></code></td>
										<td><?php echo esc_html( $log['client_id'] . ' (#' . $log['user_id'] . ')' ); ?></td>
										<td><span class="pmcp-pill pmcp-pill--<?php echo esc_attr( $log['status'] ); ?>"><?php echo esc_html( strtoupper( $log['status'] ) ); ?></span></td>
										<td>
											<code><?php echo esc_html( '' !== $log_hash ? $log_hash : '—' ); ?></code>
											<span class="pmcp-cell-sub"><?php echo esc_html( $log['duration_ms'] . ' ms' ); ?></span>
										</td>
									</tr>
								<?php endforeach; ?>
							<?php endif; ?>
						</tbody>
					</table>
				</div>
			</div>
		</div>

		<!-- TAB 8: INTERACTIVE MCP PLAYGROUND -->
		<div role="tabpanel" id="pmcp-panel-playground" aria-labelledby="pmcp-tab-playground" <?php echo 'playground' === $active_tab ? '' : 'hidden="until-found"'; ?>>
			<div class="pmcp-panel-inner">
				<section class="pmcp-card">
					<h2><?php esc_html_e( 'Interactive JSON-RPC 2.0 MCP Playground', 'praisonai-mcp' ); ?></h2>
					<p class="description"><?php esc_html_e( 'Test live MCP requests against your own server using your authenticated WP Admin session, with optional Dry-Run simulation.', 'praisonai-mcp' ); ?></p>
					<div class="pmcp-inline-form pmcp-mb">
						<label>
							<span><?php esc_html_e( 'Preset Method', 'praisonai-mcp' ); ?></span>
							<select id="pmcp-pg-preset">
								<option value="initialize">initialize</option>
								<option value="tools/list" selected>tools/list</option>
								<option value="resources/list">resources/list</option>
								<option value="prompts/list">prompts/list</option>
								<option value="tools/call">tools/call (pick tool →)</option>
							</select>
						</label>
						<label>
							<span><?php esc_html_e( 'Tool Picker', 'praisonai-mcp' ); ?></span>
							<select id="pmcp-pg-tool">
								<?php foreach ( $tools as $t ) : ?>
									<option value="<?php echo esc_attr( $t['name'] ); ?>"><?php echo esc_html( $t['name'] . ' [' . ( $t['module'] ?? 'core' ) . ']' ); ?></option>
								<?php endforeach; ?>
							</select>
						</label>
						<label class="pmcp-inline-check">
							<input type="checkbox" id="pmcp-pg-dryrun" />
							<span><?php esc_html_e( 'Dry-Run (_dry_run: true)', 'praisonai-mcp' ); ?></span>
						</label>
						<button type="button" id="pmcp-pg-run" class="button button-primary"><?php esc_html_e( 'Send MCP Request', 'praisonai-mcp' ); ?></button>
					</div>
					<label class="pmcp-field">
						<span><?php esc_html_e( 'JSON-RPC 2.0 Request Body', 'praisonai-mcp' ); ?></span>
						<textarea id="pmcp-pg-request" rows="8" class="pmcp-code-input"></textarea>
					</label>
					<label class="pmcp-field">
						<span><?php esc_html_e( 'Live Response', 'praisonai-mcp' ); ?></span>
						<pre id="pmcp-pg-response" class="pmcp-code" aria-live="polite"><?php esc_html_e( 'Click "Send MCP Request" to inspect the response.', 'praisonai-mcp' ); ?></pre>
					</label>
				</section>
			</div>
		</div>
	</div>
</div>

<!-- Native accessible modal dialog -->
<dialog id="pmcp-modal" class="pmcp-dialog" closedby="any" aria-labelledby="pmcp-modal-title">
	<h1 id="pmcp-modal-title" class="pmcp-dialog-title"></h1>
	<div id="pmcp-modal-body" class="pmcp-dialog-body"></div>
	<form method="dialog" class="pmcp-dialog-actions">
		<button type="submit" value="cancel" class="button button-secondary" autofocus><?php esc_html_e( 'Close', 'praisonai-mcp' ); ?></button>
		<button type="submit" value="confirm" id="pmcp-modal-confirm" class="button button-primary" hidden><?php esc_html_e( 'Confirm', 'praisonai-mcp' ); ?></button>
	</form>
</dialog>
<?php
	},
	$settings,
	$rbac,
	$tools,
	$stats,
	$posture,
	$approvals,
	$snapshots,
	$audit_logs,
	$oauth_clients,
	$active_tokens,
	$mcp_endpoint,
	$wp_roles,
	$modules,
	$integrations,
	$active_tab
);
