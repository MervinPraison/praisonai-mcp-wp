<?php
/**
 * WordPress Admin Dashboard, 10-Client Onboarding Hub, OAuth 2.1 Consent Screen, AJAX Handlers & CSV Export.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP\Admin;

use PraisonAI_MCP\Approvals;
use PraisonAI_MCP\Audit_Log;
use PraisonAI_MCP\Installer;
use PraisonAI_MCP\OAuth_Server;
use PraisonAI_MCP\Plugin;
use PraisonAI_MCP\RBAC;
use PraisonAI_MCP\Security;
use PraisonAI_MCP\Snapshots;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manages wp-admin menu pages, assets, settings persistence, approvals, tokens, diagnostics, and exports.
 */
class Admin {

	/**
	 * Wire WordPress admin hooks.
	 */
	public function init() {
		add_action( 'admin_menu', array( $this, 'register_menus' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_praisonai_mcp_save_settings', array( $this, 'handle_save_settings' ) );
		add_action( 'admin_post_praisonai_mcp_save_rbac', array( $this, 'handle_save_rbac' ) );
		add_action( 'admin_post_praisonai_mcp_export_audit', array( $this, 'handle_export_audit' ) );

		// Secure AJAX endpoints (all enforce nonce + manage_options).
		add_action( 'wp_ajax_praisonai_mcp_create_pat', array( $this, 'ajax_create_pat' ) );
		add_action( 'wp_ajax_praisonai_mcp_revoke_token', array( $this, 'ajax_revoke_token' ) );
		add_action( 'wp_ajax_praisonai_mcp_revoke_client', array( $this, 'ajax_revoke_client' ) );
		add_action( 'wp_ajax_praisonai_mcp_review_approval', array( $this, 'ajax_review_approval' ) );
		add_action( 'wp_ajax_praisonai_mcp_restore_snapshot', array( $this, 'ajax_restore_snapshot' ) );
		add_action( 'wp_ajax_praisonai_mcp_verify_audit_chain', array( $this, 'ajax_verify_audit_chain' ) );
	}

	/**
	 * Register WP Admin menu and hidden OAuth 2.1 consent page.
	 */
	public function register_menus() {
		add_menu_page(
			__( 'PraisonAI MCP Server', 'praisonai-mcp' ),
			__( 'PraisonAI MCP', 'praisonai-mcp' ),
			'manage_options',
			'praisonai-mcp',
			array( $this, 'render_dashboard' ),
			'dashicons-rest-api',
			65
		);

		$consent_hook = add_submenu_page(
			'',
			__( 'Authorize AI Agent', 'praisonai-mcp' ),
			__( 'Authorize AI Agent', 'praisonai-mcp' ),
			'read',
			'praisonai-mcp-oauth-consent',
			array( $this, 'render_oauth_consent' )
		);

		if ( $consent_hook ) {
			add_action( "load-{$consent_hook}", array( $this, 'prepare_oauth_consent' ) );
		}
	}

	/**
	 * Prepare OAuth 2.1 consent page title and clickjacking/no-store headers before HTML output begins.
	 */
	public function prepare_oauth_consent() {
		global $title;
		// phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Required for hidden submenu pages registered with empty parent slug to avoid null $title deprecation in WP core.
		$title = __( 'Authorize AI Agent — PraisonAI MCP', 'praisonai-mcp' );

		if ( ! headers_sent() ) {
			header( 'X-Frame-Options: DENY', true );
			header( "Content-Security-Policy: frame-ancestors 'none'", true );
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0', true );
		}
	}

	/**
	 * Enqueue admin CSS & vanilla JS strictly on PraisonAI MCP pages.
	 *
	 * @param string $hook Current admin page hook.
	 */
	public function enqueue_assets( $hook ) {
		$is_dashboard = ( 'toplevel_page_praisonai-mcp' === $hook );
		$is_consent   = ( 'admin_page_praisonai-mcp-oauth-consent' === $hook );
		if ( ! $is_dashboard && ! $is_consent ) {
			return;
		}

		wp_enqueue_style(
			'praisonai-mcp-admin',
			PRAISONAI_MCP_URL . 'assets/css/admin.css',
			array(),
			PRAISONAI_MCP_VERSION
		);

		// Never expose admin JS, tool inventory, or nonces on the consent screen or to non-administrators.
		if ( ! $is_dashboard || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		wp_enqueue_script(
			'praisonai-mcp-admin',
			PRAISONAI_MCP_URL . 'assets/js/admin.js',
			array(),
			PRAISONAI_MCP_VERSION,
			true
		);

		$tools_for_js = array();
		foreach ( Plugin::instance()->mcp_server()->get_all_tools() as $tool ) {
			$tools_for_js[] = array(
				'name'   => $tool['name'],
				'module' => $tool['module'] ?? 'core',
			);
		}

		$site_name_raw = (string) get_bloginfo( 'name' );
		$current_login = (string) wp_get_current_user()->user_login;

		wp_localize_script(
			'praisonai-mcp-admin',
			'praisonaiMcpAdmin',
			array(
				'ajaxUrl'        => admin_url( 'admin-ajax.php' ),
				'mcpUrl'         => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ),
				'diagnosticsUrl' => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/diagnostics' ),
				'oauthPrmUrl'    => home_url( '/.well-known/oauth-protected-resource' ),
				'oauthAsmUrl'    => home_url( '/.well-known/oauth-authorization-server' ),
				'siteName'       => sanitize_title( '' !== $site_name_raw ? $site_name_raw : 'wordpress' ),
				'siteTitle'      => '' !== $site_name_raw ? $site_name_raw : 'WordPress',
				'currentUser'    => '' !== $current_login ? $current_login : 'admin',
				'ajaxNonce'      => wp_create_nonce( 'praisonai_mcp_admin_ajax' ),
				'restNonce'      => wp_create_nonce( 'wp_rest' ),
				'tools'          => $tools_for_js,
				'i18n'           => array(
					'copied'         => __( 'Copied!', 'praisonai-mcp' ),
					'copyFailed'     => __( 'Copy failed. Select the snippet manually.', 'praisonai-mcp' ),
					'confirmRevoke'  => __( 'Revoke this credential? Connected AI agents using it will be disconnected immediately.', 'praisonai-mcp' ),
					'confirmRestore' => __( 'Restore this 72-hour rollback snapshot? The current post or option state will be reverted.', 'praisonai-mcp' ),
					'confirmApprove' => __( 'Approve and execute this high-risk MCP tool action now?', 'praisonai-mcp' ),
					'confirmReject'  => __( 'Reject this pending MCP approval request?', 'praisonai-mcp' ),
				),
			)
		);
	}

	/**
	 * Render main PraisonAI MCP Dashboard.
	 */
	public function render_dashboard() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to access PraisonAI MCP settings.', 'praisonai-mcp' ), 403 );
		}

		global $wpdb;

		$settings   = Security::get_settings();
		$rbac       = RBAC::get_policy();
		$tools      = Plugin::instance()->mcp_server()->get_all_tools();
		$stats      = Audit_Log::get_stats();
		$posture    = Security::get_security_posture();
		$approvals  = Approvals::list_requests( '', 50 );
		$snapshots  = Snapshots::list_snapshots( 50 );
		$audit_logs = Audit_Log::query( array( 'limit' => 75 ) );

		$clients_table = $wpdb->prefix . 'praisonai_mcp_oauth_clients';
		$tokens_table  = $wpdb->prefix . 'praisonai_mcp_tokens';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$oauth_clients = (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, client_id, client_name, client_type, registration_type, is_active, created_at FROM %i ORDER BY id DESC LIMIT %d',
				$clients_table,
				100
			),
			ARRAY_A
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$active_tokens = (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, token_type, token_prefix, label, client_id, user_id, scopes, expires_at, revoked_at, last_used_at, created_at FROM %i WHERE token_type IN (%s, %s) ORDER BY id DESC LIMIT %d',
				$tokens_table,
				'access',
				'pat',
				100
			),
			ARRAY_A
		);

		$mcp_endpoint = rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' );
		$wp_roles     = wp_roles()->roles;

		$modules = array();
		foreach ( $tools as $t ) {
			$m             = (string) ( $t['module'] ?? 'core' );
			$modules[ $m ] = ( $modules[ $m ] ?? 0 ) + 1;
		}
		ksort( $modules );

		$integrations = array(
			'WordPress 6.9 Abilities API' => function_exists( 'wp_register_ability' ),
			'Praison AI SEO (aiseo)'      => defined( 'AISEO_VERSION' ),
			'Praison SEO WordPress'       => defined( 'SEO_PATH' ) || class_exists( 'seo_metabox_class' ),
			'WooCommerce'                 => class_exists( 'WooCommerce' ),
			'Elementor'                   => defined( 'ELEMENTOR_VERSION' ),
			'ACF'                         => function_exists( 'get_field' ),
			'Yoast SEO'                   => defined( 'WPSEO_VERSION' ),
			'Rank Math'                   => defined( 'RANK_MATH_VERSION' ),
			'WPGraphQL'                   => class_exists( 'WPGraphQL' ),
		);

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin tab selector.
		$active_tab = isset( $_GET['tab'] ) && is_scalar( $_GET['tab'] ) ? sanitize_key( wp_unslash( (string) $_GET['tab'] ) ) : 'overview';
		$valid_tabs = array( 'overview', 'tools', 'agents', 'security', 'approvals', 'snapshots', 'audit', 'playground' );
		if ( ! in_array( $active_tab, $valid_tabs, true ) ) {
			$active_tab = 'overview';
		}

		include PRAISONAI_MCP_DIR . 'admin/views/dashboard.php';
	}

	/**
	 * Render secure OAuth 2.1 User Consent screen.
	 */
	public function render_oauth_consent() {
		if ( ! is_user_logged_in() ) {
			wp_die( esc_html__( 'Please sign in first.', 'praisonai-mcp' ), 401 );
		}

		if ( ! current_user_can( 'read' ) || ( is_multisite() && ! is_user_member_of_blog() && ! is_super_admin() ) ) {
			wp_die( esc_html__( 'You do not have permission to authorize AI agents on this site.', 'praisonai-mcp' ), 403 );
		}

		$settings = Security::get_settings();
		if ( empty( $settings['enabled'] ) || empty( $settings['oauth_enabled'] ) ) {
			wp_die( esc_html__( 'OAuth 2.1 authorization is currently disabled on this site.', 'praisonai-mcp' ), 403 );
		}

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- OAuth 2.1 GET authorization request parameters from external clients; POST consent submission verifies check_admin_referer().
		$raw_redirect_uri   = isset( $_GET['redirect_uri'] ) && is_scalar( $_GET['redirect_uri'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['redirect_uri'] ) ) : '';
		$submitted_resource = isset( $_GET['resource'] ) && is_scalar( $_GET['resource'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['resource'] ) ) : '';
		$canonical_resource = esc_url_raw( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
		$sanitized_resource = '' !== $submitted_resource ? esc_url_raw( $submitted_resource ) : $canonical_resource;
		if ( '' !== $submitted_resource && '' === $sanitized_resource ) {
			wp_die( esc_html__( 'Invalid RFC 8707 resource indicator. Must match this MCP server endpoint.', 'praisonai-mcp' ), 400 );
		}
		$params = array(
			'client_id'             => isset( $_GET['client_id'] ) && is_scalar( $_GET['client_id'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['client_id'] ) ) : '',
			'redirect_uri'          => OAuth_Server::sanitize_redirect_uri( $raw_redirect_uri ),
			'response_type'         => isset( $_GET['response_type'] ) && is_scalar( $_GET['response_type'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['response_type'] ) ) : 'code',
			'scope'                 => isset( $_GET['scope'] ) && is_scalar( $_GET['scope'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['scope'] ) ) : 'mcp:read mcp:write',
			'state'                 => isset( $_GET['state'] ) && is_scalar( $_GET['state'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['state'] ) ) : '',
			'code_challenge'        => isset( $_GET['code_challenge'] ) && is_scalar( $_GET['code_challenge'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['code_challenge'] ) ) : '',
			'code_challenge_method' => isset( $_GET['code_challenge_method'] ) && is_scalar( $_GET['code_challenge_method'] ) ? sanitize_text_field( wp_unslash( (string) $_GET['code_challenge_method'] ) ) : '',
			'resource'              => $sanitized_resource,
		);
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		// Gate new CIMD client_id URL fetches strictly to site administrators (never persist to DB on GET).
		if ( 0 === strpos( $params['client_id'], 'https://' ) && ! current_user_can( 'manage_options' ) ) {
			global $wpdb;
			$clients_table = $wpdb->prefix . 'praisonai_mcp_oauth_clients';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$existing_client = $wpdb->get_var(
				$wpdb->prepare(
					'SELECT id FROM %i WHERE client_id = %s AND is_active = 1 LIMIT 1',
					$clients_table,
					$params['client_id']
				)
			);
			if ( empty( $existing_client ) ) {
				wp_die( esc_html__( 'Only site administrators can connect new OAuth clients via Client ID Metadata Documents (CIMD).', 'praisonai-mcp' ), 403 );
			}
		}

		$client = OAuth_Server::validate_authorize_params( $params );
		if ( is_wp_error( $client ) ) {
			wp_die( esc_html( $client->get_error_message() ), 400 );
		}

		$user   = wp_get_current_user();
		$scopes = array_filter( explode( ' ', OAuth_Server::intersect_client_scopes( $params['scope'], $client ) ) );
		?>
		<div class="wrap pmcp-consent-wrap">
			<div class="pmcp-card pmcp-consent-card">
				<h1><?php esc_html_e( 'Authorize AI Agent Access', 'praisonai-mcp' ); ?></h1>
				<p>
					<?php
					printf(
						/* translators: 1: OAuth client name, 2: WordPress username */
						esc_html__( '%1$s is requesting permission to connect to your WordPress MCP Server as %2$s.', 'praisonai-mcp' ),
						'<strong>' . esc_html( $client['client_name'] ) . '</strong>',
						'<strong>' . esc_html( $user->user_login ) . '</strong>'
					);
					?>
				</p>
				<p class="description">
					<?php esc_html_e( 'Access is strictly bounded by your WordPress role, RBAC tool policy, DLP masking, and Human-in-the-Loop approvals.', 'praisonai-mcp' ); ?>
				</p>

				<h2><?php esc_html_e( 'Requested Scopes', 'praisonai-mcp' ); ?></h2>
				<ul class="pmcp-scope-list">
					<?php foreach ( $scopes as $scope ) : ?>
						<li><code><?php echo esc_html( $scope ); ?></code></li>
					<?php endforeach; ?>
				</ul>

				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="praisonai_mcp_oauth_consent" />
					<?php wp_nonce_field( 'praisonai_mcp_oauth_consent_action', 'praisonai_mcp_oauth_nonce' ); ?>
					<input type="hidden" name="client_id" value="<?php echo esc_attr( $params['client_id'] ); ?>" />
					<input type="hidden" name="redirect_uri" value="<?php echo esc_attr( $params['redirect_uri'] ); ?>" />
					<input type="hidden" name="scope" value="<?php echo esc_attr( implode( ' ', $scopes ) ); ?>" />
					<input type="hidden" name="state" value="<?php echo esc_attr( $params['state'] ); ?>" />
					<input type="hidden" name="code_challenge" value="<?php echo esc_attr( $params['code_challenge'] ); ?>" />
					<input type="hidden" name="code_challenge_method" value="<?php echo esc_attr( $params['code_challenge_method'] ); ?>" />
					<input type="hidden" name="resource" value="<?php echo esc_attr( $canonical_resource ); ?>" />

					<div class="pmcp-actions-row">
						<button type="submit" name="decision" value="deny" class="button button-secondary"><?php esc_html_e( 'Deny', 'praisonai-mcp' ); ?></button>
						<button type="submit" name="decision" value="approve" class="button button-primary"><?php esc_html_e( 'Approve & Connect', 'praisonai-mcp' ); ?></button>
					</div>
				</form>
			</div>
		</div>
		<?php
	}

	/**
	 * Handle saving Security & Governance settings.
	 */
	public function handle_save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Forbidden.', 'praisonai-mcp' ), 403 );
		}
		check_admin_referer( 'praisonai_mcp_save_settings_action', 'praisonai_mcp_settings_nonce' );

		$defaults = Installer::get_default_settings();
		$bools    = array(
			'enabled',
			'read_only_mode',
			'drafts_only_mode',
			'oauth_enabled',
			'oauth_allow_dcr',
			'oauth_allow_cimd',
			'allow_pat',
			'allow_app_passwords',
			'dlp_enabled',
			'dlp_mask_emails',
			'dlp_mask_phones',
			'dlp_mask_cards',
			'dlp_mask_ssn',
			'dlp_mask_secrets',
			'prompt_guard_wrap_untrusted',
			'hitl_enabled',
			'hitl_notify_email',
			'snapshots_enabled',
			'audit_log_enabled',
			'governed_rest_enabled',
			'abilities_bridge_enabled',
			'abilities_bridge_export_enabled',
			'auto_flush_cache',
			'delete_data_on_uninstall',
		);

		$new = wp_parse_args( Security::get_settings(), $defaults );
		foreach ( $bools as $key ) {
			$new[ $key ] = ! empty( $_POST[ $key ] );
		}

		$new['rate_limit_rpm']              = max( 1, min( 10000, isset( $_POST['rate_limit_rpm'] ) && is_scalar( $_POST['rate_limit_rpm'] ) ? absint( wp_unslash( (string) $_POST['rate_limit_rpm'] ) ) : absint( $new['rate_limit_rpm'] ?? 60 ) ) );
		$new['brute_force_max_attempts']    = max( 3, min( 100, isset( $_POST['brute_force_max_attempts'] ) && is_scalar( $_POST['brute_force_max_attempts'] ) ? absint( wp_unslash( (string) $_POST['brute_force_max_attempts'] ) ) : absint( $new['brute_force_max_attempts'] ?? 10 ) ) );
		$new['brute_force_lockout_minutes'] = max( 1, min( 1440, isset( $_POST['brute_force_lockout_minutes'] ) && is_scalar( $_POST['brute_force_lockout_minutes'] ) ? absint( wp_unslash( (string) $_POST['brute_force_lockout_minutes'] ) ) : absint( $new['brute_force_lockout_minutes'] ?? 15 ) ) );
		$new['max_request_bytes']           = max( 16384, min( 5242880, isset( $_POST['max_request_bytes'] ) && is_scalar( $_POST['max_request_bytes'] ) ? absint( wp_unslash( (string) $_POST['max_request_bytes'] ) ) : absint( $new['max_request_bytes'] ?? 524288 ) ) );
		if ( isset( $_POST['access_token_ttl'] ) && is_scalar( $_POST['access_token_ttl'] ) ) {
			$new['access_token_ttl'] = max( 300, min( 86400, absint( wp_unslash( (string) $_POST['access_token_ttl'] ) ) ) );
		}
		if ( isset( $_POST['refresh_token_ttl'] ) && is_scalar( $_POST['refresh_token_ttl'] ) ) {
			$new['refresh_token_ttl'] = max( 3600, min( 31536000, absint( wp_unslash( (string) $_POST['refresh_token_ttl'] ) ) ) );
		}
		if ( isset( $_POST['rate_limit_burst'] ) && is_scalar( $_POST['rate_limit_burst'] ) ) {
			$new['rate_limit_burst'] = max( 1, min( 1000, absint( wp_unslash( (string) $_POST['rate_limit_burst'] ) ) ) );
		}
		$new['hitl_expiry_hours']        = max( 1, min( 168, isset( $_POST['hitl_expiry_hours'] ) && is_scalar( $_POST['hitl_expiry_hours'] ) ? absint( wp_unslash( (string) $_POST['hitl_expiry_hours'] ) ) : absint( $new['hitl_expiry_hours'] ?? 24 ) ) );
		$new['snapshot_retention_hours'] = max( 1, min( 720, isset( $_POST['snapshot_retention_hours'] ) && is_scalar( $_POST['snapshot_retention_hours'] ) ? absint( wp_unslash( (string) $_POST['snapshot_retention_hours'] ) ) : absint( $new['snapshot_retention_hours'] ?? 72 ) ) );
		$new['audit_retention_days']     = max( 1, min( 365, isset( $_POST['audit_retention_days'] ) && is_scalar( $_POST['audit_retention_days'] ) ? absint( wp_unslash( (string) $_POST['audit_retention_days'] ) ) : absint( $new['audit_retention_days'] ?? 30 ) ) );

		$guard_mode               = isset( $_POST['prompt_guard_mode'] ) && is_scalar( $_POST['prompt_guard_mode'] ) ? sanitize_key( wp_unslash( (string) $_POST['prompt_guard_mode'] ) ) : 'block';
		$new['prompt_guard_mode'] = in_array( $guard_mode, array( 'block', 'warn', 'off' ), true ) ? $guard_mode : 'block';

		$new['ip_allowlist']             = isset( $_POST['ip_allowlist'] ) && is_scalar( $_POST['ip_allowlist'] ) ? sanitize_textarea_field( wp_unslash( (string) $_POST['ip_allowlist'] ) ) : '';
		$new['ip_denylist']              = isset( $_POST['ip_denylist'] ) && is_scalar( $_POST['ip_denylist'] ) ? sanitize_textarea_field( wp_unslash( (string) $_POST['ip_denylist'] ) ) : '';
		$new['cors_allowed_origins']     = isset( $_POST['cors_allowed_origins'] ) && is_scalar( $_POST['cors_allowed_origins'] ) ? sanitize_textarea_field( wp_unslash( (string) $_POST['cors_allowed_origins'] ) ) : '';
		$new['brand_guidelines']         = isset( $_POST['brand_guidelines'] ) && is_scalar( $_POST['brand_guidelines'] ) ? sanitize_textarea_field( wp_unslash( (string) $_POST['brand_guidelines'] ) ) : '';
		$new['governed_rest_namespaces'] = isset( $_POST['governed_rest_namespaces'] ) && is_scalar( $_POST['governed_rest_namespaces'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['governed_rest_namespaces'] ) ) : 'wp/v2';

		// Governed REST proxy is strictly read-only GET.
		$new['governed_rest_methods'] = array( 'GET' );

		update_option( 'praisonai_mcp_settings', $new, false );

		wp_safe_redirect( add_query_arg( array( 'page' => 'praisonai-mcp', 'tab' => 'security', 'saved' => '1' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Handle saving RBAC & Per-Tool Policy matrix.
	 */
	public function handle_save_rbac() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Forbidden.', 'praisonai-mcp' ), 403 );
		}
		check_admin_referer( 'praisonai_mcp_save_rbac_action', 'praisonai_mcp_rbac_nonce' );

		$removed_tools = array( 'toggle_plugin', 'update_user_role', 'delete_user', 'flush_rewrite_rules' );
		$existing      = RBAC::get_policy();
		$all_tools     = array_keys( Plugin::instance()->mcp_server()->get_all_tools() );
		$enabled_tools = isset( $_POST['enabled_tools'] ) && is_array( $_POST['enabled_tools'] )
			? array_map( 'sanitize_text_field', wp_unslash( $_POST['enabled_tools'] ) )
			: array();
		$hitl_tools    = isset( $_POST['hitl_tools'] ) && is_array( $_POST['hitl_tools'] )
			? array_map( 'sanitize_text_field', wp_unslash( $_POST['hitl_tools'] ) )
			: array();

		// Preserve persisted tool entries for modules not currently loaded (e.g. WooCommerce when inactive).
		$preserved_disabled = array_diff(
			(array) ( $existing['disabled_tools'] ?? array() ),
			$all_tools,
			$removed_tools
		);
		$preserved_hitl     = array_diff(
			(array) ( $existing['hitl_tools'] ?? array() ),
			$all_tools,
			$removed_tools
		);

		$existing['disabled_tools'] = array_values(
			array_unique(
				array_merge(
					array_diff( $all_tools, $enabled_tools ),
					$preserved_disabled
				)
			)
		);
		$existing['hitl_tools']     = array_values(
			array_unique(
				array_merge(
					array_intersect( $all_tools, $hitl_tools ),
					$preserved_hitl
				)
			)
		);

		$valid_roles = array_keys( wp_roles()->roles );
		if ( isset( $_POST['role_modes'] ) && is_array( $_POST['role_modes'] ) ) {
			$raw_modes = array_map( 'sanitize_key', wp_unslash( $_POST['role_modes'] ) );
			foreach ( $raw_modes as $raw_role => $mode ) {
				$role = sanitize_key( (string) $raw_role );
				if ( ! in_array( $role, $valid_roles, true ) ) {
					continue;
				}
				if ( ! in_array( $mode, array( 'all', 'allowlist', 'denylist' ), true ) ) {
					continue;
				}
				if ( ! isset( $existing['role_policies'][ $role ] ) ) {
					$existing['role_policies'][ $role ] = array( 'mode' => $mode, 'tools' => array() );
				} else {
					$existing['role_policies'][ $role ]['mode'] = $mode;
				}
			}
		}

		update_option( 'praisonai_mcp_rbac', $existing, false );

		wp_safe_redirect( add_query_arg( array( 'page' => 'praisonai-mcp', 'tab' => 'tools', 'saved' => '1' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Export audit log as CSV (with formula-injection neutralization).
	 */
	public function handle_export_audit() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Forbidden.', 'praisonai-mcp' ), 403 );
		}
		check_admin_referer( 'praisonai_mcp_export_audit_action' );

		$rows = Audit_Log::query( array( 'limit' => 500 ) );
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="praisonai-mcp-audit-log.csv"' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Cache-Control: no-store' );

		$cols  = array( 'id', 'created_at', 'user_id', 'client_id', 'method', 'tool_name', 'status', 'duration_ms', 'ip_address', 'snapshot_id', 'entry_hash', 'error_message' );
		$lines = array( implode( ',', $cols ) );
		foreach ( $rows as $row ) {
			$safe_row = array();
			foreach ( $cols as $col ) {
				$val = (string) ( $row[ $col ] ?? '' );
				if ( '' !== $val && 1 === preg_match( '/^[\x00-\x20]*[=+\-@\t\r]/', $val ) ) {
					$val = "'" . $val;
				}
				$safe_row[] = '"' . str_replace( '"', '""', $val ) . '"';
			}
			$lines[] = implode( ',', $safe_row );
		}
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Plain text CSV attachment with Content-Type: text/csv and RFC 4180 quoting.
		echo implode( "\r\n", $lines ) . "\r\n";
		exit;
	}

	/**
	 * AJAX: Create a scoped Personal Access Token.
	 */
	public function ajax_create_pat() {
		check_ajax_referer( 'praisonai_mcp_admin_ajax', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Forbidden.', 'praisonai-mcp' ) ), 403 );
		}

		$label  = isset( $_POST['label'] ) && is_scalar( $_POST['label'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['label'] ) ) : 'MCP Agent Token';
		$scopes = isset( $_POST['scopes'] ) && is_scalar( $_POST['scopes'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['scopes'] ) ) : 'mcp:read mcp:write mcp:seo';
		$days   = isset( $_POST['days'] ) && is_scalar( $_POST['days'] ) ? absint( wp_unslash( (string) $_POST['days'] ) ) : 90;

		$res = OAuth_Server::create_personal_access_token( get_current_user_id(), $label, $scopes, $days );
		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 500 );
		}
		wp_send_json_success( $res );
	}

	/**
	 * AJAX: Revoke an access token or PAT.
	 */
	public function ajax_revoke_token() {
		check_ajax_referer( 'praisonai_mcp_admin_ajax', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Forbidden.', 'praisonai-mcp' ) ), 403 );
		}
		$token_id = isset( $_POST['token_id'] ) && is_scalar( $_POST['token_id'] ) ? absint( wp_unslash( (string) $_POST['token_id'] ) ) : 0;
		OAuth_Server::revoke_token_by_id( $token_id );
		wp_send_json_success( array( 'revoked' => true ) );
	}

	/**
	 * AJAX: Revoke an OAuth client / AI agent and all its tokens.
	 */
	public function ajax_revoke_client() {
		check_ajax_referer( 'praisonai_mcp_admin_ajax', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Forbidden.', 'praisonai-mcp' ) ), 403 );
		}
		$client_id = isset( $_POST['client_id'] ) && is_scalar( $_POST['client_id'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['client_id'] ) ) : '';
		OAuth_Server::revoke_client( $client_id );
		wp_send_json_success( array( 'revoked' => true ) );
	}

	/**
	 * AJAX: Approve or reject a pending HITL approval request.
	 */
	public function ajax_review_approval() {
		check_ajax_referer( 'praisonai_mcp_admin_ajax', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Forbidden.', 'praisonai-mcp' ) ), 403 );
		}
		$uuid     = isset( $_POST['approval_id'] ) && is_scalar( $_POST['approval_id'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['approval_id'] ) ) : '';
		$decision = isset( $_POST['decision'] ) && is_scalar( $_POST['decision'] ) ? sanitize_key( wp_unslash( (string) $_POST['decision'] ) ) : '';
		$note     = isset( $_POST['note'] ) && is_scalar( $_POST['note'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['note'] ) ) : '';

		if ( ! in_array( $decision, array( 'approve', 'reject' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid approval decision.', 'praisonai-mcp' ) ), 400 );
		}

		$res = ( 'approve' === $decision )
			? Approvals::approve_and_execute( $uuid, get_current_user_id(), $note )
			: Approvals::reject( $uuid, get_current_user_id(), $note );

		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 400 );
		}
		wp_send_json_success( array( 'result' => $res ) );
	}

	/**
	 * AJAX: Restore a 72-hour rollback snapshot.
	 */
	public function ajax_restore_snapshot() {
		check_ajax_referer( 'praisonai_mcp_admin_ajax', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Forbidden.', 'praisonai-mcp' ) ), 403 );
		}
		$uuid = isset( $_POST['snapshot_uuid'] ) && is_scalar( $_POST['snapshot_uuid'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['snapshot_uuid'] ) ) : '';
		$res  = Snapshots::restore( $uuid, get_current_user_id() );
		if ( is_wp_error( $res ) ) {
			wp_send_json_error( array( 'message' => $res->get_error_message() ), 400 );
		}
		wp_send_json_success( $res );
	}

	/**
	 * AJAX: Verify tamper-evident cryptographic audit log hash chain.
	 */
	public function ajax_verify_audit_chain() {
		check_ajax_referer( 'praisonai_mcp_admin_ajax', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Forbidden.', 'praisonai-mcp' ) ), 403 );
		}
		wp_send_json_success( Audit_Log::verify_chain_integrity( 250 ) );
	}
}
