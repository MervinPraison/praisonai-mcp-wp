<?php
/**
 * Installer & database schema management.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Handles activation, schema creation, default settings, and scheduled cleanup.
 */
class Installer {

	const DB_VERSION = '1.2.0';

	/**
	 * Run on plugin activation.
	 */
	public static function activate() {
		self::create_tables();
		self::init_default_options();
		self::ensure_signing_key();
		self::register_rewrite_rules();

		if ( ! wp_next_scheduled( 'praisonai_mcp_daily_cleanup' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'praisonai_mcp_daily_cleanup' );
		}

		if ( defined( 'PRAISONAI_MCP_VERSION' ) ) {
			update_option( 'praisonai_mcp_plugin_version', PRAISONAI_MCP_VERSION, false );
		}

		flush_rewrite_rules();
	}

	/**
	 * Run on plugin deactivation.
	 */
	public static function deactivate() {
		wp_clear_scheduled_hook( 'praisonai_mcp_daily_cleanup' );
		flush_rewrite_rules();
	}

	/**
	 * Upgrade DB schema and legacy options automatically when version changes.
	 */
	public static function maybe_upgrade() {
		$current        = (string) get_option( 'praisonai_mcp_db_version', '' );
		$plugin_version = (string) get_option( 'praisonai_mcp_plugin_version', '' );
		$needs_db       = ( '' === $current || version_compare( $current, self::DB_VERSION, '<' ) || self::DB_VERSION !== $current );
		$needs_plugin   = ( defined( 'PRAISONAI_MCP_VERSION' ) && PRAISONAI_MCP_VERSION !== $plugin_version );

		if ( $needs_db ) {
			$had_existing_settings = is_array( get_option( 'praisonai_mcp_settings', null ) );
			$had_existing_rbac     = is_array( get_option( 'praisonai_mcp_rbac', null ) );

			self::create_tables();
			self::init_default_options();
			self::ensure_signing_key();

			if ( ( '' !== $current && version_compare( $current, '1.2.0', '<' ) ) || ( '' === $current && ( $had_existing_settings || $had_existing_rbac ) ) ) {
				self::migrate_to_1_2_0();
			}
		}

		if ( $needs_db || $needs_plugin ) {
			if ( function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_schedule_event' ) && ! wp_next_scheduled( 'praisonai_mcp_daily_cleanup' ) ) {
				wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'praisonai_mcp_daily_cleanup' );
			}
			if ( defined( 'PRAISONAI_MCP_VERSION' ) ) {
				update_option( 'praisonai_mcp_plugin_version', PRAISONAI_MCP_VERSION, false );
			}
		}
	}

	/**
	 * Migrate legacy v1.0.0–v1.0.3 settings and RBAC policies to hardened v1.0.4 (DB 1.2.0) defaults.
	 */
	public static function migrate_to_1_2_0() {
		$removed_tools = array(
			'toggle_plugin',
			'update_user_role',
			'delete_user',
			'flush_rewrite_rules',
		);

		$rbac = get_option( 'praisonai_mcp_rbac', null );
		if ( is_array( $rbac ) ) {
			$rbac_changed = false;

			$hitl_tools = isset( $rbac['hitl_tools'] ) && is_array( $rbac['hitl_tools'] ) ? $rbac['hitl_tools'] : array();
			$new_hitl   = array_values( array_diff( $hitl_tools, $removed_tools, array( 'rest_call_endpoint' ) ) );
			if ( $new_hitl !== $hitl_tools ) {
				$rbac['hitl_tools'] = $new_hitl;
				$rbac_changed       = true;
			}

			$disabled_tools = isset( $rbac['disabled_tools'] ) && is_array( $rbac['disabled_tools'] ) ? $rbac['disabled_tools'] : array();
			$new_disabled   = array_values( array_diff( $disabled_tools, $removed_tools ) );
			if ( ! in_array( 'read_debug_log', $new_disabled, true ) ) {
				$new_disabled[] = 'read_debug_log';
			}
			if ( $new_disabled !== $disabled_tools ) {
				$rbac['disabled_tools'] = $new_disabled;
				$rbac_changed           = true;
			}

			if ( isset( $rbac['role_policies'] ) && is_array( $rbac['role_policies'] ) ) {
				foreach ( $rbac['role_policies'] as $role => $policy ) {
					if ( isset( $policy['tools'] ) && is_array( $policy['tools'] ) ) {
						$filtered = array_values( array_diff( $policy['tools'], $removed_tools ) );
						if ( $filtered !== $policy['tools'] ) {
							$rbac['role_policies'][ $role ]['tools'] = $filtered;
							$rbac_changed                            = true;
						}
					}
				}
			}

			if ( $rbac_changed ) {
				update_option( 'praisonai_mcp_rbac', $rbac, false );
			}
		}

		$settings = get_option( 'praisonai_mcp_settings', null );
		if ( is_array( $settings ) ) {
			$settings_changed = false;

			if ( array_key_exists( 'remote_admin_tools_enabled', $settings ) ) {
				unset( $settings['remote_admin_tools_enabled'] );
				$settings_changed = true;
			}

			if ( ! isset( $settings['governed_rest_methods'] ) || array( 'GET' ) !== $settings['governed_rest_methods'] ) {
				$settings['governed_rest_methods'] = array( 'GET' );
				$settings_changed                  = true;
			}

			$legacy_ns = isset( $settings['governed_rest_namespaces'] ) ? trim( (string) $settings['governed_rest_namespaces'] ) : '';
			if ( 'wp/v2,wc/v3,yoast/v1,rankmath/v1' === $legacy_ns ) {
				$settings['governed_rest_namespaces'] = 'wp/v2,yoast/v1,rankmath/v1';
				$settings_changed                     = true;
			}

			if ( ! isset( $settings['abilities_bridge_enabled'] ) || false !== $settings['abilities_bridge_enabled'] ) {
				$settings['abilities_bridge_enabled'] = false;
				$settings_changed                     = true;
			}

			if ( $settings_changed ) {
				update_option( 'praisonai_mcp_settings', $settings, false );
			}
		}
	}

	/**
	 * Register well-known OAuth 2.1 discovery rewrite rules.
	 */
	public static function register_rewrite_rules() {
		add_rewrite_rule(
			'^\.well-known/oauth-protected-resource(?:/(.*))?$',
			'index.php?praisonai_mcp_wellknown=protected-resource',
			'top'
		);
		add_rewrite_rule(
			'^\.well-known/oauth-authorization-server/?$',
			'index.php?praisonai_mcp_wellknown=authorization-server',
			'top'
		);
	}

	/**
	 * Create or migrate custom database tables via dbDelta.
	 */
	public static function create_tables() {
		global $wpdb;

		if ( ! function_exists( 'dbDelta' ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/upgrade.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}

		$charset_collate = $wpdb->get_charset_collate();

		$clients_table   = $wpdb->prefix . 'praisonai_mcp_oauth_clients';
		$tokens_table    = $wpdb->prefix . 'praisonai_mcp_tokens';
		$logs_table      = $wpdb->prefix . 'praisonai_mcp_audit_logs';
		$approvals_table = $wpdb->prefix . 'praisonai_mcp_approvals';
		$snapshots_table = $wpdb->prefix . 'praisonai_mcp_snapshots';

		$sql = array();

		$sql[] = "CREATE TABLE {$clients_table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			client_id varchar(255) NOT NULL,
			client_secret_hash varchar(128) DEFAULT '' NOT NULL,
			client_name varchar(255) NOT NULL,
			client_type varchar(32) DEFAULT 'public' NOT NULL,
			registration_type varchar(32) DEFAULT 'dcr' NOT NULL,
			redirect_uris longtext NOT NULL,
			allowed_scopes text NOT NULL,
			created_by bigint(20) unsigned DEFAULT 0 NOT NULL,
			is_active tinyint(1) DEFAULT 1 NOT NULL,
			last_used_at datetime DEFAULT NULL,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY client_id (client_id(191)),
			KEY is_active (is_active)
		) {$charset_collate};";

		$sql[] = "CREATE TABLE {$tokens_table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			token_hash varchar(128) NOT NULL,
			token_type varchar(32) NOT NULL,
			token_prefix varchar(16) DEFAULT '' NOT NULL,
			label varchar(255) DEFAULT '' NOT NULL,
			client_id varchar(255) NOT NULL,
			user_id bigint(20) unsigned NOT NULL,
			scopes text NOT NULL,
			resource_uri varchar(500) DEFAULT '' NOT NULL,
			code_challenge varchar(255) DEFAULT '' NOT NULL,
			code_challenge_method varchar(16) DEFAULT '' NOT NULL,
			redirect_uri varchar(500) DEFAULT '' NOT NULL,
			expires_at datetime NOT NULL,
			revoked_at datetime DEFAULT NULL,
			last_used_at datetime DEFAULT NULL,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY token_hash (token_hash),
			KEY user_id (user_id),
			KEY client_id (client_id(191)),
			KEY token_type_expires (token_type, expires_at)
		) {$charset_collate};";

		$sql[] = "CREATE TABLE {$logs_table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			request_id varchar(64) DEFAULT '' NOT NULL,
			user_id bigint(20) unsigned DEFAULT 0 NOT NULL,
			client_id varchar(255) DEFAULT '' NOT NULL,
			method varchar(100) NOT NULL,
			tool_name varchar(191) DEFAULT '' NOT NULL,
			arguments_json longtext,
			status varchar(32) NOT NULL,
			error_message text,
			ip_address varchar(64) DEFAULT '' NOT NULL,
			duration_ms int(11) unsigned DEFAULT 0 NOT NULL,
			snapshot_id bigint(20) unsigned DEFAULT 0 NOT NULL,
			prev_hash varchar(64) DEFAULT '' NOT NULL,
			entry_hash varchar(64) DEFAULT '' NOT NULL,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY created_at (created_at),
			KEY user_id (user_id),
			KEY tool_name (tool_name),
			KEY status (status)
		) {$charset_collate};";

		$sql[] = "CREATE TABLE {$approvals_table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			approval_uuid varchar(64) NOT NULL,
			user_id bigint(20) unsigned NOT NULL,
			client_id varchar(255) DEFAULT '' NOT NULL,
			tool_name varchar(191) NOT NULL,
			arguments_json longtext NOT NULL,
			status varchar(32) DEFAULT 'pending' NOT NULL,
			result_json longtext,
			reviewed_by bigint(20) unsigned DEFAULT 0 NOT NULL,
			review_note text,
			expires_at datetime NOT NULL,
			reviewed_at datetime DEFAULT NULL,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY approval_uuid (approval_uuid),
			KEY status_expires (status, expires_at)
		) {$charset_collate};";

		$sql[] = "CREATE TABLE {$snapshots_table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			snapshot_uuid varchar(64) NOT NULL,
			user_id bigint(20) unsigned NOT NULL,
			tool_name varchar(191) NOT NULL,
			entity_type varchar(64) NOT NULL,
			entity_id varchar(191) NOT NULL,
			before_state longtext NOT NULL,
			restored_at datetime DEFAULT NULL,
			restored_by bigint(20) unsigned DEFAULT 0 NOT NULL,
			expires_at datetime NOT NULL,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY snapshot_uuid (snapshot_uuid),
			KEY entity_lookup (entity_type, entity_id(100)),
			KEY expires_at (expires_at)
		) {$charset_collate};";

		if ( function_exists( 'dbDelta' ) ) {
			$had_error = false;
			foreach ( $sql as $query ) {
				if ( property_exists( $wpdb, 'last_error' ) ) {
					$wpdb->last_error = '';
				}
				dbDelta( $query );
				if ( ! empty( $wpdb->last_error ) ) {
					$had_error = true;
				}
			}
			if ( ! $had_error ) {
				update_option( 'praisonai_mcp_db_version', self::DB_VERSION, false );
			}
		}
	}

	/**
	 * Initialize default settings if missing.
	 */
	public static function init_default_options() {
		$defaults = self::get_default_settings();
		$existing = get_option( 'praisonai_mcp_settings', null );
		if ( null === $existing || ! is_array( $existing ) ) {
			add_option( 'praisonai_mcp_settings', $defaults, '', false );
		}

		$rbac = get_option( 'praisonai_mcp_rbac', null );
		if ( null === $rbac || ! is_array( $rbac ) ) {
			add_option( 'praisonai_mcp_rbac', self::get_default_rbac(), '', false );
		}
	}

	/**
	 * Ensure a high-entropy signing key exists for HMAC preview tokens & tamper-evident audit chains.
	 */
	public static function ensure_signing_key() {
		if ( defined( 'PRAISONAI_MCP_SIGNING_KEY' ) && PRAISONAI_MCP_SIGNING_KEY ) {
			return;
		}
		$existing = get_option( 'praisonai_mcp_signing_key', '' );
		if ( empty( $existing ) ) {
			$key = bin2hex( random_bytes( 32 ) );
			add_option( 'praisonai_mcp_signing_key', $key, '', false );
		}
	}

	/**
	 * Return default plugin settings.
	 *
	 * @return array
	 */
	public static function get_default_settings() {
		return array(
			'enabled'                     => true,
			'read_only_mode'              => false,
			'drafts_only_mode'            => false,
			'oauth_enabled'               => true,
			'oauth_allow_dcr'             => true,
			'oauth_allow_cimd'            => false,
			'abilities_bridge_export_enabled' => false,
			'allow_pat'                   => true,
			'allow_app_passwords'         => true,
			'access_token_ttl'            => 3600,
			'refresh_token_ttl'           => 2592000,
			'rate_limit_rpm'              => 60,
			'rate_limit_burst'            => 20,
			'brute_force_max_attempts'    => 10,
			'brute_force_lockout_minutes' => 15,
			'max_request_bytes'           => 524288,
			'ip_allowlist'                => '',
			'ip_denylist'                 => '',
			'cors_allowed_origins'        => '',
			'dlp_enabled'                 => true,
			'dlp_mask_emails'             => true,
			'dlp_mask_phones'             => true,
			'dlp_mask_cards'              => true,
			'dlp_mask_ssn'                => true,
			'dlp_mask_secrets'            => true,
			'prompt_guard_mode'           => 'block', // block | warn | off.
			'prompt_guard_wrap_untrusted' => true,
			'hitl_enabled'                => true,
			'hitl_expiry_hours'           => 24,
			'hitl_notify_email'           => false,
			'snapshots_enabled'           => true,
			'snapshot_retention_hours'    => 72,
			'audit_log_enabled'           => true,
			'audit_retention_days'        => 30,
			'governed_rest_enabled'       => true,
			'governed_rest_methods'       => array( 'GET' ),
			'governed_rest_namespaces'    => 'wp/v2,yoast/v1,rankmath/v1',
			'abilities_bridge_enabled'    => false,
			'auto_flush_cache'            => true,
			'brand_guidelines'            => '',
			'delete_data_on_uninstall'    => false,
		);
	}

	/**
	 * Return default RBAC policy.
	 *
	 * @return array
	 */
	public static function get_default_rbac() {
		return array(
			'disabled_tools' => array(
				'read_debug_log',
			),
			'hitl_tools'     => array(
				'delete_post',
				'update_site_option',
				'woo_refund_order',
			),
			'role_policies'  => array(
				'administrator' => array(
					'mode'  => 'all',
					'tools' => array(),
				),
				'editor'        => array(
					'mode'  => 'allowlist',
					'tools' => array(
						'list_posts',
						'get_post',
						'create_post',
						'update_post',
						'list_post_revisions',
						'restore_post_revision',
						'create_preview_link',
						'list_terms',
						'create_term',
						'list_media',
						'get_post_blocks',
						'update_post_block',
						'insert_post_block',
						'delete_post_block',
						'list_comments',
						'moderate_comment',
						'seo_detect_plugins',
						'seo_get_post_meta',
						'seo_update_post_meta',
						'seo_audit_post',
						'seo_bulk_audit',
						'snapshot_list',
						'snapshot_restore',
					),
				),
				'author'        => array(
					'mode'  => 'allowlist',
					'tools' => array(
						'list_posts',
						'get_post',
						'create_post',
						'update_post',
						'create_preview_link',
						'get_post_blocks',
						'update_post_block',
						'seo_get_post_meta',
						'seo_audit_post',
					),
				),
				'shop_manager'  => array(
					'mode'  => 'allowlist',
					'tools' => array(
						'woo_list_products',
						'woo_get_product',
						'woo_create_product',
						'woo_update_product',
						'woo_bulk_update_prices',
						'woo_list_orders',
						'woo_get_order',
						'woo_update_order_status',
						'woo_list_coupons',
						'woo_create_coupon',
						'woo_store_report',
					),
				),
			),
		);
	}

	/**
	 * Daily WP-Cron cleanup of expired tokens, snapshots, approvals, and old audit logs.
	 */
	public static function run_daily_cleanup() {
		global $wpdb;

		$settings = get_option( 'praisonai_mcp_settings', self::get_default_settings() );
		$now      = current_time( 'mysql', true );

		$tokens_table = $wpdb->prefix . 'praisonai_mcp_tokens';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE expires_at < %s',
				$tokens_table,
				gmdate( 'Y-m-d H:i:s', strtotime( $now ) - DAY_IN_SECONDS )
			)
		);

		$snapshots_table = $wpdb->prefix . 'praisonai_mcp_snapshots';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE expires_at < %s',
				$snapshots_table,
				$now
			)
		);

		$approvals_table = $wpdb->prefix . 'praisonai_mcp_approvals';
		$stale_cutoff    = gmdate( 'Y-m-d H:i:s', strtotime( $now ) - 900 );
		// Transition stale 'executing' approvals (interrupted/timed-out after 15 minutes) to 'failed'.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET status = %s, review_note = CASE WHEN review_note IS NULL OR review_note = %s THEN %s ELSE CONCAT(review_note, %s) END WHERE status = %s AND ( expires_at < %s OR ( reviewed_at IS NOT NULL AND reviewed_at < %s ) OR ( reviewed_at IS NULL AND created_at < %s ) )',
				$approvals_table,
				'failed',
				'',
				'Execution interrupted or timed out after 15 minutes.',
				' [Execution interrupted or timed out after 15 minutes.]',
				'executing',
				$now,
				$stale_cutoff,
				$stale_cutoff
			)
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET status = %s WHERE status = %s AND expires_at < %s',
				$approvals_table,
				'expired',
				'pending',
				$now
			)
		);

		$days          = max( 1, absint( $settings['audit_retention_days'] ?? 30 ) );
		$retention_cut = gmdate( 'Y-m-d H:i:s', strtotime( $now ) - ( $days * DAY_IN_SECONDS ) );
		// Prune terminal approval rows older than retention window.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE status IN (%s, %s, %s, %s) AND created_at < %s',
				$approvals_table,
				'expired',
				'rejected',
				'approved',
				'failed',
				$retention_cut
			)
		);

		// Prune revoked DCR/CIMD clients older than 30 days to prevent hitting the active/registered client cap.
		$clients_table    = $wpdb->prefix . 'praisonai_mcp_oauth_clients';
		$client_prune_cut = gmdate( 'Y-m-d H:i:s', strtotime( $now ) - ( 30 * DAY_IN_SECONDS ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE is_active = %d AND registration_type IN (%s, %s) AND COALESCE(last_used_at, created_at) < %s',
				$clients_table,
				0,
				'dcr',
				'cimd',
				$client_prune_cut
			)
		);

		$logs_table = $wpdb->prefix . 'praisonai_mcp_audit_logs';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE created_at < %s',
				$logs_table,
				$retention_cut
			)
		);
	}
}
