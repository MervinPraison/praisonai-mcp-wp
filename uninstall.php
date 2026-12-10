<?php
/**
 * Uninstall handler for PraisonAI MCP Server.
 *
 * @package PraisonAI_MCP
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

if ( ! function_exists( 'praisonai_mcp_uninstall_site' ) ) {
	/**
	 * Clean up PraisonAI MCP tables, options, transients, cron hooks, and rewrite rules for the current site.
	 */
	function praisonai_mcp_uninstall_site() {
		global $wpdb;

		$settings = get_option( 'praisonai_mcp_settings', array() );

		// Only remove tables and persistent options if the user opted in (safe default: preserve audit trails).
		if ( ! empty( $settings['delete_data_on_uninstall'] ) ) {
			$tables = array(
				$wpdb->prefix . 'praisonai_mcp_oauth_clients',
				$wpdb->prefix . 'praisonai_mcp_tokens',
				$wpdb->prefix . 'praisonai_mcp_audit_logs',
				$wpdb->prefix . 'praisonai_mcp_approvals',
				$wpdb->prefix . 'praisonai_mcp_snapshots',
			);

			foreach ( $tables as $table ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
				$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table ) );
			}

			delete_option( 'praisonai_mcp_settings' );
			delete_option( 'praisonai_mcp_rbac' );
			delete_option( 'praisonai_mcp_db_version' );
			delete_option( 'praisonai_mcp_signing_key' );
			delete_option( 'praisonai_mcp_plugin_version' );
			delete_option( 'praisonai_mcp_preview_tokens' );
		}

		// Always purge ephemeral plugin transients, scheduled cron hooks, and cached rewrite rules.
		$like_transient = $wpdb->esc_like( '_transient_praisonai_mcp_' ) . '%';
		$like_timeout   = $wpdb->esc_like( '_transient_timeout_praisonai_mcp_' ) . '%';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE option_name LIKE %s OR option_name LIKE %s',
				$wpdb->options,
				$like_transient,
				$like_timeout
			)
		);

		wp_clear_scheduled_hook( 'praisonai_mcp_daily_cleanup' );
		delete_option( 'rewrite_rules' );
	}
}

call_user_func(
	static function () {
		if ( is_multisite() ) {
			$site_ids = get_sites(
				array(
					'fields' => 'ids',
					'number' => 0,
				)
			);
			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				try {
					praisonai_mcp_uninstall_site();
				} finally {
					restore_current_blog();
				}
			}
			return;
		}

		praisonai_mcp_uninstall_site();
	}
);
