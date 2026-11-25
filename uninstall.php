<?php
/**
 * Uninstall handler for PraisonAI MCP Server.
 *
 * @package PraisonAI_MCP
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

call_user_func(
	static function () {
		$settings = get_option( 'praisonai_mcp_settings', array() );

		// Only remove data if the user opted in to delete data on uninstall (safe default: preserve audit trails).
		if ( ! empty( $settings['delete_data_on_uninstall'] ) ) {
			global $wpdb;

			$tables = array(
				$wpdb->prefix . 'praisonai_mcp_oauth_clients',
				$wpdb->prefix . 'praisonai_mcp_tokens',
				$wpdb->prefix . 'praisonai_mcp_audit_logs',
				$wpdb->prefix . 'praisonai_mcp_approvals',
				$wpdb->prefix . 'praisonai_mcp_snapshots',
			);

			foreach ( $tables as $table ) {
				// Table names are strictly hardcoded with $wpdb->prefix.
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
				$wpdb->query( "DROP TABLE IF EXISTS `{$table}`" );
			}

			delete_option( 'praisonai_mcp_settings' );
			delete_option( 'praisonai_mcp_rbac' );
			delete_option( 'praisonai_mcp_db_version' );
			delete_option( 'praisonai_mcp_signing_key' );
			delete_option( 'praisonai_mcp_preview_tokens' );
		}

		wp_clear_scheduled_hook( 'praisonai_mcp_daily_cleanup' );
	}
);
