<?php
/**
 * Plugin Name:       PraisonAI MCP
 * Plugin URI:        https://github.com/MervinPraison/praisonai-mcp-wp
 * Description:       Model Context Protocol (MCP) server for WordPress with self-hosted OAuth 2.1, RBAC, DLP, HITL approvals, tamper-evident audit chain, 72h undo, and guided AI client onboarding.
 * Version:           1.0.6
 * Requires at least: 6.4
 * Requires PHP:      7.4
 * Author:            Mervin Praison
 * Author URI:        https://praison.com/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       praisonai-mcp
 *
 * @package PraisonAI_MCP
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'PRAISONAI_MCP_VERSION', '1.0.6' );
define( 'PRAISONAI_MCP_FILE', __FILE__ );
define( 'PRAISONAI_MCP_DIR', plugin_dir_path( __FILE__ ) );
define( 'PRAISONAI_MCP_URL', plugin_dir_url( __FILE__ ) );
define( 'PRAISONAI_MCP_BASENAME', plugin_basename( __FILE__ ) );
define( 'PRAISONAI_MCP_REST_NAMESPACE', 'praisonai-mcp/v1' );
define( 'PRAISONAI_MCP_PROTOCOL_VERSION', '2025-06-18' );

/**
 * Autoloader for PraisonAI_MCP classes.
 */
spl_autoload_register(
	static function ( $class_name ) {
		$prefix = 'PraisonAI_MCP\\';
		if ( 0 !== strpos( $class_name, $prefix ) ) {
			return;
		}

		$relative = substr( $class_name, strlen( $prefix ) );
		$parts    = explode( '\\', $relative );
		$file     = '';

		if ( count( $parts ) === 1 ) {
			$slug = strtolower( str_replace( '_', '-', $parts[0] ) );
			$file = PRAISONAI_MCP_DIR . 'includes/class-' . $slug . '.php';
		} elseif ( 'Tools' === $parts[0] && isset( $parts[1] ) ) {
			$slug = strtolower( str_replace( '_', '-', $parts[1] ) );
			if ( 0 === strpos( $slug, 'interface-' ) ) {
				$file = PRAISONAI_MCP_DIR . 'includes/tools/' . $slug . '.php';
			} else {
				$file = PRAISONAI_MCP_DIR . 'includes/tools/class-' . $slug . '.php';
			}
		} elseif ( 'Admin' === $parts[0] && isset( $parts[1] ) ) {
			$slug = strtolower( str_replace( '_', '-', $parts[1] ) );
			$file = PRAISONAI_MCP_DIR . 'admin/class-' . $slug . '.php';
		}

		if ( $file && is_readable( $file ) ) {
			require_once $file;
		}
	}
);

require_once PRAISONAI_MCP_DIR . 'includes/tools/interface-tool-provider.php';

/**
 * Plugin activation hook.
 *
 * @param bool $network_wide Whether the plugin is being network-activated on Multisite.
 */
function praisonai_mcp_activate( $network_wide = false ) {
	if ( $network_wide && is_multisite() ) {
		$site_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		);
		foreach ( $site_ids as $site_id ) {
			switch_to_blog( (int) $site_id );
			try {
				\PraisonAI_MCP\Installer::activate( false );
			} finally {
				restore_current_blog();
			}
		}
		return;
	}

	\PraisonAI_MCP\Installer::activate();
}
register_activation_hook( __FILE__, 'praisonai_mcp_activate' );

/**
 * Plugin deactivation hook.
 *
 * @param bool $network_wide Whether the plugin is being network-deactivated on Multisite.
 */
function praisonai_mcp_deactivate( $network_wide = false ) {
	if ( $network_wide && is_multisite() ) {
		$site_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		);
		foreach ( $site_ids as $site_id ) {
			switch_to_blog( (int) $site_id );
			try {
				\PraisonAI_MCP\Installer::deactivate( false );
			} finally {
				restore_current_blog();
			}
		}
		return;
	}

	\PraisonAI_MCP\Installer::deactivate();
}
register_deactivation_hook( __FILE__, 'praisonai_mcp_deactivate' );

/**
 * Initialize plugin tables and defaults when a new Multisite sub-site is created.
 *
 * @param \WP_Site $new_site Newly initialized site object.
 */
function praisonai_mcp_initialize_site( $new_site ) {
	if ( ! is_multisite() ) {
		return;
	}
	if ( ! function_exists( 'is_plugin_active_for_network' ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/plugin.php' ) ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}
	if ( ! function_exists( 'is_plugin_active_for_network' ) || ! is_plugin_active_for_network( PRAISONAI_MCP_BASENAME ) ) {
		return;
	}

	switch_to_blog( (int) $new_site->blog_id );
	try {
		\PraisonAI_MCP\Installer::activate( false );
	} finally {
		restore_current_blog();
	}
}
add_action( 'wp_initialize_site', 'praisonai_mcp_initialize_site', 20 );

/**
 * Append plugin custom tables to WordPress Multisite sub-site deletion cleanup.
 *
 * @param string[] $tables  Tables scheduled for deletion.
 * @param int      $blog_id Multisite blog ID being deleted.
 * @return string[]
 */
function praisonai_mcp_wpmu_drop_tables( $tables, $blog_id ) {
	global $wpdb;

	$prefix        = $wpdb->get_blog_prefix( (int) $blog_id );
	$plugin_tables = array(
		$prefix . 'praisonai_mcp_oauth_clients',
		$prefix . 'praisonai_mcp_tokens',
		$prefix . 'praisonai_mcp_audit_logs',
		$prefix . 'praisonai_mcp_approvals',
		$prefix . 'praisonai_mcp_snapshots',
	);

	return array_values( array_unique( array_merge( (array) $tables, $plugin_tables ) ) );
}
add_filter( 'wpmu_drop_tables', 'praisonai_mcp_wpmu_drop_tables', 10, 2 );

/**
 * Bootstrap the plugin.
 *
 * @return \PraisonAI_MCP\Plugin
 */
function praisonai_mcp() {
	return \PraisonAI_MCP\Plugin::instance();
}

add_action(
	'plugins_loaded',
	static function () {
		praisonai_mcp();
	},
	10
);
