<?php
/**
 * Plugin Name:       PraisonAI MCP
 * Plugin URI:        https://github.com/MervinPraison/praisonai-mcp-wp
 * Description:       100% Free & Open-Source Enterprise Model Context Protocol (MCP) Server for WordPress. Self-hosted OAuth 2.1 (PKCE, DCR, CIMD, Replay Detection), Granular RBAC, DLP/PII Masking, HITL Approvals, Prompt Injection Guard, Tamper-Evident Audit Chain, 72h Undo, Dry-Run & 10-Client Onboarding.
 * Version:           1.0.0
 * Requires at least: 6.4
 * Requires PHP:      7.4
 * Author:            Mervin Praison
 * Author URI:        https://praison.com/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       praisonai-mcp
 * Domain Path:       /languages
 *
 * @package PraisonAI_MCP
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'PRAISONAI_MCP_VERSION', '1.0.0' );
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
 */
function praisonai_mcp_activate() {
	\PraisonAI_MCP\Installer::activate();
}
register_activation_hook( __FILE__, 'praisonai_mcp_activate' );

/**
 * Plugin deactivation hook.
 */
function praisonai_mcp_deactivate() {
	\PraisonAI_MCP\Installer::deactivate();
}
register_deactivation_hook( __FILE__, 'praisonai_mcp_deactivate' );

/**
 * Bootstrap the plugin.
 *
 * @return \PraisonAI_MCP\Plugin
 */
function praisonai_mcp() {
	return \PraisonAI_MCP\Plugin::instance();
}

add_action( 'plugins_loaded', 'praisonai_mcp', 10 );
