<?php
/**
 * Main plugin orchestrator singleton.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Coordinates all PraisonAI MCP subsystems.
 */
class Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * MCP Server instance.
	 *
	 * @var MCP_Server
	 */
	private $mcp_server;

	/**
	 * OAuth 2.1 Server instance.
	 *
	 * @var OAuth_Server
	 */
	private $oauth_server;

	/**
	 * WordPress Abilities API bridge.
	 *
	 * @var Abilities_Bridge
	 */
	private $abilities_bridge;

	/**
	 * Admin UI handler.
	 *
	 * @var Admin\Admin|null
	 */
	private $admin = null;

	/**
	 * Get singleton instance.
	 *
	 * @return Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
			self::$instance->boot();
		}
		return self::$instance;
	}

	/**
	 * Boot all modules and register WordPress hooks.
	 */
	private function boot() {
		Installer::maybe_upgrade();

		$this->mcp_server       = new MCP_Server();
		$this->oauth_server     = new OAuth_Server();
		$this->abilities_bridge = new Abilities_Bridge();

		// Register built-in & ecosystem tool providers.
		$this->mcp_server->register_provider( new Tools\Tools_Core_Content() );
		$this->mcp_server->register_provider( new Tools\Tools_Blocks() );
		$this->mcp_server->register_provider( new Tools\Tools_Site_Admin() );
		$this->mcp_server->register_provider( new Tools\Tools_SEO() );
		$this->mcp_server->register_provider( new Tools\Tools_WooCommerce() );
		$this->mcp_server->register_provider( new Tools\Tools_Builders_Forms() );
		$this->mcp_server->register_provider( new Tools\Tools_Governed_REST() );
		$this->mcp_server->register_provider( new Tools\Tools_Governance() );

		$this->mcp_server->init();
		$this->oauth_server->init();
		$this->abilities_bridge->init();

		// Expiring draft preview links handler.
		add_action( 'init', array( 'PraisonAI_MCP\\Installer', 'register_rewrite_rules' ) );
		add_filter( 'posts_results', array( 'PraisonAI_MCP\\Tools\\Tools_Core_Content', 'maybe_allow_preview_token' ), 10, 2 );

		// Daily cleanup cron.
		add_action( 'praisonai_mcp_daily_cleanup', array( 'PraisonAI_MCP\\Installer', 'run_daily_cleanup' ) );

		// Admin interface.
		if ( is_admin() ) {
			$this->admin = new Admin\Admin();
			$this->admin->init();
		}

		// WP-CLI STDIO server & management commands.
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			CLI::register();
		}
	}

	/**
	 * Access MCP Server instance.
	 *
	 * @return MCP_Server
	 */
	public function mcp_server() {
		return $this->mcp_server;
	}

	/**
	 * Access OAuth Server instance.
	 *
	 * @return OAuth_Server
	 */
	public function oauth_server() {
		return $this->oauth_server;
	}
}
