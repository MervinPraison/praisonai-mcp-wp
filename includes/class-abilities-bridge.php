<?php
/**
 * WordPress 6.9+ Abilities API bidirectional bridge.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Bridges WordPress core Abilities API with PraisonAI MCP Server.
 * - Imports any third-party/core abilities registered via wp_register_ability() as governed MCP tools.
 * - Optionally registers PraisonAI MCP tools into WordPress Abilities API when explicitly enabled.
 */
class Abilities_Bridge {

	/**
	 * Attach WordPress Abilities API hooks if supported by current WP version.
	 */
	public function init() {
		$settings = Security::get_settings();
		if ( empty( $settings['abilities_bridge_enabled'] ) ) {
			return;
		}
		if ( function_exists( 'wp_register_ability_category' ) ) {
			add_action( 'wp_abilities_api_categories_init', array( $this, 'register_ability_category' ), 10 );
		}
		if ( ! empty( $settings['abilities_bridge_export_enabled'] ) && function_exists( 'wp_register_ability' ) ) {
			add_action( 'wp_abilities_api_init', array( $this, 'export_tools_as_abilities' ), 20 );
		}
	}

	/**
	 * Register the praisonai-mcp ability category in WordPress 6.9+.
	 */
	public function register_ability_category() {
		if ( function_exists( 'wp_register_ability_category' ) ) {
			wp_register_ability_category(
				'praisonai-mcp',
				array(
					'label'       => __( 'PraisonAI MCP', 'praisonai-mcp' ),
					'description' => __( 'Governed WordPress tools exposed by PraisonAI MCP Server.', 'praisonai-mcp' ),
				)
			);
		}
	}

	/**
	 * Discover abilities registered in WordPress core/plugins and wrap them as MCP tools.
	 *
	 * @return array List of MCP tool definitions.
	 */
	public static function get_imported_ability_tools() {
		$settings = Security::get_settings();
		if ( empty( $settings['abilities_bridge_enabled'] ) || ! function_exists( 'wp_get_abilities' ) ) {
			return array();
		}

		$abilities = wp_get_abilities();
		if ( ! is_array( $abilities ) ) {
			return array();
		}

		$tools = array();
		foreach ( $abilities as $ability_name => $ability ) {
			if ( 0 === strpos( (string) $ability_name, 'praisonai-mcp/' ) ) {
				continue;
			}

			$slug        = 'ability_' . preg_replace( '/[^a-zA-Z0-9_]/', '_', (string) $ability_name );
			$description = method_exists( $ability, 'get_description' ) ? $ability->get_description() : (string) $ability_name;
			$schema      = method_exists( $ability, 'get_input_schema' ) ? $ability->get_input_schema() : array();
			$meta        = method_exists( $ability, 'get_meta' ) ? (array) $ability->get_meta() : array();
			$read_only   = ! empty( $meta['annotations']['readonly'] );

			$tools[] = array(
				'name'        => $slug,
				'module'      => 'abilities_api',
				'description' => sprintf( '[WP Ability: %s] %s', $ability_name, $description ),
				'capability'  => 'read',
				'scope'       => $read_only ? 'mcp:read' : 'mcp:write',
				'annotations' => array(
					'readOnlyHint'    => $read_only,
					'destructiveHint' => ! empty( $meta['annotations']['destructive'] ),
					'idempotentHint'  => ! empty( $meta['annotations']['idempotent'] ),
					'openWorldHint'   => false,
				),
				'inputSchema' => ! empty( $schema ) ? $schema : array(
					'type'       => 'object',
					'properties' => new \stdClass(),
				),
				'callback'    => static function ( $args ) use ( $ability ) {
					if ( method_exists( $ability, 'execute' ) ) {
						return $ability->execute( $args );
					}
					return new \WP_Error( 'ability_unexecutable', __( 'Ability cannot be executed.', 'praisonai-mcp' ) );
				},
			);
		}

		return $tools;
	}

	/**
	 * Register PraisonAI MCP built-in tools into WordPress Core Abilities API.
	 */
	public function export_tools_as_abilities() {
		if ( ! function_exists( 'wp_register_ability' ) ) {
			return;
		}

		$settings = Security::get_settings();
		if ( empty( $settings['abilities_bridge_export_enabled'] ) ) {
			return;
		}

		$tools  = Plugin::instance()->mcp_server()->get_all_tools( false );
		$server = Plugin::instance()->mcp_server();

		foreach ( $tools as $tool ) {
			$ability_id = 'praisonai-mcp/' . str_replace( '_', '-', $tool['name'] );
			$tool_name  = $tool['name'];

			wp_register_ability(
				$ability_id,
				array(
					'label'               => $tool['name'],
					'description'         => $tool['description'],
					'category'            => 'praisonai-mcp',
					'input_schema'        => $tool['inputSchema'],
					'execute_callback'    => static function ( $args ) use ( $server, $tool_name ) {
						$user_id = get_current_user_id();
						if ( ! $user_id ) {
							return new \WP_Error( 'not_logged_in', __( 'Authentication required.', 'praisonai-mcp' ) );
						}
						$auth = array(
							'user_id'   => $user_id,
							'client_id' => 'wp-abilities-api',
							'scopes'    => OAuth_Server::get_supported_scopes(),
							'auth_type' => 'abilities_api',
						);
						return $server->execute_governed_tool( $tool_name, is_array( $args ) ? $args : array(), $auth );
					},
					'permission_callback' => static function () use ( $server, $tool ) {
						$user_id = get_current_user_id();
						if ( ! $user_id ) {
							return false;
						}
						$auth = array(
							'user_id'   => $user_id,
							'client_id' => 'wp-abilities-api',
							'scopes'    => OAuth_Server::get_supported_scopes(),
							'auth_type' => 'abilities_api',
						);
						return ! is_wp_error( RBAC::can_execute_tool( $tool, $auth ) );
					},
					'meta'                => array(
						'annotations' => array(
							'readonly'    => ! empty( $tool['annotations']['readOnlyHint'] ),
							'destructive' => ! empty( $tool['annotations']['destructiveHint'] ),
							'idempotent'  => ! empty( $tool['annotations']['idempotentHint'] ),
						),
					),
				)
			);
		}
	}
}