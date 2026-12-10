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

		$tools      = array();
		$used_slugs = array();
		foreach ( $abilities as $ability_name => $ability ) {
			$ability_name = (string) $ability_name;
			if ( 0 === strpos( $ability_name, 'praisonai-mcp/' ) ) {
				continue;
			}

			$meta = method_exists( $ability, 'get_meta' ) ? (array) $ability->get_meta() : array();
			if ( empty( $meta['show_in_rest'] ) ) {
				continue;
			}

			$annotations     = isset( $meta['annotations'] ) && is_array( $meta['annotations'] ) ? $meta['annotations'] : array();
			$read_only       = ! empty( $annotations['readonly'] );
			$destructive_raw = array_key_exists( 'destructive', $annotations ) ? $annotations['destructive'] : null;
			$is_destructive  = ! $read_only && ( false !== $destructive_raw );

			$primary_cap   = $read_only ? 'read' : 'manage_options';
			$required_caps = array( $primary_cap );
			if ( method_exists( $ability, 'get_required_capabilities' ) ) {
				$caps = $ability->get_required_capabilities();
				if ( is_string( $caps ) && '' !== trim( $caps ) ) {
					$primary_cap   = trim( $caps );
					$required_caps = array( $primary_cap );
				} elseif ( is_array( $caps ) && ! empty( $caps ) ) {
					$clean_caps = array();
					foreach ( $caps as $cap ) {
						if ( is_string( $cap ) && '' !== trim( $cap ) ) {
							$clean_caps[] = trim( $cap );
						}
					}
					$clean_caps = array_values( array_unique( $clean_caps ) );
					if ( ! empty( $clean_caps ) ) {
						$primary_cap   = $clean_caps[0];
						$required_caps = $clean_caps;
					}
				}
			}

			$base_slug = 'ability_' . preg_replace( '/[^a-zA-Z0-9_]/', '_', $ability_name );
			$slug      = $base_slug;
			if ( isset( $used_slugs[ $slug ] ) ) {
				$slug = $base_slug . '_' . substr( md5( $ability_name ), 0, 6 );
			}
			$used_slugs[ $slug ] = true;

			$description      = method_exists( $ability, 'get_description' ) ? (string) $ability->get_description() : $ability_name;
			$schema           = method_exists( $ability, 'get_input_schema' ) ? $ability->get_input_schema() : array();
			$has_input_schema = ! empty( $schema );

			$tools[] = array(
				'name'         => $slug,
				'module'       => 'abilities_api',
				'description'  => sprintf( '[WP Ability: %s] %s', $ability_name, $description ),
				'capability'   => $primary_cap,
				'capabilities' => $required_caps,
				'scope'        => $is_destructive ? 'mcp:admin' : ( $read_only ? 'mcp:read' : 'mcp:write' ),
				'require_hitl' => $is_destructive,
				'annotations'  => array(
					'readOnlyHint'    => $read_only,
					'destructiveHint' => $is_destructive,
					'idempotentHint'  => ! empty( $annotations['idempotent'] ),
					'openWorldHint'   => false,
				),
				'inputSchema'  => $has_input_schema ? $schema : array(
					'type'       => 'object',
					'properties' => new \stdClass(),
				),
				'callback'     => static function ( $args, $auth = array() ) use ( $ability, $has_input_schema ) {
					if ( ! method_exists( $ability, 'execute' ) ) {
						return new \WP_Error( 'ability_unexecutable', __( 'Ability cannot be executed.', 'praisonai-mcp' ) );
					}
					$prev_user = get_current_user_id();
					$user_id   = absint( $auth['user_id'] ?? 0 );
					try {
						if ( $user_id ) {
							wp_set_current_user( $user_id );
						}
						$exec_args = $has_input_schema ? $args : null;
						return $ability->execute( $exec_args );
					} finally {
						wp_set_current_user( $prev_user );
					}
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
					'execute_callback'    => static function ( $args = array() ) use ( $server, $tool_name ) {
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
					'permission_callback' => static function () use ( $tool ) {
						$settings = Security::get_settings();
						if ( empty( $settings['enabled'] ) ) {
							return false;
						}
						if ( RBAC::requires_hitl_approval( $tool ) ) {
							return false;
						}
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
						'show_in_rest' => false,
						'annotations'  => array(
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
