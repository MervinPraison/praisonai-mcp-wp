<?php
/**
 * Governed REST API Proxy Tools (policy-controlled access to third-party WordPress REST API endpoints).
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP\Tools;

use PraisonAI_MCP\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Lets AI agents safely discover and call third-party plugin REST endpoints under strict namespace & HTTP method allowlists.
 */
class Tools_Governed_REST implements Tool_Provider {

	/**
	 * Administrative WordPress REST route prefixes permanently blocked from MCP REST proxy access.
	 *
	 * @var string[]
	 */
	private static $blocked_route_prefixes = array(
		'/wp/v2/plugins',
		'/wp/v2/themes',
		'/wp/v2/users',
		'/wp/v2/settings',
		'/wp/v2/application-passwords',
		'/wp/v2/block-directory',
		'/wp-site-health/',
	);

	/**
	 * Enabled when governed_rest_enabled setting is true.
	 *
	 * @return bool
	 */
	public function is_available() {
		$settings = Security::get_settings();
		return ! empty( $settings['governed_rest_enabled'] );
	}

	/**
	 * Register governed REST tools.
	 *
	 * @return array
	 */
	public function get_tools() {
		return array(
			array(
				'name'        => 'rest_discover_routes',
				'module'      => 'governed_rest',
				'description' => 'Discover available WordPress & third-party plugin REST API routes permitted by the site namespace allowlist.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:rest',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'namespace_filter' => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_discover_routes' ),
			),
			array(
				'name'        => 'rest_call_endpoint',
				'module'      => 'governed_rest',
				'description' => 'Perform a read-only GET request against an internal WordPress REST API route permitted by the site namespace allowlist (administrative endpoints are blocked).',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:rest',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'route' ),
					'properties' => array(
						'route'  => array( 'type' => 'string', 'description' => 'REST route starting with /, e.g. /wp/v2/types' ),
						'method' => array( 'type' => 'string', 'default' => 'GET', 'enum' => array( 'GET' ) ),
						'params' => array( 'type' => 'object' ),
					),
				),
				'callback'    => array( $this, 'tool_call_endpoint' ),
			),
		);
	}

	/**
	 * Tool: rest_discover_routes.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_discover_routes( $args ) {
		if ( ! function_exists( 'rest_get_server' ) ) {
			return array( 'routes' => array() );
		}
		$settings   = Security::get_settings();
		$allowed_ns = Security::parse_list( $settings['governed_rest_namespaces'] ?? '' );
		$filter_ns  = sanitize_text_field( (string) ( $args['namespace_filter'] ?? '' ) );
		$server     = rest_get_server();
		$routes     = $server->get_routes();
		$out        = array();

		foreach ( $routes as $route => $handlers ) {
			if ( 0 === strpos( $route, '/' . PRAISONAI_MCP_REST_NAMESPACE ) || self::is_blocked_route( $route ) ) {
				continue; // Never expose own MCP/OAuth endpoints or administrative REST routes.
			}
			if ( ! self::route_in_allowed_namespaces( $route, $allowed_ns ) ) {
				continue;
			}
			if ( $filter_ns && false === strpos( $route, $filter_ns ) ) {
				continue;
			}
			$methods = array();
			foreach ( (array) $handlers as $h ) {
				if ( ! empty( $h['methods'] ) && is_array( $h['methods'] ) ) {
					$methods = array_merge( $methods, array_keys( $h['methods'] ) );
				}
			}
			$out[] = array(
				'route'   => $route,
				'methods' => array_values( array_unique( $methods ) ),
			);
			if ( count( $out ) >= 100 ) {
				break;
			}
		}

		return array(
			'allowed_namespaces' => $allowed_ns,
			'allowed_methods'    => array( 'GET' ),
			'routes'             => $out,
		);
	}

	/**
	 * Tool: rest_call_endpoint.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_call_endpoint( $args ) {
		$settings   = Security::get_settings();
		$allowed_ns = Security::parse_list( $settings['governed_rest_namespaces'] ?? '' );

		$route  = '/' . ltrim( sanitize_text_field( (string) ( $args['route'] ?? '' ) ), '/' );
		$method = strtoupper( sanitize_text_field( (string) ( $args['method'] ?? 'GET' ) ) );
		$params = isset( $args['params'] ) && is_array( $args['params'] ) ? $args['params'] : array();

		if ( 'GET' !== $method ) {
			return new \WP_Error( 'method_not_allowed', __( 'Governed REST API proxy is restricted to read-only GET requests.', 'praisonai-mcp' ) );
		}
		if ( 0 === strpos( $route, '/' . PRAISONAI_MCP_REST_NAMESPACE ) || self::is_blocked_route( $route ) ) {
			return new \WP_Error( 'forbidden_route', __( 'Access to this administrative or internal REST endpoint is blocked.', 'praisonai-mcp' ) );
		}
		if ( ! self::route_in_allowed_namespaces( $route, $allowed_ns ) ) {
			return new \WP_Error( 'namespace_not_allowed', __( 'Target REST route is outside the configured namespace allowlist.', 'praisonai-mcp' ) );
		}

		$request = new \WP_REST_Request( $method, $route );
		foreach ( $params as $k => $v ) {
			$request->set_param( sanitize_text_field( (string) $k ), $v );
		}

		$response = rest_do_request( $request );
		return array(
			'route'  => $route,
			'method' => $method,
			'status' => (int) $response->get_status(),
			'data'   => $response->get_data(),
		);
	}

	/**
	 * Check whether a REST route targets a blocked administrative WordPress core endpoint.
	 *
	 * @param string $route Route path.
	 * @return bool
	 */
	private static function is_blocked_route( $route ) {
		$lower = strtolower( $route );
		foreach ( self::$blocked_route_prefixes as $prefix ) {
			if ( $lower === rtrim( $prefix, '/' ) || 0 === strpos( $lower, rtrim( $prefix, '/' ) . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Check whether a REST route starts with an allowed namespace.
	 *
	 * @param string $route      Route path.
	 * @param array  $allowed_ns Allowed namespace prefixes.
	 * @return bool
	 */
	private static function route_in_allowed_namespaces( $route, $allowed_ns ) {
		foreach ( $allowed_ns as $ns ) {
			$prefix = '/' . trim( $ns, '/' );
			if ( $route === $prefix || 0 === strpos( $route, $prefix . '/' ) ) {
				return true;
			}
		}
		return false;
	}
}
