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
				'description' => 'Invoke an internal WordPress REST API route governed by allowed namespaces, allowed HTTP methods, RBAC, and HITL policy.',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:rest',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'route' ),
					'properties' => array(
						'route'  => array( 'type' => 'string', 'description' => 'REST route starting with /, e.g. /wp/v2/types' ),
						'method' => array( 'type' => 'string', 'default' => 'GET', 'enum' => array( 'GET', 'POST', 'PUT', 'PATCH', 'DELETE' ) ),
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
			if ( 0 === strpos( $route, '/' . PRAISONAI_MCP_REST_NAMESPACE ) ) {
				continue; // Never allow recursive calls into our own MCP/OAuth endpoints.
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
			'allowed_methods'    => (array) ( $settings['governed_rest_methods'] ?? array( 'GET' ) ),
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
		$settings        = Security::get_settings();
		$allowed_ns      = Security::parse_list( $settings['governed_rest_namespaces'] ?? '' );
		$allowed_methods = array_map( 'strtoupper', (array) ( $settings['governed_rest_methods'] ?? array( 'GET' ) ) );

		$route  = '/' . ltrim( sanitize_text_field( (string) ( $args['route'] ?? '' ) ), '/' );
		$method = strtoupper( sanitize_text_field( (string) ( $args['method'] ?? 'GET' ) ) );
		$params = isset( $args['params'] ) && is_array( $args['params'] ) ? $args['params'] : array();

		if ( 0 === strpos( $route, '/' . PRAISONAI_MCP_REST_NAMESPACE ) ) {
			return new \WP_Error( 'forbidden_route', __( 'Recursive access to praisonai-mcp endpoints is blocked.', 'praisonai-mcp' ) );
		}
		if ( ! in_array( $method, $allowed_methods, true ) ) {
			return new \WP_Error(
				'method_not_allowed',
				sprintf(
					/* translators: %s: HTTP method */
					__( 'HTTP method %s is not enabled in Governed REST API policy.', 'praisonai-mcp' ),
					$method
				)
			);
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
