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
 * Lets AI agents safely discover and call third-party plugin REST endpoints under strict namespace & read-only GET allowlists.
 */
class Tools_Governed_REST implements Tool_Provider {

	/**
	 * Administrative and sensitive WordPress/WooCommerce REST route prefixes permanently blocked from MCP REST proxy access.
	 *
	 * @var string[]
	 */
	private static $blocked_route_prefixes = array(
		'/wp/v2/users',
		'/wp/v2/plugins',
		'/wp/v2/themes',
		'/wp/v2/settings',
		'/wp/v2/application-passwords',
		'/wp/v2/block-directory',
		'/wp/v2/block-renderer',
		'/wp/v2/comments',
		'/wp/v2/templates',
		'/wp/v2/template-parts',
		'/wp/v2/global-styles',
		'/wp/v2/widgets',
		'/wp/v2/widget-types',
		'/wp/v2/sidebars',
		'/wp/v2/navigation',
		'/wp/v2/menus',
		'/wp/v2/menu-items',
		'/wp/v2/menu-locations',
		'/wp/v2/blocks',
		'/wp/v2/pattern-directory',
		'/wp/v2/font-collections',
		'/wp/v2/font-families',
		'/wp/v2/entity-actions',
		'/wp/v2/entity-fields',
		'/wp/v2/view-config',
		'/wp-site-health/',
		'/wp-block-editor/',
		'/wp-abilities/',
		'/oembed/',
		'/wc/v3/settings',
		'/wc/v3/system_status',
		'/wc/v3/webhooks',
		'/wc/v3/customers',
		'/wc/v3/orders',
		'/wc/v3/payment_gateways',
		'/wc/v3/coupons',
		'/wc/v3/refunds',
		'/wc/v3/shipping',
		'/wc/v3/taxes',
		'/wc/v3/reports',
		'/wc/v3/data',
		'/wc-admin/',
		'/wc-analytics/',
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
		$filter_ns  = sanitize_text_field( Security::string_arg( $args['namespace_filter'] ?? '' ) );
		$server     = rest_get_server();
		$routes     = $server->get_routes();
		$out        = array();

		foreach ( $routes as $route => $handlers ) {
			if ( 0 === stripos( $route, '/' . PRAISONAI_MCP_REST_NAMESPACE ) || self::is_blocked_route( $route ) ) {
				continue; // Never expose own MCP/OAuth endpoints or administrative REST routes.
			}
			if ( ! self::route_in_allowed_namespaces( $route, $allowed_ns ) ) {
				continue;
			}
			if ( $filter_ns && false === stripos( $route, $filter_ns ) ) {
				continue;
			}
			$supports_get = false;
			foreach ( (array) $handlers as $h ) {
				if ( ! empty( $h['methods'] ) && is_array( $h['methods'] ) && ! empty( $h['methods']['GET'] ) ) {
					$supports_get = true;
					break;
				}
			}
			if ( ! $supports_get ) {
				continue;
			}
			$out[] = array(
				'route'   => $route,
				'methods' => array( 'GET' ),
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

		$raw_route = trim( Security::string_arg( $args['route'] ?? '' ) );
		$route     = '/' . ltrim( $raw_route, '/' );
		$method    = strtoupper( sanitize_text_field( Security::string_arg( $args['method'] ?? 'GET', '' ) ) );
		$params    = isset( $args['params'] ) && is_array( $args['params'] ) ? $args['params'] : array();

		if ( 'GET' !== $method ) {
			return new \WP_Error( 'method_not_allowed', __( 'Governed REST API proxy is restricted to read-only GET requests.', 'praisonai-mcp' ) );
		}
		if (
			! preg_match( '#^/[a-zA-Z0-9/_\-]+$#', $route )
			|| false !== strpos( $route, '//' )
			|| false !== strpos( $route, '..' )
		) {
			return new \WP_Error( 'invalid_route', __( 'Invalid REST route format.', 'praisonai-mcp' ) );
		}
		if ( 0 === stripos( $route, '/' . PRAISONAI_MCP_REST_NAMESPACE ) || self::is_blocked_route( $route ) ) {
			return new \WP_Error( 'forbidden_route', __( 'Access to this administrative or internal REST endpoint is blocked.', 'praisonai-mcp' ) );
		}
		if ( ! self::route_in_allowed_namespaces( $route, $allowed_ns ) ) {
			return new \WP_Error( 'namespace_not_allowed', __( 'Target REST route is outside the configured namespace allowlist.', 'praisonai-mcp' ) );
		}

		$blocked_params = array( '_method', '_envelope', '_embed', '_jsonp' );
		$request        = new \WP_REST_Request( $method, $route );
		foreach ( $params as $k => $v ) {
			$param_key = sanitize_text_field( Security::string_arg( $k ) );
			if ( '' === $param_key || in_array( strtolower( $param_key ), $blocked_params, true ) ) {
				continue;
			}
			$request->set_param( $param_key, $v );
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
	 * Check whether a REST route targets a blocked administrative or sensitive endpoint.
	 *
	 * @param string $route Route path.
	 * @return bool
	 */
	private static function is_blocked_route( $route ) {
		$lower = strtolower( Security::string_arg( $route ) );
		if ( preg_match( '#/(?:revisions|autosaves|application-passwords)(?:/|$)#i', $lower ) ) {
			return true;
		}
		foreach ( self::$blocked_route_prefixes as $prefix ) {
			$norm = rtrim( strtolower( $prefix ), '/' );
			if ( $lower === $norm || 0 === strpos( $lower, $norm . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Check whether a REST route starts with an allowed namespace (requiring a trailing slash).
	 *
	 * @param string $route      Route path.
	 * @param array  $allowed_ns Allowed namespace prefixes.
	 * @return bool
	 */
	private static function route_in_allowed_namespaces( $route, $allowed_ns ) {
		$lower_route = strtolower( Security::string_arg( $route ) );
		foreach ( $allowed_ns as $ns ) {
			$trimmed = trim( strtolower( Security::string_arg( $ns ) ), '/' );
			if ( '' === $trimmed ) {
				continue;
			}
			$lower_prefix = '/' . $trimmed;
			if ( 0 === strpos( $lower_route, $lower_prefix . '/' ) ) {
				return true;
			}
		}
		return false;
	}
}
