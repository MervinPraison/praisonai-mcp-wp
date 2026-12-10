<?php
/**
 * Core Model Context Protocol (MCP) JSON-RPC 2.0 Server & Streamable HTTP / SSE Transport.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

use PraisonAI_MCP\Tools\Tool_Provider;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Implements MCP protocol spec (2025-06-18 / 2025-03-26 / 2024-11-05),
 * Streamable HTTP transport, Tools, Resources, Prompts, and full security/governance pipeline.
 */
class MCP_Server {

	/**
	 * Registered tool providers.
	 *
	 * @var Tool_Provider[]
	 */
	private $providers = array();

	/**
	 * Cached merged tool map keyed by tool name.
	 *
	 * @var array|null
	 */
	private $tools_cache = null;

	/**
	 * Per-request auth/permission memo backed by WeakMap on PHP 8.0+.
	 *
	 * @var object|null
	 */
	private $request_auth_weakmap = null;

	/**
	 * Per-request auth/permission fallback map for PHP 7.4.
	 *
	 * @var array
	 */
	private $request_auth_fallback = array();

	/**
	 * Constructor: initialize WeakMap storage when supported by PHP runtime.
	 */
	public function __construct() {
		if ( class_exists( 'WeakMap' ) ) {
			$weakmap_class              = 'WeakMap';
			$this->request_auth_weakmap = new $weakmap_class();
		}
	}

	/**
	 * Register a modular tool provider.
	 *
	 * @param Tool_Provider $provider Provider instance.
	 */
	public function register_provider( Tool_Provider $provider ) {
		if ( $provider->is_available() ) {
			$this->providers[] = $provider;
			$this->tools_cache = null;
		}
	}

	/**
	 * Wire WordPress REST routes and persistent security/memoization filters for MCP transport.
	 */
	public function init() {
		Security::init();
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
		add_filter( 'rest_request_after_callbacks', array( $this, 'filter_rest_after_callbacks' ), 10, 3 );
		add_filter( 'rest_post_dispatch', array( $this, 'filter_rest_post_dispatch' ), 99, 3 );
	}

	/**
	 * Register Streamable HTTP MCP endpoint (/wp-json/praisonai-mcp/v1/mcp) and diagnostics endpoint.
	 */
	public function register_routes() {
		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/mcp',
			array(
				array(
					'methods'             => array( 'POST', 'GET', 'DELETE' ),
					'callback'            => array( $this, 'handle_http_request' ),
					'permission_callback' => array( $this, 'check_mcp_permissions' ),
				),
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/diagnostics',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'handle_diagnostics_request' ),
				'permission_callback' => array( $this, 'check_diagnostics_permissions' ),
			)
		);
	}

	/**
	 * Check whether a REST request targets /mcp or /diagnostics.
	 *
	 * @param mixed $request Incoming REST request.
	 * @return bool
	 */
	private function is_mcp_or_diagnostics_route( $request ) {
		if ( ! ( $request instanceof \WP_REST_Request ) ) {
			return false;
		}
		$route = (string) $request->get_route();
		return '/' . PRAISONAI_MCP_REST_NAMESPACE . '/mcp' === $route
			|| '/' . PRAISONAI_MCP_REST_NAMESPACE . '/diagnostics' === $route;
	}

	/**
	 * Extract the raw Authorization header from a REST request or server vars.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return string
	 */
	private function extract_auth_header( $request ) {
		$auth_hdr = (string) $request->get_header( 'authorization' );
		if ( '' === $auth_hdr && isset( $_SERVER['HTTP_AUTHORIZATION'] ) ) {
			$auth_hdr = sanitize_text_field( wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] ) );
		}
		if ( '' === $auth_hdr && isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) {
			$auth_hdr = sanitize_text_field( wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) );
		}
		return $auth_hdr;
	}

	/**
	 * Build a collision-resistant fallback memoization key for PHP 7.4.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return string
	 */
	private function get_fallback_memo_key( $request ) {
		$method   = strtoupper( (string) $request->get_method() );
		$route    = (string) $request->get_route();
		$auth_hdr = $this->extract_auth_header( $request );
		$uid      = get_current_user_id();
		return spl_object_id( $request ) . '|' . hash( 'sha256', $method . '|' . $route . '|' . $auth_hdr . '|' . $uid );
	}

	/**
	 * Retrieve memoized permission/auth entry for a REST request.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return array|null
	 */
	private function get_request_memo( $request ) {
		if ( null !== $this->request_auth_weakmap ) {
			return isset( $this->request_auth_weakmap[ $request ] ) ? $this->request_auth_weakmap[ $request ] : null;
		}
		$key = $this->get_fallback_memo_key( $request );
		return isset( $this->request_auth_fallback[ $key ] ) ? $this->request_auth_fallback[ $key ] : null;
	}

	/**
	 * Store memoized permission/auth entry for a REST request.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @param array            $entry   ['perm' => true|\WP_Error, 'auth' => array|null].
	 */
	private function set_request_memo( $request, $entry ) {
		if ( null !== $this->request_auth_weakmap ) {
			$this->request_auth_weakmap[ $request ] = $entry;
			return;
		}
		$key                                 = $this->get_fallback_memo_key( $request );
		$this->request_auth_fallback[ $key ] = $entry;
	}

	/**
	 * Evict PHP 7.4 fallback memo entry after WP REST dispatch completes.
	 *
	 * @param \WP_REST_Request $request Request.
	 */
	private function evict_request_memo( $request ) {
		if ( null !== $this->request_auth_weakmap ) {
			if ( isset( $this->request_auth_weakmap[ $request ] ) ) {
				unset( $this->request_auth_weakmap[ $request ] );
			}
			return;
		}
		$key = $this->get_fallback_memo_key( $request );
		unset( $this->request_auth_fallback[ $key ] );
	}

	/**
	 * Persistent rest_request_after_callbacks filter (priority 10) for /mcp and /diagnostics.
	 * Converts WP_Error responses safely, preserves Retry-After/error data, attaches WWW-Authenticate on 401,
	 * and applies security headers on all statuses (including 401/403/429/503).
	 * Does NOT clear memo here because rest_send_allow_header() runs later in rest_post_dispatch (priority 10).
	 *
	 * @param \WP_REST_Response|\WP_HTTP_Response|\WP_Error|mixed $response Result to send.
	 * @param array                                               $handler  Route handler.
	 * @param \WP_REST_Request                                    $request  Request.
	 * @return mixed
	 */
	public function filter_rest_after_callbacks( $response, $handler, $request ) {
		unset( $handler );
		if ( ! $this->is_mcp_or_diagnostics_route( $request ) ) {
			return $response;
		}

		$err_data = array();
		if ( is_wp_error( $response ) ) {
			$raw_data = $response->get_error_data();
			if ( is_array( $raw_data ) ) {
				$err_data = $raw_data;
			}
			if ( function_exists( 'rest_convert_error_to_response' ) ) {
				$response = rest_convert_error_to_response( $response );
			} elseif ( function_exists( 'rest_ensure_response' ) ) {
				$response = rest_ensure_response( $response );
			} else {
				$status   = isset( $err_data['status'] ) ? (int) $err_data['status'] : 500;
				$response = new \WP_REST_Response(
					array(
						'code'    => $response->get_error_code(),
						'message' => $response->get_error_message(),
						'data'    => $err_data,
					),
					$status
				);
			}
		}

		if ( $response instanceof \WP_REST_Response ) {
			if ( 401 === (int) $response->get_status() ) {
				$meta_url = home_url( '/.well-known/oauth-protected-resource' );
				$response->header(
					'WWW-Authenticate',
					sprintf( 'Bearer realm="PraisonAI MCP", resource_metadata="%s"', esc_url_raw( $meta_url ) )
				);
			}
			$response = Security::apply_security_headers( $response, $err_data );
		}

		return $response;
	}

	/**
	 * Persistent rest_post_dispatch filter (priority 99) for /mcp and /diagnostics.
	 * Runs strictly after rest_send_allow_header() (priority 10): applies security headers on OPTIONS
	 * responses and evicts per-request memoization entries.
	 *
	 * @param \WP_HTTP_Response $response Result to send.
	 * @param \WP_REST_Server   $server   Server instance.
	 * @param \WP_REST_Request  $request  Request.
	 * @return \WP_HTTP_Response
	 */
	public function filter_rest_post_dispatch( $response, $server, $request ) {
		unset( $server );
		if ( ! $this->is_mcp_or_diagnostics_route( $request ) ) {
			return $response;
		}

		if ( 'OPTIONS' === strtoupper( (string) $request->get_method() ) && $response instanceof \WP_REST_Response ) {
			$response = Security::apply_security_headers( $response );
		}

		$this->evict_request_memo( $request );
		return $response;
	}

	/**
	 * REST permission_callback for /wp-json/praisonai-mcp/v1/diagnostics.
	 * Reuses the exact memoized enabled, Origin, IP, brute-force, and auth checks as /mcp,
	 * plus requires manage_options capability.
	 *
	 * @param \WP_REST_Request $request Incoming REST request.
	 * @return true|\WP_Error
	 */
	public function check_diagnostics_permissions( $request ) {
		$perm = $this->check_mcp_permissions( $request );
		if ( is_wp_error( $perm ) ) {
			return $perm;
		}

		$memo = $this->get_request_memo( $request );
		$auth = is_array( $memo ) ? ( $memo['auth'] ?? null ) : null;
		if ( ! is_array( $auth ) || ! user_can( (int) ( $auth['user_id'] ?? 0 ), 'manage_options' ) ) {
			return new \WP_Error(
				'praisonai_mcp_forbidden',
				__( 'Administrator privileges are required to view diagnostics.', 'praisonai-mcp' ),
				array( 'status' => 403 )
			);
		}

		return true;
	}

	/**
	 * REST callback: Live Connection & Integration Diagnostics (for the Onboarding Self-Test).
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function handle_diagnostics_request( $request ) {
		$auth_hdr = (string) $request->get_header( 'authorization' );
		if ( '' === $auth_hdr && isset( $_SERVER['HTTP_AUTHORIZATION'] ) ) {
			$auth_hdr = sanitize_text_field( wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] ) );
		}
		if ( '' === $auth_hdr && isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) {
			$auth_hdr = sanitize_text_field( wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) );
		}

		$tools        = $this->get_all_tools();
		$posture      = Security::get_security_posture();
		$integrations = array(
			'wp_abilities_api' => function_exists( 'wp_register_ability' ),
			'praison_seo'      => defined( 'SEO_PATH' ) || class_exists( 'seo_metabox_class' ),
			'praison_aiseo'    => defined( 'AISEO_VERSION' ),
			'yoast_seo'        => defined( 'WPSEO_VERSION' ),
			'rank_math'        => defined( 'RANK_MATH_VERSION' ),
			'woocommerce'      => class_exists( 'WooCommerce' ),
			'elementor'        => defined( 'ELEMENTOR_VERSION' ),
			'acf'              => function_exists( 'get_field' ),
			'wp_graphql'       => class_exists( 'WPGraphQL' ),
		);

		return Security::apply_security_headers(
			new \WP_REST_Response(
				array(
					'status'              => 'ok',
					'mcp_endpoint'        => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ),
					'oauth_prm_url'       => home_url( '/.well-known/oauth-protected-resource' ),
					'oauth_asm_url'       => home_url( '/.well-known/oauth-authorization-server' ),
					'protocol_version'    => PRAISONAI_MCP_PROTOCOL_VERSION,
					'plugin_version'      => PRAISONAI_MCP_VERSION,
					'wp_version'          => get_bloginfo( 'version' ),
					'php_version'         => PHP_VERSION,
					'pretty_permalinks'   => '' !== (string) get_option( 'permalink_structure', '' ),
					'https'               => is_ssl() || 0 === strpos( home_url(), 'https://' ),
					'auth_header_present' => '' !== $auth_hdr,
					'tool_count'          => count( $tools ),
					'integrations'        => $integrations,
					'security_posture'    => $posture,
				),
				200
			)
		);
	}

	/**
	 * Retrieve all registered tools (including imported WP Abilities API tools).
	 *
	 * @param bool $include_abilities Whether to include WP 6.9+ Abilities API tools.
	 * @return array Associative array keyed by tool name.
	 */
	public function get_all_tools( $include_abilities = true ) {
		if ( null === $this->tools_cache ) {
			$map = array();
			foreach ( $this->providers as $provider ) {
				foreach ( $provider->get_tools() as $tool ) {
					if ( ! empty( $tool['name'] ) ) {
						$map[ $tool['name'] ] = $tool;
					}
				}
			}
			$this->tools_cache = apply_filters( 'praisonai_mcp_registered_tools', $map );
		}

		$tools = $this->tools_cache;
		if ( $include_abilities ) {
			foreach ( Abilities_Bridge::get_imported_ability_tools() as $ability_tool ) {
				if ( ! isset( $tools[ $ability_tool['name'] ] ) ) {
					$tools[ $ability_tool['name'] ] = $ability_tool;
				}
			}
		}

		return $tools;
	}

	/**
	 * REST permission_callback for /wp-json/praisonai-mcp/v1/mcp.
	 * Memoized per WP_REST_Request so WP_REST_Server::rest_send_allow_header() never triggers
	 * duplicate brute-force failure counts or audit entries.
	 *
	 * @param \WP_REST_Request $request Incoming REST request.
	 * @return true|\WP_Error
	 */
	public function check_mcp_permissions( $request ) {
		$memo = $this->get_request_memo( $request );
		if ( is_array( $memo ) && array_key_exists( 'perm', $memo ) ) {
			return $memo['perm'];
		}

		$is_options = ( 'OPTIONS' === strtoupper( (string) $request->get_method() ) );

		// 0. Reject disallowed browser Origin headers (MCP Streamable HTTP Origin validation).
		$origin = Security::get_request_origin( $request );
		if ( '' !== $origin && ! Security::is_origin_allowed( $origin ) ) {
			$err = new \WP_Error(
				'praisonai_mcp_origin_denied',
				__( 'Cross-origin request denied by CORS policy.', 'praisonai-mcp' ),
				array( 'status' => 403 )
			);
			$this->set_request_memo(
				$request,
				array(
					'perm' => $err,
					'auth' => null,
				)
			);
			return $err;
		}

		$settings = Security::get_settings();
		if ( empty( $settings['enabled'] ) ) {
			$err = new \WP_Error(
				'praisonai_mcp_disabled',
				__( 'PraisonAI MCP Server is disabled.', 'praisonai-mcp' ),
				array( 'status' => 503 )
			);
			$this->set_request_memo(
				$request,
				array(
					'perm' => $err,
					'auth' => null,
				)
			);
			return $err;
		}

		// 1. IP Allowlist/Denylist check.
		$ip_check = Security::check_ip_access();
		if ( is_wp_error( $ip_check ) ) {
			if ( ! $is_options ) {
				Audit_Log::record(
					array(
						'method'        => 'http/ip_check',
						'status'        => 'blocked',
						'error_message' => $ip_check->get_error_message(),
					)
				);
			}
			$err = new \WP_Error(
				'praisonai_mcp_ip_blocked',
				$ip_check->get_error_message(),
				array( 'status' => 403 )
			);
			$this->set_request_memo(
				$request,
				array(
					'perm' => $err,
					'auth' => null,
				)
			);
			return $err;
		}

		// 1b. Brute-force lockout check (preserving retry_after in error data).
		$bf_check = Security::check_brute_force_lockout();
		if ( is_wp_error( $bf_check ) ) {
			$bf_data           = is_array( $bf_check->get_error_data() ) ? $bf_check->get_error_data() : array();
			$bf_data['status'] = 429;
			$err               = new \WP_Error(
				'praisonai_mcp_rate_limited',
				$bf_check->get_error_message(),
				$bf_data
			);
			$this->set_request_memo(
				$request,
				array(
					'perm' => $err,
					'auth' => null,
				)
			);
			return $err;
		}

		// 2. Authenticate request (OAuth 2.1 Bearer, PAT, App Password, or WP Admin nonce).
		// Skip brute-force failure recording on OPTIONS preflight probes.
		$auth = OAuth_Server::authenticate_request( $request, ! $is_options );
		if ( is_wp_error( $auth ) ) {
			$err_data           = is_array( $auth->get_error_data() ) ? $auth->get_error_data() : array();
			$status             = (int) ( $err_data['status'] ?? 401 );
			$err_data['status'] = $status;
			$auth_code          = $auth->get_error_code();
			$err                = new \WP_Error(
				$auth_code ? $auth_code : 'praisonai_mcp_unauthorized',
				$auth->get_error_message(),
				$err_data
			);
			$this->set_request_memo(
				$request,
				array(
					'perm' => $err,
					'auth' => null,
				)
			);
			return $err;
		}

		$this->set_request_memo(
			$request,
			array(
				'perm' => true,
				'auth' => $auth,
			)
		);
		return true;
	}

	/**
	 * Validate an MCP session ID exists and belongs to the authenticated user & client, refreshing TTL on use.
	 *
	 * @param string $session_id Session ID.
	 * @param array  $auth       Authenticated context.
	 * @return true|\WP_Error
	 */
	private function validate_session( $session_id, $auth ) {
		$key  = 'praisonai_mcp_sess_' . md5( $session_id );
		$sess = get_transient( $key );
		if ( ! is_array( $sess ) ) {
			return new \WP_Error(
				'session_not_found',
				__( 'MCP session not found or expired.', 'praisonai-mcp' ),
				array( 'status' => 404 )
			);
		}
		if (
			(int) ( $sess['user_id'] ?? 0 ) !== (int) ( $auth['user_id'] ?? -1 )
			|| (string) ( $sess['client_id'] ?? '' ) !== (string) ( $auth['client_id'] ?? '' )
		) {
			return new \WP_Error(
				'session_forbidden',
				__( 'MCP session does not belong to the authenticated client.', 'praisonai-mcp' ),
				array( 'status' => 403 )
			);
		}
		set_transient( $key, $sess, HOUR_IN_SECONDS );
		return true;
	}

	/**
	 * Handle incoming Streamable HTTP / SSE requests on /wp-json/praisonai-mcp/v1/mcp.
	 *
	 * @param \WP_REST_Request $request Incoming REST request.
	 * @return \WP_REST_Response
	 */
	public function handle_http_request( $request ) {
		$settings = Security::get_settings();
		$memo     = $this->get_request_memo( $request );
		$auth     = is_array( $memo ) ? ( $memo['auth'] ?? null ) : null;

		// Defense-in-depth if handle_http_request is invoked directly outside WP REST dispatch.
		if ( ! is_array( $auth ) ) {
			$perm = $this->check_mcp_permissions( $request );
			if ( is_wp_error( $perm ) ) {
				$err_data = is_array( $perm->get_error_data() ) ? $perm->get_error_data() : array();
				$status   = (int) ( $err_data['status'] ?? 401 );
				$code     = 429 === $status ? -32029 : ( 503 === $status ? -32000 : -32001 );
				$response = new \WP_REST_Response(
					$this->jsonrpc_error( null, $code, $perm->get_error_message() ),
					$status
				);
				if ( 401 === $status ) {
					$meta_url = home_url( '/.well-known/oauth-protected-resource' );
					$response->header(
						'WWW-Authenticate',
						sprintf( 'Bearer realm="PraisonAI MCP", resource_metadata="%s"', esc_url_raw( $meta_url ) )
					);
				}
				return Security::apply_security_headers( $response, $err_data );
			}
			$memo = $this->get_request_memo( $request );
			$auth = is_array( $memo ) ? ( $memo['auth'] ?? null ) : null;
		}

		$http_method = strtoupper( (string) $request->get_method() );
		$rl_key      = ( $auth['client_id'] ?? 'anon' ) . '_' . Security::get_client_ip();

		// For POST requests, enforce max_request_bytes and parse batch size BEFORE charging rate limit.
		$decoded  = null;
		$is_batch = false;
		$rl_cost  = 1;

		if ( 'POST' === $http_method ) {
			$raw_body  = (string) $request->get_body();
			$max_bytes = max( 16384, (int) ( $settings['max_request_bytes'] ?? 524288 ) );
			if ( strlen( $raw_body ) > $max_bytes ) {
				return Security::apply_security_headers(
					new \WP_REST_Response( $this->jsonrpc_error( null, -32600, 'Request payload exceeds maximum allowed byte limit.' ), 413 )
				);
			}
			$decoded = json_decode( $raw_body, true );
			if ( null === $decoded || ! is_array( $decoded ) ) {
				$rate_info = Security::check_rate_limit( $rl_key, null, 1 );
				if ( is_wp_error( $rate_info ) ) {
					return Security::apply_security_headers(
						new \WP_REST_Response( $this->jsonrpc_error( null, -32029, $rate_info->get_error_message() ), 429 ),
						$rate_info->get_error_data()
					);
				}
				return Security::apply_security_headers(
					new \WP_REST_Response( $this->jsonrpc_error( null, -32700, 'Parse error: invalid JSON.' ), 400 ),
					$rate_info
				);
			}

			$is_batch = ! empty( $decoded ) && array_values( $decoded ) === $decoded;
			if ( $is_batch ) {
				if ( count( $decoded ) > 25 ) {
					return Security::apply_security_headers(
						new \WP_REST_Response( $this->jsonrpc_error( null, -32600, 'Batch size exceeds maximum of 25 requests.' ), 400 )
					);
				}
				$rl_cost = count( $decoded );
			}
		}

		// 3. Rate limiting per authenticated client + IP (weighted by batch size).
		$rate_info = Security::check_rate_limit( $rl_key, null, $rl_cost );
		if ( is_wp_error( $rate_info ) ) {
			Audit_Log::record(
				array(
					'user_id'       => $auth['user_id'],
					'client_id'     => $auth['client_id'],
					'method'        => 'http/rate_limit',
					'status'        => 'rate_limited',
					'error_message' => $rate_info->get_error_message(),
				)
			);
			return Security::apply_security_headers(
				new \WP_REST_Response( $this->jsonrpc_error( null, -32029, $rate_info->get_error_message() ), 429 ),
				$rate_info->get_error_data()
			);
		}

		// Streamable HTTP session termination (DELETE): require valid owned session.
		if ( 'DELETE' === $http_method ) {
			$session_id = sanitize_text_field( (string) $request->get_header( 'mcp-session-id' ) );
			if ( '' === $session_id ) {
				return Security::apply_security_headers(
					new \WP_REST_Response( $this->jsonrpc_error( null, -32600, 'Missing Mcp-Session-Id header.' ), 404 ),
					$rate_info
				);
			}
			$sess_check = $this->validate_session( $session_id, $auth );
			if ( is_wp_error( $sess_check ) ) {
				$status = (int) ( $sess_check->get_error_data()['status'] ?? 404 );
				return Security::apply_security_headers(
					new \WP_REST_Response( $this->jsonrpc_error( null, -32001, $sess_check->get_error_message() ), $status ),
					$rate_info
				);
			}
			delete_transient( 'praisonai_mcp_sess_' . md5( $session_id ) );
			return Security::apply_security_headers( new \WP_REST_Response( null, 204 ), $rate_info );
		}

		// GET request: return server capabilities / SSE endpoint notice.
		if ( 'GET' === $http_method ) {
			$accept = (string) $request->get_header( 'accept' );
			if ( false !== stripos( $accept, 'text/event-stream' ) ) {
				// Emit a clean initial SSE endpoint/ready frame with full security, CORS, and rate-limit headers.
				$session_id = Security::generate_uuid();
				set_transient(
					'praisonai_mcp_sess_' . md5( $session_id ),
					array(
						'user_id'   => (int) ( $auth['user_id'] ?? 0 ),
						'client_id' => (string) ( $auth['client_id'] ?? '' ),
					),
					HOUR_IN_SECONDS
				);
				header( 'Content-Type: text/event-stream; charset=utf-8' );
				Security::send_raw_security_headers( $rate_info );
				header( 'Mcp-Session-Id: ' . $session_id );
				echo "event: endpoint\n";
				echo 'data: ' . wp_json_encode(
					array(
						'uri' => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ),
						'session_id' => $session_id,
					)
				) . "\n\n";
				exit;
			}

			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'name'            => 'PraisonAI MCP Server',
						'version'         => PRAISONAI_MCP_VERSION,
						'protocolVersion' => PRAISONAI_MCP_PROTOCOL_VERSION,
						'transport'       => 'streamable-http',
						'endpoint'        => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ),
						'authenticatedAs' => (int) $auth['user_id'],
					),
					200
				),
				$rate_info
			);
		}

		// POST request: validate Mcp-Session-Id if provided.
		$session_id = sanitize_text_field( (string) $request->get_header( 'mcp-session-id' ) );
		if ( '' !== $session_id ) {
			$sess_check = $this->validate_session( $session_id, $auth );
			if ( is_wp_error( $sess_check ) ) {
				$status = (int) ( $sess_check->get_error_data()['status'] ?? 404 );
				return Security::apply_security_headers(
					new \WP_REST_Response( $this->jsonrpc_error( null, -32001, $sess_check->get_error_message() ), $status ),
					$rate_info
				);
			}
		}

		if ( $is_batch ) {
			$responses = array();
			foreach ( $decoded as $msg ) {
				$res = $this->handle_jsonrpc_message( is_array( $msg ) ? $msg : array(), $auth, $session_id );
				if ( null !== $res ) {
					$responses[] = $res;
				}
			}
			if ( empty( $responses ) ) {
				return Security::apply_security_headers( new \WP_REST_Response( null, 202 ), $rate_info );
			}
			$response = new \WP_REST_Response( $responses, 200 );
		} else {
			$res = $this->handle_jsonrpc_message( $decoded, $auth, $session_id );
			if ( null === $res ) {
				return Security::apply_security_headers( new \WP_REST_Response( null, 202 ), $rate_info );
			}
			$response = new \WP_REST_Response( $res, 200 );
		}

		if ( $session_id ) {
			$response->header( 'Mcp-Session-Id', $session_id );
		}

		return Security::apply_security_headers( $response, $rate_info );
	}

	/**
	 * Dispatch a single JSON-RPC 2.0 message (used by HTTP transport AND WP-CLI STDIO transport).
	 *
	 * @param array  $message    Decoded JSON-RPC object.
	 * @param array  $auth       Authenticated context.
	 * @param string $session_id Session ID (passed by reference so initialize can mint one).
	 * @return array|null JSON-RPC response array, or null for notifications.
	 */
	public function handle_jsonrpc_message( $message, $auth, &$session_id = '' ) {
		$has_id = array_key_exists( 'id', $message );
		$id     = $has_id ? $message['id'] : null;
		if ( $has_id && null !== $id && ! is_string( $id ) && ! is_int( $id ) && ! is_float( $id ) ) {
			return $this->jsonrpc_error( null, -32600, 'Invalid JSON-RPC 2.0 request id.' );
		}

		$method = (string) ( $message['method'] ?? '' );
		$params = isset( $message['params'] ) && is_array( $message['params'] ) ? $message['params'] : array();

		if ( '2.0' !== ( $message['jsonrpc'] ?? '' ) || '' === $method ) {
			return $this->jsonrpc_error( $id, -32600, 'Invalid JSON-RPC 2.0 request.' );
		}

		// JSON-RPC notifications have no id and expect no body.
		$is_notification = ! $has_id;
		if ( 0 === strpos( $method, 'notifications/' ) ) {
			return null;
		}

		$started = microtime( true );

		switch ( $method ) {
			case 'initialize':
				if ( '' === $session_id ) {
					$session_id = Security::generate_uuid();
					set_transient(
						'praisonai_mcp_sess_' . md5( $session_id ),
						array(
							'user_id'   => (int) ( $auth['user_id'] ?? 0 ),
							'client_id' => (string) ( $auth['client_id'] ?? '' ),
						),
						HOUR_IN_SECONDS
					);
				}
				$client_version = (string) ( $params['protocolVersion'] ?? PRAISONAI_MCP_PROTOCOL_VERSION );
				$supported      = array( '2025-06-18', '2025-03-26', '2024-11-05' );
				$negotiated     = in_array( $client_version, $supported, true ) ? $client_version : PRAISONAI_MCP_PROTOCOL_VERSION;

				$instructions = 'PraisonAI MCP Server exposes governed WordPress tools, resources, and prompts. Respect read-only, drafts-only, HITL approval, dry-run (_dry_run: true), and 72h rollback safety guidelines.';
				$init_uid     = absint( $auth['user_id'] ?? 0 );
				$init_scopes  = (array) ( $auth['scopes'] ?? array() );
				$has_read     = in_array( 'mcp:read', $init_scopes, true ) || in_array( 'mcp:admin', $init_scopes, true );
				if ( $init_uid && $has_read && user_can( $init_uid, 'edit_posts' ) ) {
					$brand_note = trim( (string) ( Security::get_settings()['brand_guidelines'] ?? '' ) );
					if ( '' !== $brand_note ) {
						$masked_note = DLP::mask_payload( $brand_note );
						if ( is_string( $masked_note ) && '' !== $masked_note ) {
							$instructions .= "\n\nSite Brand & Editorial Guidelines:\n" . $masked_note;
						}
					}
				}

				$result = array(
					'protocolVersion' => $negotiated,
					'capabilities'    => array(
						'tools'     => array( 'listChanged' => true ),
						'resources' => array(
							'subscribe' => false,
							'listChanged' => true,
						),
						'prompts'   => array( 'listChanged' => true ),
					),
					'serverInfo'      => array(
						'name'    => 'praisonai-mcp',
						'title'   => 'PraisonAI MCP Server for WordPress',
						'version' => PRAISONAI_MCP_VERSION,
					),
					'instructions'    => $instructions,
				);
				return $is_notification ? null : $this->jsonrpc_result( $id, $result );

			case 'ping':
				return $is_notification ? null : $this->jsonrpc_result( $id, new \stdClass() );

			case 'tools/list':
				$result = $this->handle_tools_list( $auth );
				return $is_notification ? null : $this->jsonrpc_result( $id, $result );

			case 'tools/call':
				$result = $this->handle_tools_call( $params, $auth, $id, $started );
				return $is_notification ? null : $result;

			case 'resources/list':
				return $is_notification ? null : $this->jsonrpc_result( $id, array( 'resources' => $this->get_resources( $auth ) ) );

			case 'resources/templates/list':
				return $is_notification ? null : $this->jsonrpc_result( $id, array( 'resourceTemplates' => $this->get_resource_templates( $auth ) ) );

			case 'resources/read':
				$uri = (string) ( $params['uri'] ?? '' );
				$res = $this->read_resource( $uri, $auth );
				if ( is_wp_error( $res ) ) {
					return $this->jsonrpc_error( $id, -32602, $res->get_error_message() );
				}
				return $is_notification ? null : $this->jsonrpc_result( $id, $res );

			case 'prompts/list':
				return $is_notification ? null : $this->jsonrpc_result( $id, array( 'prompts' => $this->get_prompts() ) );

			case 'prompts/get':
				$prompt_name = sanitize_key( (string) ( $params['name'] ?? '' ) );
				$prompt_args = isset( $params['arguments'] ) && is_array( $params['arguments'] ) ? $params['arguments'] : array();
				$res         = $this->get_prompt_messages( $prompt_name, $prompt_args );
				if ( is_wp_error( $res ) ) {
					return $this->jsonrpc_error( $id, -32602, $res->get_error_message() );
				}
				return $is_notification ? null : $this->jsonrpc_result( $id, $res );

			default:
				return $this->jsonrpc_error( $id, -32601, sprintf( 'Method not found: %s', $method ) );
		}
	}

	/**
	 * Return only the tools this user/role/scope is authorized to invoke (hides ungranted tools!).
	 *
	 * @param array $auth Auth context.
	 * @return array
	 */
	private function handle_tools_list( $auth ) {
		$all     = $this->get_all_tools();
		$visible = array();

		foreach ( $all as $tool ) {
			if ( true !== RBAC::can_execute_tool( $tool, $auth ) ) {
				continue;
			}
			$visible[] = array(
				'name'        => $tool['name'],
				'description' => $tool['description'],
				'inputSchema' => $tool['inputSchema'],
				'annotations' => $tool['annotations'] ?? array(
					'readOnlyHint'    => false,
					'destructiveHint' => false,
					'idempotentHint'  => false,
					'openWorldHint'   => false,
				),
			);
		}

		return array( 'tools' => $visible );
	}

	/**
	 * Execute tools/call through the complete governance & security pipeline.
	 *
	 * @param array $params  JSON-RPC params.
	 * @param array $auth    Auth context.
	 * @param mixed $id      JSON-RPC request ID.
	 * @param float $started Start timestamp.
	 * @return array JSON-RPC response.
	 */
	private function handle_tools_call( $params, $auth, $id, $started ) {
		$tool_name = sanitize_text_field( (string) ( $params['name'] ?? '' ) );
		$arguments = isset( $params['arguments'] ) && is_array( $params['arguments'] ) ? $params['arguments'] : array();
		$tools     = $this->get_all_tools();

		if ( ! isset( $tools[ $tool_name ] ) ) {
			return $this->jsonrpc_error( $id, -32602, sprintf( 'Unknown tool: %s', $tool_name ) );
		}

		$tool = $tools[ $tool_name ];

		// 1. RBAC + Safe Mode + Scope + WP Capability check.
		$allowed = RBAC::can_execute_tool( $tool, $auth );
		if ( is_wp_error( $allowed ) ) {
			Audit_Log::record(
				array(
					'request_id'    => (string) $id,
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'tools/call',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'denied',
					'error_message' => $allowed->get_error_message(),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			return $this->jsonrpc_result( $id, $this->tool_error_result( $allowed->get_error_message() ) );
		}

		// 2. Prompt Injection & Payload Guard.
		$guard = Prompt_Guard::inspect_arguments( $tool_name, $arguments );
		if ( is_wp_error( $guard ) ) {
			Audit_Log::record(
				array(
					'request_id'    => (string) $id,
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'tools/call',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'blocked',
					'error_message' => $guard->get_error_message(),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			return $this->jsonrpc_result( $id, $this->tool_error_result( $guard->get_error_message() ) );
		}
		if ( is_array( $guard ) && ! empty( $guard['warnings'] ) ) {
			$warn_rules = implode( ', ', array_unique( array_column( $guard['warnings'], 'rule' ) ) );
			Audit_Log::record(
				array(
					'request_id'    => (string) $id,
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'tools/call',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'warning',
					'error_message' => sprintf( 'Prompt Guard warning (%s).', $warn_rules ),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
		}

		// 2b. Dry-Run / Simulation Mode (_dry_run: true) previews mutation without touching the database.
		if ( ! empty( $arguments['_dry_run'] ) ) {
			$preview = array(
				'dry_run'            => true,
				'tool_name'          => $tool_name,
				'would_require_hitl' => RBAC::requires_hitl_approval( $tool ),
				'read_only_tool'     => ! empty( $tool['annotations']['readOnlyHint'] ),
				'destructive_tool'   => ! empty( $tool['annotations']['destructiveHint'] ),
				'validated_args'     => DLP::mask_payload( $arguments, true ),
				'message'            => __( 'Dry-run passed RBAC, capability, and Prompt Injection checks. No database changes were made.', 'praisonai-mcp' ),
			);
			Audit_Log::record(
				array(
					'request_id'  => (string) $id,
					'user_id'     => $auth['user_id'] ?? 0,
					'client_id'   => $auth['client_id'] ?? '',
					'method'      => 'tools/call',
					'tool_name'   => $tool_name,
					'arguments'   => $arguments,
					'status'      => 'dry_run',
					'duration_ms' => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			return $this->jsonrpc_result( $id, $this->tool_success_result( $preview ) );
		}

		// 3. Human-in-the-Loop (HITL) Approval Gate for high-risk tools.
		if ( RBAC::requires_hitl_approval( $tool ) ) {
			$approval = Approvals::create_request( $auth, $tool_name, $arguments );
			$status   = is_wp_error( $approval ) ? 'error' : 'pending_approval';
			Audit_Log::record(
				array(
					'request_id'    => (string) $id,
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'tools/call',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => $status,
					'error_message' => is_wp_error( $approval ) ? $approval->get_error_message() : '',
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			if ( is_wp_error( $approval ) ) {
				return $this->jsonrpc_result( $id, $this->tool_error_result( $approval->get_error_message() ) );
			}
			return $this->jsonrpc_result( $id, $this->tool_success_result( $approval ) );
		}

		// 4. Execute tool callback.
		$output      = $this->execute_tool_bypass_hitl( $tool_name, $arguments, $auth );
		$duration_ms = (int) round( ( microtime( true ) - $started ) * 1000 );
		$snapshot_id = ( is_array( $output ) && isset( $output['_snapshot_id'] ) ) ? absint( $output['_snapshot_id'] ) : 0;

		if ( is_wp_error( $output ) ) {
			Audit_Log::record(
				array(
					'request_id'    => (string) $id,
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'tools/call',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'error',
					'error_message' => $output->get_error_message(),
					'duration_ms'   => $duration_ms,
				)
			);
			return $this->jsonrpc_result( $id, $this->tool_error_result( $output->get_error_message() ) );
		}

		// 5. Outbound DLP / PII Masking.
		$masked = DLP::mask_payload( $output );

		Audit_Log::record(
			array(
				'request_id'  => (string) $id,
				'user_id'     => $auth['user_id'] ?? 0,
				'client_id'   => $auth['client_id'] ?? '',
				'method'      => 'tools/call',
				'tool_name'   => $tool_name,
				'arguments'   => $arguments,
				'status'      => 'success',
				'duration_ms' => $duration_ms,
				'snapshot_id' => $snapshot_id,
			)
		);

		return $this->jsonrpc_result( $id, $this->tool_success_result( $masked ) );
	}

	/**
	 * Execute a registered tool directly (called after HITL approval or normal execution).
	 * Restores the previous WordPress user in a finally block.
	 *
	 * @param string $tool_name Tool name.
	 * @param array  $arguments Arguments.
	 * @param array  $auth      Auth context.
	 * @return mixed|\WP_Error
	 */
	public function execute_tool_bypass_hitl( $tool_name, $arguments, $auth ) {
		$tools = $this->get_all_tools();
		if ( ! isset( $tools[ $tool_name ] ) || ! is_callable( $tools[ $tool_name ]['callback'] ) ) {
			return new \WP_Error( 'unknown_tool', __( 'Tool callback is unavailable.', 'praisonai-mcp' ) );
		}

		if ( isset( $arguments['_pmcp_auth_scopes'] ) ) {
			unset( $arguments['_pmcp_auth_scopes'] );
		}

		$prev_user = get_current_user_id();
		$user_id   = absint( $auth['user_id'] ?? 0 );
		try {
			if ( $user_id ) {
				wp_set_current_user( $user_id );
			}
			return call_user_func( $tools[ $tool_name ]['callback'], $arguments, $auth );
		} catch ( \Throwable $e ) {
			return new \WP_Error( 'tool_exception', __( 'Tool execution failed due to an internal error.', 'praisonai-mcp' ) );
		} finally {
			wp_set_current_user( $prev_user );
		}
	}

	/**
	 * Execute a tool through the same enabled, RBAC, Prompt Guard, HITL, DLP, and Audit pipeline used by MCP.
	 * Used by the WordPress Abilities API export bridge so admin tools cannot bypass governance.
	 *
	 * @param string $tool_name Tool name.
	 * @param array  $arguments Arguments.
	 * @param array  $auth      Auth context.
	 * @return mixed|\WP_Error
	 */
	public function execute_governed_tool( $tool_name, $arguments, $auth ) {
		$started  = microtime( true );
		$settings = Security::get_settings();
		if ( empty( $settings['enabled'] ) ) {
			$err = new \WP_Error( 'praisonai_mcp_disabled', __( 'PraisonAI MCP Server is disabled.', 'praisonai-mcp' ) );
			Audit_Log::record(
				array(
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'abilities/execute',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'denied',
					'error_message' => $err->get_error_message(),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			return $err;
		}

		$tools = $this->get_all_tools();
		if ( ! isset( $tools[ $tool_name ] ) ) {
			return new \WP_Error( 'unknown_tool', __( 'Unknown tool.', 'praisonai-mcp' ) );
		}

		$tool = $tools[ $tool_name ];

		$allowed = RBAC::can_execute_tool( $tool, $auth );
		if ( is_wp_error( $allowed ) ) {
			Audit_Log::record(
				array(
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'abilities/execute',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'denied',
					'error_message' => $allowed->get_error_message(),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			return $allowed;
		}

		$guard = Prompt_Guard::inspect_arguments( $tool_name, $arguments );
		if ( is_wp_error( $guard ) ) {
			Audit_Log::record(
				array(
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'abilities/execute',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'blocked',
					'error_message' => $guard->get_error_message(),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			return $guard;
		}
		if ( is_array( $guard ) && ! empty( $guard['warnings'] ) ) {
			$warn_rules = implode( ', ', array_unique( array_column( $guard['warnings'], 'rule' ) ) );
			Audit_Log::record(
				array(
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'abilities/execute',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'warning',
					'error_message' => sprintf( 'Prompt Guard warning (%s).', $warn_rules ),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
		}

		if ( RBAC::requires_hitl_approval( $tool ) ) {
			$err = new \WP_Error(
				'hitl_required',
				__( 'This tool requires Human-in-the-Loop approval via the MCP HTTP transport.', 'praisonai-mcp' )
			);
			Audit_Log::record(
				array(
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'abilities/execute',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'denied',
					'error_message' => $err->get_error_message(),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			return $err;
		}

		$output      = $this->execute_tool_bypass_hitl( $tool_name, $arguments, $auth );
		$duration_ms = (int) round( ( microtime( true ) - $started ) * 1000 );

		if ( is_wp_error( $output ) ) {
			Audit_Log::record(
				array(
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'abilities/execute',
					'tool_name'     => $tool_name,
					'arguments'     => $arguments,
					'status'        => 'error',
					'error_message' => $output->get_error_message(),
					'duration_ms'   => $duration_ms,
				)
			);
			return $output;
		}

		$snapshot_id = ( is_array( $output ) && isset( $output['_snapshot_id'] ) ) ? absint( $output['_snapshot_id'] ) : 0;
		$masked      = DLP::mask_payload( $output );

		Audit_Log::record(
			array(
				'user_id'     => $auth['user_id'] ?? 0,
				'client_id'   => $auth['client_id'] ?? '',
				'method'      => 'abilities/execute',
				'tool_name'   => $tool_name,
				'arguments'   => $arguments,
				'status'      => 'success',
				'duration_ms' => $duration_ms,
				'snapshot_id' => $snapshot_id,
			)
		);

		return $masked;
	}

	/**
	 * Check whether the authenticated user/scopes/role may list or read a specific MCP resource URI.
	 * Fail-closed per resource URI.
	 *
	 * @param string $uri  Resource URI or URI template.
	 * @param array  $auth Auth context.
	 * @return true|\WP_Error
	 */
	public function can_read_resource( $uri, $auth ) {
		$user_id = absint( $auth['user_id'] ?? 0 );
		$user    = $user_id ? get_user_by( 'id', $user_id ) : null;
		if ( ! $user ) {
			return new \WP_Error( 'forbidden', __( 'Authenticated user required.', 'praisonai-mcp' ) );
		}

		$scopes   = (array) ( $auth['scopes'] ?? array() );
		$has_read = in_array( 'mcp:read', $scopes, true ) || in_array( 'mcp:admin', $scopes, true );
		$has_seo  = $has_read || in_array( 'mcp:seo', $scopes, true );
		$has_woo  = in_array( 'mcp:woocommerce', $scopes, true ) || in_array( 'mcp:admin', $scopes, true );

		if ( 'wordpress://site/info' === $uri ) {
			if ( ! $has_read || ! user_can( $user, 'manage_options' ) ) {
				return new \WP_Error( 'forbidden', __( 'Administrator privileges and read scope are required for site info.', 'praisonai-mcp' ) );
			}
			return true;
		}

		if ( 'wordpress://plugins/active' === $uri ) {
			if ( ! $has_read || ! user_can( $user, 'activate_plugins' ) ) {
				return new \WP_Error( 'forbidden', __( 'Plugin management capability and read scope are required for active plugins.', 'praisonai-mcp' ) );
			}
			return true;
		}

		if ( 'wordpress://seo/summary' === $uri ) {
			if ( ! $has_seo || ! user_can( $user, 'edit_posts' ) ) {
				return new \WP_Error( 'forbidden', __( 'Editorial capability and read/SEO scope are required for SEO summary.', 'praisonai-mcp' ) );
			}
			return true;
		}

		if ( 'wordpress://site/brand-guidelines' === $uri ) {
			if ( ! $has_read || ! user_can( $user, 'edit_posts' ) ) {
				return new \WP_Error( 'forbidden', __( 'Editorial capability and read scope are required for brand guidelines.', 'praisonai-mcp' ) );
			}
			return true;
		}

		if ( 'wordpress://woocommerce/summary' === $uri ) {
			if ( ! class_exists( 'WooCommerce' ) ) {
				return new \WP_Error( 'not_found', __( 'WooCommerce is not active.', 'praisonai-mcp' ) );
			}
			// phpcs:ignore WordPress.WP.Capabilities.Unknown -- WooCommerce custom capability.
			if ( ! $has_woo || ! user_can( $user, 'view_woocommerce_reports' ) ) {
				return new \WP_Error( 'forbidden', __( 'WooCommerce reports capability and mcp:woocommerce scope are required.', 'praisonai-mcp' ) );
			}
			return true;
		}

		if ( 'wordpress://posts/recent' === $uri ) {
			if ( ! $has_read || ! user_can( $user, 'read' ) || ! RBAC::user_role_allows_tool( $user, 'list_posts' ) ) {
				return new \WP_Error( 'forbidden', __( 'Role policy and read scope are required to list recent posts.', 'praisonai-mcp' ) );
			}
			return true;
		}

		if ( 'wordpress://post/{id}' === $uri || preg_match( '#^wordpress://post/(\d+)$#', $uri ) ) {
			if ( ! $has_read || ! user_can( $user, 'read' ) || ! RBAC::user_role_allows_tool( $user, 'get_post' ) ) {
				return new \WP_Error( 'forbidden', __( 'Role policy and read scope are required to read posts.', 'praisonai-mcp' ) );
			}
			return true;
		}

		return new \WP_Error( 'not_found', sprintf( 'Unknown resource URI: %s', $uri ) );
	}

	/**
	 * Built-in MCP Resources list, filtered by caller capabilities, scopes, and RBAC policy when $auth is provided.
	 *
	 * @param array|null $auth Optional auth context for per-caller resource filtering.
	 * @return array
	 */
	public function get_resources( $auth = null ) {
		$resources = array(
			array(
				'uri'         => 'wordpress://site/info',
				'name'        => 'WordPress Site Information',
				'description' => 'Site title, tagline, URL, WordPress/PHP versions, active theme, and plugin counts.',
				'mimeType'    => 'application/json',
			),
			array(
				'uri'         => 'wordpress://posts/recent',
				'name'        => 'Recent Posts',
				'description' => 'The 20 most recent published and draft posts.',
				'mimeType'    => 'application/json',
			),
			array(
				'uri'         => 'wordpress://plugins/active',
				'name'        => 'Active Plugins',
				'description' => 'List of active WordPress plugins and detected MCP integrations.',
				'mimeType'    => 'application/json',
			),
			array(
				'uri'         => 'wordpress://seo/summary',
				'name'        => 'SEO Configuration Summary',
				'description' => 'Detected SEO plugin (Praison SEO WordPress, Praison AI SEO, Yoast, Rank Math, AIOSEO) and global settings.',
				'mimeType'    => 'application/json',
			),
			array(
				'uri'         => 'wordpress://site/brand-guidelines',
				'name'        => 'Site Brand Voice & AI Guidelines',
				'description' => 'Persistent brand voice, editorial tone, and site operating guidelines configured by site administrators.',
				'mimeType'    => 'text/markdown',
			),
		);

		if ( class_exists( 'WooCommerce' ) ) {
			$resources[] = array(
				'uri'         => 'wordpress://woocommerce/summary',
				'name'        => 'WooCommerce Store Summary',
				'description' => 'Store currency, product count, and recent order overview.',
				'mimeType'    => 'application/json',
			);
		}

		$resources = apply_filters( 'praisonai_mcp_resources', $resources );

		if ( is_array( $auth ) ) {
			$filtered = array();
			foreach ( $resources as $res ) {
				if ( ! empty( $res['uri'] ) && true === $this->can_read_resource( $res['uri'], $auth ) ) {
					$filtered[] = $res;
				}
			}
			return $filtered;
		}

		return $resources;
	}

	/**
	 * Built-in MCP Resource URI templates, filtered by caller authorization when $auth is provided.
	 *
	 * @param array|null $auth Optional auth context.
	 * @return array
	 */
	public function get_resource_templates( $auth = null ) {
		$templates = array(
			array(
				'uriTemplate' => 'wordpress://post/{id}',
				'name'        => 'WordPress Post by ID',
				'description' => 'Read a specific WordPress post, its blocks, and SEO metadata by numeric post ID.',
				'mimeType'    => 'application/json',
			),
		);

		if ( is_array( $auth ) ) {
			$filtered = array();
			foreach ( $templates as $tpl ) {
				if ( true === $this->can_read_resource( $tpl['uriTemplate'], $auth ) ) {
					$filtered[] = $tpl;
				}
			}
			return $filtered;
		}

		return $templates;
	}

	/**
	 * Read an MCP resource URI with strict per-resource capability/scope/RBAC checks, DLP masking,
	 * try/finally user context restoration, and Audit_Log recording.
	 *
	 * @param string $uri  Resource URI.
	 * @param array  $auth Auth context.
	 * @return array|\WP_Error
	 */
	public function read_resource( $uri, $auth ) {
		$started = microtime( true );
		$access  = $this->can_read_resource( $uri, $auth );
		if ( is_wp_error( $access ) ) {
			Audit_Log::record(
				array(
					'user_id'       => $auth['user_id'] ?? 0,
					'client_id'     => $auth['client_id'] ?? '',
					'method'        => 'resources/read',
					'tool_name'     => (string) $uri,
					'status'        => 'not_found' === $access->get_error_code() ? 'error' : 'denied',
					'error_message' => $access->get_error_message(),
					'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
				)
			);
			return $access;
		}

		$prev_user = get_current_user_id();
		$user_id   = absint( $auth['user_id'] ?? 0 );
		$data      = null;

		try {
			if ( $user_id ) {
				wp_set_current_user( $user_id );
			}

			if ( 'wordpress://site/info' === $uri ) {
				$theme = function_exists( 'wp_get_theme' ) ? wp_get_theme() : null;
				$data  = array(
					'name'        => get_bloginfo( 'name' ),
					'description' => get_bloginfo( 'description' ),
					'url'         => home_url(),
					'wp_version'  => get_bloginfo( 'version' ),
					'php_version' => PHP_VERSION,
					'theme'       => $theme && method_exists( $theme, 'get' ) ? $theme->get( 'Name' ) : '',
					'mcp_version' => PRAISONAI_MCP_VERSION,
				);
			} elseif ( 'wordpress://posts/recent' === $uri ) {
				$statuses = array( 'publish' );
				if ( user_can( $user_id, 'edit_posts' ) ) {
					$statuses = array( 'publish', 'draft', 'pending', 'future' );
				}
				$posts = get_posts(
					array(
						'numberposts' => 20,
						'post_status' => $statuses,
					)
				);
				$data  = array();
				foreach ( $posts as $p ) {
					$is_viewable = function_exists( 'is_post_type_viewable' )
						? is_post_type_viewable( $p->post_type )
						: in_array( (string) $p->post_type, array( 'post', 'page' ), true );
					$can_public  = $is_viewable && 'publish' === $p->post_status && empty( $p->post_password ) && current_user_can( 'read_post', $p->ID );
					if ( ! $can_public && ! current_user_can( 'edit_post', $p->ID ) ) {
						continue;
					}
					$data[] = array(
						'id'     => (int) $p->ID,
						'title'  => $p->post_title,
						'status' => $p->post_status,
						'date'   => $p->post_date_gmt,
						'url'    => get_permalink( $p->ID ),
					);
				}
			} elseif ( 'wordpress://plugins/active' === $uri ) {
				$data = array(
					'active_plugins' => (array) get_option( 'active_plugins', array() ),
					'integrations'   => array(
						'praison_seo' => defined( 'SEO_PATH' ) || class_exists( 'seo_metabox_class' ),
						'yoast_seo'   => defined( 'WPSEO_VERSION' ),
						'rank_math'   => defined( 'RANK_MATH_VERSION' ),
						'woocommerce' => class_exists( 'WooCommerce' ),
						'elementor'   => defined( 'ELEMENTOR_VERSION' ),
						'acf'         => function_exists( 'get_field' ),
					),
				);
			} elseif ( 'wordpress://seo/summary' === $uri ) {
				$data = Tools\Tools_SEO::detect_active_seo_plugins();
			} elseif ( 'wordpress://woocommerce/summary' === $uri ) {
				$product_counts = function_exists( 'wp_count_posts' ) ? wp_count_posts( 'product' ) : null;
				$published      = ( $product_counts && isset( $product_counts->publish ) ) ? (int) $product_counts->publish : 0;
				$data           = array(
					'currency'           => function_exists( 'get_woocommerce_currency' ) ? get_woocommerce_currency() : '',
					'published_products' => $published,
					'wc_version'         => defined( 'WC_VERSION' ) ? WC_VERSION : '',
				);
			} elseif ( 'wordpress://site/brand-guidelines' === $uri ) {
				$guidelines = trim( (string) ( Security::get_settings()['brand_guidelines'] ?? '' ) );
				$text       = '' !== $guidelines ? $guidelines : 'No custom brand guidelines configured yet. Set them under PraisonAI MCP -> Security & Governance.';
				$masked_txt = DLP::mask_payload( $text );

				Audit_Log::record(
					array(
						'user_id'     => $auth['user_id'] ?? 0,
						'client_id'   => $auth['client_id'] ?? '',
						'method'      => 'resources/read',
						'tool_name'   => (string) $uri,
						'status'      => 'success',
						'duration_ms' => (int) round( ( microtime( true ) - $started ) * 1000 ),
					)
				);

				return array(
					'contents' => array(
						array(
							'uri'      => $uri,
							'mimeType' => 'text/markdown',
							'text'     => is_string( $masked_txt ) ? $masked_txt : $text,
						),
					),
				);
			} elseif ( preg_match( '#^wordpress://post/(\d+)$#', $uri, $m ) ) {
				$post = get_post( (int) $m[1] );
				if ( ! $post ) {
					$err = new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
					Audit_Log::record(
						array(
							'user_id'       => $auth['user_id'] ?? 0,
							'client_id'     => $auth['client_id'] ?? '',
							'method'        => 'resources/read',
							'tool_name'     => (string) $uri,
							'status'        => 'error',
							'error_message' => $err->get_error_message(),
							'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
						)
					);
					return $err;
				}
				$is_viewable = function_exists( 'is_post_type_viewable' )
					? is_post_type_viewable( $post->post_type )
					: in_array( (string) $post->post_type, array( 'post', 'page' ), true );
				$can_public  = $is_viewable && 'publish' === $post->post_status && empty( $post->post_password ) && current_user_can( 'read_post', $post->ID );
				if ( ! $can_public && ! current_user_can( 'edit_post', $post->ID ) ) {
					$err = new \WP_Error( 'forbidden', __( 'Cannot read non-public, non-viewable, or password-protected post.', 'praisonai-mcp' ) );
					Audit_Log::record(
						array(
							'user_id'       => $auth['user_id'] ?? 0,
							'client_id'     => $auth['client_id'] ?? '',
							'method'        => 'resources/read',
							'tool_name'     => (string) $uri,
							'status'        => 'denied',
							'error_message' => $err->get_error_message(),
							'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
						)
					);
					return $err;
				}
				$data = array(
					'id'      => (int) $post->ID,
					'title'   => $post->post_title,
					'status'  => $post->post_status,
					'excerpt' => $post->post_excerpt,
					'content' => $post->post_content,
					'url'     => get_permalink( $post->ID ),
				);
			} else {
				$err = new \WP_Error( 'not_found', sprintf( 'Unknown resource URI: %s', $uri ) );
				Audit_Log::record(
					array(
						'user_id'       => $auth['user_id'] ?? 0,
						'client_id'     => $auth['client_id'] ?? '',
						'method'        => 'resources/read',
						'tool_name'     => (string) $uri,
						'status'        => 'error',
						'error_message' => $err->get_error_message(),
						'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
					)
				);
				return $err;
			}
		} finally {
			wp_set_current_user( $prev_user );
		}

		$masked = DLP::mask_payload( $data );

		Audit_Log::record(
			array(
				'user_id'     => $auth['user_id'] ?? 0,
				'client_id'   => $auth['client_id'] ?? '',
				'method'      => 'resources/read',
				'tool_name'   => (string) $uri,
				'status'      => 'success',
				'duration_ms' => (int) round( ( microtime( true ) - $started ) * 1000 ),
			)
		);

		return array(
			'contents' => array(
				array(
					'uri'      => $uri,
					'mimeType' => 'application/json',
					'text'     => wp_json_encode( $masked, JSON_PRETTY_PRINT ),
				),
			),
		);
	}

	/**
	 * Built-in MCP Prompts list.
	 *
	 * @return array
	 */
	public function get_prompts() {
		return array(
			array(
				'name'        => 'seo_audit_post',
				'description' => 'Run a full SEO audit on a WordPress post and propose optimized title, meta description, keywords, and heading fixes.',
				'arguments'   => array(
					array(
						'name' => 'post_id',
						'description' => 'Numeric WordPress post ID',
						'required' => true,
					),
					array(
						'name' => 'target_keyword',
						'description' => 'Primary SEO target keyword',
						'required' => false,
					),
				),
			),
			array(
				'name'        => 'draft_blog_post',
				'description' => 'Research, outline, and create a structured Gutenberg block draft with an expiring stakeholder preview link.',
				'arguments'   => array(
					array(
						'name' => 'topic',
						'description' => 'Article topic or brief',
						'required' => true,
					),
					array(
						'name' => 'tone',
						'description' => 'Writing tone (e.g., technical, editorial, conversational)',
						'required' => false,
					),
				),
			),
			array(
				'name'        => 'block_layout_refactor',
				'description' => 'Safely inspect a page block-by-block and update targeted blocks without overwriting the rest of the layout.',
				'arguments'   => array(
					array(
						'name' => 'post_id',
						'description' => 'Post or page ID',
						'required' => true,
					),
					array(
						'name' => 'goal',
						'description' => 'Desired copy or layout improvement',
						'required' => true,
					),
				),
			),
			array(
				'name'        => 'woocommerce_product_optimizer',
				'description' => 'Audit WooCommerce products for missing descriptions, low inventory, and SEO metadata improvements.',
				'arguments'   => array(
					array(
						'name' => 'category',
						'description' => 'Optional product category slug',
						'required' => false,
					),
				),
			),
			array(
				'name'        => 'site_health_security_review',
				'description' => 'Inspect active plugins, site health, recent audit logs, and pending HITL approvals.',
				'arguments'   => array(),
			),
		);
	}

	/**
	 * Render an MCP Prompt by name.
	 *
	 * @param string $name Prompt name.
	 * @param array  $args Prompt arguments.
	 * @return array|\WP_Error
	 */
	public function get_prompt_messages( $name, $args ) {
		switch ( $name ) {
			case 'seo_audit_post':
				$post_id = absint( $args['post_id'] ?? 0 );
				$kw      = sanitize_text_field( (string) ( $args['target_keyword'] ?? '' ) );
				return array(
					'description' => 'SEO audit workflow for WordPress post.',
					'messages'    => array(
						array(
							'role'    => 'user',
							'content' => array(
								'type' => 'text',
								'text' => sprintf(
									'Audit WordPress post ID %d%s. Call `seo_audit_post` and `seo_get_post_meta`, summarize gaps (title length, meta description, headings, alt text, keyword density), and propose exact updates via `seo_update_post_meta`.',
									$post_id,
									$kw ? ' targeting keyword "' . $kw . '"' : ''
								),
							),
						),
					),
				);

			case 'draft_blog_post':
				$topic = sanitize_text_field( (string) ( $args['topic'] ?? 'WordPress AI Automation' ) );
				$tone  = sanitize_text_field( (string) ( $args['tone'] ?? 'clear and authoritative' ) );
				return array(
					'description' => 'Create a Gutenberg draft with preview link.',
					'messages'    => array(
						array(
							'role'    => 'user',
							'content' => array(
								'type' => 'text',
								'text' => sprintf(
									'Write a well-structured Gutenberg draft on "%s" in a %s tone. Save it as status="draft" via `create_post`, optimize its SEO metadata via `seo_update_post_meta`, and generate an expiring preview link using `create_preview_link`.',
									$topic,
									$tone
								),
							),
						),
					),
				);

			case 'block_layout_refactor':
				$post_id = absint( $args['post_id'] ?? 0 );
				$goal    = sanitize_text_field( (string) ( $args['goal'] ?? 'Improve clarity' ) );
				return array(
					'description' => 'Targeted block-by-block update workflow.',
					'messages'    => array(
						array(
							'role'    => 'user',
							'content' => array(
								'type' => 'text',
								'text' => sprintf(
									'Call `get_post_blocks` for post %d. Identify only the specific blocks needed to achieve: "%s". Apply surgical updates with `update_post_block` so surrounding layout blocks remain untouched.',
									$post_id,
									$goal
								),
							),
						),
					),
				);

			case 'woocommerce_product_optimizer':
				$cat = sanitize_text_field( (string) ( $args['category'] ?? 'all categories' ) );
				return array(
					'description' => 'WooCommerce catalog optimization.',
					'messages'    => array(
						array(
							'role'    => 'user',
							'content' => array(
								'type' => 'text',
								'text' => sprintf(
									'Call `woo_list_products` and `woo_store_report` for %s. Highlight low-stock items, missing short descriptions, and pricing anomalies.',
									$cat
								),
							),
						),
					),
				);

			case 'site_health_security_review':
				return array(
					'description' => 'Site health and AI governance review.',
					'messages'    => array(
						array(
							'role'    => 'user',
							'content' => array(
								'type' => 'text',
								'text' => 'Call `get_site_health`, `list_plugins`, and `snapshot_list` to produce a concise WordPress site health and MCP governance summary.',
							),
						),
					),
				);

			default:
				return new \WP_Error( 'unknown_prompt', sprintf( 'Unknown prompt: %s', $name ) );
		}
	}

	/**
	 * Format a successful MCP tool call result.
	 * Ensures structuredContent always serializes as a JSON object per MCP 2025-06-18.
	 *
	 * @param mixed $data Tool output data.
	 * @return array
	 */
	private function tool_success_result( $data ) {
		if ( is_array( $data ) ) {
			if ( empty( $data ) ) {
				$structured = new \stdClass();
			} elseif ( array_values( $data ) === $data ) {
				$structured = array( 'items' => $data );
			} else {
				$structured = $data;
			}
		} else {
			$structured = array( 'value' => $data );
		}

		return array(
			'content'           => array(
				array(
					'type' => 'text',
					'text' => is_string( $data ) ? $data : wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ),
				),
			),
			'structuredContent' => $structured,
			'isError'           => false,
		);
	}

	/**
	 * Format an MCP tool error result.
	 *
	 * @param string $message Error message.
	 * @return array
	 */
	private function tool_error_result( $message ) {
		return array(
			'content' => array(
				array(
					'type' => 'text',
					'text' => (string) $message,
				),
			),
			'isError' => true,
		);
	}

	/**
	 * Build a JSON-RPC 2.0 success envelope.
	 *
	 * @param mixed $id     Request ID.
	 * @param mixed $result Result payload.
	 * @return array
	 */
	private function jsonrpc_result( $id, $result ) {
		return array(
			'jsonrpc' => '2.0',
			'id'      => $id,
			'result'  => $result,
		);
	}

	/**
	 * Build a JSON-RPC 2.0 error envelope.
	 *
	 * @param mixed  $id      Request ID.
	 * @param int    $code    Error code.
	 * @param string $message Error message.
	 * @return array
	 */
	private function jsonrpc_error( $id, $code, $message ) {
		return array(
			'jsonrpc' => '2.0',
			'id'      => $id,
			'error'   => array(
				'code'    => (int) $code,
				'message' => (string) $message,
			),
		);
	}
}
