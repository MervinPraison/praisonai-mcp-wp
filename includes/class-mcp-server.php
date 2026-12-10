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
	 * Authenticated context resolved in permission_callback for the current REST request.
	 *
	 * @var array|null
	 */
	private $current_http_auth = null;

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
	 * Wire WordPress REST routes for MCP transport.
	 */
	public function init() {
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
	}

	/**
	 * Register Streamable HTTP MCP endpoint (/wp-json/praisonai-mcp/v1/mcp).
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
				'permission_callback' => static function ( $request ) {
					if ( current_user_can( 'manage_options' ) ) {
						return true;
					}
					$auth = OAuth_Server::authenticate_request( $request );
					return ! is_wp_error( $auth ) && user_can( (int) $auth['user_id'], 'manage_options' );
				},
			)
		);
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
	 * Enforces enabled state, IP allow/denylist, brute-force lockout, and OAuth 2.1 / PAT / App Password authentication
	 * before the route callback runs, while preserving RFC 9728 WWW-Authenticate on 401 responses.
	 *
	 * @param \WP_REST_Request $request Incoming REST request.
	 * @return true|\WP_Error
	 */
	public function check_mcp_permissions( $request ) {
		$this->current_http_auth = null;

		$settings = Security::get_settings();
		if ( empty( $settings['enabled'] ) ) {
			return new \WP_Error(
				'praisonai_mcp_disabled',
				__( 'PraisonAI MCP Server is disabled.', 'praisonai-mcp' ),
				array( 'status' => 503 )
			);
		}

		// 1. IP Allowlist/Denylist check.
		$ip_check = Security::check_ip_access();
		if ( is_wp_error( $ip_check ) ) {
			Audit_Log::record(
				array(
					'method'        => 'http/ip_check',
					'status'        => 'blocked',
					'error_message' => $ip_check->get_error_message(),
				)
			);
			return new \WP_Error(
				'praisonai_mcp_ip_blocked',
				$ip_check->get_error_message(),
				array( 'status' => 403 )
			);
		}

		// 1b. Brute-force lockout check.
		$bf_check = Security::check_brute_force_lockout();
		if ( is_wp_error( $bf_check ) ) {
			return new \WP_Error(
				'praisonai_mcp_rate_limited',
				$bf_check->get_error_message(),
				array( 'status' => 429 )
			);
		}

		// 2. Authenticate request (OAuth 2.1 Bearer, PAT, App Password, or WP Admin nonce).
		$auth = OAuth_Server::authenticate_request( $request );
		if ( is_wp_error( $auth ) ) {
			$status = (int) ( $auth->get_error_data()['status'] ?? 401 );
			if ( 401 === $status ) {
				// RFC 9728 Protected Resource Metadata discovery header on 401 responses.
				$meta_url = home_url( '/.well-known/oauth-protected-resource' );
				$header_cb = static function ( $result ) use ( &$header_cb, $meta_url ) {
					remove_filter( 'rest_post_dispatch', $header_cb, 10 );
					if ( $result instanceof \WP_REST_Response && 401 === (int) $result->get_status() ) {
						$result->header(
							'WWW-Authenticate',
							sprintf( 'Bearer realm="PraisonAI MCP", resource_metadata="%s"', esc_url_raw( $meta_url ) )
						);
						$result = Security::apply_security_headers( $result );
					}
					return $result;
				};
				add_filter( 'rest_post_dispatch', $header_cb, 10, 1 );
			}
			return new \WP_Error(
				$auth->get_error_code() ?: 'praisonai_mcp_unauthorized',
				$auth->get_error_message(),
				array( 'status' => $status )
			);
		}

		$this->current_http_auth = $auth;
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
		$auth     = $this->current_http_auth;
		$this->current_http_auth = null;

		// Defense-in-depth if handle_http_request is invoked directly outside WP REST dispatch.
		if ( ! is_array( $auth ) ) {
			$perm = $this->check_mcp_permissions( $request );
			if ( is_wp_error( $perm ) ) {
				$status   = (int) ( $perm->get_error_data()['status'] ?? 401 );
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
				return Security::apply_security_headers( $response );
			}
			$auth                    = $this->current_http_auth;
			$this->current_http_auth = null;
		}

		// 3. Rate limiting per authenticated client + IP.
		$rl_key    = ( $auth['client_id'] ?? 'anon' ) . '_' . Security::get_client_ip();
		$rate_info = Security::check_rate_limit( $rl_key );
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

		$http_method = strtoupper( (string) $request->get_method() );

		// Streamable HTTP session termination (DELETE).
		if ( 'DELETE' === $http_method ) {
			$session_id = sanitize_text_field( (string) $request->get_header( 'mcp-session-id' ) );
			if ( $session_id ) {
				delete_transient( 'praisonai_mcp_sess_' . md5( $session_id ) );
			}
			return Security::apply_security_headers( new \WP_REST_Response( null, 204 ), $rate_info );
		}

		// GET request: return server capabilities / SSE endpoint notice.
		if ( 'GET' === $http_method ) {
			$accept = (string) $request->get_header( 'accept' );
			if ( false !== stripos( $accept, 'text/event-stream' ) ) {
				// Emit a clean initial SSE endpoint/ready frame for SSE-capable clients.
				$session_id = Security::generate_uuid();
				set_transient( 'praisonai_mcp_sess_' . md5( $session_id ), array( 'user_id' => $auth['user_id'] ), HOUR_IN_SECONDS );
				header( 'Content-Type: text/event-stream; charset=utf-8' );
				header( 'Cache-Control: no-store' );
				header( 'X-Content-Type-Options: nosniff' );
				header( 'Mcp-Session-Id: ' . $session_id );
				echo "event: endpoint\n";
				echo 'data: ' . wp_json_encode( array( 'uri' => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ), 'session_id' => $session_id ) ) . "\n\n";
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

		// POST request: JSON-RPC 2.0 single or batch payload (enforce max payload DoS cap).
		$raw_body  = (string) $request->get_body();
		$max_bytes = max( 16384, (int) ( $settings['max_request_bytes'] ?? 524288 ) );
		if ( strlen( $raw_body ) > $max_bytes ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( $this->jsonrpc_error( null, -32600, 'Request payload exceeds maximum allowed byte limit.' ), 413 ),
				$rate_info
			);
		}
		$decoded = json_decode( $raw_body, true );
		if ( null === $decoded || ! is_array( $decoded ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( $this->jsonrpc_error( null, -32700, 'Parse error: invalid JSON.' ), 400 ),
				$rate_info
			);
		}

		$session_id = sanitize_text_field( (string) $request->get_header( 'mcp-session-id' ) );
		$is_batch   = isset( $decoded[0] ) && is_array( $decoded[0] );

		if ( $is_batch ) {
			if ( count( $decoded ) > 25 ) {
				return Security::apply_security_headers(
					new \WP_REST_Response( $this->jsonrpc_error( null, -32600, 'Batch size exceeds maximum of 25 requests.' ), 400 ),
					$rate_info
				);
			}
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
		$id     = $message['id'] ?? null;
		$method = (string) ( $message['method'] ?? '' );
		$params = isset( $message['params'] ) && is_array( $message['params'] ) ? $message['params'] : array();

		if ( '2.0' !== ( $message['jsonrpc'] ?? '' ) || '' === $method ) {
			return $this->jsonrpc_error( $id, -32600, 'Invalid JSON-RPC 2.0 request.' );
		}

		// JSON-RPC notifications have no id and expect no body.
		$is_notification = ! array_key_exists( 'id', $message );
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
							'user_id'   => $auth['user_id'] ?? 0,
							'client_id' => $auth['client_id'] ?? '',
						),
						HOUR_IN_SECONDS
					);
				}
				$client_version = (string) ( $params['protocolVersion'] ?? PRAISONAI_MCP_PROTOCOL_VERSION );
				$supported      = array( '2025-06-18', '2025-03-26', '2024-11-05' );
				$negotiated     = in_array( $client_version, $supported, true ) ? $client_version : PRAISONAI_MCP_PROTOCOL_VERSION;

				$brand_note   = trim( (string) ( Security::get_settings()['brand_guidelines'] ?? '' ) );
				$instructions = 'PraisonAI MCP Server exposes governed WordPress tools, resources, and prompts. Respect read-only, drafts-only, HITL approval, dry-run (_dry_run: true), and 72h rollback safety guidelines.';
				if ( '' !== $brand_note ) {
					$instructions .= "\n\nSite Brand & Editorial Guidelines:\n" . $brand_note;
				}

				$result = array(
					'protocolVersion' => $negotiated,
					'capabilities'    => array(
						'tools'     => array( 'listChanged' => true ),
						'resources' => array( 'subscribe' => false, 'listChanged' => true ),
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
				return $is_notification ? null : $this->jsonrpc_result( $id, array( 'resources' => $this->get_resources() ) );

			case 'resources/templates/list':
				return $is_notification ? null : $this->jsonrpc_result( $id, array( 'resourceTemplates' => $this->get_resource_templates() ) );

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

		try {
			return call_user_func( $tools[ $tool_name ]['callback'], $arguments, $auth );
		} catch ( \Throwable $e ) {
			return new \WP_Error( 'tool_exception', __( 'Tool execution failed due to an internal error.', 'praisonai-mcp' ) );
		}
	}

	/**
	 * Execute a tool through the same RBAC and Prompt Guard pipeline used by MCP (no HITL queue).
	 * Used by the WordPress Abilities API export bridge so admin tools cannot bypass governance.
	 *
	 * @param string $tool_name Tool name.
	 * @param array  $arguments Arguments.
	 * @param array  $auth      Auth context.
	 * @return mixed|\WP_Error
	 */
	public function execute_governed_tool( $tool_name, $arguments, $auth ) {
		$tools = $this->get_all_tools();
		if ( ! isset( $tools[ $tool_name ] ) ) {
			return new \WP_Error( 'unknown_tool', __( 'Unknown tool.', 'praisonai-mcp' ) );
		}

		$tool = $tools[ $tool_name ];

		$allowed = RBAC::can_execute_tool( $tool, $auth );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}

		$guard = Prompt_Guard::inspect_arguments( $tool_name, $arguments );
		if ( is_wp_error( $guard ) ) {
			return $guard;
		}

		if ( RBAC::requires_hitl_approval( $tool ) ) {
			return new \WP_Error(
				'hitl_required',
				__( 'This tool requires Human-in-the-Loop approval via the MCP HTTP transport.', 'praisonai-mcp' )
			);
		}

		return $this->execute_tool_bypass_hitl( $tool_name, $arguments, $auth );
	}

	/**
	 * Built-in MCP Resources list.
	 *
	 * @return array
	 */
	public function get_resources() {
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

		return apply_filters( 'praisonai_mcp_resources', $resources );
	}

	/**
	 * Built-in MCP Resource URI templates.
	 *
	 * @return array
	 */
	public function get_resource_templates() {
		return array(
			array(
				'uriTemplate' => 'wordpress://post/{id}',
				'name'        => 'WordPress Post by ID',
				'description' => 'Read a specific WordPress post, its blocks, and SEO metadata by numeric post ID.',
				'mimeType'    => 'application/json',
			),
		);
	}

	/**
	 * Read an MCP resource URI.
	 *
	 * @param string $uri  Resource URI.
	 * @param array  $auth Auth context.
	 * @return array|\WP_Error
	 */
	public function read_resource( $uri, $auth ) {
		if ( ! in_array( 'mcp:read', (array) ( $auth['scopes'] ?? array() ), true ) && ! in_array( 'mcp:admin', (array) ( $auth['scopes'] ?? array() ), true ) ) {
			return new \WP_Error( 'forbidden', __( 'Insufficient scope to read resources.', 'praisonai-mcp' ) );
		}

		$data = null;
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
			$user_id = absint( $auth['user_id'] ?? 0 );
			if ( $user_id ) {
				wp_set_current_user( $user_id );
			}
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
				if ( ! current_user_can( 'read_post', $p->ID ) ) {
					continue;
				}
				if ( ! empty( $p->post_password ) && ! current_user_can( 'edit_post', $p->ID ) ) {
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
		} elseif ( 'wordpress://site/brand-guidelines' === $uri ) {
			$guidelines = trim( (string) ( Security::get_settings()['brand_guidelines'] ?? '' ) );
			return array(
				'contents' => array(
					array(
						'uri'      => $uri,
						'mimeType' => 'text/markdown',
						'text'     => '' !== $guidelines ? $guidelines : 'No custom brand guidelines configured yet. Set them under PraisonAI MCP -> Security & Governance.',
					),
				),
			);
		} elseif ( preg_match( '#^wordpress://post/(\d+)$#', $uri, $m ) ) {
			$user_id = absint( $auth['user_id'] ?? 0 );
			if ( $user_id ) {
				wp_set_current_user( $user_id );
			}
			$post = get_post( (int) $m[1] );
			if ( ! $post ) {
				return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
			}
			if ( ( 'publish' !== $post->post_status || ! empty( $post->post_password ) ) && ! current_user_can( 'edit_post', $post->ID ) ) {
				return new \WP_Error( 'forbidden', __( 'Cannot read non-public or password-protected post.', 'praisonai-mcp' ) );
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
			return new \WP_Error( 'not_found', sprintf( 'Unknown resource URI: %s', $uri ) );
		}

		$masked = DLP::mask_payload( $data );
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
					array( 'name' => 'post_id', 'description' => 'Numeric WordPress post ID', 'required' => true ),
					array( 'name' => 'target_keyword', 'description' => 'Primary SEO target keyword', 'required' => false ),
				),
			),
			array(
				'name'        => 'draft_blog_post',
				'description' => 'Research, outline, and create a structured Gutenberg block draft with an expiring stakeholder preview link.',
				'arguments'   => array(
					array( 'name' => 'topic', 'description' => 'Article topic or brief', 'required' => true ),
					array( 'name' => 'tone', 'description' => 'Writing tone (e.g., technical, editorial, conversational)', 'required' => false ),
				),
			),
			array(
				'name'        => 'block_layout_refactor',
				'description' => 'Safely inspect a page block-by-block and update targeted blocks without overwriting the rest of the layout.',
				'arguments'   => array(
					array( 'name' => 'post_id', 'description' => 'Post or page ID', 'required' => true ),
					array( 'name' => 'goal', 'description' => 'Desired copy or layout improvement', 'required' => true ),
				),
			),
			array(
				'name'        => 'woocommerce_product_optimizer',
				'description' => 'Audit WooCommerce products for missing descriptions, low inventory, and SEO metadata improvements.',
				'arguments'   => array(
					array( 'name' => 'category', 'description' => 'Optional product category slug', 'required' => false ),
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
	 *
	 * @param mixed $data Tool output data.
	 * @return array
	 */
	private function tool_success_result( $data ) {
		return array(
			'content'           => array(
				array(
					'type' => 'text',
					'text' => is_string( $data ) ? $data : wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ),
				),
			),
			'structuredContent' => is_array( $data ) ? $data : array( 'value' => $data ),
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
