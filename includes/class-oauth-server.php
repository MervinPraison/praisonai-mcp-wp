<?php
/**
 * Self-hosted OAuth 2.1 Authorization Server (PKCE S256, RFC 9728, RFC 8414, DCR, CIMD, PATs, Agent Registry).
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Handles OAuth 2.1 discovery, client registration, consent, token issuance, validation, and revocation.
 */
class OAuth_Server {

	/**
	 * Supported OAuth scopes.
	 *
	 * @return array
	 */
	public static function get_supported_scopes() {
		return array(
			'mcp:read',
			'mcp:write',
			'mcp:admin',
			'mcp:woocommerce',
			'mcp:seo',
			'mcp:rest',
		);
	}

	/**
	 * Wire WordPress lifecycle hooks for automatic token invalidation and well-known discovery.
	 */
	public function init() {
		add_action( 'init', array( $this, 'maybe_serve_wellknown_early' ), 1 );
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
		add_filter( 'query_vars', array( $this, 'register_query_vars' ) );
		add_action( 'template_redirect', array( $this, 'handle_wellknown_request' ) );
		add_action( 'admin_post_praisonai_mcp_oauth_consent', array( $this, 'handle_consent_submission' ) );

		// Mandatory security: invalidate active sessions/tokens on logout, user deletion, role change, or password reset.
		add_action( 'wp_logout', array( $this, 'revoke_all_user_tokens' ) );
		add_action( 'deleted_user', array( $this, 'revoke_all_user_tokens' ) );
		add_action( 'set_user_role', array( $this, 'revoke_all_user_tokens' ) );
		add_action( 'remove_user_role', array( $this, 'revoke_all_user_tokens' ) );
		add_action( 'remove_user_from_blog', array( $this, 'revoke_user_tokens_for_blog' ), 10, 2 );
		add_action( 'wp_set_password', array( $this, 'handle_wp_set_password' ), 10, 2 );
		add_action(
			'after_password_reset',
			function ( $user ) {
				if ( $user instanceof \WP_User ) {
					$this->revoke_all_user_tokens( (int) $user->ID );
				}
			}
		);
	}

	/**
	 * Handle wp_set_password hook (2nd arg is $user_id).
	 *
	 * @param string $password New hashed password (unused).
	 * @param int    $user_id  User ID.
	 */
	public function handle_wp_set_password( $password, $user_id ) {
		unset( $password );
		$this->revoke_all_user_tokens( (int) $user_id );
	}

	/**
	 * Check whether OAuth endpoints are enabled and permitted for the client IP.
	 *
	 * @param bool $require_oauth Whether oauth_enabled must also be true.
	 * @return true|\WP_Error
	 */
	private static function check_oauth_endpoint_access( $require_oauth = true ) {
		$settings = Security::get_settings();
		if ( empty( $settings['enabled'] ) ) {
			return new \WP_Error(
				'server_disabled',
				__( 'PraisonAI MCP Server is disabled.', 'praisonai-mcp' ),
				array( 'status' => 503 )
			);
		}
		if ( $require_oauth && empty( $settings['oauth_enabled'] ) ) {
			return new \WP_Error(
				'oauth_disabled',
				__( 'OAuth 2.1 is disabled on this site.', 'praisonai-mcp' ),
				array( 'status' => 403 )
			);
		}
		$ip_check = Security::check_ip_access();
		if ( is_wp_error( $ip_check ) ) {
			return $ip_check;
		}
		return true;
	}

	/**
	 * Check whether a WordPress user exists, can read, and belongs to the current site in Multisite.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function is_user_authorized_for_site( $user_id ) {
		$user_id = absint( $user_id );
		if ( ! $user_id ) {
			return false;
		}
		$user = get_user_by( 'id', $user_id );
		if ( ! $user || ! user_can( $user, 'read' ) ) {
			return false;
		}
		if ( function_exists( 'is_multisite' ) && is_multisite() ) {
			$is_member = function_exists( 'is_user_member_of_blog' ) && is_user_member_of_blog( $user_id );
			$is_super  = function_exists( 'is_super_admin' ) && is_super_admin( $user_id );
			if ( ! $is_member && ! $is_super ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Register query vars for well-known routes.
	 *
	 * @param array $vars Existing query vars.
	 * @return array
	 */
	public function register_query_vars( $vars ) {
		$vars[] = 'praisonai_mcp_wellknown';
		return $vars;
	}

	/**
	 * Match a request URI against RFC 9728 / RFC 8414 well-known discovery paths.
	 *
	 * @param string $request_uri Raw REQUEST_URI value.
	 * @return string|null 'protected-resource', 'authorization-server', or null if not matched.
	 */
	public static function match_wellknown_path( $request_uri ) {
		$raw_path  = (string) wp_parse_url( Security::string_arg( $request_uri ), PHP_URL_PATH );
		$req_path  = rtrim( $raw_path, '/' );
		$home_path = rtrim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
		$mcp_path  = rtrim( (string) wp_parse_url( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ), PHP_URL_PATH ), '/' );

		if ( '' !== $home_path && 0 === strpos( $req_path, $home_path . '/' ) ) {
			$rel_path = substr( $req_path, strlen( $home_path ) );
		} else {
			$rel_path = $req_path;
		}

		if ( '' !== $home_path && 0 === strpos( $mcp_path, $home_path . '/' ) ) {
			$mcp_rel_path = substr( $mcp_path, strlen( $home_path ) );
		} else {
			$mcp_rel_path = $mcp_path;
		}

		$prm_paths = array(
			'/.well-known/oauth-protected-resource',
		);
		if ( '' !== $mcp_path ) {
			$prm_paths[] = '/.well-known/oauth-protected-resource' . $mcp_path;
		}
		if ( '' !== $mcp_rel_path && $mcp_rel_path !== $mcp_path ) {
			$prm_paths[] = '/.well-known/oauth-protected-resource' . $mcp_rel_path;
		}

		if ( in_array( $req_path, $prm_paths, true ) || in_array( $rel_path, $prm_paths, true ) ) {
			return 'protected-resource';
		}

		$asm_paths = array(
			'/.well-known/oauth-authorization-server',
		);
		if ( '' !== $home_path ) {
			$asm_paths[] = '/.well-known/oauth-authorization-server' . $home_path;
		}

		if ( in_array( $req_path, $asm_paths, true ) || in_array( $rel_path, $asm_paths, true ) ) {
			return 'authorization-server';
		}

		return null;
	}

	/**
	 * Serve RFC 9728 / RFC 8414 well-known metadata early on init so it works even before rewrite flush
	 * and across Apache/Nginx/Valet front-controller setups (including subdirectory installs).
	 */
	public function maybe_serve_wellknown_early() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return;
		}
		$which = self::match_wellknown_path( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) );
		if ( null !== $which ) {
			$this->serve_wellknown_response( $which );
		}
	}

	/**
	 * Handle /.well-known/oauth-protected-resource and /.well-known/oauth-authorization-server.
	 */
	public function handle_wellknown_request() {
		$which = get_query_var( 'praisonai_mcp_wellknown' );
		if ( empty( $which ) ) {
			return;
		}
		if ( 'protected-resource' === $which || 'authorization-server' === $which ) {
			$this->serve_wellknown_response( $which );
		}
	}

	/**
	 * Emit an RFC 9728 / RFC 8414 discovery response with method, enabled, OAuth, IP, and CORS checks.
	 *
	 * @param string $which 'protected-resource' or 'authorization-server'.
	 */
	private function serve_wellknown_response( $which ) {
		$method = strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) ) );
		if ( ! in_array( $method, array( 'GET', 'HEAD', 'OPTIONS' ), true ) ) {
			status_header( 405 );
			header( 'Allow: GET, HEAD, OPTIONS' );
			Security::send_raw_security_headers();
			exit;
		}

		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			$status = (int) ( $access->get_error_data()['status'] ?? 403 );
			status_header( $status );
			header( 'Content-Type: application/json; charset=utf-8' );
			Security::send_raw_security_headers();
			if ( 'HEAD' !== $method ) {
				echo wp_json_encode(
					array(
						'error'             => $access->get_error_code(),
						'error_description' => $access->get_error_message(),
					)
				);
			}
			exit;
		}

		if ( 'OPTIONS' === $method ) {
			status_header( 204 );
			header( 'Allow: GET, HEAD, OPTIONS' );
			Security::send_raw_security_headers();
			if ( ! headers_sent() ) {
				header( 'Access-Control-Allow-Origin: *' );
				header( 'Access-Control-Allow-Methods: GET, HEAD, OPTIONS' );
				header( 'Access-Control-Allow-Headers: Accept, Content-Type, MCP-Protocol-Version' );
			}
			exit;
		}

		status_header( 200 );
		header( 'Content-Type: application/json; charset=utf-8' );
		Security::send_raw_security_headers( array(), 'public, max-age=300' );
		if ( ! headers_sent() ) {
			header( 'Access-Control-Allow-Origin: *' );
			header( 'Access-Control-Allow-Methods: GET, HEAD, OPTIONS' );
			header( 'Access-Control-Allow-Headers: Accept, Content-Type, MCP-Protocol-Version' );
		}

		if ( 'HEAD' !== $method ) {
			$doc = ( 'protected-resource' === $which )
				? self::get_protected_resource_metadata()
				: self::get_authorization_server_metadata();
			echo wp_json_encode( $doc );
		}
		exit;
	}

	/**
	 * REST permission callback for public OAuth 2.1 discovery, authorization, token, and revocation endpoints.
	 * Enforces server enabled state, OAuth 2.1 toggle, and IP allow/deny rules before handler execution.
	 *
	 * @return true|\WP_Error
	 */
	public function check_oauth_public_permissions() {
		return self::check_oauth_endpoint_access( true );
	}

	/**
	 * REST permission callback for RFC 7591 Dynamic Client Registration (DCR).
	 *
	 * @return true|\WP_Error
	 */
	public function check_dcr_permissions() {
		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			return $access;
		}
		$settings = Security::get_settings();
		if ( empty( $settings['oauth_allow_dcr'] ) ) {
			return new \WP_Error(
				'registration_disabled',
				__( 'Dynamic Client Registration is disabled.', 'praisonai-mcp' ),
				array( 'status' => 403 )
			);
		}
		return true;
	}

	/**
	 * Register REST routes for OAuth 2.1 server.
	 */
	public function register_routes() {
		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/protected-resource',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest_protected_resource' ),
				'permission_callback' => array( $this, 'check_oauth_public_permissions' ),
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/authorization-server',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest_authorization_server' ),
				'permission_callback' => array( $this, 'check_oauth_public_permissions' ),
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/register',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'rest_dynamic_register' ),
				'permission_callback' => array( $this, 'check_dcr_permissions' ),
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/authorize',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest_authorize_redirect' ),
				'permission_callback' => array( $this, 'check_oauth_public_permissions' ),
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/token',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'rest_token' ),
				'permission_callback' => array( $this, 'check_oauth_public_permissions' ),
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/revoke',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'rest_revoke' ),
				'permission_callback' => array( $this, 'check_oauth_public_permissions' ),
			)
		);
	}

	/**
	 * Build RFC 9728 Protected Resource Metadata document.
	 *
	 * @return array
	 */
	public static function get_protected_resource_metadata() {
		$mcp_url = rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' );
		$issuer  = untrailingslashit( home_url() );

		return array(
			'resource'                 => $mcp_url,
			'authorization_servers'    => array( $issuer ),
			'scopes_supported'         => self::get_supported_scopes(),
			'bearer_methods_supported' => array( 'header' ),
			'resource_documentation'   => 'https://github.com/MervinPraison/praisonai-mcp-wp',
		);
	}

	/**
	 * Build RFC 8414 Authorization Server Metadata document.
	 *
	 * @return array
	 */
	public static function get_authorization_server_metadata() {
		$issuer   = untrailingslashit( home_url() );
		$settings = Security::get_settings();

		$meta = array(
			'issuer'                                => $issuer,
			'authorization_endpoint'                => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/oauth/authorize' ),
			'token_endpoint'                        => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/oauth/token' ),
			'revocation_endpoint'                   => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/oauth/revoke' ),
			'response_types_supported'              => array( 'code' ),
			'grant_types_supported'                 => array( 'authorization_code', 'refresh_token' ),
			'code_challenge_methods_supported'      => array( 'S256' ),
			'token_endpoint_auth_methods_supported'      => array( 'none', 'client_secret_post', 'client_secret_basic' ),
			'revocation_endpoint_auth_methods_supported' => array( 'none', 'client_secret_post', 'client_secret_basic' ),
			'scopes_supported'                      => self::get_supported_scopes(),
			'authorization_response_iss_parameter_supported' => true,
			'client_id_metadata_document_supported' => ! empty( $settings['oauth_allow_cimd'] ),
		);

		if ( ! empty( $settings['oauth_allow_dcr'] ) ) {
			$meta['registration_endpoint'] = rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/oauth/register' );
		}

		return $meta;
	}

	/**
	 * REST callback: Protected Resource Metadata.
	 *
	 * @param \WP_REST_Request|null $request Optional REST request.
	 * @return \WP_REST_Response
	 */
	public function rest_protected_resource( $request = null ) {
		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			$status = (int) ( $access->get_error_data()['status'] ?? 403 );
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => $access->get_error_code(),
						'error_description' => $access->get_error_message(),
					),
					$status
				),
				array(),
				$request
			);
		}
		return Security::apply_security_headers( new \WP_REST_Response( self::get_protected_resource_metadata(), 200 ), array(), $request );
	}

	/**
	 * REST callback: Authorization Server Metadata.
	 *
	 * @param \WP_REST_Request|null $request Optional REST request.
	 * @return \WP_REST_Response
	 */
	public function rest_authorization_server( $request = null ) {
		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			$status = (int) ( $access->get_error_data()['status'] ?? 403 );
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => $access->get_error_code(),
						'error_description' => $access->get_error_message(),
					),
					$status
				),
				array(),
				$request
			);
		}
		return Security::apply_security_headers( new \WP_REST_Response( self::get_authorization_server_metadata(), 200 ), array(), $request );
	}

	/**
	 * REST callback: RFC 7591 Dynamic Client Registration (DCR).
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function rest_dynamic_register( $request ) {
		global $wpdb;

		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			$status = (int) ( $access->get_error_data()['status'] ?? 403 );
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => $access->get_error_code(),
						'error_description' => $access->get_error_message(),
					),
					$status
				),
				array(),
				$request
			);
		}

		$settings = Security::get_settings();
		if ( empty( $settings['oauth_allow_dcr'] ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'registration_disabled',
						'error_description' => 'Dynamic Client Registration is disabled.',
					),
					403
				),
				array(),
				$request
			);
		}

		$rl = Security::check_rate_limit( 'dcr_' . Security::get_client_ip(), 10 );
		if ( is_wp_error( $rl ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'slow_down',
						'error_description' => $rl->get_error_message(),
					),
					429
				),
				$rl->get_error_data(),
				$request
			);
		}

		// Cap active DCR clients to prevent unbounded client table flooding.
		$clients_table = $wpdb->prefix . 'praisonai_mcp_oauth_clients';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$active_dcr = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE is_active = %d AND registration_type = %s',
				$clients_table,
				1,
				'dcr'
			)
		);
		if ( $active_dcr >= 200 ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'registration_limit_reached',
						'error_description' => 'Maximum number of active dynamically registered clients reached.',
					),
					429
				),
				$rl,
				$request
			);
		}

		$raw_body      = $request->get_json_params();
		$body          = is_array( $raw_body ) ? $raw_body : array();
		$client_name   = sanitize_text_field( Security::string_arg( $body['client_name'] ?? 'MCP Client', 'MCP Client' ) );
		$client_name   = '' !== $client_name ? substr( $client_name, 0, 120 ) : 'MCP Client';
		$redirect_uris = isset( $body['redirect_uris'] ) && is_array( $body['redirect_uris'] ) ? $body['redirect_uris'] : array();
		$auth_method   = sanitize_text_field( Security::string_arg( $body['token_endpoint_auth_method'] ?? 'none', 'none' ) );

		if ( ! in_array( $auth_method, array( 'none', 'client_secret_post', 'client_secret_basic' ), true ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_client_metadata',
						'error_description' => 'Unsupported token_endpoint_auth_method.',
					),
					400
				),
				$rl,
				$request
			);
		}

		$supported_grants = array( 'authorization_code', 'refresh_token' );
		$validated_grants = $supported_grants;
		if ( array_key_exists( 'grant_types', $body ) && null !== $body['grant_types'] ) {
			if ( ! is_array( $body['grant_types'] ) || empty( $body['grant_types'] ) ) {
				return Security::apply_security_headers(
					new \WP_REST_Response(
						array(
							'error'             => 'invalid_client_metadata',
							'error_description' => 'Invalid grant_types metadata: must be a non-empty array of supported grant types.',
						),
						400
					),
					$rl,
					$request
				);
			}
			$validated_grants = array();
			foreach ( $body['grant_types'] as $gt ) {
				if ( ! is_string( $gt ) || ! in_array( $gt, $supported_grants, true ) ) {
					return Security::apply_security_headers(
						new \WP_REST_Response(
							array(
								'error'             => 'invalid_client_metadata',
								'error_description' => 'Unsupported grant_types. Supported values: authorization_code, refresh_token.',
							),
							400
						),
						$rl,
						$request
					);
				}
				$validated_grants[] = $gt;
			}
			$validated_grants = array_values( array_unique( $validated_grants ) );
		}

		$supported_responses = array( 'code' );
		$validated_responses = $supported_responses;
		if ( array_key_exists( 'response_types', $body ) && null !== $body['response_types'] ) {
			if ( ! is_array( $body['response_types'] ) || empty( $body['response_types'] ) ) {
				return Security::apply_security_headers(
					new \WP_REST_Response(
						array(
							'error'             => 'invalid_client_metadata',
							'error_description' => 'Invalid response_types metadata: must be a non-empty array of supported response types.',
						),
						400
					),
					$rl,
					$request
				);
			}
			$validated_responses = array();
			foreach ( $body['response_types'] as $rt ) {
				if ( ! is_string( $rt ) || ! in_array( $rt, $supported_responses, true ) ) {
					return Security::apply_security_headers(
						new \WP_REST_Response(
							array(
								'error'             => 'invalid_client_metadata',
								'error_description' => 'Unsupported response_types. Supported value: code.',
							),
							400
						),
						$rl,
						$request
					);
				}
				$validated_responses[] = $rt;
			}
			$validated_responses = array_values( array_unique( $validated_responses ) );
		}

		$validated_uris = self::validate_redirect_uris( $redirect_uris );
		if ( is_wp_error( $validated_uris ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_redirect_uri',
						'error_description' => $validated_uris->get_error_message(),
					),
					400
				),
				$rl,
				$request
			);
		}

		// Allow non-admin capability-bounded scopes by default on DCR clients (mcp:admin stays excluded).
		$default_dcr_scopes = array( 'mcp:read', 'mcp:write', 'mcp:seo', 'mcp:woocommerce', 'mcp:rest' );
		$client             = self::create_client(
			array(
				'client_name'       => $client_name,
				'redirect_uris'     => $validated_uris,
				'client_type'       => ( 'none' === $auth_method ) ? 'public' : 'confidential',
				'registration_type' => 'dcr',
				'allowed_scopes'    => $default_dcr_scopes,
			)
		);

		if ( is_wp_error( $client ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'server_error',
						'error_description' => $client->get_error_message(),
					),
					500
				),
				$rl,
				$request
			);
		}

		$payload = array(
			'client_id'                  => $client['client_id'],
			'client_name'                => $client['client_name'],
			'redirect_uris'              => $client['redirect_uris'],
			'grant_types'                => $validated_grants,
			'response_types'             => $validated_responses,
			'token_endpoint_auth_method' => $auth_method,
			'scope'                      => implode( ' ', $default_dcr_scopes ),
			'client_id_issued_at'        => time(),
		);
		if ( ! empty( $client['client_secret'] ) ) {
			$payload['client_secret']            = $client['client_secret'];
			$payload['client_secret_expires_at'] = 0;
		}

		return Security::apply_security_headers( new \WP_REST_Response( $payload, 201 ), $rl, $request );
	}

	/**
	 * Normalize an RFC 8707 resource URI per RFC 3986 (lowercase scheme & host, strip default port and trailing slash).
	 *
	 * @param mixed $uri Raw resource URI.
	 * @return string Normalized URI or '' if invalid/empty.
	 */
	public static function normalize_resource_uri( $uri ) {
		$uri = trim( Security::string_arg( $uri ) );
		if ( '' === $uri ) {
			return '';
		}
		$parts = wp_parse_url( $uri );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}
		if ( isset( $parts['fragment'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return '';
		}
		$scheme = strtolower( (string) $parts['scheme'] );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return '';
		}
		$host = strtolower( (string) $parts['host'] );
		$norm = $scheme . '://' . $host;
		if ( isset( $parts['port'] ) ) {
			$port = (int) $parts['port'];
			if ( ! ( ( 'http' === $scheme && 80 === $port ) || ( 'https' === $scheme && 443 === $port ) ) ) {
				$norm .= ':' . $port;
			}
		}
		if ( isset( $parts['path'] ) ) {
			$norm .= $parts['path'];
		}
		if ( isset( $parts['query'] ) && '' !== $parts['query'] ) {
			$norm .= '?' . $parts['query'];
		}
		return untrailingslashit( $norm );
	}

	/**
	 * Strictly sanitize and validate a single OAuth 2.1 redirect URI.
	 * Accepts HTTPS with host, loopback HTTP (localhost/127.0.0.1/[::1]), or valid custom desktop schemes (scheme://...).
	 * Blocks control chars, whitespace, quotes, angle brackets, fragments, userinfo, and dangerous schemes.
	 *
	 * @param mixed $uri Raw redirect URI.
	 * @return string Clean redirect URI, or '' if invalid.
	 */
	public static function sanitize_redirect_uri( $uri ) {
		$uri = trim( Security::string_arg( $uri ) );
		if ( '' === $uri || strlen( $uri ) > 500 ) {
			return '';
		}
		if ( preg_match( '/[\x00-\x1f\x7f\s\'"<>#]/', $uri ) ) {
			return '';
		}

		$parts = wp_parse_url( $uri );
		if ( ! is_array( $parts ) ) {
			return '';
		}
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return '';
		}

		$scheme = strtolower( (string) ( $parts['scheme'] ?? '' ) );
		$host   = strtolower( (string) ( $parts['host'] ?? '' ) );

		if ( 'https' === $scheme ) {
			if ( '' !== $host && 0 === stripos( $uri, 'https://' ) ) {
				return $uri;
			}
			return '';
		}

		if ( 'http' === $scheme ) {
			if ( 0 === stripos( $uri, 'http://' ) && in_array( $host, array( 'localhost', '127.0.0.1', '[::1]' ), true ) ) {
				return $uri;
			}
			return '';
		}

		$blocked_schemes = array(
			'http',
			'https',
			'javascript',
			'data',
			'vbscript',
			'file',
			'blob',
			'about',
			'ftp',
			'ftps',
			'mailto',
			'tel',
			'sms',
			'intent',
			'ws',
			'wss',
			'view-source',
			'filesystem',
			'jar',
			'chrome',
			'chrome-extension',
		);

		if (
			preg_match( '/^[a-z][a-z0-9+\-.]{1,30}$/', $scheme )
			&& ! in_array( $scheme, $blocked_schemes, true )
			&& 0 === stripos( $uri, $scheme . '://' )
		) {
			return $uri;
		}

		return '';
	}

	/**
	 * Validate redirect URIs according to OAuth 2.1 (HTTPS, loopback http://localhost or 127.0.0.1, or custom desktop URI scheme).
	 *
	 * @param array $uris Raw URIs.
	 * @return array|\WP_Error
	 */
	public static function validate_redirect_uris( $uris ) {
		if ( empty( $uris ) || ! is_array( $uris ) ) {
			return new \WP_Error( 'invalid_redirect_uri', __( 'At least one valid redirect_uri is required.', 'praisonai-mcp' ) );
		}
		if ( count( $uris ) > 5 ) {
			return new \WP_Error( 'invalid_redirect_uri', __( 'At most 5 redirect_uris are permitted per client.', 'praisonai-mcp' ) );
		}

		$valid = array();
		foreach ( $uris as $uri ) {
			$clean = self::sanitize_redirect_uri( $uri );
			if ( '' === $clean ) {
				return new \WP_Error( 'invalid_redirect_uri', __( 'Redirect URI must use HTTPS, loopback HTTP, or a safe native app scheme without fragments, control characters, or credentials.', 'praisonai-mcp' ) );
			}
			$valid[] = $clean;
		}
		return array_values( array_unique( $valid ) );
	}

	/**
	 * Create and persist an OAuth client (AI Agent Registry entry).
	 *
	 * @param array $args Client attributes.
	 * @return array|\WP_Error
	 */
	public static function create_client( $args ) {
		global $wpdb;

		$table             = $wpdb->prefix . 'praisonai_mcp_oauth_clients';
		$client_id         = ! empty( $args['client_id'] ) ? sanitize_text_field( $args['client_id'] ) : 'pmcp_' . Security::generate_token( 18 );
		$client_type       = in_array( $args['client_type'] ?? 'public', array( 'public', 'confidential' ), true ) ? $args['client_type'] : 'public';
		$client_secret     = ( 'confidential' === $client_type ) ? Security::generate_token( 32 ) : '';
		$secret_hash       = $client_secret ? Security::hash_token( $client_secret ) : '';
		$registration_type = sanitize_key( $args['registration_type'] ?? 'manual' );
		$scopes            = isset( $args['allowed_scopes'] ) && is_array( $args['allowed_scopes'] ) ? $args['allowed_scopes'] : self::get_supported_scopes();
		$redirect_uris     = isset( $args['redirect_uris'] ) && is_array( $args['redirect_uris'] ) ? $args['redirect_uris'] : array();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$inserted = $wpdb->insert(
			$table,
			array(
				'client_id'          => $client_id,
				'client_secret_hash' => $secret_hash,
				'client_name'        => sanitize_text_field( $args['client_name'] ?? 'MCP Agent' ),
				'client_type'        => $client_type,
				'registration_type'  => $registration_type,
				'redirect_uris'      => wp_json_encode( $redirect_uris ),
				'allowed_scopes'     => implode( ' ', array_map( 'sanitize_text_field', $scopes ) ),
				'created_by'         => get_current_user_id(),
				'is_active'          => 1,
				'created_at'         => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%s' )
		);

		if ( false === $inserted ) {
			return new \WP_Error( 'db_error', __( 'Could not register OAuth client.', 'praisonai-mcp' ) );
		}

		return array(
			'id'            => (int) $wpdb->insert_id,
			'client_id'     => $client_id,
			'client_secret' => $client_secret,
			'client_name'   => sanitize_text_field( $args['client_name'] ?? 'MCP Agent' ),
			'client_type'   => $client_type,
			'redirect_uris' => $redirect_uris,
		);
	}

	/**
	 * Fetch client by ID, supporting CIMD (HTTPS URL client_id metadata documents) if enabled.
	 *
	 * @param string    $client_id        Client identifier.
	 * @param bool|null $allow_cimd_fetch Explicit override for allowing outbound CIMD fetch (false at /oauth/token).
	 * @return array|\WP_Error
	 */
	public static function resolve_client( $client_id, $allow_cimd_fetch = null ) {
		global $wpdb;

		$client_id = trim( Security::string_arg( $client_id ) );
		if ( '' === $client_id ) {
			return new \WP_Error( 'invalid_client', __( 'Missing client_id.', 'praisonai-mcp' ) );
		}

		$table = $wpdb->prefix . 'praisonai_mcp_oauth_clients';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE client_id = %s LIMIT %d',
				$table,
				$client_id,
				1
			),
			ARRAY_A
		);

		if ( $row ) {
			if ( empty( $row['is_active'] ) ) {
				return new \WP_Error( 'invalid_client', __( 'OAuth client has been disabled.', 'praisonai-mcp' ) );
			}
			$decoded_uris         = json_decode( (string) $row['redirect_uris'], true );
			$row['redirect_uris'] = is_array( $decoded_uris ) ? $decoded_uris : array();
			return $row;
		}

		// CIMD: optional HTTPS client_id metadata fetch — admin-only and never on unauthenticated /oauth/token.
		$settings = Security::get_settings();
		if ( empty( $settings['oauth_allow_cimd'] ) || 0 !== strpos( $client_id, 'https://' ) ) {
			return new \WP_Error( 'invalid_client', __( 'Unknown OAuth client.', 'praisonai-mcp' ) );
		}

		if ( false === $allow_cimd_fetch ) {
			return new \WP_Error( 'invalid_client', __( 'Unknown OAuth client.', 'praisonai-mcp' ) );
		}

		if ( ! is_user_logged_in() ) {
			return new \WP_Error(
				'login_required',
				__( 'Sign in to WordPress before connecting an OAuth client that uses a Client ID Metadata Document (CIMD) URL.', 'praisonai-mcp' )
			);
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			return new \WP_Error(
				'forbidden',
				__( 'Only a site administrator may connect an OAuth client via a Client ID Metadata Document (CIMD) URL.', 'praisonai-mcp' )
			);
		}

		return self::fetch_cimd_client( $client_id );
	}

	/**
	 * Extract and URL-decode RFC 6749 §2.3.1 HTTP Basic client credentials if present.
	 *
	 * @param \WP_REST_Request $request Incoming REST request.
	 * @return array|null ['client_id' => string, 'client_secret' => string] or null.
	 */
	private static function extract_basic_auth_credentials( $request ) {
		$auth_hdr = sanitize_text_field( (string) $request->get_header( 'authorization' ) );
		if ( '' === $auth_hdr && isset( $_SERVER['HTTP_AUTHORIZATION'] ) ) {
			$auth_hdr = sanitize_text_field( wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] ) );
		}
		if ( '' === $auth_hdr && isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) {
			$auth_hdr = sanitize_text_field( wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) );
		}
		if ( 0 !== stripos( $auth_hdr, 'basic ' ) ) {
			return null;
		}
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- RFC 6749 HTTP Basic client authentication.
		$decoded = base64_decode( substr( $auth_hdr, 6 ), true );
		if ( ! is_string( $decoded ) || false === strpos( $decoded, ':' ) ) {
			return null;
		}
		list( $raw_id, $raw_secret ) = explode( ':', $decoded, 2 );
		return array(
			'client_id'     => urldecode( $raw_id ),
			'client_secret' => urldecode( $raw_secret ),
		);
	}

	/**
	 * Verify confidential client authentication at the token endpoint (client_secret_post or Basic).
	 *
	 * @param \WP_REST_Request $request   Token request.
	 * @param string           $client_id Client ID.
	 * @return true|\WP_Error
	 */
	public static function verify_confidential_client_authentication( $request, $client_id ) {
		$client = self::resolve_client( $client_id, false );
		if ( is_wp_error( $client ) ) {
			return $client;
		}

		$basic = self::extract_basic_auth_credentials( $request );
		if ( is_array( $basic ) && $basic['client_id'] !== $client_id ) {
			return new \WP_Error( 'invalid_client', __( 'HTTP Basic client_id does not match request client_id.', 'praisonai-mcp' ) );
		}

		$client_type = (string) ( $client['client_type'] ?? 'public' );
		$secret_hash = (string) ( $client['client_secret_hash'] ?? '' );
		if ( 'confidential' !== $client_type && '' === $secret_hash ) {
			return true;
		}

		$provided = Security::string_arg( $request->get_param( 'client_secret' ) );
		if ( '' === $provided && is_array( $basic ) ) {
			$provided = (string) $basic['client_secret'];
		}

		if ( '' === $provided || '' === $secret_hash || ! hash_equals( $secret_hash, Security::hash_token( $provided ) ) ) {
			return new \WP_Error( 'invalid_client', __( 'Confidential client authentication failed.', 'praisonai-mcp' ) );
		}

		return true;
	}

	/**
	 * Fetch and transiently cache a Client ID Metadata Document (CIMD) with strict SSRF checks.
	 * Does NOT persist to oauth_clients until explicit administrator consent approval.
	 *
	 * @param string $client_url HTTPS client_id URL.
	 * @return array|\WP_Error
	 */
	private static function fetch_cimd_client( $client_url ) {
		$valid_url = Security::validate_external_url( $client_url, true );
		if ( is_wp_error( $valid_url ) ) {
			return $valid_url;
		}

		$cache_key = 'praisonai_mcp_cimd_' . md5( $client_url );
		$cached    = get_transient( $cache_key );
		if ( is_array( $cached ) && ( $cached['client_id'] ?? '' ) === $client_url ) {
			return $cached;
		}

		$rl = Security::check_rate_limit( 'cimd_' . Security::get_client_ip(), 10 );
		if ( is_wp_error( $rl ) ) {
			return $rl;
		}

		$response = wp_safe_remote_get(
			$client_url,
			array(
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 65536,
				'reject_unsafe_urls'  => true,
				'headers'             => array( 'Accept' => 'application/json' ),
			)
		);

		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return new \WP_Error( 'invalid_client', __( 'Unable to fetch Client ID Metadata Document.', 'praisonai-mcp' ) );
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $data ) || ( $data['client_id'] ?? '' ) !== $client_url ) {
			return new \WP_Error( 'invalid_client', __( 'CIMD document client_id mismatch.', 'praisonai-mcp' ) );
		}

		$uris = self::validate_redirect_uris( $data['redirect_uris'] ?? array() );
		if ( is_wp_error( $uris ) ) {
			return $uris;
		}

		$client_name = sanitize_text_field( Security::string_arg( $data['client_name'] ?? wp_parse_url( $client_url, PHP_URL_HOST ) ) );
		$client_name = '' !== $client_name ? substr( $client_name, 0, 120 ) : 'CIMD Client';

		// Do not grant mcp:admin by default on CIMD clients; persist to DB only on POST consent approve.
		$meta = array(
			'client_id'            => $client_url,
			'client_secret_hash'   => '',
			'client_name'          => $client_name,
			'client_type'          => 'public',
			'registration_type'    => 'cimd',
			'redirect_uris'        => $uris,
			'allowed_scopes'       => 'mcp:read mcp:write',
			'is_active'            => 1,
			'cimd_pending_persist' => true,
		);

		set_transient( $cache_key, $meta, 300 );
		return $meta;
	}

	/**
	 * REST endpoint /oauth/authorize -> validates client/redirect_uri first per RFC 6749 §4.1.2.1,
	 * redirects downstream parameter errors back to redirect_uri, and routes valid requests to consent.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function rest_authorize_redirect( $request ) {
		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			$status = (int) ( $access->get_error_data()['status'] ?? 403 );
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => $access->get_error_code(),
						'error_description' => $access->get_error_message(),
					),
					$status
				),
				array(),
				$request
			);
		}

		$raw_scope          = sanitize_text_field( Security::string_arg( $request->get_param( 'scope' ) ) );
		$submitted_resource = sanitize_text_field( Security::string_arg( $request->get_param( 'resource' ) ) );
		$sanitized_resource = '' !== $submitted_resource ? esc_url_raw( $submitted_resource ) : '';
		if ( '' !== $submitted_resource && '' === $sanitized_resource ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_target',
						'error_description' => __( 'Invalid RFC 8707 resource indicator. Must match this MCP server endpoint.', 'praisonai-mcp' ),
					),
					400
				),
				array(),
				$request
			);
		}
		$params = array(
			'client_id'             => sanitize_text_field( Security::string_arg( $request->get_param( 'client_id' ) ) ),
			'redirect_uri'          => self::sanitize_redirect_uri( sanitize_text_field( Security::string_arg( $request->get_param( 'redirect_uri' ) ) ) ),
			'response_type'         => sanitize_text_field( Security::string_arg( $request->get_param( 'response_type' ) ) ),
			'scope'                 => sanitize_text_field( '' !== $raw_scope ? $raw_scope : 'mcp:read mcp:write' ),
			'state'                 => sanitize_text_field( Security::string_arg( $request->get_param( 'state' ) ) ),
			'code_challenge'        => sanitize_text_field( Security::string_arg( $request->get_param( 'code_challenge' ) ) ),
			'code_challenge_method' => sanitize_text_field( Security::string_arg( $request->get_param( 'code_challenge_method' ) ) ),
			'resource'              => $sanitized_resource,
		);

		$settings     = Security::get_settings();
		$is_cimd_id   = ! empty( $settings['oauth_allow_cimd'] ) && 0 === strpos( $params['client_id'], 'https://' );
		$is_logged_in = is_user_logged_in();

		// 1. Validate client_id and redirect_uri FIRST (RFC 6749 §4.1.2.1).
		// Defer outbound CIMD fetch until after WordPress login to keep SSRF fetch admin-gated.
		$client = self::resolve_client( $params['client_id'], $is_logged_in );
		if ( is_wp_error( $client ) ) {
			if ( ! $is_logged_in && $is_cimd_id && '' !== $params['redirect_uri'] ) {
				$consent_url = add_query_arg(
					array_merge( array( 'page' => 'praisonai-mcp-oauth-consent' ), $params ),
					admin_url( 'admin.php' )
				);
				$login_resp  = new \WP_REST_Response( null, 302 );
				$login_resp->header( 'Location', wp_login_url( $consent_url ) );
				return Security::apply_security_headers( $login_resp, array(), $request );
			}

			$err_code = $client->get_error_code();
			$status   = 'forbidden' === $err_code ? 403 : 400;
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => in_array( $err_code, array( 'invalid_client', 'invalid_redirect_uri', 'invalid_request' ), true ) ? $err_code : 'invalid_client',
						'error_description' => $client->get_error_message(),
					),
					$status
				),
				array(),
				$request
			);
		}

		if ( '' === $params['redirect_uri'] || ! in_array( $params['redirect_uri'], (array) $client['redirect_uris'], true ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_redirect_uri',
						'error_description' => __( 'redirect_uri does not match registered client URIs.', 'praisonai-mcp' ),
					),
					400
				),
				array(),
				$request
			);
		}

		// 2. Client & redirect_uri are verified: redirect downstream parameter errors to redirect_uri (RFC 6749 §4.1.2.1).
		$downstream_err = self::validate_authorize_downstream( $params, $client, $raw_scope );
		if ( is_wp_error( $downstream_err ) ) {
			$issuer         = untrailingslashit( home_url() );
			$non_empty_arg  = static function ( $v ) {
				return '' !== (string) $v;
			};
			$error_redirect = add_query_arg(
				array_filter(
					array(
						'error'             => $downstream_err->get_error_code(),
						'error_description' => $downstream_err->get_error_message(),
						'state'             => $params['state'],
						'iss'               => $issuer,
					),
					$non_empty_arg
				),
				$params['redirect_uri']
			);
			$error_redirect = (string) preg_replace( '/[\r\n\0]/', '', $error_redirect );
			$err_resp       = new \WP_REST_Response( null, 302 );
			$err_resp->header( 'Location', $error_redirect );
			return Security::apply_security_headers( $err_resp, array(), $request );
		}

		$consent_url = add_query_arg(
			array_merge( array( 'page' => 'praisonai-mcp-oauth-consent' ), $params ),
			admin_url( 'admin.php' )
		);

		$target   = $is_logged_in ? $consent_url : wp_login_url( $consent_url );
		$redirect = new \WP_REST_Response( null, 302 );
		$redirect->header( 'Location', $target );
		return Security::apply_security_headers( $redirect, array(), $request );
	}

	/**
	 * Validate downstream authorization request parameters (PKCE, response_type, scope, RFC 8707 resource)
	 * after client_id and redirect_uri have already been verified.
	 *
	 * @param array  $params    Authorization request parameters.
	 * @param array  $client    Resolved client record.
	 * @param string $raw_scope Raw requested scope string (empty if omitted).
	 * @return true|\WP_Error
	 */
	private static function validate_authorize_downstream( $params, $client, $raw_scope = '' ) {
		$pkce = self::validate_authorize_pkce( $params );
		if ( is_wp_error( $pkce ) ) {
			return $pkce;
		}

		$resource_err = self::validate_authorize_resource( $params['resource'] ?? '' );
		if ( is_wp_error( $resource_err ) ) {
			return $resource_err;
		}

		$raw_scope_trimmed = trim( Security::string_arg( $raw_scope ) );
		if ( '' !== $raw_scope_trimmed ) {
			$supported      = self::get_supported_scopes();
			$client_raw     = preg_split( '/\s+/', trim( Security::string_arg( $client['allowed_scopes'] ?? '' ) ) );
			$client_allowed = array_values( array_intersect( $supported, is_array( $client_raw ) ? $client_raw : array() ) );
			if ( empty( $client_allowed ) ) {
				$client_allowed = array( 'mcp:read' );
			}
			$req_scopes = preg_split( '/\s+/', $raw_scope_trimmed );
			$req_scopes = is_array( $req_scopes ) ? array_values( array_filter( $req_scopes ) ) : array();
			$matched    = array_values( array_intersect( $client_allowed, $req_scopes ) );
			if ( empty( $matched ) ) {
				return new \WP_Error(
					'invalid_scope',
					__( 'Requested OAuth scope is not supported or not permitted for this client.', 'praisonai-mcp' ),
					array( 'status' => 400 )
				);
			}
		}

		return true;
	}

	/**
	 * Validate optional RFC 8707 resource indicator against the canonical MCP endpoint URL.
	 *
	 * @param mixed $resource_uri Raw resource indicator parameter.
	 * @return true|\WP_Error
	 */
	public static function validate_authorize_resource( $resource_uri ) {
		$raw_resource = trim( Security::string_arg( $resource_uri ) );
		if ( '' === $raw_resource ) {
			return true;
		}
		$expected = self::normalize_resource_uri( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
		$provided = self::normalize_resource_uri( $raw_resource );
		if ( '' === $provided || $provided !== $expected ) {
			return new \WP_Error(
				'invalid_target',
				__( 'Invalid RFC 8707 resource indicator. Must match this MCP server endpoint.', 'praisonai-mcp' ),
				array( 'status' => 400 )
			);
		}
		return true;
	}

	/**
	 * Validate PKCE / response_type only (no client resolution).
	 * Enforces RFC 7636 S256 base64url challenge length (43 chars).
	 *
	 * @param array $params Request parameters.
	 * @return true|\WP_Error
	 */
	public static function validate_authorize_pkce( $params ) {
		if ( 'code' !== Security::string_arg( $params['response_type'] ?? '' ) ) {
			return new \WP_Error( 'unsupported_response_type', __( 'Only response_type=code is supported.', 'praisonai-mcp' ) );
		}
		$method    = Security::string_arg( $params['code_challenge_method'] ?? '' );
		$challenge = Security::string_arg( $params['code_challenge'] ?? '' );
		if ( 'S256' !== $method || ! preg_match( '/^[A-Za-z0-9\-_]{43}$/', $challenge ) ) {
			return new \WP_Error( 'invalid_request', __( 'OAuth 2.1 requires PKCE with code_challenge_method=S256 and a valid 43-character base64url code_challenge.', 'praisonai-mcp' ) );
		}
		return true;
	}

	/**
	 * Intersect requested scopes with both supported scopes and the client's allowed_scopes.
	 *
	 * @param string $requested_scopes Space-delimited requested scopes.
	 * @param array  $client           Client record.
	 * @return string Space-delimited granted scopes.
	 */
	public static function intersect_client_scopes( $requested_scopes, $client ) {
		$supported      = self::get_supported_scopes();
		$client_raw     = preg_split( '/\s+/', trim( Security::string_arg( $client['allowed_scopes'] ?? '' ) ) );
		$client_allowed = array_values( array_intersect( $supported, is_array( $client_raw ) ? $client_raw : array() ) );
		if ( empty( $client_allowed ) ) {
			$client_allowed = array( 'mcp:read' );
		}

		$requested = preg_split( '/\s+/', trim( Security::string_arg( $requested_scopes ) ) );
		$granted   = array_values( array_intersect( $client_allowed, is_array( $requested ) ? $requested : array() ) );
		if ( empty( $granted ) ) {
			$granted = array( 'mcp:read' );
		}
		return implode( ' ', $granted );
	}

	/**
	 * Validate OAuth 2.1 authorization request parameters (PKCE S256 & RFC 8707 resource mandatory).
	 *
	 * @param array $params Request parameters.
	 * @return array|\WP_Error Resolved client record or WP_Error.
	 */
	public static function validate_authorize_params( $params ) {
		$pkce = self::validate_authorize_pkce( $params );
		if ( is_wp_error( $pkce ) ) {
			return $pkce;
		}

		$client = self::resolve_client( $params['client_id'] ?? '' );
		if ( is_wp_error( $client ) ) {
			return $client;
		}

		$redirect_uri = self::sanitize_redirect_uri( Security::string_arg( $params['redirect_uri'] ?? '' ) );
		if ( '' === $redirect_uri || ! in_array( $redirect_uri, (array) $client['redirect_uris'], true ) ) {
			return new \WP_Error( 'invalid_redirect_uri', __( 'redirect_uri does not match registered client URIs.', 'praisonai-mcp' ) );
		}

		$resource_err = self::validate_authorize_resource( $params['resource'] ?? '' );
		if ( is_wp_error( $resource_err ) ) {
			return $resource_err;
		}

		return $client;
	}

	/**
	 * Handle POST consent approval/denial from wp-admin consent form.
	 */
	public function handle_consent_submission() {
		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			$status = (int) ( $access->get_error_data()['status'] ?? 403 );
			wp_die( esc_html( $access->get_error_message() ), absint( $status ) );
		}

		if ( ! is_user_logged_in() ) {
			wp_die( esc_html__( 'Authentication required.', 'praisonai-mcp' ), 401 );
		}

		if ( ! self::is_user_authorized_for_site( get_current_user_id() ) ) {
			wp_die( esc_html__( 'You do not have permission to authorize OAuth clients on this site.', 'praisonai-mcp' ), 403 );
		}

		check_admin_referer( 'praisonai_mcp_oauth_consent_action', 'praisonai_mcp_oauth_nonce' );

		$submitted_resource = isset( $_POST['resource'] ) && is_scalar( $_POST['resource'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['resource'] ) ) : '';
		$canonical_resource = esc_url_raw( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
		$post_resource      = '' !== $submitted_resource ? esc_url_raw( $submitted_resource ) : $canonical_resource;
		if ( '' !== $submitted_resource && '' === $post_resource ) {
			wp_die( esc_html__( 'Invalid RFC 8707 resource indicator. Must match this MCP server endpoint.', 'praisonai-mcp' ), 400 );
		}
		$params = array(
			'client_id'             => isset( $_POST['client_id'] ) && is_scalar( $_POST['client_id'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['client_id'] ) ) : '',
			'redirect_uri'          => self::sanitize_redirect_uri( isset( $_POST['redirect_uri'] ) && is_scalar( $_POST['redirect_uri'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['redirect_uri'] ) ) : '' ),
			'response_type'         => 'code',
			'scope'                 => isset( $_POST['scope'] ) && is_scalar( $_POST['scope'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['scope'] ) ) : 'mcp:read',
			'state'                 => isset( $_POST['state'] ) && is_scalar( $_POST['state'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['state'] ) ) : '',
			'code_challenge'        => isset( $_POST['code_challenge'] ) && is_scalar( $_POST['code_challenge'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['code_challenge'] ) ) : '',
			'code_challenge_method' => isset( $_POST['code_challenge_method'] ) && is_scalar( $_POST['code_challenge_method'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['code_challenge_method'] ) ) : '',
			'resource'              => $post_resource,
		);

		$client = self::validate_authorize_params( $params );
		if ( is_wp_error( $client ) ) {
			wp_die( esc_html( $client->get_error_message() ), 400 );
		}

		$decision      = isset( $_POST['decision'] ) && is_scalar( $_POST['decision'] ) ? sanitize_key( wp_unslash( (string) $_POST['decision'] ) ) : 'deny';
		$issuer        = untrailingslashit( home_url() );
		$non_empty_arg = static function ( $v ) {
			return '' !== (string) $v;
		};

		if ( 'approve' !== $decision ) {
			$redirect = add_query_arg(
				array_filter(
					array(
						'error'             => 'access_denied',
						'error_description' => 'User denied access',
						'state'             => $params['state'],
						'iss'               => $issuer,
					),
					$non_empty_arg
				),
				$params['redirect_uri']
			);
			$redirect = (string) preg_replace( '/[\r\n\0]/', '', $redirect );
			// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Validated exact match against registered client redirect_uris.
			wp_redirect( $redirect );
			exit;
		}

		// Persist transiently cached CIMD client only when an administrator explicitly approves consent.
		if ( ! empty( $client['cimd_pending_persist'] ) ) {
			$persisted = self::create_client(
				array(
					'client_id'         => $client['client_id'],
					'client_name'       => $client['client_name'],
					'client_type'       => 'public',
					'registration_type' => 'cimd',
					'redirect_uris'     => $client['redirect_uris'],
					'allowed_scopes'    => array( 'mcp:read', 'mcp:write' ),
				)
			);
			if ( is_wp_error( $persisted ) ) {
				// Handle concurrent unique-key insert race by reusing the active persisted client row.
				$existing = self::resolve_client( $client['client_id'], false );
				if ( is_wp_error( $existing ) || ! in_array( $params['redirect_uri'], (array) $existing['redirect_uris'], true ) ) {
					wp_die( esc_html( $persisted->get_error_message() ), 500 );
				}
				$client = $existing;
			}
			delete_transient( 'praisonai_mcp_cimd_' . md5( $client['client_id'] ) );
		}

		$granted_scopes = self::intersect_client_scopes( $params['scope'], $client );

		$code = self::issue_authorization_code(
			get_current_user_id(),
			$params['client_id'],
			$granted_scopes,
			$params['redirect_uri'],
			$params['code_challenge'],
			'S256',
			$canonical_resource
		);

		$redirect = add_query_arg(
			array_filter(
				array(
					'code'  => $code,
					'state' => $params['state'],
					'iss'   => $issuer, // RFC 9207 issuer identification.
				),
				$non_empty_arg
			),
			$params['redirect_uri']
		);

		$redirect = (string) preg_replace( '/[\r\n\0]/', '', $redirect );
		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Validated exact match against registered client redirect_uris.
		wp_redirect( $redirect );
		exit;
	}

	/**
	 * Issue a short-lived (120s) OAuth 2.1 authorization code bound to PKCE challenge & resource.
	 *
	 * @param int    $user_id               WordPress user ID.
	 * @param string $client_id             Client ID.
	 * @param string $scopes                Space-delimited scopes.
	 * @param string $redirect_uri          Redirect URI.
	 * @param string $code_challenge        PKCE S256 challenge.
	 * @param string $code_challenge_method Method (S256).
	 * @param string $resource_uri          RFC 8707 resource URI.
	 * @return string Plaintext auth code (hashed before DB storage).
	 */
	public static function issue_authorization_code( $user_id, $client_id, $scopes, $redirect_uri, $code_challenge, $code_challenge_method = 'S256', $resource_uri = '' ) {
		global $wpdb;

		$code  = Security::generate_token( 32 );
		$table = $wpdb->prefix . 'praisonai_mcp_tokens';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			$table,
			array(
				'token_hash'            => Security::hash_token( $code ),
				'token_type'            => 'auth_code',
				'token_prefix'          => substr( $code, 0, 8 ),
				'client_id'             => $client_id,
				'user_id'               => absint( $user_id ),
				'scopes'                => self::sanitize_scopes( $scopes ),
				'resource_uri'          => '' !== esc_url_raw( (string) $resource_uri ) ? esc_url_raw( (string) $resource_uri ) : esc_url_raw( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) ),
				'code_challenge'        => $code_challenge,
				'code_challenge_method' => $code_challenge_method,
				'redirect_uri'          => $redirect_uri,
				'expires_at'            => gmdate( 'Y-m-d H:i:s', time() + 120 ),
				'created_at'            => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);

		return $code;
	}

	/**
	 * Verify a PKCE S256 code_verifier against the stored code_challenge (RFC 7636).
	 *
	 * @param string $verifier  Client-provided code_verifier.
	 * @param string $challenge Stored code_challenge.
	 * @return bool
	 */
	public static function verify_pkce_s256( $verifier, $challenge ) {
		if ( ! is_string( $verifier ) || ! preg_match( '/^[A-Za-z0-9\-._~]{43,128}$/', $verifier ) ) {
			return false;
		}
		if ( ! is_string( $challenge ) || ! preg_match( '/^[A-Za-z0-9\-_]{43}$/', $challenge ) ) {
			return false;
		}
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- RFC 7636 PKCE S256 base64url challenge.
		$computed = rtrim( strtr( base64_encode( hash( 'sha256', $verifier, true ) ), '+/', '-_' ), '=' );
		return hash_equals( $challenge, $computed );
	}

	/**
	 * Revoke an entire (user_id, client_id) token family and record an audit log entry.
	 *
	 * @param int    $user_id   User ID.
	 * @param string $client_id Client ID.
	 * @param string $reason    Audit error message.
	 */
	private static function revoke_token_family( $user_id, $client_id, $reason ) {
		global $wpdb;
		$table = $wpdb->prefix . 'praisonai_mcp_tokens';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET revoked_at = %s WHERE user_id = %d AND client_id = %s AND revoked_at IS NULL',
				$table,
				current_time( 'mysql', true ),
				absint( $user_id ),
				(string) $client_id
			)
		);
		Audit_Log::record(
			array(
				'user_id'       => absint( $user_id ),
				'client_id'     => (string) $client_id,
				'method'        => 'oauth/refresh_replay',
				'status'        => 'blocked',
				'error_message' => $reason,
			)
		);
	}

	/**
	 * REST endpoint /oauth/token (supports authorization_code + refresh_token).
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function rest_token( $request ) {
		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			$status = (int) ( $access->get_error_data()['status'] ?? 403 );
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => $access->get_error_code(),
						'error_description' => $access->get_error_message(),
					),
					$status
				),
				array(),
				$request
			);
		}

		$bf_check = Security::check_brute_force_lockout();
		if ( is_wp_error( $bf_check ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'slow_down',
						'error_description' => $bf_check->get_error_message(),
					),
					429
				),
				is_array( $bf_check->get_error_data() ) ? $bf_check->get_error_data() : array(),
				$request
			);
		}

		$rl = Security::check_rate_limit( 'oauth_token_' . Security::get_client_ip(), 30 );
		if ( is_wp_error( $rl ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'slow_down',
						'error_description' => $rl->get_error_message(),
					),
					429
				),
				$rl->get_error_data(),
				$request
			);
		}

		$grant_type = sanitize_text_field( Security::string_arg( $request->get_param( 'grant_type' ) ) );
		if ( 'authorization_code' === $grant_type ) {
			return $this->exchange_authorization_code( $request, $rl );
		}
		if ( 'refresh_token' === $grant_type ) {
			return $this->exchange_refresh_token( $request, $rl );
		}

		return Security::apply_security_headers(
			new \WP_REST_Response( array( 'error' => 'unsupported_grant_type' ), 400 ),
			$rl,
			$request
		);
	}

	/**
	 * Exchange authorization_code for access + refresh tokens.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @param array            $rl      Rate limit metadata.
	 * @return \WP_REST_Response
	 */
	private function exchange_authorization_code( $request, $rl ) {
		global $wpdb;

		$code               = sanitize_text_field( Security::string_arg( $request->get_param( 'code' ) ) );
		$client_id          = sanitize_text_field( Security::string_arg( $request->get_param( 'client_id' ) ) );
		$redirect_uri       = self::sanitize_redirect_uri( sanitize_text_field( Security::string_arg( $request->get_param( 'redirect_uri' ) ) ) );
		$code_verifier      = sanitize_text_field( Security::string_arg( $request->get_param( 'code_verifier' ) ) );
		$submitted_resource = sanitize_text_field( Security::string_arg( $request->get_param( 'resource' ) ) );
		$resource           = '' !== $submitted_resource ? esc_url_raw( $submitted_resource ) : '';

		// Support RFC 6749 §2.3.1 client_secret_basic client_id extraction and consistency check.
		$basic = self::extract_basic_auth_credentials( $request );
		if ( is_array( $basic ) && '' !== $basic['client_id'] ) {
			if ( '' !== $client_id && $basic['client_id'] !== $client_id ) {
				Security::record_auth_failure();
				return Security::apply_security_headers(
					new \WP_REST_Response(
						array(
							'error'             => 'invalid_client',
							'error_description' => 'Conflicting client_id values.',
						),
						401
					),
					$rl,
					$request
				);
			}
			if ( '' === $client_id ) {
				$client_id = sanitize_text_field( $basic['client_id'] );
			}
		}

		if ( '' === $code || '' === $client_id || '' === $code_verifier || '' === $redirect_uri ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_request',
						'error_description' => 'Missing required parameters (code, client_id, redirect_uri, code_verifier).',
					),
					400
				),
				$rl,
				$request
			);
		}

		if ( '' !== $submitted_resource && '' === $resource ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_target',
						'error_description' => 'Resource indicator mismatch.',
					),
					400
				),
				$rl,
				$request
			);
		}

		$table = $wpdb->prefix . 'praisonai_mcp_tokens';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE token_hash = %s AND token_type = %s LIMIT %d',
				$table,
				Security::hash_token( $code ),
				'auth_code',
				1
			),
			ARRAY_A
		);

		if ( ! $row || ! empty( $row['revoked_at'] ) || strtotime( $row['expires_at'] . ' UTC' ) < time() ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_grant',
						'error_description' => 'Invalid or expired authorization code.',
					),
					400
				),
				$rl,
				$request
			);
		}

		// Atomically burn authorization code (strict single-use even under concurrent race).
		$now = current_time( 'mysql', true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$burned = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET revoked_at = %s WHERE id = %d AND revoked_at IS NULL AND expires_at >= %s',
				$table,
				$now,
				(int) $row['id'],
				$now
			)
		);
		if ( false === $burned || 1 !== (int) $wpdb->rows_affected ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_grant',
						'error_description' => 'Authorization code already used or expired.',
					),
					400
				),
				$rl,
				$request
			);
		}

		if ( $row['client_id'] !== $client_id || $row['redirect_uri'] !== $redirect_uri ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_grant',
						'error_description' => 'Client or redirect URI mismatch.',
					),
					400
				),
				$rl,
				$request
			);
		}

		$client_auth = self::verify_confidential_client_authentication( $request, $client_id );
		if ( is_wp_error( $client_auth ) ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_client',
						'error_description' => $client_auth->get_error_message(),
					),
					401
				),
				$rl,
				$request
			);
		}

		if ( ! self::verify_pkce_s256( $code_verifier, $row['code_challenge'] ) ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_grant',
						'error_description' => 'PKCE verification failed.',
					),
					400
				),
				$rl,
				$request
			);
		}

		if ( '' !== $resource ) {
			$provided_resource = self::normalize_resource_uri( $resource );
			$expected_resource = self::normalize_resource_uri( ! empty( $row['resource_uri'] ) ? $row['resource_uri'] : rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
			$canonical_mcp     = self::normalize_resource_uri( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
			if ( '' === $provided_resource || $provided_resource !== $expected_resource || $provided_resource !== $canonical_mcp ) {
				return Security::apply_security_headers(
					new \WP_REST_Response(
						array(
							'error'             => 'invalid_target',
							'error_description' => 'Resource indicator mismatch.',
						),
						400
					),
					$rl,
					$request
				);
			}
		}

		if ( ! self::is_user_authorized_for_site( (int) $row['user_id'] ) ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_grant',
						'error_description' => 'User is no longer authorized on this site.',
					),
					400
				),
				$rl,
				$request
			);
		}

		Security::clear_auth_failures();
		$tokens = self::issue_token_pair( (int) $row['user_id'], $client_id, $row['scopes'], $row['resource_uri'] );
		return Security::apply_security_headers( new \WP_REST_Response( $tokens, 200 ), $rl, $request );
	}

	/**
	 * Exchange refresh_token for a rotated access + refresh token pair.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @param array            $rl      Rate limit metadata.
	 * @return \WP_REST_Response
	 */
	private function exchange_refresh_token( $request, $rl ) {
		global $wpdb;

		$refresh_token      = sanitize_text_field( Security::string_arg( $request->get_param( 'refresh_token' ) ) );
		$client_id          = sanitize_text_field( Security::string_arg( $request->get_param( 'client_id' ) ) );
		$submitted_resource = sanitize_text_field( Security::string_arg( $request->get_param( 'resource' ) ) );
		$resource           = '' !== $submitted_resource ? esc_url_raw( $submitted_resource ) : '';

		$basic = self::extract_basic_auth_credentials( $request );
		if ( is_array( $basic ) && '' !== $basic['client_id'] ) {
			if ( '' !== $client_id && $basic['client_id'] !== $client_id ) {
				Security::record_auth_failure();
				return Security::apply_security_headers(
					new \WP_REST_Response(
						array(
							'error'             => 'invalid_client',
							'error_description' => 'Conflicting client_id values.',
						),
						401
					),
					$rl,
					$request
				);
			}
			if ( '' === $client_id ) {
				$client_id = sanitize_text_field( $basic['client_id'] );
			}
		}

		if ( '' === $refresh_token ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_request' ), 400 ),
				$rl,
				$request
			);
		}

		if ( '' !== $submitted_resource && '' === $resource ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_target',
						'error_description' => 'Resource indicator mismatch.',
					),
					400
				),
				$rl,
				$request
			);
		}

		$table = $wpdb->prefix . 'praisonai_mcp_tokens';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE token_hash = %s AND token_type = %s LIMIT %d',
				$table,
				Security::hash_token( $refresh_token ),
				'refresh',
				1
			),
			ARRAY_A
		);

		if ( ! $row ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant' ), 400 ),
				$rl,
				$request
			);
		}

		// OAuth 2.1 Section 4.3.1: Replay detection — if an already-revoked refresh token is replayed,
		// revoke the entire token family for this (user_id, client_id) pair immediately!
		if ( ! empty( $row['revoked_at'] ) ) {
			self::revoke_token_family( (int) $row['user_id'], (string) $row['client_id'], 'Refresh token replay detected; revoked token family.' );
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_grant',
						'error_description' => 'Token reuse detected. Re-authorization required.',
					),
					400
				),
				$rl,
				$request
			);
		}

		if ( strtotime( $row['expires_at'] . ' UTC' ) < time() ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant' ), 400 ),
				$rl,
				$request
			);
		}

		if ( '' !== $client_id && $row['client_id'] !== $client_id ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant' ), 400 ),
				$rl,
				$request
			);
		}

		$effective_client_id = '' !== $client_id ? $client_id : (string) $row['client_id'];
		$client_auth         = self::verify_confidential_client_authentication( $request, $effective_client_id );
		if ( is_wp_error( $client_auth ) ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_client',
						'error_description' => $client_auth->get_error_message(),
					),
					401
				),
				$rl,
				$request
			);
		}

		if ( '' !== $resource ) {
			$provided_resource = self::normalize_resource_uri( $resource );
			$expected_resource = self::normalize_resource_uri( ! empty( $row['resource_uri'] ) ? $row['resource_uri'] : rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
			$canonical_mcp     = self::normalize_resource_uri( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
			if ( '' === $provided_resource || $provided_resource !== $expected_resource || $provided_resource !== $canonical_mcp ) {
				return Security::apply_security_headers(
					new \WP_REST_Response(
						array(
							'error'             => 'invalid_target',
							'error_description' => 'Resource indicator mismatch.',
						),
						400
					),
					$rl,
					$request
				);
			}
		}

		if ( ! self::is_user_authorized_for_site( (int) $row['user_id'] ) ) {
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_grant',
						'error_description' => 'User is no longer authorized on this site.',
					),
					400
				),
				$rl,
				$request
			);
		}

		// Atomically burn old refresh token; if concurrent race lost, revoke entire token family.
		$now = current_time( 'mysql', true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$burned = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET revoked_at = %s WHERE id = %d AND revoked_at IS NULL AND expires_at >= %s',
				$table,
				$now,
				(int) $row['id'],
				$now
			)
		);
		if ( false === $burned || 1 !== (int) $wpdb->rows_affected ) {
			self::revoke_token_family( (int) $row['user_id'], (string) $row['client_id'], 'Concurrent refresh token replay detected; revoked token family.' );
			Security::record_auth_failure();
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_grant',
						'error_description' => 'Token reuse detected. Re-authorization required.',
					),
					400
				),
				$rl,
				$request
			);
		}

		Security::clear_auth_failures();
		$tokens = self::issue_token_pair( (int) $row['user_id'], $row['client_id'], $row['scopes'], $row['resource_uri'] );
		return Security::apply_security_headers( new \WP_REST_Response( $tokens, 200 ), $rl, $request );
	}

	/**
	 * Issue a short-lived access token and a rotating refresh token.
	 *
	 * @param int    $user_id      WordPress user ID.
	 * @param string $client_id    Client ID.
	 * @param string $scopes       Scopes string.
	 * @param string $resource_uri Resource indicator.
	 * @return array
	 */
	public static function issue_token_pair( $user_id, $client_id, $scopes, $resource_uri = '' ) {
		global $wpdb;

		$settings    = Security::get_settings();
		$access_ttl  = max( 300, (int) ( $settings['access_token_ttl'] ?? 3600 ) );
		$refresh_ttl = max( 3600, (int) ( $settings['refresh_token_ttl'] ?? 2592000 ) );

		$access_token   = 'pmcp_at_' . Security::generate_token( 32 );
		$refresh_token  = 'pmcp_rt_' . Security::generate_token( 36 );
		$table          = $wpdb->prefix . 'praisonai_mcp_tokens';
		$now            = current_time( 'mysql', true );
		$clean_resource = esc_url_raw( (string) $resource_uri );
		$resource       = '' !== $clean_resource ? $clean_resource : esc_url_raw( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			$table,
			array(
				'token_hash'   => Security::hash_token( $access_token ),
				'token_type'   => 'access',
				'token_prefix' => substr( $access_token, 0, 14 ),
				'client_id'    => $client_id,
				'user_id'      => absint( $user_id ),
				'scopes'       => self::sanitize_scopes( $scopes ),
				'resource_uri' => $resource,
				'expires_at'   => gmdate( 'Y-m-d H:i:s', time() + $access_ttl ),
				'created_at'   => $now,
			),
			array( '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s' )
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->insert(
			$table,
			array(
				'token_hash'   => Security::hash_token( $refresh_token ),
				'token_type'   => 'refresh',
				'token_prefix' => substr( $refresh_token, 0, 14 ),
				'client_id'    => $client_id,
				'user_id'      => absint( $user_id ),
				'scopes'       => self::sanitize_scopes( $scopes ),
				'resource_uri' => $resource,
				'expires_at'   => gmdate( 'Y-m-d H:i:s', time() + $refresh_ttl ),
				'created_at'   => $now,
			),
			array( '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s' )
		);

		return array(
			'access_token'  => $access_token,
			'token_type'    => 'Bearer',
			'expires_in'    => $access_ttl,
			'refresh_token' => $refresh_token,
			'scope'         => self::sanitize_scopes( $scopes ),
		);
	}

	/**
	 * Issue a scoped Personal Access Token (PAT) for CLI, PraisonAI SDK, or automation clients.
	 *
	 * @param int    $user_id      WordPress user ID.
	 * @param string $label        Human-readable label.
	 * @param string $scopes       Scopes string.
	 * @param int    $expires_days Expiry in days (1..365; infinite tokens are forbidden).
	 * @return array|\WP_Error
	 */
	public static function create_personal_access_token( $user_id, $label, $scopes = 'mcp:read mcp:write', $expires_days = 90 ) {
		global $wpdb;

		$label_str    = Security::string_arg( $label );
		$scopes_str   = Security::string_arg( $scopes, 'mcp:read mcp:write' );
		$expires_days = min( 365, max( 1, (int) $expires_days ) );
		$token        = 'pmcp_pat_' . Security::generate_token( 32 );
		$table        = $wpdb->prefix . 'praisonai_mcp_tokens';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$inserted = $wpdb->insert(
			$table,
			array(
				'token_hash'   => Security::hash_token( $token ),
				'token_type'   => 'pat',
				'token_prefix' => substr( $token, 0, 14 ),
				'label'        => sanitize_text_field( '' !== $label_str ? $label_str : 'Personal Access Token' ),
				'client_id'    => 'pat:' . sanitize_title( '' !== $label_str ? $label_str : 'token' ),
				'user_id'      => absint( $user_id ),
				'scopes'       => self::sanitize_scopes( $scopes_str ),
				'resource_uri' => esc_url_raw( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) ),
				'expires_at'   => gmdate( 'Y-m-d H:i:s', time() + ( $expires_days * DAY_IN_SECONDS ) ),
				'created_at'   => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s' )
		);

		if ( false === $inserted ) {
			return new \WP_Error( 'db_error', __( 'Failed to create token.', 'praisonai-mcp' ) );
		}

		return array(
			'id'           => (int) $wpdb->insert_id,
			'token'        => $token,
			'token_prefix' => substr( $token, 0, 14 ),
			'label'        => sanitize_text_field( $label_str ),
			'scopes'       => self::sanitize_scopes( $scopes_str ),
			'expires_at'   => gmdate( 'Y-m-d H:i:s', time() + ( $expires_days * DAY_IN_SECONDS ) ),
		);
	}

	/**
	 * Authenticate an incoming HTTP request via Bearer token (OAuth 2.1 or PAT), WP Application Password,
	 * or Administrator cookie + wp_rest nonce (for built-in Admin Playground).
	 * Tokens in URL query parameters are strictly rejected.
	 *
	 * @param \WP_REST_Request $request         Incoming request.
	 * @param bool             $record_failures Whether to record brute-force auth failures (false for OPTIONS).
	 * @return array|\WP_Error Authenticated context ['user_id', 'client_id', 'scopes', 'auth_type'] or WP_Error.
	 */
	public static function authenticate_request( $request, $record_failures = true ) {
		// Reject credentials passed in URL query parameters without triggering pre-auth JSON body parsing.
		$query_params = $request->get_query_params();
		if (
			is_array( $query_params )
			&& (
				array_key_exists( 'access_token', $query_params )
				|| array_key_exists( 'token', $query_params )
				|| array_key_exists( 'api_key', $query_params )
			)
		) {
			return new \WP_Error(
				'praisonai_mcp_insecure_token_transport',
				__( 'Credentials must be sent in the Authorization header, never in URL parameters.', 'praisonai-mcp' ),
				array( 'status' => 400 )
			);
		}

		$auth_header = sanitize_text_field( (string) $request->get_header( 'authorization' ) );
		if ( '' === $auth_header && isset( $_SERVER['HTTP_AUTHORIZATION'] ) ) {
			$auth_header = sanitize_text_field( wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] ) );
		}
		if ( '' === $auth_header && isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) {
			$auth_header = sanitize_text_field( wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) );
		}
		if ( '' === $auth_header && function_exists( 'apache_request_headers' ) ) {
			$apache_headers = apache_request_headers();
			if ( is_array( $apache_headers ) ) {
				foreach ( $apache_headers as $k => $v ) {
					if ( 'authorization' === strtolower( $k ) ) {
						$auth_header = sanitize_text_field( (string) $v );
						break;
					}
				}
			}
		}

		// 1. Bearer token (OAuth 2.1 Access Token or PAT).
		if ( 0 === stripos( $auth_header, 'Bearer ' ) ) {
			$token = trim( substr( $auth_header, 7 ) );
			$res   = self::verify_bearer_token( $token );
			if ( is_wp_error( $res ) ) {
				if ( $record_failures ) {
					Security::record_auth_failure();
				}
			} else {
				Security::clear_auth_failures();
			}
			return $res;
		}

		// 2. Optional WordPress Application Password via Basic Auth.
		$settings = Security::get_settings();
		if ( ! empty( $settings['allow_app_passwords'] ) && 0 === stripos( $auth_header, 'Basic ' ) ) {
			$bf_check = Security::check_brute_force_lockout();
			if ( is_wp_error( $bf_check ) ) {
				return $bf_check;
			}
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- HTTP Basic Application Password authentication.
			$decoded = base64_decode( substr( $auth_header, 6 ), true );
			if ( is_string( $decoded ) && false !== strpos( $decoded, ':' ) ) {
				list( $username, $app_password ) = explode( ':', $decoded, 2 );
				if ( function_exists( 'wp_authenticate_application_password' ) ) {
					$user = wp_authenticate_application_password( null, $username, $app_password );
					if ( $user instanceof \WP_User ) {
						if ( ! self::is_user_authorized_for_site( (int) $user->ID ) ) {
							if ( $record_failures ) {
								Security::record_auth_failure();
							}
							return new \WP_Error( 'praisonai_mcp_forbidden', __( 'User is not authorized to access this site.', 'praisonai-mcp' ), array( 'status' => 403 ) );
						}
						Security::clear_auth_failures();
						wp_set_current_user( (int) $user->ID );
						return array(
							'user_id'   => (int) $user->ID,
							'client_id' => 'wp-app-password',
							'scopes'    => self::get_supported_scopes(),
							'auth_type' => 'application_password',
						);
					}
				}
			}
			if ( $record_failures ) {
				Security::record_auth_failure();
			}
			return new \WP_Error( 'praisonai_mcp_unauthorized', __( 'Invalid Application Password credentials.', 'praisonai-mcp' ), array( 'status' => 401 ) );
		}

		// 3. Logged-in WP Administrator cookie + valid REST nonce (strictly for built-in Admin Playground).
		if ( is_user_logged_in() && current_user_can( 'manage_options' ) && self::is_user_authorized_for_site( get_current_user_id() ) ) {
			$nonce = sanitize_text_field( (string) $request->get_header( 'x-wp-nonce' ) );
			if ( $nonce && wp_verify_nonce( $nonce, 'wp_rest' ) ) {
				return array(
					'user_id'   => get_current_user_id(),
					'client_id' => 'wp-admin-playground',
					'scopes'    => self::get_supported_scopes(),
					'auth_type' => 'wp_cookie_nonce',
				);
			}
		}

		return new \WP_Error(
			'praisonai_mcp_unauthorized',
			__( 'Authentication required. Use OAuth 2.1 Bearer token or Personal Access Token.', 'praisonai-mcp' ),
			array( 'status' => 401 )
		);
	}

	/**
	 * Verify a Bearer token (OAuth access token or PAT) against hashed DB records.
	 *
	 * @param string $token Plaintext Bearer token.
	 * @return array|\WP_Error
	 */
	public static function verify_bearer_token( $token ) {
		global $wpdb;

		if ( '' === $token ) {
			return new \WP_Error( 'praisonai_mcp_unauthorized', __( 'Empty Bearer token.', 'praisonai-mcp' ), array( 'status' => 401 ) );
		}

		$settings = Security::get_settings();
		$table    = $wpdb->prefix . 'praisonai_mcp_tokens';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE token_hash = %s AND token_type IN (%s, %s) LIMIT %d',
				$table,
				Security::hash_token( $token ),
				'access',
				'pat',
				1
			),
			ARRAY_A
		);

		if ( ! $row || ! empty( $row['revoked_at'] ) || strtotime( $row['expires_at'] . ' UTC' ) < time() ) {
			return new \WP_Error( 'praisonai_mcp_invalid_token', __( 'Invalid, revoked, or expired Bearer token.', 'praisonai-mcp' ), array( 'status' => 401 ) );
		}

		if ( 'access' === $row['token_type'] && empty( $settings['oauth_enabled'] ) ) {
			return new \WP_Error( 'praisonai_mcp_oauth_disabled', __( 'OAuth 2.1 access tokens are disabled.', 'praisonai-mcp' ), array( 'status' => 403 ) );
		}

		if ( 'pat' === $row['token_type'] && empty( $settings['allow_pat'] ) ) {
			return new \WP_Error( 'praisonai_mcp_pat_disabled', __( 'Personal Access Tokens are disabled.', 'praisonai-mcp' ), array( 'status' => 403 ) );
		}

		// RFC 8707 Resource Indicator validation.
		$expected_resource = self::normalize_resource_uri( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
		if ( ! empty( $row['resource_uri'] ) && self::normalize_resource_uri( $row['resource_uri'] ) !== $expected_resource ) {
			return new \WP_Error( 'praisonai_mcp_invalid_audience', __( 'Token is not bound to this MCP server resource.', 'praisonai-mcp' ), array( 'status' => 401 ) );
		}

		$user = get_user_by( 'id', (int) $row['user_id'] );
		if ( ! $user ) {
			return new \WP_Error( 'praisonai_mcp_invalid_user', __( 'Token owner no longer exists.', 'praisonai-mcp' ), array( 'status' => 401 ) );
		}

		if ( ! self::is_user_authorized_for_site( (int) $user->ID ) ) {
			return new \WP_Error( 'praisonai_mcp_forbidden', __( 'Token owner is not authorized to access this site.', 'praisonai-mcp' ), array( 'status' => 403 ) );
		}

		wp_set_current_user( (int) $user->ID );

		// Update last_used_at asynchronously / safely.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			array( 'last_used_at' => current_time( 'mysql', true ) ),
			array( 'id' => (int) $row['id'] ),
			array( '%s' ),
			array( '%d' )
		);

		return array(
			'user_id'   => (int) $user->ID,
			'client_id' => $row['client_id'],
			'scopes'    => array_values( array_filter( explode( ' ', (string) $row['scopes'] ) ) ),
			'auth_type' => $row['token_type'],
		);
	}

	/**
	 * REST endpoint /oauth/revoke (RFC 7009).
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function rest_revoke( $request ) {
		global $wpdb;

		$access = self::check_oauth_endpoint_access( true );
		if ( is_wp_error( $access ) ) {
			$status = (int) ( $access->get_error_data()['status'] ?? 403 );
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => $access->get_error_code(),
						'error_description' => $access->get_error_message(),
					),
					$status
				),
				array(),
				$request
			);
		}

		$bf_check = Security::check_brute_force_lockout();
		if ( is_wp_error( $bf_check ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'slow_down',
						'error_description' => $bf_check->get_error_message(),
					),
					429
				),
				is_array( $bf_check->get_error_data() ) ? $bf_check->get_error_data() : array(),
				$request
			);
		}

		$rl = Security::check_rate_limit( 'oauth_revoke_' . Security::get_client_ip(), 30 );
		if ( is_wp_error( $rl ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'slow_down',
						'error_description' => $rl->get_error_message(),
					),
					429
				),
				$rl->get_error_data(),
				$request
			);
		}

		$token = sanitize_text_field( Security::string_arg( $request->get_param( 'token' ) ) );
		if ( '' !== $token ) {
			$table = $wpdb->prefix . 'praisonai_mcp_tokens';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$row = $wpdb->get_row(
				$wpdb->prepare(
					'SELECT id, client_id, user_id, token_type FROM %i WHERE token_hash = %s LIMIT %d',
					$table,
					Security::hash_token( $token ),
					1
				),
				ARRAY_A
			);

			if ( $row && ! empty( $row['client_id'] ) ) {
				$client = self::resolve_client( $row['client_id'], false );
				if (
					! is_wp_error( $client )
					&& ( 'confidential' === (string) ( $client['client_type'] ?? 'public' ) || '' !== (string) ( $client['client_secret_hash'] ?? '' ) )
				) {
					$req_client_id = sanitize_text_field( Security::string_arg( $request->get_param( 'client_id' ) ) );
					if ( '' !== $req_client_id && $req_client_id !== (string) $row['client_id'] ) {
						Security::record_auth_failure();
						return Security::apply_security_headers(
							new \WP_REST_Response(
								array(
									'error'             => 'invalid_client',
									'error_description' => __( 'Client ID does not match token owner.', 'praisonai-mcp' ),
								),
								401
							),
							$rl,
							$request
						);
					}
					$client_auth = self::verify_confidential_client_authentication( $request, (string) $row['client_id'] );
					if ( is_wp_error( $client_auth ) ) {
						Security::record_auth_failure();
						return Security::apply_security_headers(
							new \WP_REST_Response(
								array(
									'error'             => 'invalid_client',
									'error_description' => $client_auth->get_error_message(),
								),
								401
							),
							$rl,
							$request
						);
					}
				}
			}

			if ( $row ) {
				$now = current_time( 'mysql', true );
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->query(
					$wpdb->prepare(
						'UPDATE %i SET revoked_at = %s WHERE token_hash = %s AND revoked_at IS NULL',
						$table,
						$now,
						Security::hash_token( $token )
					)
				);
				if ( 'refresh' === (string) ( $row['token_type'] ?? '' ) && ! empty( $row['user_id'] ) && ! empty( $row['client_id'] ) ) {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
					$wpdb->query(
						$wpdb->prepare(
							'UPDATE %i SET revoked_at = %s WHERE user_id = %d AND client_id = %s AND token_type = %s AND revoked_at IS NULL',
							$table,
							$now,
							absint( $row['user_id'] ),
							(string) $row['client_id'],
							'access'
						)
					);
				}
			}
		}
		return Security::apply_security_headers( new \WP_REST_Response( array( 'revoked' => true ), 200 ), $rl, $request );
	}

	/**
	 * Revoke a token by database row ID.
	 *
	 * @param int $token_id Row ID.
	 * @return bool
	 */
	public static function revoke_token_by_id( $token_id ) {
		global $wpdb;
		$table = $wpdb->prefix . 'praisonai_mcp_tokens';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return false !== $wpdb->update(
			$table,
			array( 'revoked_at' => current_time( 'mysql', true ) ),
			array( 'id' => absint( $token_id ) ),
			array( '%s' ),
			array( '%d' )
		);
	}

	/**
	 * Revoke all tokens belonging to a user (triggered on logout, deletion, role change).
	 *
	 * @param int $user_id User ID.
	 */
	public function revoke_all_user_tokens( $user_id ) {
		global $wpdb;
		$user_id = absint( $user_id );
		if ( ! $user_id ) {
			return;
		}
		$table = $wpdb->prefix . 'praisonai_mcp_tokens';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET revoked_at = %s WHERE user_id = %d AND revoked_at IS NULL',
				$table,
				current_time( 'mysql', true ),
				$user_id
			)
		);
	}

	/**
	 * Revoke all tokens belonging to a user on a specific Multisite blog (triggered on remove_user_from_blog).
	 *
	 * @param int $user_id User ID.
	 * @param int $blog_id Multisite blog ID (0 falls back to current blog prefix).
	 */
	public function revoke_user_tokens_for_blog( $user_id, $blog_id = 0 ) {
		global $wpdb;
		$user_id = absint( $user_id );
		if ( ! $user_id ) {
			return;
		}
		$blog_id = absint( $blog_id );
		$prefix  = ( $blog_id > 0 && method_exists( $wpdb, 'get_blog_prefix' ) )
			? $wpdb->get_blog_prefix( $blog_id )
			: $wpdb->prefix;
		$table   = $prefix . 'praisonai_mcp_tokens';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET revoked_at = %s WHERE user_id = %d AND revoked_at IS NULL',
				$table,
				current_time( 'mysql', true ),
				$user_id
			)
		);
	}

	/**
	 * Disable an OAuth client and revoke all of its tokens.
	 *
	 * @param string $client_id Client ID.
	 */
	public static function revoke_client( $client_id ) {
		global $wpdb;
		$clients = $wpdb->prefix . 'praisonai_mcp_oauth_clients';
		$tokens  = $wpdb->prefix . 'praisonai_mcp_tokens';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->update( $clients, array( 'is_active' => 0 ), array( 'client_id' => $client_id ), array( '%d' ), array( '%s' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET revoked_at = %s WHERE client_id = %s AND revoked_at IS NULL',
				$tokens,
				current_time( 'mysql', true ),
				$client_id
			)
		);
	}

	/**
	 * Sanitize requested scopes against supported scopes allowlist.
	 *
	 * @param string $scopes Raw space-delimited scopes.
	 * @return string
	 */
	public static function sanitize_scopes( $scopes ) {
		$supported = self::get_supported_scopes();
		$requested = preg_split( '/\s+/', trim( Security::string_arg( $scopes ) ) );
		$allowed   = array_values( array_intersect( $supported, is_array( $requested ) ? $requested : array() ) );
		if ( empty( $allowed ) ) {
			$allowed = array( 'mcp:read' );
		}
		return implode( ' ', $allowed );
	}
}
