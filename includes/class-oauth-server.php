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
	 * Serve RFC 9728 / RFC 8414 well-known metadata early on init so it works even before rewrite flush
	 * and across Apache/Nginx/Valet front-controller setups.
	 */
	public function maybe_serve_wellknown_early() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return;
		}
		$path = (string) wp_parse_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH );
		$path = rtrim( $path, '/' );

		if ( 0 === strpos( $path, '/.well-known/oauth-protected-resource' ) ) {
			status_header( 200 );
			header( 'Content-Type: application/json; charset=utf-8' );
			header( 'X-Content-Type-Options: nosniff' );
			header( 'Cache-Control: public, max-age=300' );
			echo wp_json_encode( self::get_protected_resource_metadata() );
			exit;
		}
		if ( '/.well-known/oauth-authorization-server' === $path ) {
			status_header( 200 );
			header( 'Content-Type: application/json; charset=utf-8' );
			header( 'X-Content-Type-Options: nosniff' );
			header( 'Cache-Control: public, max-age=300' );
			echo wp_json_encode( self::get_authorization_server_metadata() );
			exit;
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

		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Cache-Control: public, max-age=300' );

		if ( 'protected-resource' === $which ) {
			echo wp_json_encode( self::get_protected_resource_metadata() );
			exit;
		}

		if ( 'authorization-server' === $which ) {
			echo wp_json_encode( self::get_authorization_server_metadata() );
			exit;
		}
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
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/authorization-server',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest_authorization_server' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/register',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'rest_dynamic_register' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/authorize',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest_authorize_redirect' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/token',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'rest_token' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			PRAISONAI_MCP_REST_NAMESPACE,
			'/oauth/revoke',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'rest_revoke' ),
				'permission_callback' => '__return_true',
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
			'token_endpoint_auth_methods_supported' => array( 'none', 'client_secret_post', 'client_secret_basic' ),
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
	 * @return \WP_REST_Response
	 */
	public function rest_protected_resource() {
		return Security::apply_security_headers( new \WP_REST_Response( self::get_protected_resource_metadata(), 200 ) );
	}

	/**
	 * REST callback: Authorization Server Metadata.
	 *
	 * @return \WP_REST_Response
	 */
	public function rest_authorization_server() {
		return Security::apply_security_headers( new \WP_REST_Response( self::get_authorization_server_metadata(), 200 ) );
	}

	/**
	 * REST callback: RFC 7591 Dynamic Client Registration (DCR).
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function rest_dynamic_register( $request ) {
		$settings = Security::get_settings();
		if ( empty( $settings['oauth_enabled'] ) || empty( $settings['oauth_allow_dcr'] ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'registration_disabled',
						'error_description' => 'Dynamic Client Registration is disabled.',
					),
					403
				)
			);
		}

		$rl = Security::check_rate_limit( 'dcr_' . Security::get_client_ip(), 10 );
		if ( is_wp_error( $rl ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'slow_down', 'error_description' => $rl->get_error_message() ), 429 ),
				$rl->get_error_data()
			);
		}

		$body          = (array) $request->get_json_params();
		$client_name   = sanitize_text_field( $body['client_name'] ?? 'MCP Client' );
		$redirect_uris = isset( $body['redirect_uris'] ) && is_array( $body['redirect_uris'] ) ? $body['redirect_uris'] : array();
		$auth_method   = sanitize_text_field( $body['token_endpoint_auth_method'] ?? 'none' );

		$validated_uris = self::validate_redirect_uris( $redirect_uris );
		if ( is_wp_error( $validated_uris ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_redirect_uri',
						'error_description' => $validated_uris->get_error_message(),
					),
					400
				)
			);
		}

		$client = self::create_client(
			array(
				'client_name'       => $client_name,
				'redirect_uris'     => $validated_uris,
				'client_type'       => ( 'none' === $auth_method ) ? 'public' : 'confidential',
				'registration_type' => 'dcr',
				'allowed_scopes'    => self::get_supported_scopes(),
			)
		);

		if ( is_wp_error( $client ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'server_error', 'error_description' => $client->get_error_message() ), 500 )
			);
		}

		$payload = array(
			'client_id'                  => $client['client_id'],
			'client_name'                => $client['client_name'],
			'redirect_uris'              => $client['redirect_uris'],
			'grant_types'                => array( 'authorization_code', 'refresh_token' ),
			'response_types'             => array( 'code' ),
			'token_endpoint_auth_method' => ( 'public' === $client['client_type'] ) ? 'none' : 'client_secret_post',
			'client_id_issued_at'        => time(),
		);
		if ( ! empty( $client['client_secret'] ) ) {
			$payload['client_secret'] = $client['client_secret'];
		}

		return Security::apply_security_headers( new \WP_REST_Response( $payload, 201 ), $rl );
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

		$valid = array();
		foreach ( $uris as $uri ) {
			$uri = trim( (string) $uri );
			if ( '' === $uri || false !== strpos( $uri, '#' ) ) {
				return new \WP_Error( 'invalid_redirect_uri', __( 'Redirect URIs must not contain fragments.', 'praisonai-mcp' ) );
			}
			$parts  = wp_parse_url( $uri );
			$scheme = strtolower( $parts['scheme'] ?? '' );
			$host   = strtolower( $parts['host'] ?? '' );

			if ( 'https' === $scheme && ! empty( $host ) ) {
				$valid[] = $uri;
			} elseif ( 'http' === $scheme && in_array( $host, array( 'localhost', '127.0.0.1', '[::1]' ), true ) ) {
				$valid[] = $uri;
			} elseif ( preg_match( '/^[a-z][a-z0-9+\-.]{1,30}$/', $scheme ) && ! in_array( $scheme, array( 'http', 'javascript', 'data', 'vbscript', 'file' ), true ) ) {
				// Allow native desktop custom URI schemes (e.g., cursor://, claude://, vscode://).
				$valid[] = $uri;
			} else {
				return new \WP_Error( 'invalid_redirect_uri', __( 'Redirect URI must use HTTPS, loopback HTTP, or a safe native app scheme.', 'praisonai-mcp' ) );
			}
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
	 * @param string $client_id Client identifier.
	 * @return array|\WP_Error
	 */
	public static function resolve_client( $client_id, $allow_cimd_fetch = null ) {
		global $wpdb;

		$client_id = trim( (string) $client_id );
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
			$row['redirect_uris'] = json_decode( (string) $row['redirect_uris'], true ) ?: array();
			return $row;
		}

		// CIMD: optional HTTPS client_id metadata fetch — never before a WordPress user is authenticated.
		$settings = Security::get_settings();
		if ( empty( $settings['oauth_allow_cimd'] ) || 0 !== strpos( $client_id, 'https://' ) ) {
			return new \WP_Error( 'invalid_client', __( 'Unknown OAuth client.', 'praisonai-mcp' ) );
		}

		if ( null === $allow_cimd_fetch ) {
			$allow_cimd_fetch = is_user_logged_in();
		}
		if ( ! $allow_cimd_fetch ) {
			return new \WP_Error(
				'login_required',
				__( 'Sign in to WordPress before connecting an OAuth client that uses a Client ID Metadata Document (CIMD) URL.', 'praisonai-mcp' )
			);
		}

		return self::fetch_cimd_client( $client_id );
	}

	/**
	 * Verify confidential client authentication at the token endpoint (client_secret_post or Basic).
	 *
	 * @param \WP_REST_Request $request  Token request.
	 * @param string           $client_id Client ID.
	 * @return true|\WP_Error
	 */
	public static function verify_confidential_client_authentication( $request, $client_id ) {
		$client = self::resolve_client( $client_id, true );
		if ( is_wp_error( $client ) ) {
			return $client;
		}

		$client_type = (string) ( $client['client_type'] ?? 'public' );
		$secret_hash = (string) ( $client['client_secret_hash'] ?? '' );
		if ( 'confidential' !== $client_type && '' === $secret_hash ) {
			return true;
		}

		$provided = (string) $request->get_param( 'client_secret' );
		if ( '' === $provided ) {
			$auth_hdr = (string) $request->get_header( 'authorization' );
			if ( 0 === stripos( $auth_hdr, 'basic ' ) ) {
				$decoded = base64_decode( substr( $auth_hdr, 6 ), true );
				if ( is_string( $decoded ) && false !== strpos( $decoded, ':' ) ) {
					list( , $provided ) = explode( ':', $decoded, 2 );
				}
			}
		}

		if ( '' === $provided || ! hash_equals( $secret_hash, Security::hash_token( $provided ) ) ) {
			return new \WP_Error( 'invalid_client', __( 'Confidential client authentication failed.', 'praisonai-mcp' ) );
		}

		return true;
	}

	/**
	 * Fetch and cache a Client ID Metadata Document (CIMD) with strict SSRF checks.
	 *
	 * @param string $client_url HTTPS client_id URL.
	 * @return array|\WP_Error
	 */
	private static function fetch_cimd_client( $client_url ) {
		$valid_url = Security::validate_external_url( $client_url, true );
		if ( is_wp_error( $valid_url ) ) {
			return $valid_url;
		}

		$response = wp_safe_remote_get(
			$client_url,
			array(
				'timeout'             => 5,
				'redirection'         => 2,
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

		$created = self::create_client(
			array(
				'client_id'         => $client_url,
				'client_name'       => sanitize_text_field( $data['client_name'] ?? wp_parse_url( $client_url, PHP_URL_HOST ) ),
				'client_type'       => 'public',
				'registration_type' => 'cimd',
				'redirect_uris'     => $uris,
				'allowed_scopes'    => self::get_supported_scopes(),
			)
		);
		if ( is_wp_error( $created ) ) {
			return $created;
		}

		return array(
			'client_id'          => $client_url,
			'client_secret_hash' => '',
			'client_name'        => $created['client_name'],
			'client_type'        => 'public',
			'redirect_uris'      => $uris,
			'allowed_scopes'     => implode( ' ', self::get_supported_scopes() ),
			'is_active'          => 1,
		);
	}

	/**
	 * REST endpoint /oauth/authorize -> renders WordPress-authenticated OAuth 2.1 consent page.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response|void
	 */
	public function rest_authorize_redirect( $request ) {
		$params = array(
			'client_id'             => sanitize_text_field( (string) $request->get_param( 'client_id' ) ),
			'redirect_uri'          => esc_url_raw( (string) $request->get_param( 'redirect_uri' ) ),
			'response_type'         => sanitize_text_field( (string) $request->get_param( 'response_type' ) ),
			'scope'                 => sanitize_text_field( (string) $request->get_param( 'scope' ) ?: 'mcp:read mcp:write' ),
			'state'                 => sanitize_text_field( (string) $request->get_param( 'state' ) ),
			'code_challenge'        => sanitize_text_field( (string) $request->get_param( 'code_challenge' ) ),
			'code_challenge_method' => sanitize_text_field( (string) $request->get_param( 'code_challenge_method' ) ),
			'resource'              => esc_url_raw( (string) $request->get_param( 'resource' ) ),
		);

		$pkce = self::validate_authorize_pkce( $params );
		if ( is_wp_error( $pkce ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_request',
						'error_description' => $pkce->get_error_message(),
					),
					400
				)
			);
		}

		$consent_url = add_query_arg(
			array_merge( array( 'page' => 'praisonai-mcp-oauth-consent' ), $params ),
			admin_url( 'admin.php' )
		);

		// Defer CIMD client resolution (and any external fetch) until after WordPress login.
		if ( ! is_user_logged_in() ) {
			wp_safe_redirect( wp_login_url( $consent_url ) );
			exit;
		}

		$validation = self::validate_authorize_params( $params );
		if ( is_wp_error( $validation ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response(
					array(
						'error'             => 'invalid_request',
						'error_description' => $validation->get_error_message(),
					),
					400
				)
			);
		}

		wp_safe_redirect( $consent_url );
		exit;
	}

	/**
	 * Validate PKCE / response_type only (no client resolution).
	 *
	 * @param array $params Request parameters.
	 * @return true|\WP_Error
	 */
	public static function validate_authorize_pkce( $params ) {
		if ( 'code' !== ( $params['response_type'] ?? '' ) ) {
			return new \WP_Error( 'unsupported_response_type', __( 'Only response_type=code is supported.', 'praisonai-mcp' ) );
		}
		if ( 'S256' !== ( $params['code_challenge_method'] ?? '' ) || empty( $params['code_challenge'] ) ) {
			return new \WP_Error( 'invalid_request', __( 'OAuth 2.1 requires PKCE with code_challenge_method=S256.', 'praisonai-mcp' ) );
		}
		return true;
	}

	/**
	 * Validate OAuth 2.1 authorization request parameters (PKCE S256 mandatory).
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

		$redirect_uri = (string) ( $params['redirect_uri'] ?? '' );
		if ( ! in_array( $redirect_uri, $client['redirect_uris'], true ) ) {
			return new \WP_Error( 'invalid_redirect_uri', __( 'redirect_uri does not match registered client URIs.', 'praisonai-mcp' ) );
		}

		return $client;
	}

	/**
	 * Handle POST consent approval/denial from wp-admin consent form.
	 */
	public function handle_consent_submission() {
		if ( ! is_user_logged_in() ) {
			wp_die( esc_html__( 'Authentication required.', 'praisonai-mcp' ), 401 );
		}

		check_admin_referer( 'praisonai_mcp_oauth_consent_action', 'praisonai_mcp_oauth_nonce' );

		$params = array(
			'client_id'             => sanitize_text_field( wp_unslash( $_POST['client_id'] ?? '' ) ),
			'redirect_uri'          => esc_url_raw( wp_unslash( $_POST['redirect_uri'] ?? '' ) ),
			'response_type'         => 'code',
			'scope'                 => sanitize_text_field( wp_unslash( $_POST['scope'] ?? 'mcp:read' ) ),
			'state'                 => sanitize_text_field( wp_unslash( $_POST['state'] ?? '' ) ),
			'code_challenge'        => sanitize_text_field( wp_unslash( $_POST['code_challenge'] ?? '' ) ),
			'code_challenge_method' => sanitize_text_field( wp_unslash( $_POST['code_challenge_method'] ?? '' ) ),
			'resource'              => esc_url_raw( wp_unslash( $_POST['resource'] ?? rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) ) ),
		);

		$client = self::validate_authorize_params( $params );
		if ( is_wp_error( $client ) ) {
			wp_die( esc_html( $client->get_error_message() ), 400 );
		}

		$decision = sanitize_key( wp_unslash( $_POST['decision'] ?? 'deny' ) );
		$issuer   = untrailingslashit( home_url() );

		if ( 'approve' !== $decision ) {
			$redirect = add_query_arg(
				array_filter(
					array(
						'error'             => 'access_denied',
						'error_description' => 'User denied access',
						'state'             => $params['state'],
						'iss'               => $issuer,
					)
				),
				$params['redirect_uri']
			);
			// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Validated exact match against registered client redirect_uris.
			wp_redirect( $redirect );
			exit;
		}

		$code = self::issue_authorization_code(
			get_current_user_id(),
			$params['client_id'],
			$params['scope'],
			$params['redirect_uri'],
			$params['code_challenge'],
			'S256',
			$params['resource']
		);

		$redirect = add_query_arg(
			array_filter(
				array(
					'code'  => $code,
					'state' => $params['state'],
					'iss'   => $issuer, // RFC 9207 issuer identification.
				)
			),
			$params['redirect_uri']
		);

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
				'resource_uri'          => $resource_uri ? $resource_uri : rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ),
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
	 * Verify a PKCE S256 code_verifier against the stored code_challenge.
	 *
	 * @param string $verifier  Client-provided code_verifier.
	 * @param string $challenge Stored code_challenge.
	 * @return bool
	 */
	public static function verify_pkce_s256( $verifier, $challenge ) {
		if ( ! is_string( $verifier ) || strlen( $verifier ) < 43 || strlen( $verifier ) > 128 ) {
			return false;
		}
		$computed = rtrim( strtr( base64_encode( hash( 'sha256', $verifier, true ) ), '+/', '-_' ), '=' );
		return hash_equals( (string) $challenge, $computed );
	}

	/**
	 * REST endpoint /oauth/token (supports authorization_code + refresh_token).
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function rest_token( $request ) {
		$rl = Security::check_rate_limit( 'oauth_token_' . Security::get_client_ip(), 30 );
		if ( is_wp_error( $rl ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'slow_down', 'error_description' => $rl->get_error_message() ), 429 ),
				$rl->get_error_data()
			);
		}

		$grant_type = sanitize_text_field( (string) $request->get_param( 'grant_type' ) );
		if ( 'authorization_code' === $grant_type ) {
			return $this->exchange_authorization_code( $request, $rl );
		}
		if ( 'refresh_token' === $grant_type ) {
			return $this->exchange_refresh_token( $request, $rl );
		}

		return Security::apply_security_headers(
			new \WP_REST_Response( array( 'error' => 'unsupported_grant_type' ), 400 ),
			$rl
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

		$code          = (string) $request->get_param( 'code' );
		$client_id     = sanitize_text_field( (string) $request->get_param( 'client_id' ) );
		$redirect_uri  = esc_url_raw( (string) $request->get_param( 'redirect_uri' ) );
		$code_verifier = (string) $request->get_param( 'code_verifier' );
		$resource      = esc_url_raw( (string) $request->get_param( 'resource' ) );

		if ( '' === $code || '' === $client_id || '' === $code_verifier ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_request', 'error_description' => 'Missing required parameters.' ), 400 ),
				$rl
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

		if ( ! $row || ! empty( $row['revoked_at'] ) || strtotime( $row['expires_at'] ) < time() ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant', 'error_description' => 'Invalid or expired authorization code.' ), 400 ),
				$rl
			);
		}

		// Immediately burn authorization code (single-use).
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			array( 'revoked_at' => current_time( 'mysql', true ) ),
			array( 'id' => (int) $row['id'] ),
			array( '%s' ),
			array( '%d' )
		);

		if ( $row['client_id'] !== $client_id || ( $redirect_uri && $row['redirect_uri'] !== $redirect_uri ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant', 'error_description' => 'Client or redirect URI mismatch.' ), 400 ),
				$rl
			);
		}

		$client_auth = self::verify_confidential_client_authentication( $request, $client_id );
		if ( is_wp_error( $client_auth ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_client', 'error_description' => $client_auth->get_error_message() ), 401 ),
				$rl
			);
		}

		if ( ! self::verify_pkce_s256( $code_verifier, $row['code_challenge'] ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant', 'error_description' => 'PKCE verification failed.' ), 400 ),
				$rl
			);
		}

		if ( $resource && ! empty( $row['resource_uri'] ) && untrailingslashit( $resource ) !== untrailingslashit( $row['resource_uri'] ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_target', 'error_description' => 'Resource indicator mismatch.' ), 400 ),
				$rl
			);
		}

		$tokens = self::issue_token_pair( (int) $row['user_id'], $client_id, $row['scopes'], $row['resource_uri'] );
		return Security::apply_security_headers( new \WP_REST_Response( $tokens, 200 ), $rl );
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

		$refresh_token = (string) $request->get_param( 'refresh_token' );
		$client_id     = sanitize_text_field( (string) $request->get_param( 'client_id' ) );

		if ( '' === $refresh_token ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_request' ), 400 ),
				$rl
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
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant' ), 400 ),
				$rl
			);
		}

		// OAuth 2.1 Section 4.3.1: Replay detection — if an already-revoked refresh token is replayed,
		// revoke the entire token family for this (user_id, client_id) pair immediately!
		if ( ! empty( $row['revoked_at'] ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->query(
				$wpdb->prepare(
					'UPDATE %i SET revoked_at = %s WHERE user_id = %d AND client_id = %s AND revoked_at IS NULL',
					$table,
					current_time( 'mysql', true ),
					(int) $row['user_id'],
					$row['client_id']
				)
			);
			Audit_Log::record(
				array(
					'user_id'       => (int) $row['user_id'],
					'client_id'     => $row['client_id'],
					'method'        => 'oauth/refresh_replay',
					'status'        => 'blocked',
					'error_message' => 'Refresh token replay detected; revoked token family.',
				)
			);
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant', 'error_description' => 'Token reuse detected. Re-authorization required.' ), 400 ),
				$rl
			);
		}

		if ( strtotime( $row['expires_at'] ) < time() ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant' ), 400 ),
				$rl
			);
		}

		if ( $client_id && $row['client_id'] !== $client_id ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_grant' ), 400 ),
				$rl
			);
		}

		$effective_client_id = $client_id ? $client_id : (string) $row['client_id'];
		$client_auth         = self::verify_confidential_client_authentication( $request, $effective_client_id );
		if ( is_wp_error( $client_auth ) ) {
			return Security::apply_security_headers(
				new \WP_REST_Response( array( 'error' => 'invalid_client', 'error_description' => $client_auth->get_error_message() ), 401 ),
				$rl
			);
		}

		// Rotate refresh token: revoke old token immediately.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			array( 'revoked_at' => current_time( 'mysql', true ) ),
			array( 'id' => (int) $row['id'] ),
			array( '%s' ),
			array( '%d' )
		);

		$tokens = self::issue_token_pair( (int) $row['user_id'], $row['client_id'], $row['scopes'], $row['resource_uri'] );
		return Security::apply_security_headers( new \WP_REST_Response( $tokens, 200 ), $rl );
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

		$access_token  = 'pmcp_at_' . Security::generate_token( 32 );
		$refresh_token = 'pmcp_rt_' . Security::generate_token( 36 );
		$table         = $wpdb->prefix . 'praisonai_mcp_tokens';
		$now           = current_time( 'mysql', true );
		$resource      = $resource_uri ? $resource_uri : rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' );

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
				'label'        => sanitize_text_field( $label ?: 'Personal Access Token' ),
				'client_id'    => 'pat:' . sanitize_title( $label ?: 'token' ),
				'user_id'      => absint( $user_id ),
				'scopes'       => self::sanitize_scopes( $scopes ),
				'resource_uri' => rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ),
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
			'label'        => sanitize_text_field( $label ),
			'scopes'       => self::sanitize_scopes( $scopes ),
			'expires_at'   => gmdate( 'Y-m-d H:i:s', time() + ( $expires_days * DAY_IN_SECONDS ) ),
		);
	}

	/**
	 * Authenticate an incoming HTTP request via Bearer token (OAuth 2.1 or PAT) or WP Application Password.
	 * Tokens in URL query parameters are strictly rejected.
	 *
	 * @param \WP_REST_Request $request Incoming request.
	 * @return array|\WP_Error Authenticated context ['user_id', 'client_id', 'scopes', 'auth_type'] or WP_Error.
	 */
	public static function authenticate_request( $request ) {
		// Reject credentials passed in URL parameters.
		if ( null !== $request->get_param( 'access_token' ) || null !== $request->get_param( 'token' ) || null !== $request->get_param( 'api_key' ) ) {
			return new \WP_Error(
				'praisonai_mcp_insecure_token_transport',
				__( 'Credentials must be sent in the Authorization header, never in URL parameters.', 'praisonai-mcp' ),
				array( 'status' => 400 )
			);
		}

		$auth_header = (string) $request->get_header( 'authorization' );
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
				Security::record_auth_failure();
			} else {
				Security::clear_auth_failures();
			}
			return $res;
		}

		// 2. Optional WordPress Application Password via Basic Auth.
		$settings = Security::get_settings();
		if ( ! empty( $settings['allow_app_passwords'] ) && 0 === stripos( $auth_header, 'Basic ' ) ) {
			$decoded = base64_decode( substr( $auth_header, 6 ), true );
			if ( is_string( $decoded ) && false !== strpos( $decoded, ':' ) ) {
				list( $username, $app_password ) = explode( ':', $decoded, 2 );
				if ( function_exists( 'wp_authenticate_application_password' ) ) {
					$user = wp_authenticate_application_password( null, $username, $app_password );
					if ( $user instanceof \WP_User && ! is_wp_error( $user ) ) {
						wp_set_current_user( $user->ID );
						return array(
							'user_id'   => (int) $user->ID,
							'client_id' => 'wp-app-password',
							'scopes'    => self::get_supported_scopes(),
							'auth_type' => 'application_password',
						);
					}
				}
			}
			return new \WP_Error( 'praisonai_mcp_unauthorized', __( 'Invalid Application Password credentials.', 'praisonai-mcp' ), array( 'status' => 401 ) );
		}

		// 3. Logged-in WP Admin cookie + valid REST nonce (for built-in Admin Playground).
		if ( is_user_logged_in() ) {
			$nonce = (string) $request->get_header( 'x-wp-nonce' );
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

		if ( ! $row || ! empty( $row['revoked_at'] ) || strtotime( $row['expires_at'] ) < time() ) {
			return new \WP_Error( 'praisonai_mcp_invalid_token', __( 'Invalid, revoked, or expired Bearer token.', 'praisonai-mcp' ), array( 'status' => 401 ) );
		}

		if ( 'pat' === $row['token_type'] && empty( $settings['allow_pat'] ) ) {
			return new \WP_Error( 'praisonai_mcp_pat_disabled', __( 'Personal Access Tokens are disabled.', 'praisonai-mcp' ), array( 'status' => 403 ) );
		}

		// RFC 8707 Resource Indicator validation.
		$expected_resource = untrailingslashit( rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) );
		if ( ! empty( $row['resource_uri'] ) && untrailingslashit( $row['resource_uri'] ) !== $expected_resource ) {
			return new \WP_Error( 'praisonai_mcp_invalid_audience', __( 'Token is not bound to this MCP server resource.', 'praisonai-mcp' ), array( 'status' => 401 ) );
		}

		$user = get_user_by( 'id', (int) $row['user_id'] );
		if ( ! $user ) {
			return new \WP_Error( 'praisonai_mcp_invalid_user', __( 'Token owner no longer exists.', 'praisonai-mcp' ), array( 'status' => 401 ) );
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

		$token = (string) $request->get_param( 'token' );
		if ( '' !== $token ) {
			$table = $wpdb->prefix . 'praisonai_mcp_tokens';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->update(
				$table,
				array( 'revoked_at' => current_time( 'mysql', true ) ),
				array( 'token_hash' => Security::hash_token( $token ) ),
				array( '%s' ),
				array( '%s' )
			);
		}
		return Security::apply_security_headers( new \WP_REST_Response( array( 'revoked' => true ), 200 ) );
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
		$requested = preg_split( '/\s+/', trim( (string) $scopes ) );
		$allowed   = array_values( array_intersect( $supported, $requested ) );
		if ( empty( $allowed ) ) {
			$allowed = array( 'mcp:read' );
		}
		return implode( ' ', $allowed );
	}
}
