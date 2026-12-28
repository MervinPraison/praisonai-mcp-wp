<?php
/**
 * Core security utilities: rate limiting, brute-force lockout, IP CIDR filtering,
 * CORS, security headers, SSRF guard, security posture scoring, and crypto helpers.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Security helper & enforcement layer.
 */
class Security {

	/**
	 * Whether CORS/security REST hooks have been registered.
	 *
	 * @var bool
	 */
	private static $hooks_initialized = false;

	/**
	 * Register REST CORS hardening hooks (idempotent).
	 */
	public static function init() {
		if ( self::$hooks_initialized ) {
			return;
		}
		self::$hooks_initialized = true;

		add_filter( 'rest_pre_serve_request', array( __CLASS__, 'enforce_strict_cors_headers' ), 15, 4 );
		add_filter( 'rest_allowed_cors_headers', array( __CLASS__, 'filter_allowed_cors_headers' ) );
		add_filter( 'rest_exposed_cors_headers', array( __CLASS__, 'filter_exposed_cors_headers' ) );
	}

	/**
	 * Enforce Drafts-Only Safe Mode on post write operations.
	 *
	 * @param mixed $post Post object to check.
	 * @return true|\WP_Error
	 */
	public static function assert_drafts_only_post_writable( $post ) {
		$settings = self::get_settings();
		if ( empty( $settings['drafts_only_mode'] ) ) {
			return true;
		}

		$is_valid_post = ( $post instanceof \WP_Post )
			|| ( ! class_exists( '\WP_Post', false ) && is_object( $post ) && isset( $post->post_status ) );

		if ( $is_valid_post && in_array( (string) $post->post_status, array( 'draft', 'pending', 'auto-draft' ), true ) ) {
			return true;
		}

		return new \WP_Error(
			'drafts_only_mode',
			__( 'Drafts-Only Safe Mode is enabled. Editing published or non-draft content is blocked.', 'praisonai-mcp' )
		);
	}

	/**
	 * Retrieve plugin settings merged with defaults.
	 *
	 * @return array
	 */
	public static function get_settings() {
		$saved = get_option( 'praisonai_mcp_settings', array() );
		return wp_parse_args( is_array( $saved ) ? $saved : array(), Installer::get_default_settings() );
	}

	/**
	 * Coerce a scalar argument to string safely without triggering Array to string conversion warnings.
	 *
	 * @param mixed  $value   Untrusted input value.
	 * @param string $default Default string if input is not scalar.
	 * @return string
	 */
	// phpcs:ignore Universal.NamingConventions.NoReservedKeywordParameterNames.defaultFound -- Matches shared API contract.
	public static function string_arg( $value, $default = '' ) {
		return is_scalar( $value ) ? (string) $value : (string) $default;
	}

	/**
	 * Strictly parse an integer from an int or integer-only string (rejects floats, bools, arrays, non-numeric strings).
	 *
	 * @param mixed $value Untrusted input value.
	 * @return int|null
	 */
	public static function strict_int( $value ) {
		if ( is_int( $value ) ) {
			return $value;
		}
		if ( is_string( $value ) && 1 === preg_match( '/^-?\d+$/', trim( $value ) ) ) {
			return (int) trim( $value );
		}
		return null;
	}

	/**
	 * Strictly parse and clamp an integer argument between $min and $max, falling back to $default.
	 *
	 * @param mixed $value   Untrusted input value.
	 * @param int   $default Default value when input is not a strict integer.
	 * @param int   $min     Minimum allowed value.
	 * @param int   $max     Maximum allowed value.
	 * @return int
	 */
	// phpcs:ignore Universal.NamingConventions.NoReservedKeywordParameterNames.defaultFound -- Matches shared API contract.
	public static function bounded_int( $value, $default, $min, $max ) {
		$n = self::strict_int( $value );
		if ( null === $n ) {
			return (int) $default;
		}
		return max( (int) $min, min( (int) $max, $n ) );
	}

	/**
	 * Generate a cryptographically secure URL-safe random token.
	 *
	 * @param int $bytes Entropy byte length (default 32 bytes = 256 bits).
	 * @return string
	 */
	public static function generate_token( $bytes = 32 ) {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- URL-safe token encoding.
		return rtrim( strtr( base64_encode( random_bytes( max( 16, (int) $bytes ) ) ), '+/', '-_' ), '=' );
	}

	/**
	 * Generate a UUID v4 string.
	 *
	 * @return string
	 */
	public static function generate_uuid() {
		$data    = random_bytes( 16 );
		$data[6] = chr( ( ord( $data[6] ) & 0x0f ) | 0x40 );
		$data[8] = chr( ( ord( $data[8] ) & 0x3f ) | 0x80 );
		return vsprintf( '%s%s-%s-%s-%s-%s%s%s', str_split( bin2hex( $data ), 4 ) );
	}

	/**
	 * Hash a token or secret using SHA-256 for safe database storage.
	 *
	 * @param string $token Plaintext token.
	 * @return string
	 */
	public static function hash_token( $token ) {
		return hash( 'sha256', (string) $token );
	}

	/**
	 * Retrieve the server HMAC signing key without any hardcoded fallback.
	 *
	 * @return string
	 */
	public static function get_signing_key() {
		if ( defined( 'PRAISONAI_MCP_SIGNING_KEY' ) && is_string( PRAISONAI_MCP_SIGNING_KEY ) && strlen( PRAISONAI_MCP_SIGNING_KEY ) >= 32 ) {
			return PRAISONAI_MCP_SIGNING_KEY;
		}
		$env_key = getenv( 'PRAISONAI_MCP_SIGNING_KEY' );
		if ( is_string( $env_key ) && strlen( $env_key ) >= 32 ) {
			return $env_key;
		}
		$stored = get_option( 'praisonai_mcp_signing_key', '' );
		if ( is_string( $stored ) && strlen( $stored ) >= 32 ) {
			return $stored;
		}
		$generated = bin2hex( random_bytes( 32 ) );
		if ( ! add_option( 'praisonai_mcp_signing_key', $generated, '', false ) ) {
			$existing = get_option( 'praisonai_mcp_signing_key', '' );
			if ( is_string( $existing ) && strlen( $existing ) >= 32 ) {
				return $existing;
			}
			update_option( 'praisonai_mcp_signing_key', $generated, false );
		}
		return $generated;
	}

	/**
	 * Get the client IP address safely.
	 *
	 * @return string
	 */
	public static function get_client_ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '127.0.0.1';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
	}

	/**
	 * Check if an IP is currently locked out due to repeated failed auth attempts.
	 *
	 * @param string|null $ip Optional IP override.
	 * @return true|\WP_Error True if allowed, WP_Error (429) if locked out.
	 */
	public static function check_brute_force_lockout( $ip = null ) {
		$ip         = $ip ? $ip : self::get_client_ip();
		$lock_key   = 'praisonai_mcp_bf_lock_' . md5( $ip );
		$locked_til = (int) get_transient( $lock_key );

		if ( $locked_til > time() ) {
			$retry_after = max( 1, $locked_til - time() );
			return new \WP_Error(
				'praisonai_mcp_brute_force_locked',
				__( 'Too many failed authentication attempts. IP temporarily locked out.', 'praisonai-mcp' ),
				array(
					'status'      => 429,
					'retry_after' => $retry_after,
				)
			);
		}
		return true;
	}

	/**
	 * Record a failed authentication attempt and lock out IP when threshold is exceeded.
	 *
	 * @param string|null $ip Optional IP override.
	 * @return int Current failure count.
	 */
	public static function record_auth_failure( $ip = null ) {
		$settings  = self::get_settings();
		$max       = max( 3, (int) ( $settings['brute_force_max_attempts'] ?? 10 ) );
		$lock_mins = max( 1, (int) ( $settings['brute_force_lockout_minutes'] ?? 15 ) );
		$ip        = $ip ? $ip : self::get_client_ip();
		$count_key = 'praisonai_mcp_bf_cnt_' . md5( $ip );
		$lock_key  = 'praisonai_mcp_bf_lock_' . md5( $ip );
		$failures  = (int) get_transient( $count_key ) + 1;

		set_transient( $count_key, $failures, $lock_mins * 60 );
		if ( $failures >= $max ) {
			set_transient( $lock_key, time() + ( $lock_mins * 60 ), $lock_mins * 60 );
		}
		return $failures;
	}

	/**
	 * Reset auth failure counter on successful authentication.
	 *
	 * @param string|null $ip Optional IP override.
	 */
	public static function clear_auth_failures( $ip = null ) {
		$ip = $ip ? $ip : self::get_client_ip();
		delete_transient( 'praisonai_mcp_bf_cnt_' . md5( $ip ) );
		delete_transient( 'praisonai_mcp_bf_lock_' . md5( $ip ) );
	}

	/**
	 * Compute live Security Posture Score (0-100) and hardening checklist for Admin Dashboard.
	 *
	 * @return array
	 */
	public static function get_security_posture() {
		$settings = self::get_settings();
		$chain    = Audit_Log::verify_chain_integrity( 50 );
		$checks   = array(
			array(
				'id'     => 'https',
				'label'  => __( 'HTTPS / TLS Transport', 'praisonai-mcp' ),
				'passed' => is_ssl() || 0 === strpos( home_url(), 'https://' ),
				'weight' => 15,
				'tip'    => __( 'Use HTTPS so OAuth 2.1 tokens and MCP payloads are encrypted in transit.', 'praisonai-mcp' ),
			),
			array(
				'id'     => 'oauth21',
				'label'  => __( 'OAuth 2.1 + PKCE (S256) Active', 'praisonai-mcp' ),
				'passed' => ! empty( $settings['oauth_enabled'] ),
				'weight' => 15,
				'tip'    => __( 'Enable OAuth 2.1 so AI clients connect without sharing WordPress passwords.', 'praisonai-mcp' ),
			),
			array(
				'id'     => 'dlp',
				'label'  => __( 'Outbound DLP / PII & Secret Masking', 'praisonai-mcp' ),
				'passed' => ! empty( $settings['dlp_enabled'] ) && ! empty( $settings['dlp_mask_secrets'] ),
				'weight' => 15,
				'tip'    => __( 'Masks emails, phones, credit cards, SSNs, and API keys before responses leave WordPress.', 'praisonai-mcp' ),
			),
			array(
				'id'     => 'prompt_guard',
				'label'  => __( 'Prompt Injection Guard (Block Mode)', 'praisonai-mcp' ),
				'passed' => 'block' === ( $settings['prompt_guard_mode'] ?? 'block' ) && ! empty( $settings['prompt_guard_wrap_untrusted'] ),
				'weight' => 15,
				'tip'    => __( 'Blocks prompt/PHP injection arguments and wraps untrusted visitor content.', 'praisonai-mcp' ),
			),
			array(
				'id'     => 'hitl',
				'label'  => __( 'Human-in-the-Loop (HITL) Approval Gate', 'praisonai-mcp' ),
				'passed' => ! empty( $settings['hitl_enabled'] ),
				'weight' => 10,
				'tip'    => __( 'Pauses destructive actions like deletions, option changes, and refunds for admin approval.', 'praisonai-mcp' ),
			),
			array(
				'id'     => 'snapshots',
				'label'  => __( '72-Hour Undo / Rollback Snapshots', 'praisonai-mcp' ),
				'passed' => ! empty( $settings['snapshots_enabled'] ),
				'weight' => 10,
				'tip'    => __( 'Captures pre-edit state automatically for 1-click rollback.', 'praisonai-mcp' ),
			),
			array(
				'id'     => 'rate_limit',
				'label'  => __( 'API Rate Limiting & Brute-Force Lockout', 'praisonai-mcp' ),
				'passed' => ( (int) ( $settings['rate_limit_rpm'] ?? 60 ) ) <= 600 && ( (int) ( $settings['brute_force_max_attempts'] ?? 10 ) ) <= 20,
				'weight' => 10,
				'tip'    => __( 'Throttles abusive clients and locks out brute-force auth attempts automatically.', 'praisonai-mcp' ),
			),
			array(
				'id'     => 'audit_chain',
				'label'  => __( 'Tamper-Evident Cryptographic Audit Chain', 'praisonai-mcp' ),
				'passed' => ! empty( $settings['audit_log_enabled'] ) && ! empty( $chain['valid'] ),
				'weight' => 5,
				'tip'    => __( 'HMAC-SHA256 hash chain verifies no audit entries were modified or deleted.', 'praisonai-mcp' ),
			),
			array(
				'id'     => 'safe_defaults',
				'label'  => __( 'Safe Defaults (CIMD & Abilities Bridge Off)', 'praisonai-mcp' ),
				'passed' => empty( $settings['oauth_allow_cimd'] ) && empty( $settings['abilities_bridge_enabled'] ) && empty( $settings['abilities_bridge_export_enabled'] ),
				'weight' => 5,
				'tip'    => __( 'Keeps optional CIMD fetches and the Abilities API bridge disabled unless explicitly enabled.', 'praisonai-mcp' ),
			),
		);

		$score = 0;
		foreach ( $checks as $c ) {
			if ( $c['passed'] ) {
				$score += $c['weight'];
			}
		}

		$grade = 'F';
		if ( $score >= 95 ) {
			$grade = 'A+';
		} elseif ( $score >= 85 ) {
			$grade = 'A';
		} elseif ( $score >= 70 ) {
			$grade = 'B';
		} elseif ( $score >= 55 ) {
			$grade = 'C';
		}

		return array(
			'score'       => $score,
			'grade'       => $grade,
			'checks'      => $checks,
			'audit_chain' => $chain,
		);
	}

	/**
	 * Check whether the client IP passes allowlist/denylist rules.
	 *
	 * @param string|null $ip Optional IP override for testing.
	 * @return true|\WP_Error
	 */
	public static function check_ip_access( $ip = null ) {
		$settings = self::get_settings();
		$ip       = $ip ? $ip : self::get_client_ip();

		$denylist = self::parse_list( $settings['ip_denylist'] ?? '' );
		foreach ( $denylist as $cidr ) {
			if ( self::ip_matches_cidr( $ip, $cidr ) ) {
				return new \WP_Error(
					'praisonai_mcp_ip_denied',
					__( 'Access denied by IP denylist policy.', 'praisonai-mcp' ),
					array( 'status' => 403 )
				);
			}
		}

		$allowlist = self::parse_list( $settings['ip_allowlist'] ?? '' );
		if ( ! empty( $allowlist ) ) {
			foreach ( $allowlist as $cidr ) {
				if ( self::ip_matches_cidr( $ip, $cidr ) ) {
					return true;
				}
			}
			return new \WP_Error(
				'praisonai_mcp_ip_not_allowed',
				__( 'Access denied: client IP is not in the configured allowlist.', 'praisonai-mcp' ),
				array( 'status' => 403 )
			);
		}

		return true;
	}

	/**
	 * Match an IPv4 or IPv6 address against an exact IP or CIDR range.
	 *
	 * @param string $ip   Client IP.
	 * @param string $cidr CIDR or single IP.
	 * @return bool
	 */
	public static function ip_matches_cidr( $ip, $cidr ) {
		$ip   = trim( (string) $ip );
		$cidr = trim( (string) $cidr );
		if ( '' === $ip || '' === $cidr ) {
			return false;
		}
		if ( false === strpos( $cidr, '/' ) ) {
			$ip_bin   = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$cidr_bin = @inet_pton( $cidr ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return false !== $ip_bin && false !== $cidr_bin && $ip_bin === $cidr_bin;
		}
		list( $subnet, $bits ) = explode( '/', $cidr, 2 );
		$bits_str              = trim( $bits );
		if ( ! preg_match( '/^\d+$/', $bits_str ) ) {
			return false;
		}
		$ip_bin     = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$subnet_bin = @inet_pton( trim( $subnet ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $ip_bin || false === $subnet_bin || strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			return false;
		}
		$max_bits = strlen( $ip_bin ) * 8;
		$bits     = (int) $bits_str;
		if ( $bits < 0 || $bits > $max_bits ) {
			return false;
		}
		$full_bytes = (int) floor( $bits / 8 );
		$rem_bits   = $bits % 8;

		if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $subnet_bin, 0, $full_bytes ) ) {
			return false;
		}
		if ( $rem_bits > 0 ) {
			$mask = ~( ( 1 << ( 8 - $rem_bits ) ) - 1 ) & 0xff;
			if ( ( ord( $ip_bin[ $full_bytes ] ) & $mask ) !== ( ord( $subnet_bin[ $full_bytes ] ) & $mask ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Enforce per-identifier rate limiting (requests per minute).
	 *
	 * @param string   $identifier Client ID, user ID, or IP.
	 * @param int|null $limit_rpm  Optional custom RPM override.
	 * @param int      $cost       Number of request units to charge (default 1; batch calls charge batch size).
	 * @return array|\WP_Error Rate limit metadata on success, WP_Error (429) if exceeded.
	 */
	public static function check_rate_limit( $identifier, $limit_rpm = null, $cost = 1 ) {
		$settings = self::get_settings();
		$limit    = null !== $limit_rpm ? max( 1, (int) $limit_rpm ) : max( 1, (int) ( $settings['rate_limit_rpm'] ?? 60 ) );
		$cost     = max( 1, (int) $cost );

		$window_start = (int) ( floor( time() / 60 ) * 60 );
		$key          = 'praisonai_mcp_rl_' . md5( $identifier . '_' . $window_start );
		$count        = (int) get_transient( $key );

		if ( ( $count + $cost ) > $limit ) {
			$retry_after = max( 1, ( $window_start + 60 ) - time() );
			return new \WP_Error(
				'praisonai_mcp_rate_limited',
				__( 'Rate limit exceeded. Please retry later.', 'praisonai-mcp' ),
				array(
					'status'      => 429,
					'retry_after' => $retry_after,
					'limit'       => $limit,
					'remaining'   => 0,
				)
			);
		}

		set_transient( $key, $count + $cost, 65 );

		return array(
			'limit'     => $limit,
			'remaining' => max( 0, $limit - ( $count + $cost ) ),
			'reset'     => $window_start + 60,
		);
	}

	/**
	 * Read the raw HTTP Origin header from a REST request or $_SERVER without silently discarding invalid values.
	 *
	 * @param \WP_REST_Request|null $request Optional REST request.
	 * @return string
	 */
	public static function get_request_origin( $request = null ) {
		$origin = '';
		if ( $request instanceof \WP_REST_Request ) {
			$origin = sanitize_text_field( (string) $request->get_header( 'origin' ) );
		}
		if ( '' === $origin && isset( $_SERVER['HTTP_ORIGIN'] ) ) {
			$origin = sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) );
		}
		return trim( $origin );
	}

	/**
	 * Check whether an Origin header is permitted by the configured CORS allowlist (or matches site origin).
	 * Returns true when no Origin header is present (non-browser MCP clients).
	 *
	 * @param string $origin Raw Origin header value.
	 * @return bool
	 */
	public static function is_origin_allowed( $origin ) {
		$origin = trim( (string) $origin );
		if ( '' === $origin ) {
			return true;
		}
		$normalized_origin = strtolower( self::extract_origin( $origin ) );
		if ( '' === $normalized_origin ) {
			return false;
		}

		$settings        = self::get_settings();
		$allowed_origins = self::parse_list( $settings['cors_allowed_origins'] ?? '' );
		$site_origin     = self::extract_origin( home_url() );
		if ( $site_origin ) {
			$allowed_origins[] = $site_origin;
		}

		foreach ( $allowed_origins as $allowed ) {
			$norm_allowed = strtolower( self::extract_origin( rtrim( $allowed, '/' ) ) );
			if ( '' !== $norm_allowed && $norm_allowed === $normalized_origin ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Filter rest_pre_serve_request (priority 15) to prevent WP core's rest_send_cors_headers()
	 * from reflecting arbitrary Origin headers with Access-Control-Allow-Credentials: true on plugin routes.
	 *
	 * @param bool              $served  Whether the request has already been served.
	 * @param \WP_HTTP_Response $result  Response object.
	 * @param \WP_REST_Request  $request Request object.
	 * @param \WP_REST_Server   $server  Server instance.
	 * @return bool
	 */
	public static function enforce_strict_cors_headers( $served, $result, $request, $server ) {
		unset( $result, $server );
		if ( ! ( $request instanceof \WP_REST_Request ) ) {
			return $served;
		}
		$route  = (string) $request->get_route();
		$prefix = '/' . PRAISONAI_MCP_REST_NAMESPACE;
		if ( $route !== $prefix && 0 !== strpos( $route, $prefix . '/' ) ) {
			return $served;
		}

		$origin = self::get_request_origin( $request );
		if ( '' === $origin ) {
			return $served;
		}

		$allowed = self::is_origin_allowed( $origin );
		if ( ! $allowed ) {
			if ( ! headers_sent() && function_exists( 'header_remove' ) ) {
				header_remove( 'Access-Control-Allow-Origin' );
				header_remove( 'Access-Control-Allow-Credentials' );
				header_remove( 'Access-Control-Expose-Headers' );
				header_remove( 'Access-Control-Allow-Methods' );
				header_remove( 'Access-Control-Allow-Headers' );
			}
			return $served;
		}

		// Strip Allow-Credentials on cross-origin requests so cookies are not sent cross-site.
		$site_origin = strtolower( self::extract_origin( home_url() ) );
		$norm_origin = strtolower( self::extract_origin( $origin ) );
		if ( '' !== $site_origin && $norm_origin !== $site_origin && ! headers_sent() && function_exists( 'header_remove' ) ) {
			header_remove( 'Access-Control-Allow-Credentials' );
		}

		return $served;
	}

	/**
	 * Add MCP protocol headers to WordPress REST allowed CORS headers.
	 *
	 * @param array $allow_headers Existing allowed headers.
	 * @return array
	 */
	public static function filter_allowed_cors_headers( $allow_headers ) {
		$allow_headers = is_array( $allow_headers ) ? $allow_headers : array();
		foreach ( array( 'Mcp-Session-Id', 'MCP-Protocol-Version', 'Accept', 'Last-Event-ID' ) as $hdr ) {
			if ( ! in_array( $hdr, $allow_headers, true ) ) {
				$allow_headers[] = $hdr;
			}
		}
		return $allow_headers;
	}

	/**
	 * Add MCP & RFC 9728 headers to WordPress REST exposed CORS headers.
	 *
	 * @param array $expose_headers Existing exposed headers.
	 * @return array
	 */
	public static function filter_exposed_cors_headers( $expose_headers ) {
		$expose_headers = is_array( $expose_headers ) ? $expose_headers : array();
		foreach ( array( 'Mcp-Session-Id', 'MCP-Protocol-Version', 'WWW-Authenticate', 'X-RateLimit-Limit', 'X-RateLimit-Remaining' ) as $hdr ) {
			if ( ! in_array( $hdr, $expose_headers, true ) ) {
				$expose_headers[] = $hdr;
			}
		}
		return $expose_headers;
	}

	/**
	 * Apply mandatory security & strict CORS headers to a REST response.
	 *
	 * @param \WP_REST_Response     $response  Response object.
	 * @param array                 $rate_info Optional rate limit metadata.
	 * @param \WP_REST_Request|null $request   Optional REST request for Origin inspection.
	 * @return \WP_REST_Response
	 */
	public static function apply_security_headers( $response, $rate_info = array(), $request = null ) {
		$response->header( 'X-Content-Type-Options', 'nosniff' );
		$response->header( 'X-Frame-Options', 'DENY' );
		$response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
		$response->header( 'Pragma', 'no-cache' );
		$response->header( 'Referrer-Policy', 'no-referrer' );
		$response->header( 'Permissions-Policy', 'camera=(), microphone=(), geolocation=()' );

		if ( ! empty( $rate_info ) ) {
			if ( isset( $rate_info['limit'] ) ) {
				$response->header( 'X-RateLimit-Limit', (string) $rate_info['limit'] );
			}
			if ( isset( $rate_info['remaining'] ) ) {
				$response->header( 'X-RateLimit-Remaining', (string) $rate_info['remaining'] );
			}
			if ( isset( $rate_info['retry_after'] ) ) {
				$response->header( 'Retry-After', (string) $rate_info['retry_after'] );
			}
		}

		$origin = self::get_request_origin( $request );
		if ( '' !== $origin ) {
			$response->header( 'Vary', 'Origin' );
			if ( self::is_origin_allowed( $origin ) ) {
				$clean_origin = self::extract_origin( $origin );
				if ( '' !== $clean_origin ) {
					$response->header( 'Access-Control-Allow-Origin', $clean_origin );
					$response->header( 'Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS' );
					$response->header( 'Access-Control-Allow-Headers', 'Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version, Accept, Last-Event-ID' );
					$response->header( 'Access-Control-Expose-Headers', 'Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate, X-RateLimit-Limit, X-RateLimit-Remaining' );
				}
			}
		}

		return $response;
	}

	/**
	 * Emit raw HTTP security, rate-limit, and validated CORS headers (for well-known early handlers).
	 *
	 * @param array  $rate_info     Optional rate limit metadata.
	 * @param string $cache_control Cache-Control header value.
	 */
	public static function send_raw_security_headers( $rate_info = array(), $cache_control = 'no-store, no-cache, must-revalidate, max-age=0' ) {
		if ( headers_sent() ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: DENY' );
		header( 'Cache-Control: ' . $cache_control );
		if ( 0 === strpos( $cache_control, 'no-store' ) ) {
			header( 'Pragma: no-cache' );
		}
		header( 'Referrer-Policy: no-referrer' );
		header( 'Permissions-Policy: camera=(), microphone=(), geolocation=()' );

		if ( ! empty( $rate_info ) ) {
			if ( isset( $rate_info['limit'] ) ) {
				header( 'X-RateLimit-Limit: ' . (int) $rate_info['limit'] );
			}
			if ( isset( $rate_info['remaining'] ) ) {
				header( 'X-RateLimit-Remaining: ' . (int) $rate_info['remaining'] );
			}
			if ( isset( $rate_info['retry_after'] ) ) {
				header( 'Retry-After: ' . (int) $rate_info['retry_after'] );
			}
		}

		$origin = self::get_request_origin();
		if ( '' !== $origin ) {
			header( 'Vary: Origin' );
			if ( self::is_origin_allowed( $origin ) ) {
				$clean_origin = self::extract_origin( $origin );
				if ( '' !== $clean_origin ) {
					header( 'Access-Control-Allow-Origin: ' . $clean_origin );
					header( 'Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS' );
					header( 'Access-Control-Allow-Headers: Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version, Accept, Last-Event-ID' );
					header( 'Access-Control-Expose-Headers: Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate, X-RateLimit-Limit, X-RateLimit-Remaining' );
				}
			}
		}
	}

	/**
	 * Validate an outbound URL to prevent SSRF (blocks non-HTTP(S), userinfo, non-standard IPv4,
	 * unauthorized ports, and private/reserved/CGNAT/multicast/NAT64 IPs).
	 *
	 * @param string $url           Target URL.
	 * @param bool   $require_https Require HTTPS scheme.
	 * @return true|\WP_Error
	 */
	public static function validate_external_url( $url, $require_https = true ) {
		$url = trim( (string) $url );
		if ( '' === $url || preg_match( '/[\x00-\x1f\x7f]/', $url ) || ! filter_var( $url, FILTER_VALIDATE_URL ) ) {
			return new \WP_Error( 'praisonai_mcp_invalid_url', __( 'Invalid URL.', 'praisonai-mcp' ) );
		}

		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) ) {
			return new \WP_Error( 'praisonai_mcp_invalid_url', __( 'Invalid URL.', 'praisonai-mcp' ) );
		}

		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return new \WP_Error( 'praisonai_mcp_ssrf_userinfo', __( 'URLs with embedded credentials are not permitted.', 'praisonai-mcp' ) );
		}

		$scheme = strtolower( (string) ( $parts['scheme'] ?? '' ) );
		if ( $require_https && 'https' !== $scheme ) {
			return new \WP_Error( 'praisonai_mcp_https_required', __( 'HTTPS URL is required.', 'praisonai-mcp' ) );
		}
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return new \WP_Error( 'praisonai_mcp_invalid_scheme', __( 'Only HTTP/HTTPS URLs are permitted.', 'praisonai-mcp' ) );
		}

		if ( isset( $parts['port'] ) ) {
			$port          = (int) $parts['port'];
			$allowed_ports = $require_https ? array( 443 ) : array( 80, 443 );
			if ( ! in_array( $port, $allowed_ports, true ) ) {
				return new \WP_Error( 'praisonai_mcp_ssrf_port', __( 'Blocked non-standard outbound port.', 'praisonai-mcp' ) );
			}
		}

		$raw_host = strtolower( (string) ( $parts['host'] ?? '' ) );
		// Strip IPv6 brackets and trailing DNS root dot(s).
		if ( '' !== $raw_host && '[' === $raw_host[0] && ']' === substr( $raw_host, -1 ) ) {
			$raw_host = substr( $raw_host, 1, -1 );
		}
		$host = rtrim( $raw_host, '.' );

		if (
			'' === $host
			|| in_array( $host, array( 'localhost', '127.0.0.1', '::1', '0.0.0.0', 'metadata.google.internal', 'metadata.goog' ), true )
			|| '.localhost' === substr( $host, -10 )
		) {
			return new \WP_Error( 'praisonai_mcp_ssrf_blocked', __( 'Blocked internal or loopback host.', 'praisonai-mcp' ) );
		}

		// Reject non-standard IPv4 notations (e.g., 127.1, 0x7f000001, 0177.0.0.1, integer IPs).
		$is_ip = false !== filter_var( $host, FILTER_VALIDATE_IP );
		if ( ! $is_ip ) {
			if (
				false !== @ip2long( $host ) // phpcs:ignore WordPress.PHP.NoSilencedErrors
				|| preg_match( '/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$/i', $host )
			) {
				return new \WP_Error( 'praisonai_mcp_ssrf_blocked', __( 'Non-standard IP address format is blocked.', 'praisonai-mcp' ) );
			}
		}

		$ips = array();
		if ( $is_ip ) {
			$ips[] = $host;
		} else {
			if ( function_exists( 'dns_get_record' ) ) {
				$a_records = @dns_get_record( $host, DNS_A ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				if ( is_array( $a_records ) ) {
					foreach ( $a_records as $rec ) {
						if ( ! empty( $rec['ip'] ) ) {
							$ips[] = $rec['ip'];
						}
					}
				}
				$aaaa_records = @dns_get_record( $host, DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				if ( is_array( $aaaa_records ) ) {
					foreach ( $aaaa_records as $rec ) {
						if ( ! empty( $rec['ipv6'] ) ) {
							$ips[] = $rec['ipv6'];
						}
					}
				}
			}
			if ( empty( $ips ) ) {
				$resolved = @gethostbynamel( $host ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				if ( is_array( $resolved ) ) {
					$ips = $resolved;
				}
			}
		}

		$ips = array_values( array_unique( $ips ) );
		if ( empty( $ips ) ) {
			return new \WP_Error( 'praisonai_mcp_ssrf_unresolvable', __( 'Could not resolve external host.', 'praisonai-mcp' ) );
		}

		foreach ( $ips as $ip ) {
			if ( self::is_blocked_ssrf_ip( $ip ) ) {
				return new \WP_Error( 'praisonai_mcp_ssrf_private_ip', __( 'Blocked private or reserved IP address.', 'praisonai-mcp' ) );
			}
		}

		return true;
	}

	/**
	 * Determine whether an IPv4/IPv6 address falls within private, loopback, link-local,
	 * CGNAT, multicast, NAT64, or reserved ranges.
	 *
	 * @param string $ip Resolved IP address.
	 * @return bool True if blocked.
	 */
	private static function is_blocked_ssrf_ip( $ip ) {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return true;
		}

		$blocked_cidrs = array(
			'0.0.0.0/8',
			'100.64.0.0/10',
			'169.254.0.0/16',
			'127.0.0.0/8',
			'224.0.0.0/4',
			'240.0.0.0/4',
			'::/128',
			'::1/128',
			'::ffff:0:0/96',
			'64:ff9b::/96',
			'64:ff9b:1::/48',
			'2001::/32',
			'2002::/16',
			'fc00::/7',
			'fe80::/10',
			'ff00::/8',
		);

		foreach ( $blocked_cidrs as $cidr ) {
			if ( self::ip_matches_cidr( $ip, $cidr ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Extract scheme + host (+ optional port) origin from a URL.
	 *
	 * @param string $url URL.
	 * @return string
	 */
	public static function extract_origin( $url ) {
		$parts = wp_parse_url( $url );
		if ( empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}
		$origin = $parts['scheme'] . '://' . $parts['host'];
		if ( ! empty( $parts['port'] ) ) {
			$origin .= ':' . $parts['port'];
		}
		return $origin;
	}

	/**
	 * Parse newline- or comma-separated settings lists.
	 *
	 * @param string $raw Raw list string.
	 * @return array
	 */
	public static function parse_list( $raw ) {
		$items = preg_split( '/[\r\n,]+/', (string) $raw );
		$clean = array();
		foreach ( $items as $item ) {
			$item = trim( $item );
			if ( '' !== $item ) {
				$clean[] = $item;
			}
		}
		return $clean;
	}
}
