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
	 * Retrieve plugin settings merged with defaults.
	 *
	 * @return array
	 */
	public static function get_settings() {
		$saved = get_option( 'praisonai_mcp_settings', array() );
		return wp_parse_args( is_array( $saved ) ? $saved : array(), Installer::get_default_settings() );
	}

	/**
	 * Generate a cryptographically secure URL-safe random token.
	 *
	 * @param int $bytes Entropy byte length (default 32 bytes = 256 bits).
	 * @return string
	 */
	public static function generate_token( $bytes = 32 ) {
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
		update_option( 'praisonai_mcp_signing_key', $generated, false );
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
		$settings    = self::get_settings();
		$max         = max( 3, (int) ( $settings['brute_force_max_attempts'] ?? 10 ) );
		$lock_mins   = max( 1, (int) ( $settings['brute_force_lockout_minutes'] ?? 15 ) );
		$ip          = $ip ? $ip : self::get_client_ip();
		$count_key   = 'praisonai_mcp_bf_cnt_' . md5( $ip );
		$lock_key    = 'praisonai_mcp_bf_lock_' . md5( $ip );
		$failures    = (int) get_transient( $count_key ) + 1;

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
				'tip'    => __( 'Pauses destructive actions like deletions, role changes, and refunds for admin approval.', 'praisonai-mcp' ),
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
				'label'  => __( 'Safe Defaults (CIMD & Abilities Export Off)', 'praisonai-mcp' ),
				'passed' => empty( $settings['oauth_allow_cimd'] ) && empty( $settings['abilities_bridge_export_enabled'] ),
				'weight' => 5,
				'tip'    => __( 'Keeps optional CIMD fetches and Abilities export disabled unless explicitly enabled.', 'praisonai-mcp' ),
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
		$cidr = trim( (string) $cidr );
		if ( '' === $cidr ) {
			return false;
		}
		if ( false === strpos( $cidr, '/' ) ) {
			return $ip === $cidr;
		}
		list( $subnet, $bits ) = explode( '/', $cidr, 2 );
		$ip_bin     = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$subnet_bin = @inet_pton( $subnet ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $ip_bin || false === $subnet_bin || strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			return false;
		}
		$max_bits = strlen( $ip_bin ) * 8;
		$bits     = (int) $bits;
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
	 * @param string $identifier Client ID, user ID, or IP.
	 * @param int    $limit_rpm  Optional custom RPM override.
	 * @return array|\WP_Error Rate limit metadata on success, WP_Error (429) if exceeded.
	 */
	public static function check_rate_limit( $identifier, $limit_rpm = null ) {
		$settings = self::get_settings();
		$limit    = null !== $limit_rpm ? max( 1, (int) $limit_rpm ) : max( 1, (int) ( $settings['rate_limit_rpm'] ?? 60 ) );

		$window_start = (int) ( floor( time() / 60 ) * 60 );
		$key          = 'praisonai_mcp_rl_' . md5( $identifier . '_' . $window_start );
		$count        = (int) get_transient( $key );

		if ( $count >= $limit ) {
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

		set_transient( $key, $count + 1, 65 );

		return array(
			'limit'     => $limit,
			'remaining' => max( 0, $limit - ( $count + 1 ) ),
			'reset'     => $window_start + 60,
		);
	}

	/**
	 * Apply mandatory security & strict CORS headers to a REST response.
	 *
	 * @param \WP_REST_Response $response  Response object.
	 * @param array             $rate_info Optional rate limit metadata.
	 * @return \WP_REST_Response
	 */
	public static function apply_security_headers( $response, $rate_info = array() ) {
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

		$origin = isset( $_SERVER['HTTP_ORIGIN'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) : '';
		if ( $origin ) {
			$settings        = self::get_settings();
			$allowed_origins = self::parse_list( $settings['cors_allowed_origins'] ?? '' );
			$site_origin     = self::extract_origin( home_url() );
			if ( $site_origin ) {
				$allowed_origins[] = $site_origin;
			}
			foreach ( $allowed_origins as $allowed ) {
				if ( rtrim( $allowed, '/' ) === rtrim( $origin, '/' ) ) {
					$response->header( 'Access-Control-Allow-Origin', rtrim( $origin, '/' ) );
					$response->header( 'Vary', 'Origin' );
					$response->header( 'Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS' );
					$response->header( 'Access-Control-Allow-Headers', 'Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version, Accept' );
					$response->header( 'Access-Control-Expose-Headers', 'Mcp-Session-Id, WWW-Authenticate, X-RateLimit-Limit, X-RateLimit-Remaining' );
					break;
				}
			}
		}

		return $response;
	}

	/**
	 * Validate an outbound URL to prevent SSRF (blocks non-HTTP(S), private & loopback IPs).
	 *
	 * @param string $url           Target URL.
	 * @param bool   $require_https Require HTTPS scheme.
	 * @return true|\WP_Error
	 */
	public static function validate_external_url( $url, $require_https = true ) {
		$url = trim( (string) $url );
		if ( '' === $url || ! filter_var( $url, FILTER_VALIDATE_URL ) ) {
			return new \WP_Error( 'praisonai_mcp_invalid_url', __( 'Invalid URL.', 'praisonai-mcp' ) );
		}

		$parts  = wp_parse_url( $url );
		$scheme = strtolower( $parts['scheme'] ?? '' );
		$host   = strtolower( $parts['host'] ?? '' );

		if ( $require_https && 'https' !== $scheme ) {
			return new \WP_Error( 'praisonai_mcp_https_required', __( 'HTTPS URL is required.', 'praisonai-mcp' ) );
		}
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return new \WP_Error( 'praisonai_mcp_invalid_scheme', __( 'Only HTTP/HTTPS URLs are permitted.', 'praisonai-mcp' ) );
		}
		if ( '' === $host || in_array( $host, array( 'localhost', '127.0.0.1', '::1', '0.0.0.0', 'metadata.google.internal' ), true ) ) {
			return new \WP_Error( 'praisonai_mcp_ssrf_blocked', __( 'Blocked internal or loopback host.', 'praisonai-mcp' ) );
		}

		$ips = array();
		if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
			$ips[] = $host;
		} else {
			$resolved = gethostbynamel( $host );
			if ( is_array( $resolved ) ) {
				$ips = $resolved;
			}
		}

		foreach ( $ips as $ip ) {
			if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
				return new \WP_Error( 'praisonai_mcp_ssrf_private_ip', __( 'Blocked private or reserved IP address.', 'praisonai-mcp' ) );
			}
		}

		return true;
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
