<?php
/**
 * Outbound Data Loss Prevention (DLP) & PII/Secret Masking Engine.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Recursively masks PII and sensitive secrets before responses are sent to AI clients or written to logs.
 */
class DLP {

	/**
	 * Sensitive field keys whose values must always be completely redacted.
	 *
	 * @var array
	 */
	private static $sensitive_keys = array(
		'password',
		'user_pass',
		'pass',
		'secret',
		'client_secret',
		'api_key',
		'apikey',
		'access_token',
		'refresh_token',
		'authorization',
		'auth_key',
		'secure_auth_key',
		'logged_in_key',
		'nonce_key',
		'auth_salt',
		'secure_auth_salt',
		'logged_in_salt',
		'nonce_salt',
		'private_key',
		'credit_card',
		'card_number',
		'cvv',
		'ssn',
		'cookie',
		'credential',
		'salt',
	);

	/**
	 * Recursively sanitize/mask any payload (array, object, or string).
	 *
	 * @param mixed $data        Outbound payload.
	 * @param bool  $force       Force masking even if global DLP setting is toggled off (used for audit logs).
	 * @param array $settings    Optional settings override.
	 * @return mixed
	 */
	public static function mask_payload( $data, $force = false, $settings = null ) {
		if ( $data instanceof \WP_Error ) {
			return $data;
		}

		$settings = is_array( $settings ) ? $settings : Security::get_settings();
		if ( ! $force && empty( $settings['dlp_enabled'] ) ) {
			return $data;
		}

		if ( is_array( $data ) ) {
			$out = array();
			foreach ( $data as $key => $value ) {
				if ( is_string( $key ) && self::is_sensitive_key( $key ) ) {
					$out[ $key ] = '[REDACTED]';
				} else {
					$out[ $key ] = self::mask_payload( $value, $force, $settings );
				}
			}
			return $out;
		}

		if ( is_object( $data ) ) {
			$vars = get_object_vars( $data );
			return self::mask_payload( $vars, $force, $settings );
		}

		if ( is_string( $data ) ) {
			return self::mask_string( $data, $force, $settings );
		}

		return $data;
	}

	/**
	 * Mask PII and secrets inside a string value.
	 *
	 * @param string $text     Input text.
	 * @param bool   $force    Force secret, card, and SSN redaction.
	 * @param array  $settings Settings array.
	 * @return string
	 */
	public static function mask_string( $text, $force = false, $settings = null ) {
		$text     = (string) $text;
		$settings = is_array( $settings ) ? $settings : Security::get_settings();

		// 1. Always mask known secret/token patterns when enabled or forced.
		if ( $force || ! empty( $settings['dlp_mask_secrets'] ) ) {
			// OpenAI / Stripe / GitHub / Google / Slack / AWS / PraisonAI MCP tokens.
			$replaced = preg_replace(
				'/\b(sk-[A-Za-z0-9_\-]{16,}|pk_live_[A-Za-z0-9]{16,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gh[ousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z\-]{10,}|AKIA[0-9A-Z]{16}|pmcp_(?:at|rt|pat)_[A-Za-z0-9_\-]{16,})\b/',
				'[REDACTED_SECRET]',
				$text
			);
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}

			// JWTs (header.payload.signature).
			$replaced = preg_replace(
				'/\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b/',
				'[REDACTED_JWT]',
				$text
			);
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}

			// Bearer headers.
			$replaced = preg_replace( '/\bBearer\s+[A-Za-z0-9\-._~+\/]+=*/i', 'Bearer [REDACTED]', $text );
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}

			// Basic auth headers.
			$replaced = preg_replace( '/\bBasic\s+[A-Za-z0-9+\/]{8,}={0,2}\b/i', 'Basic [REDACTED]', $text );
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}

			// Database DSN credentials (scheme://user:pass@host).
			$replaced = preg_replace(
				'/\b((?:mysql|mysqli|pgsql|postgres|postgresql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlsrv):\/\/[^:\/\s@]+:)([^@\s\/]+)(@)/i',
				'$1[REDACTED]$3',
				$text
			);
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}

			// Private key blocks.
			$replaced = preg_replace( '/-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----/', '[REDACTED_PRIVATE_KEY]', $text );
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}
		}

		// 2. Credit card numbers (13-19 digits with optional spaces/dashes, preserving last 4 digits).
		if ( $force || ! empty( $settings['dlp_mask_cards'] ) ) {
			$replaced = preg_replace_callback(
				'/\b(?:\d[ -]*?){13,19}\b/',
				static function ( $m ) {
					$digits = preg_replace( '/\D/', '', $m[0] );
					if ( is_string( $digits ) && strlen( $digits ) >= 13 && strlen( $digits ) <= 19 && self::luhn_valid( $digits ) ) {
						return '****-****-****-' . substr( $digits, -4 );
					}
					return $m[0];
				},
				$text
			);
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}
		}

		// 3. US SSNs (XXX-XX-XXXX).
		if ( $force || ! empty( $settings['dlp_mask_ssn'] ) ) {
			$replaced = preg_replace( '/\b\d{3}-\d{2}-(\d{4})\b/', '***-**-$1', $text );
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}
		}

		// 4. Email addresses (j***@domain.com).
		if ( ! empty( $settings['dlp_mask_emails'] ) ) {
			$replaced = preg_replace_callback(
				'/\b([A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]*)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b/',
				static function ( $m ) {
					return $m[1] . '***@' . $m[3];
				},
				$text
			);
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}
		}

		// 5. Phone numbers (preserving last 4 digits).
		if ( ! empty( $settings['dlp_mask_phones'] ) ) {
			$replaced = preg_replace_callback(
				'/(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-](\d{4})(?!\w)/',
				static function ( $m ) {
					return '***-***-' . $m[1];
				},
				$text
			);
			if ( is_string( $replaced ) ) {
				$text = $replaced;
			}
		}

		return $text;
	}

	/**
	 * Check if an associative array key name is sensitive.
	 *
	 * @param string $key Key name.
	 * @return bool
	 */
	private static function is_sensitive_key( $key ) {
		$lower = strtolower( (string) $key );
		if ( in_array( $lower, self::$sensitive_keys, true ) ) {
			return true;
		}
		if (
			false !== strpos( $lower, 'secret' )
			|| false !== strpos( $lower, 'password' )
			|| false !== strpos( $lower, 'cookie' )
			|| false !== strpos( $lower, 'credential' )
			|| false !== strpos( $lower, 'salt' )
			|| ( false !== strpos( $lower, 'token' ) && 'token_prefix' !== $lower )
		) {
			return true;
		}
		return false;
	}

	/**
	 * Luhn checksum validation to prevent false-positive masking on long IDs/timestamps.
	 *
	 * @param string $digits Numeric string.
	 * @return bool
	 */
	private static function luhn_valid( $digits ) {
		$sum    = 0;
		$double = false;
		for ( $i = strlen( $digits ) - 1; $i >= 0; $i-- ) {
			$n = (int) $digits[ $i ];
			if ( $double ) {
				$n *= 2;
				if ( $n > 9 ) {
					$n -= 9;
				}
			}
			$sum   += $n;
			$double = ! $double;
		}
		return ( 0 === $sum % 10 );
	}
}
