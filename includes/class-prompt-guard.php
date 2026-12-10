<?php
/**
 * Prompt Injection & Payload Guard.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Inspects incoming MCP arguments for prompt injection / dangerous payloads and wraps untrusted user content.
 */
class Prompt_Guard {

	/**
	 * High-confidence prompt injection & payload patterns.
	 *
	 * @var array
	 */
	private static $patterns = array(
		'ignore_instructions' => '/ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)/i',
		'system_override'     => '/(?:^|\n)\s*(?:system|developer)\s*:\s*(?:you\s+are\s+now|override|disregard)/i',
		'jailbreak_marker'    => '/(?:<\s*\|?\s*im_start\s*\|?\s*>|\[SYSTEM\s+OVERRIDE\]|###\s*NEW\s+SYSTEM\s+PROMPT)/i',
		'php_code_injection'  => '/<\?(?:php(?:\b|[\s(\/$;])|=)/i',
		'exfil_instruction'   => '/(?:exfiltrate|send\s+all\s+(?:passwords|secrets|tokens|wp-config)|dump\s+wp_users)/i',
	);

	/**
	 * Inspect incoming tool arguments.
	 *
	 * @param string $tool_name Tool name.
	 * @param array  $arguments Tool arguments.
	 * @return array|\WP_Error Array of warnings on pass, or WP_Error when mode='block' and a pattern triggers.
	 */
	public static function inspect_arguments( $tool_name, $arguments ) {
		$settings = Security::get_settings();
		$mode     = (string) ( $settings['prompt_guard_mode'] ?? 'block' );

		if ( 'off' === $mode ) {
			return array( 'warnings' => array() );
		}

		$findings = array();
		self::scan_recursive( $arguments, '', $findings );

		if ( empty( $findings ) ) {
			return array( 'warnings' => array() );
		}

		if ( 'block' === $mode ) {
			return new \WP_Error(
				'praisonai_mcp_prompt_injection_blocked',
				sprintf(
					/* translators: %s: matched rule names */
					__( 'Request blocked by Prompt Injection Guard (%s).', 'praisonai-mcp' ),
					implode( ', ', array_unique( array_column( $findings, 'rule' ) ) )
				),
				array(
					'status'   => 400,
					'findings' => $findings,
				)
			);
		}

		return array( 'warnings' => $findings );
	}

	/**
	 * Wrap untrusted external content (visitor comments, form entries) so downstream LLMs treat it strictly as data.
	 *
	 * @param string $content Untrusted content.
	 * @param string $source  Source label (e.g., 'wordpress_comment', 'form_entry').
	 * @return string
	 */
	public static function wrap_untrusted_content( $content, $source = 'external_user_content' ) {
		$settings = Security::get_settings();
		if ( empty( $settings['prompt_guard_wrap_untrusted'] ) ) {
			return (string) $content;
		}
		$safe_source = preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) $source );
		if ( ! is_string( $safe_source ) || '' === $safe_source ) {
			$safe_source = 'external_user_content';
		}

		// Neutralize delimiter breakout attempts inside untrusted content.
		$body = (string) $content;
		$san  = preg_replace( '/\[(\/?)UNTRUSTED_DATA\b/i', '[$1UNTRUSTED_DATA_ESCAPED', $body );
		if ( is_string( $san ) ) {
			$body = $san;
		} else {
			$body = str_ireplace(
				array( '[/UNTRUSTED_DATA]', '[UNTRUSTED_DATA' ),
				array( '[/UNTRUSTED_DATA_ESCAPED]', '[UNTRUSTED_DATA_ESCAPED' ),
				$body
			);
		}

		return "[UNTRUSTED_DATA source=\"{$safe_source}\"]\n" . $body . "\n[/UNTRUSTED_DATA]";
	}

	/**
	 * Recursively scan string keys and values in an argument tree.
	 *
	 * @param mixed  $value    Value to scan.
	 * @param string $path     Dot-path for diagnostics.
	 * @param array  $findings Findings accumulator (passed by reference).
	 * @param int    $depth    Current recursion depth.
	 */
	private static function scan_recursive( $value, $path, &$findings, $depth = 0 ) {
		if ( $depth > 16 ) {
			foreach ( $findings as $existing ) {
				if ( isset( $existing['rule'] ) && 'excessive_nesting' === $existing['rule'] ) {
					return;
				}
			}
			$findings[] = array(
				'rule' => 'excessive_nesting',
				'path' => '' === $path ? 'root' : $path,
			);
			return;
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $k => $v ) {
				$next_path = '' === $path ? (string) $k : $path . '.' . $k;
				if ( is_string( $k ) && '' !== $k ) {
					self::scan_string( $k, $next_path . ' (key)', $findings );
				}
				self::scan_recursive( $v, $next_path, $findings, $depth + 1 );
			}
			return;
		}
		if ( is_object( $value ) ) {
			self::scan_recursive( get_object_vars( $value ), $path, $findings, $depth + 1 );
			return;
		}
		if ( ! is_string( $value ) || '' === $value ) {
			return;
		}
		self::scan_string( $value, $path, $findings );
	}

	/**
	 * Match a single string against prompt injection patterns after stripping invisible Unicode format chars.
	 *
	 * @param string $value    String to inspect.
	 * @param string $path     Diagnostic path.
	 * @param array  $findings Findings accumulator (passed by reference).
	 */
	private static function scan_string( $value, $path, &$findings ) {
		$normalized = preg_replace( '/[\p{Cf}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{FEFF}\x{00AD}]+/u', '', $value );
		if ( ! is_string( $normalized ) ) {
			$normalized = $value;
		}

		foreach ( self::$patterns as $rule => $regex ) {
			if ( preg_match( $regex, $normalized ) ) {
				$findings[] = array(
					'rule' => $rule,
					'path' => $path,
				);
			}
		}
	}
}
