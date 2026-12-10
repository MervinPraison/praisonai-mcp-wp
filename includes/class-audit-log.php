<?php
/**
 * Tamper-Evident Cryptographically Hash-Chained Audit Trail & Analytics Logger.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Records every MCP request with an HMAC-SHA256 hash chain linking each record to its predecessor.
 */
class Audit_Log {

	/**
	 * Record an MCP event in the tamper-evident hash-chained audit log.
	 *
	 * @param array $entry Log fields.
	 */
	public static function record( $entry ) {
		global $wpdb;

		$settings = Security::get_settings();
		if ( empty( $settings['audit_log_enabled'] ) ) {
			return;
		}

		$table = $wpdb->prefix . 'praisonai_mcp_audit_logs';

		// Always force secret/PII redaction before persisting to audit logs.
		$safe_args = isset( $entry['arguments'] ) ? DLP::mask_payload( $entry['arguments'], true ) : array();
		$args_json = wp_json_encode( $safe_args );
		if ( is_string( $args_json ) && strlen( $args_json ) > 16384 ) {
			$args_json = substr( $args_json, 0, 16384 ) . '...[truncated]';
		}

		$error_message = sanitize_text_field( (string) ( $entry['error_message'] ?? '' ) );
		if ( '' !== $error_message ) {
			$error_message = DLP::mask_string( $error_message, true );
		}

		$blog_id   = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 1;
		$lock_name = 'pmcp_audit_' . substr( md5( $wpdb->prefix . '_' . $blog_id ), 0, 24 );
		$got_lock  = false;

		// Serialize chain tail read + insert across concurrent requests.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$lock_res = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock_name, 5 ) );
		if ( 1 === (int) $lock_res ) {
			$got_lock = true;
		}

		try {
			// Fetch previous entry_hash to link the tamper-evident chain.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$prev_row  = $wpdb->get_row( $wpdb->prepare( 'SELECT entry_hash FROM %i ORDER BY id DESC LIMIT %d', $table, 1 ), ARRAY_A );
			$prev_hash = ! empty( $prev_row['entry_hash'] ) ? (string) $prev_row['entry_hash'] : str_repeat( '0', 64 );

			$created_at = current_time( 'mysql', true );
			$record     = array(
				'request_id'     => sanitize_text_field( (string) ( $entry['request_id'] ?? '' ) ),
				'user_id'        => absint( $entry['user_id'] ?? 0 ),
				'client_id'      => sanitize_text_field( (string) ( $entry['client_id'] ?? '' ) ),
				'method'         => sanitize_text_field( (string) ( $entry['method'] ?? '' ) ),
				'tool_name'      => sanitize_text_field( (string) ( $entry['tool_name'] ?? '' ) ),
				'arguments_json' => (string) $args_json,
				'status'         => sanitize_key( (string) ( $entry['status'] ?? 'success' ) ),
				'error_message'  => $error_message,
				'ip_address'     => sanitize_text_field( (string) ( $entry['ip_address'] ?? Security::get_client_ip() ) ),
				'duration_ms'    => absint( $entry['duration_ms'] ?? 0 ),
				'snapshot_id'    => absint( $entry['snapshot_id'] ?? 0 ),
				'prev_hash'      => $prev_hash,
				'created_at'     => $created_at,
			);

			$record['entry_hash'] = self::compute_entry_hash( $record );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->insert(
				$table,
				$record,
				array( '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%s' )
			);
		} finally {
			if ( $got_lock ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
			}
		}
	}

	/**
	 * Compute deterministic HMAC-SHA256 hash for an audit log row.
	 *
	 * @param array $row Audit log row fields.
	 * @return string 64-char hex HMAC.
	 */
	public static function compute_entry_hash( $row ) {
		$canonical = implode(
			'|',
			array(
				(string) ( $row['prev_hash'] ?? '' ),
				(string) ( $row['created_at'] ?? '' ),
				(string) (int) ( $row['user_id'] ?? 0 ),
				(string) ( $row['client_id'] ?? '' ),
				(string) ( $row['method'] ?? '' ),
				(string) ( $row['tool_name'] ?? '' ),
				(string) ( $row['status'] ?? '' ),
				hash( 'sha256', (string) ( $row['arguments_json'] ?? '' ) ),
			)
		);
		return hash_hmac( 'sha256', $canonical, Security::get_signing_key() );
	}

	/**
	 * Verify cryptographic integrity of the audit hash chain.
	 *
	 * @param int $limit Number of latest entries to verify.
	 * @return array ['valid' => bool, 'checked' => int, 'broken_id' => int|null]
	 */
	public static function verify_chain_integrity( $limit = 100 ) {
		global $wpdb;

		$table = $wpdb->prefix . 'praisonai_mcp_audit_logs';
		$limit = min( 500, max( 1, absint( $limit ) ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, created_at, user_id, client_id, method, tool_name, status, arguments_json, prev_hash, entry_hash FROM %i ORDER BY id DESC LIMIT %d',
				$table,
				$limit
			),
			ARRAY_A
		);

		if ( empty( $rows ) ) {
			return array(
				'valid'     => true,
				'checked'   => 0,
				'broken_id' => null,
			);
		}

		// Walk oldest -> newest within the sampled window.
		$rows       = array_reverse( $rows );
		$prev_entry = null;

		foreach ( $rows as $row ) {
			if ( empty( $row['entry_hash'] ) || ! is_string( $row['entry_hash'] ) ) {
				return array(
					'valid'     => false,
					'checked'   => count( $rows ),
					'broken_id' => (int) $row['id'],
				);
			}
			$expected = self::compute_entry_hash( $row );
			if ( ! hash_equals( $expected, (string) $row['entry_hash'] ) ) {
				return array(
					'valid'     => false,
					'checked'   => count( $rows ),
					'broken_id' => (int) $row['id'],
				);
			}
			if ( null !== $prev_entry && ! empty( $prev_entry['entry_hash'] ) && ! hash_equals( (string) $prev_entry['entry_hash'], (string) $row['prev_hash'] ) ) {
				return array(
					'valid'     => false,
					'checked'   => count( $rows ),
					'broken_id' => (int) $row['id'],
				);
			}
			$prev_entry = $row;
		}

		return array(
			'valid'     => true,
			'checked'   => count( $rows ),
			'broken_id' => null,
		);
	}

	/**
	 * Query recent audit logs with optional filters.
	 *
	 * @param array $args Filters: status, tool_name, limit, offset.
	 * @return array
	 */
	public static function query( $args = array() ) {
		global $wpdb;

		$table  = $wpdb->prefix . 'praisonai_mcp_audit_logs';
		$limit  = min( 500, max( 1, absint( $args['limit'] ?? 50 ) ) );
		$offset = absint( $args['offset'] ?? 0 );
		$status = sanitize_key( (string) ( $args['status'] ?? '' ) );
		$tool   = sanitize_text_field( (string) ( $args['tool_name'] ?? '' ) );

		if ( '' !== $status && '' !== $tool ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			return (array) $wpdb->get_results(
				$wpdb->prepare(
					'SELECT * FROM %i WHERE status = %s AND tool_name = %s ORDER BY id DESC LIMIT %d OFFSET %d',
					$table,
					$status,
					$tool,
					$limit,
					$offset
				),
				ARRAY_A
			);
		}
		if ( '' !== $status ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			return (array) $wpdb->get_results(
				$wpdb->prepare(
					'SELECT * FROM %i WHERE status = %s ORDER BY id DESC LIMIT %d OFFSET %d',
					$table,
					$status,
					$limit,
					$offset
				),
				ARRAY_A
			);
		}
		if ( '' !== $tool ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			return (array) $wpdb->get_results(
				$wpdb->prepare(
					'SELECT * FROM %i WHERE tool_name = %s ORDER BY id DESC LIMIT %d OFFSET %d',
					$table,
					$tool,
					$limit,
					$offset
				),
				ARRAY_A
			);
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT * FROM %i ORDER BY id DESC LIMIT %d OFFSET %d',
				$table,
				$limit,
				$offset
			),
			ARRAY_A
		);
	}

	/**
	 * Get dashboard analytics summary (last 24h & total).
	 *
	 * @return array
	 */
	public static function get_stats() {
		global $wpdb;

		$table           = $wpdb->prefix . 'praisonai_mcp_audit_logs';
		$approvals_table = $wpdb->prefix . 'praisonai_mcp_approvals';
		$since           = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$total_24h = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE created_at >= %s',
				$table,
				$since
			)
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$denied_24h = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE created_at >= %s AND status IN (%s, %s, %s)',
				$table,
				$since,
				'denied',
				'blocked',
				'rate_limited'
			)
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$pending_hitl = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE status = %s AND expires_at >= %s',
				$approvals_table,
				'pending',
				current_time( 'mysql', true )
			)
		);

		return array(
			'requests_24h' => $total_24h,
			'blocked_24h'  => $denied_24h,
			'pending_hitl' => $pending_hitl,
		);
	}
}
