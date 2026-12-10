<?php
/**
 * Human-in-the-Loop (HITL) Approval Queue for high-risk MCP tool executions.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manages pending, approved, and rejected high-risk tool executions.
 */
class Approvals {

	/**
	 * Queue a high-risk tool invocation for human review.
	 *
	 * @param array  $auth      Auth context.
	 * @param string $tool_name Tool name.
	 * @param array  $arguments Tool arguments.
	 * @return array|\WP_Error Approval record summary.
	 */
	public static function create_request( $auth, $tool_name, $arguments ) {
		global $wpdb;

		$settings   = Security::get_settings();
		$hours      = max( 1, (int) ( $settings['hitl_expiry_hours'] ?? 24 ) );
		$uuid       = Security::generate_uuid();
		$expires_at = gmdate( 'Y-m-d H:i:s', time() + ( $hours * HOUR_IN_SECONDS ) );
		$table      = $wpdb->prefix . 'praisonai_mcp_approvals';
		$now        = current_time( 'mysql', true );

		self::normalize_stale_rows();

		// Cap active pending approval queue to prevent unbounded DB growth.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$pending_count = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE status = %s AND expires_at >= %s',
				$table,
				'pending',
				$now
			)
		);
		if ( $pending_count >= 200 ) {
			return new \WP_Error(
				'approval_queue_full',
				__( 'Pending HITL approval queue is full (maximum 200 pending requests). Review or reject existing requests first.', 'praisonai-mcp' )
			);
		}

		$stored_arguments                      = is_array( $arguments ) ? $arguments : array();
		$stored_arguments['_pmcp_auth_scopes'] = array_values( array_unique( (array) ( $auth['scopes'] ?? array() ) ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$inserted = $wpdb->insert(
			$table,
			array(
				'approval_uuid'  => $uuid,
				'user_id'        => absint( $auth['user_id'] ?? 0 ),
				'client_id'      => sanitize_text_field( $auth['client_id'] ?? '' ),
				'tool_name'      => sanitize_text_field( $tool_name ),
				'arguments_json' => wp_json_encode( $stored_arguments ),
				'status'         => 'pending',
				'expires_at'     => $expires_at,
				'created_at'     => $now,
			),
			array( '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s' )
		);

		if ( false === $inserted ) {
			return new \WP_Error( 'db_error', __( 'Failed to queue HITL approval request.', 'praisonai-mcp' ) );
		}

		$review_url = admin_url( 'admin.php?page=praisonai-mcp&tab=approvals' );

		if ( ! empty( $settings['hitl_notify_email'] ) && function_exists( 'wp_mail' ) ) {
			$admin_email = get_option( 'admin_email' );
			if ( is_email( $admin_email ) ) {
				wp_mail(
					$admin_email,
					sprintf( '[PraisonAI MCP] Approval Required: %s', $tool_name ),
					sprintf(
						"An AI agent (%s) requested execution of high-risk MCP tool \"%s\".\n\nApproval ID: %s\nExpires: %s UTC\nReview & Approve/Reject: %s\n",
						sanitize_text_field( $auth['client_id'] ?? 'unknown' ),
						$tool_name,
						$uuid,
						$expires_at,
						$review_url
					)
				);
			}
		}

		return array(
			'approval_required' => true,
			'approval_id'       => $uuid,
			'tool_name'         => $tool_name,
			'status'            => 'pending',
			'expires_at'        => $expires_at,
			'review_url'        => $review_url,
			'message'           => __( 'This high-risk action requires administrator approval in WordPress Admin before execution. Poll approval_get_status with the approval_id.', 'praisonai-mcp' ),
		);
	}

	/**
	 * Transition stale executing rows (>15m or expired) to failed and expired pending rows to expired.
	 *
	 * @param \wpdb|null $wpdb Optional wpdb instance override.
	 */
	public static function normalize_stale_rows( $wpdb = null ) {
		if ( null === $wpdb ) {
			$wpdb = $GLOBALS['wpdb'] ?? null;
		}
		if ( ! $wpdb ) {
			return;
		}

		$table  = $wpdb->prefix . 'praisonai_mcp_approvals';
		$now    = current_time( 'mysql', true );
		$now_ts = strtotime( $now . ' UTC' );
		if ( false === $now_ts ) {
			$now_ts = time();
		}
		$stale_cutoff = gmdate( 'Y-m-d H:i:s', $now_ts - 900 );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET status = %s, result_json = %s, review_note = CASE WHEN review_note IS NULL OR review_note = %s THEN %s ELSE CONCAT(review_note, %s) END WHERE status = %s AND ( expires_at < %s OR ( reviewed_at IS NOT NULL AND reviewed_at < %s ) OR ( reviewed_at IS NULL AND created_at < %s ) )',
				$table,
				'failed',
				wp_json_encode( array( 'error' => 'Execution timed out or terminated unexpectedly.' ) ),
				'',
				'Execution interrupted or timed out after 15 minutes.',
				' [Execution interrupted or timed out after 15 minutes.]',
				'executing',
				$now,
				$stale_cutoff,
				$stale_cutoff
			)
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET status = %s WHERE status = %s AND expires_at < %s',
				$table,
				'expired',
				'pending',
				$now
			)
		);
	}

	/**
	 * Fetch an approval request by UUID.
	 *
	 * @param string $uuid Approval UUID.
	 * @return array|null
	 */
	public static function get_by_uuid( $uuid ) {
		global $wpdb;
		$table = $wpdb->prefix . 'praisonai_mcp_approvals';

		self::normalize_stale_rows();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE approval_uuid = %s LIMIT %d',
				$table,
				sanitize_text_field( $uuid ),
				1
			),
			ARRAY_A
		);
		if ( ! $row ) {
			return null;
		}
		if ( 'executing' === $row['status'] && ! empty( $row['reviewed_at'] ) && strtotime( $row['reviewed_at'] . ' UTC' ) < ( time() - 900 ) ) {
			$row['status'] = 'failed';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->update(
				$table,
				array(
					'status'      => 'failed',
					'result_json' => wp_json_encode( array( 'error' => 'Execution timed out or terminated unexpectedly.' ) ),
				),
				array(
					'id'     => (int) $row['id'],
					'status' => 'executing',
				),
				array( '%s', '%s' ),
				array( '%d', '%s' )
			);
		}
		if ( 'pending' === $row['status'] && ! empty( $row['expires_at'] ) && strtotime( $row['expires_at'] . ' UTC' ) < time() ) {
			$row['status'] = 'expired';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->update(
				$table,
				array( 'status' => 'expired' ),
				array(
					'id'     => (int) $row['id'],
					'status' => 'pending',
				),
				array( '%s' ),
				array( '%d', '%s' )
			);
		}
		return $row;
	}

	/**
	 * List recent approval requests.
	 *
	 * @param string $status Optional status filter ('pending', 'executing', 'approved', 'rejected', 'expired', 'failed', '').
	 * @param int    $limit  Max rows.
	 * @return array
	 */
	public static function list_requests( $status = '', $limit = 50 ) {
		global $wpdb;
		$table = $wpdb->prefix . 'praisonai_mcp_approvals';
		$limit = min( 200, max( 1, (int) $limit ) );

		self::normalize_stale_rows();

		if ( '' !== $status ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$rows = (array) $wpdb->get_results(
				$wpdb->prepare(
					'SELECT * FROM %i WHERE status = %s ORDER BY id DESC LIMIT %d',
					$table,
					sanitize_key( $status ),
					$limit
				),
				ARRAY_A
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$rows = (array) $wpdb->get_results(
				$wpdb->prepare(
					'SELECT * FROM %i ORDER BY id DESC LIMIT %d',
					$table,
					$limit
				),
				ARRAY_A
			);
		}

		$now_ts = time();
		foreach ( $rows as &$row ) {
			if ( 'executing' === ( $row['status'] ?? '' ) && ! empty( $row['reviewed_at'] ) && strtotime( $row['reviewed_at'] . ' UTC' ) < ( $now_ts - 900 ) ) {
				$row['status'] = 'failed';
			} elseif ( 'pending' === ( $row['status'] ?? '' ) && ! empty( $row['expires_at'] ) && strtotime( $row['expires_at'] . ' UTC' ) < $now_ts ) {
				$row['status'] = 'expired';
			}
		}
		unset( $row );

		return $rows;
	}

	/**
	 * Approve and execute a pending HITL request atomically.
	 *
	 * @param string $uuid        Approval UUID.
	 * @param int    $reviewer_id Reviewing admin user ID.
	 * @param string $note        Optional review note.
	 * @return array|\WP_Error Execution result.
	 */
	public static function approve_and_execute( $uuid, $reviewer_id, $note = '' ) {
		global $wpdb;

		if ( ! user_can( (int) $reviewer_id, 'manage_options' ) ) {
			return new \WP_Error( 'forbidden', __( 'Only a site administrator may approve HITL requests.', 'praisonai-mcp' ) );
		}

		$row = self::get_by_uuid( $uuid );
		if ( ! $row ) {
			return new \WP_Error( 'not_found', __( 'Approval request not found.', 'praisonai-mcp' ) );
		}
		if ( 'pending' !== $row['status'] || ( ! empty( $row['expires_at'] ) && strtotime( $row['expires_at'] . ' UTC' ) < time() ) ) {
			return new \WP_Error( 'invalid_state', __( 'Approval request is no longer pending.', 'praisonai-mcp' ) );
		}

		$arguments = json_decode( (string) $row['arguments_json'], true );
		if ( ! is_array( $arguments ) ) {
			$arguments = array();
		}
		$scopes = array();
		if ( isset( $arguments['_pmcp_auth_scopes'] ) && is_array( $arguments['_pmcp_auth_scopes'] ) ) {
			$scopes = $arguments['_pmcp_auth_scopes'];
		}
		unset( $arguments['_pmcp_auth_scopes'] );

		$auth = array(
			'user_id'   => (int) $row['user_id'],
			'client_id' => $row['client_id'],
			'scopes'    => $scopes ? $scopes : array( 'mcp:read' ),
			'auth_type' => 'hitl_approved',
		);

		$tools = Plugin::instance()->mcp_server()->get_all_tools();
		$tool  = $tools[ $row['tool_name'] ] ?? null;
		if ( ! $tool ) {
			return new \WP_Error( 'unknown_tool', __( 'Tool is no longer registered.', 'praisonai-mcp' ) );
		}

		// Validate RBAC and Prompt Guard BEFORE atomically claiming the row.
		$allowed = RBAC::can_execute_tool( $tool, $auth );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}

		$guard = Prompt_Guard::inspect_arguments( $row['tool_name'], $arguments );
		if ( is_wp_error( $guard ) ) {
			return $guard;
		}

		$table      = $wpdb->prefix . 'praisonai_mcp_approvals';
		$now        = current_time( 'mysql', true );
		$clean_note = sanitize_text_field( $note );
		$row_id     = (int) $row['id'];

		// Atomically claim the pending request so concurrent reviewers cannot double-execute.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$claimed = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET status = %s, reviewed_by = %d, review_note = %s, reviewed_at = %s WHERE id = %d AND status = %s AND expires_at >= %s',
				$table,
				'executing',
				absint( $reviewer_id ),
				$clean_note,
				$now,
				$row_id,
				'pending',
				$now
			)
		);
		if ( false === $claimed || 1 !== (int) $wpdb->rows_affected ) {
			return new \WP_Error( 'already_processed', __( 'Approval request was already processed or expired.', 'praisonai-mcp' ) );
		}

		// Shutdown fallback ensures fatal errors/timeouts never leave the row stuck in executing.
		$exec_state = (object) array( 'finished' => false );
		register_shutdown_function(
			static function () use ( $exec_state, $row_id, $table ) {
				if ( $exec_state->finished ) {
					return;
				}
				global $wpdb;
				if ( ! $wpdb ) {
					return;
				}
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->query(
					$wpdb->prepare(
						'UPDATE %i SET status = %s, result_json = %s, reviewed_at = %s WHERE id = %d AND status = %s',
						$table,
						'failed',
						wp_json_encode( array( 'error' => 'Execution terminated unexpectedly before completion.' ) ),
						current_time( 'mysql', true ),
						$row_id,
						'executing'
					)
				);
			}
		);

		$prev_user = get_current_user_id();
		$started   = microtime( true );
		try {
			wp_set_current_user( (int) $row['user_id'] );
			$result = Plugin::instance()->mcp_server()->execute_tool_bypass_hitl( $row['tool_name'], $arguments, $auth );
		} catch ( \Throwable $e ) {
			$result = new \WP_Error( 'hitl_execution_exception', __( 'Approved tool execution failed due to an internal error.', 'praisonai-mcp' ) );
		} finally {
			wp_set_current_user( $prev_user );
		}

		$duration_ms  = (int) round( ( microtime( true ) - $started ) * 1000 );
		$is_error     = is_wp_error( $result );
		$status       = $is_error ? 'failed' : 'approved';
		$return_val   = $is_error ? $result : DLP::mask_payload( $result );
		$result_data  = $is_error
			? array( 'error' => DLP::mask_string( $result->get_error_message(), true ) )
			: DLP::mask_payload( $result, true );
		$scrubbed_arg = DLP::mask_payload( $arguments, true );
		$snapshot_id  = ( ! $is_error && is_array( $result ) && isset( $result['_snapshot_id'] ) ) ? absint( $result['_snapshot_id'] ) : 0;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			array(
				'status'         => $status,
				'arguments_json' => wp_json_encode( $scrubbed_arg ),
				'result_json'    => wp_json_encode( $result_data ),
				'reviewed_by'    => absint( $reviewer_id ),
				'review_note'    => $clean_note,
				'reviewed_at'    => current_time( 'mysql', true ),
			),
			array( 'id' => $row_id ),
			array( '%s', '%s', '%s', '%d', '%s', '%s' ),
			array( '%d' )
		);

		$exec_state->finished = true;

		Audit_Log::record(
			array(
				'user_id'       => (int) $row['user_id'],
				'client_id'     => (string) $row['client_id'],
				'method'        => 'hitl/approve',
				'tool_name'     => (string) $row['tool_name'],
				'arguments'     => $arguments,
				'status'        => $is_error ? 'error' : 'approved',
				'error_message' => $is_error ? $result->get_error_message() : '',
				'duration_ms'   => $duration_ms,
				'snapshot_id'   => $snapshot_id,
			)
		);

		return $return_val;
	}

	/**
	 * Reject a pending HITL request atomically.
	 *
	 * @param string $uuid        Approval UUID.
	 * @param int    $reviewer_id Admin user ID.
	 * @param string $note        Optional rejection note.
	 * @return true|\WP_Error
	 */
	public static function reject( $uuid, $reviewer_id, $note = '' ) {
		global $wpdb;

		if ( ! user_can( (int) $reviewer_id, 'manage_options' ) ) {
			return new \WP_Error( 'forbidden', __( 'Only a site administrator may reject HITL requests.', 'praisonai-mcp' ) );
		}

		$row = self::get_by_uuid( $uuid );
		if ( ! $row || 'pending' !== $row['status'] ) {
			return new \WP_Error( 'invalid_state', __( 'Approval request is not pending.', 'praisonai-mcp' ) );
		}

		$arguments = json_decode( (string) $row['arguments_json'], true );
		if ( ! is_array( $arguments ) ) {
			$arguments = array();
		}
		unset( $arguments['_pmcp_auth_scopes'] );
		$scrubbed_arg = DLP::mask_payload( $arguments, true );

		$table = $wpdb->prefix . 'praisonai_mcp_approvals';
		$now   = current_time( 'mysql', true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET status = %s, arguments_json = %s, reviewed_by = %d, review_note = %s, reviewed_at = %s WHERE id = %d AND status = %s AND expires_at >= %s',
				$table,
				'rejected',
				wp_json_encode( $scrubbed_arg ),
				absint( $reviewer_id ),
				sanitize_text_field( $note ),
				$now,
				(int) $row['id'],
				'pending',
				$now
			)
		);
		if ( false === $updated || 1 !== (int) $wpdb->rows_affected ) {
			return new \WP_Error( 'invalid_state', __( 'Approval request is no longer pending.', 'praisonai-mcp' ) );
		}

		Audit_Log::record(
			array(
				'user_id'   => (int) $row['user_id'],
				'client_id' => (string) $row['client_id'],
				'method'    => 'hitl/reject',
				'tool_name' => (string) $row['tool_name'],
				'arguments' => $arguments,
				'status'    => 'rejected',
			)
		);

		return true;
	}
}
