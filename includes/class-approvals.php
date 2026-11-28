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

		$stored_arguments = is_array( $arguments ) ? $arguments : array();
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
				'created_at'     => current_time( 'mysql', true ),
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
	 * Fetch an approval request by UUID.
	 *
	 * @param string $uuid Approval UUID.
	 * @return array|null
	 */
	public static function get_by_uuid( $uuid ) {
		global $wpdb;
		$table = $wpdb->prefix . 'praisonai_mcp_approvals';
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
		if ( 'pending' === $row['status'] && strtotime( $row['expires_at'] ) < time() ) {
			$row['status'] = 'expired';
		}
		return $row;
	}

	/**
	 * List recent approval requests.
	 *
	 * @param string $status Optional status filter ('pending', 'approved', 'rejected', 'expired', '').
	 * @param int    $limit  Max rows.
	 * @return array
	 */
	public static function list_requests( $status = '', $limit = 50 ) {
		global $wpdb;
		$table = $wpdb->prefix . 'praisonai_mcp_approvals';
		$limit = min( 200, max( 1, (int) $limit ) );

		if ( '' !== $status ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			return (array) $wpdb->get_results(
				$wpdb->prepare(
					'SELECT * FROM %i WHERE status = %s ORDER BY id DESC LIMIT %d',
					$table,
					sanitize_key( $status ),
					$limit
				),
				ARRAY_A
			);
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT * FROM %i ORDER BY id DESC LIMIT %d',
				$table,
				$limit
			),
			ARRAY_A
		);
	}

	/**
	 * Approve and execute a pending HITL request.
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
		if ( 'pending' !== $row['status'] ) {
			return new \WP_Error( 'invalid_state', __( 'Approval request is no longer pending.', 'praisonai-mcp' ) );
		}

		$arguments = json_decode( (string) $row['arguments_json'], true ) ?: array();
		$scopes    = array();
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

		$prev_user = get_current_user_id();
		wp_set_current_user( (int) $row['user_id'] );

		$allowed = RBAC::can_execute_tool( $tool, $auth );
		if ( is_wp_error( $allowed ) ) {
			wp_set_current_user( $prev_user );
			return $allowed;
		}

		$result = Plugin::instance()->mcp_server()->execute_tool_bypass_hitl( $row['tool_name'], $arguments, $auth );
		wp_set_current_user( $prev_user );

		$status      = is_wp_error( $result ) ? 'failed' : 'approved';
		$result_data = is_wp_error( $result )
			? array( 'error' => $result->get_error_message() )
			: $result;

		$table = $wpdb->prefix . 'praisonai_mcp_approvals';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			array(
				'status'      => $status,
				'result_json' => wp_json_encode( DLP::mask_payload( $result_data, true ) ),
				'reviewed_by' => absint( $reviewer_id ),
				'review_note' => sanitize_text_field( $note ),
				'reviewed_at' => current_time( 'mysql', true ),
			),
			array( 'id' => (int) $row['id'] ),
			array( '%s', '%s', '%d', '%s', '%s' ),
			array( '%d' )
		);

		return $result;
	}

	/**
	 * Reject a pending HITL request.
	 *
	 * @param string $uuid        Approval UUID.
	 * @param int    $reviewer_id Admin user ID.
	 * @param string $note        Optional rejection note.
	 * @return true|\WP_Error
	 */
	public static function reject( $uuid, $reviewer_id, $note = '' ) {
		global $wpdb;

		$row = self::get_by_uuid( $uuid );
		if ( ! $row || 'pending' !== $row['status'] ) {
			return new \WP_Error( 'invalid_state', __( 'Approval request is not pending.', 'praisonai-mcp' ) );
		}

		$table = $wpdb->prefix . 'praisonai_mcp_approvals';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			array(
				'status'      => 'rejected',
				'reviewed_by' => absint( $reviewer_id ),
				'review_note' => sanitize_text_field( $note ),
				'reviewed_at' => current_time( 'mysql', true ),
			),
			array( 'id' => (int) $row['id'] ),
			array( '%s', '%d', '%s', '%s' ),
			array( '%d' )
		);

		return true;
	}
}
