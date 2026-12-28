<?php
/**
 * Self-Governance MCP Tools: 72-Hour Undo/Rollback Snapshots & HITL Approval Status Polling.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP\Tools;

use PraisonAI_MCP\Approvals;
use PraisonAI_MCP\Security;
use PraisonAI_MCP\Snapshots;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Lets AI agents inspect rollback snapshots, restore prior states, and check HITL approval outcomes.
 */
class Tools_Governance implements Tool_Provider {

	/**
	 * Always available.
	 *
	 * @return bool
	 */
	public function is_available() {
		return true;
	}

	/**
	 * Register governance tools.
	 *
	 * @return array
	 */
	public function get_tools() {
		return array(
			array(
				'name'        => 'snapshot_list',
				'module'      => 'governance',
				'description' => 'List recent 72-hour rollback snapshots captured prior to AI mutations.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'limit' => array( 'type' => 'integer', 'default' => 25, 'maximum' => 100 ),
					),
				),
				'callback'    => static function ( $args, $auth = array() ) {
					$items = Snapshots::list_snapshots( Security::bounded_int( $args['limit'] ?? 25, 25, 1, 100 ), is_array( $auth ) ? $auth : array() );
					return array( 'count' => count( $items ), 'snapshots' => $items );
				},
			),
			array(
				'name'        => 'snapshot_restore',
				'module'      => 'governance',
				'description' => 'Undo an AI change by restoring a captured 72-hour rollback snapshot by snapshot_uuid or ID.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'snapshot_id' ),
					'properties' => array(
						'snapshot_id' => array( 'type' => 'string', 'description' => 'Snapshot UUID or numeric ID.' ),
					),
				),
				'callback'    => static function ( $args, $auth = array() ) {
					$raw_id = $args['snapshot_id'] ?? '';
					if ( ! is_scalar( $raw_id ) ) {
						return new \WP_Error( 'invalid_param', __( 'snapshot_id must be a snapshot UUID or positive integer.', 'praisonai-mcp' ) );
					}
					return Snapshots::restore( $raw_id, is_array( $auth ) ? $auth : array() );
				},
			),
			array(
				'name'        => 'approval_get_status',
				'module'      => 'governance',
				'description' => 'Check the review status and result of a Human-in-the-Loop (HITL) approval request.',
				'capability'  => 'read',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'approval_id' ),
					'properties' => array(
						'approval_id' => array( 'type' => 'string' ),
					),
				),
				'callback'    => static function ( $args, $auth ) {
					if ( isset( $args['approval_id'] ) && ! is_scalar( $args['approval_id'] ) ) {
						return new \WP_Error( 'invalid_param', __( 'approval_id must be a string.', 'praisonai-mcp' ) );
					}
					$row = Approvals::get_by_uuid( Security::string_arg( $args['approval_id'] ?? '' ) );
					if ( ! $row ) {
						return new \WP_Error( 'not_found', __( 'Approval request not found.', 'praisonai-mcp' ) );
					}
					// Ownership check: users may only check their own approval requests unless administrator.
					$auth_user_id = (int) ( $auth['user_id'] ?? 0 );
					if ( $auth_user_id !== (int) $row['user_id'] && ! current_user_can( 'manage_options' ) ) {
						return new \WP_Error( 'forbidden', __( 'Permission denied to view this approval request.', 'praisonai-mcp' ) );
					}
					return array(
						'approval_id' => $row['approval_uuid'],
						'tool_name'   => $row['tool_name'],
						'status'      => $row['status'],
						'expires_at'  => $row['expires_at'],
						'reviewed_at' => $row['reviewed_at'],
						'result'      => ! empty( $row['result_json'] ) ? json_decode( $row['result_json'], true ) : null,
					);
				},
			),
		);
	}
}
