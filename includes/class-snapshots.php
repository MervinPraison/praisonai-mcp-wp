<?php
/**
 * 72-Hour Undo / Rollback Snapshot Engine (inspired by Royal MCP, 100% free & built-in).
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Captures pre-mutation state snapshots and restores them cleanly on demand.
 */
class Snapshots {

	/**
	 * Capture a pre-change snapshot for a WordPress post (including all post meta).
	 *
	 * @param int    $post_id   Post ID.
	 * @param string $tool_name Invoking tool name.
	 * @param int    $user_id   User ID.
	 * @return int Snapshot row ID (0 if disabled or post not found).
	 */
	public static function capture_post( $post_id, $tool_name, $user_id = 0 ) {
		$settings = Security::get_settings();
		if ( empty( $settings['snapshots_enabled'] ) ) {
			return 0;
		}
		$post = get_post( absint( $post_id ), ARRAY_A );
		if ( ! $post ) {
			return 0;
		}
		$state = array(
			'post' => $post,
			'meta' => get_post_meta( (int) $post_id ),
		);
		return self::save_snapshot( 'post', (string) $post_id, $tool_name, $state, $user_id );
	}

	/**
	 * Capture a pre-change snapshot for a WordPress option.
	 *
	 * @param string $option_name Option name.
	 * @param string $tool_name   Invoking tool name.
	 * @param int    $user_id     User ID.
	 * @return int Snapshot row ID.
	 */
	public static function capture_option( $option_name, $tool_name, $user_id = 0 ) {
		$settings = Security::get_settings();
		if ( empty( $settings['snapshots_enabled'] ) ) {
			return 0;
		}
		$sentinel = '__praisonai_mcp_missing__';
		$current  = get_option( $option_name, $sentinel );
		$state    = array(
			'option_name' => $option_name,
			'existed'     => ( $sentinel !== $current ),
			'value'       => ( $sentinel === $current ) ? null : $current,
		);
		return self::save_snapshot( 'option', (string) $option_name, $tool_name, $state, $user_id );
	}

	/**
	 * Persist a generic snapshot record.
	 *
	 * @param string $entity_type Entity type ('post', 'option', 'term').
	 * @param string $entity_id   Entity identifier.
	 * @param string $tool_name   Tool name.
	 * @param array  $state       Pre-change state.
	 * @param int    $user_id     User ID.
	 * @return int Insert ID.
	 */
	public static function save_snapshot( $entity_type, $entity_id, $tool_name, $state, $user_id = 0 ) {
		global $wpdb;

		$settings = Security::get_settings();
		$hours    = max( 1, (int) ( $settings['snapshot_retention_hours'] ?? 72 ) );
		$table    = $wpdb->prefix . 'praisonai_mcp_snapshots';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$inserted = $wpdb->insert(
			$table,
			array(
				'snapshot_uuid' => Security::generate_uuid(),
				'user_id'       => absint( $user_id ?: get_current_user_id() ),
				'tool_name'     => sanitize_text_field( $tool_name ),
				'entity_type'   => sanitize_key( $entity_type ),
				'entity_id'     => sanitize_text_field( $entity_id ),
				'before_state'  => wp_json_encode( $state ),
				'expires_at'    => gmdate( 'Y-m-d H:i:s', time() + ( $hours * HOUR_IN_SECONDS ) ),
				'created_at'    => current_time( 'mysql', true ),
			),
			array( '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s' )
		);

		return $inserted ? (int) $wpdb->insert_id : 0;
	}

	/**
	 * List recent non-expired snapshots.
	 *
	 * @param int $limit Max rows.
	 * @return array
	 */
	public static function list_snapshots( $limit = 50 ) {
		global $wpdb;
		$table = $wpdb->prefix . 'praisonai_mcp_snapshots';
		$limit = min( 200, max( 1, (int) $limit ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, snapshot_uuid, user_id, tool_name, entity_type, entity_id, restored_at, restored_by, expires_at, created_at FROM %i WHERE expires_at >= %s ORDER BY id DESC LIMIT %d',
				$table,
				current_time( 'mysql', true ),
				$limit
			),
			ARRAY_A
		);
	}

	/**
	 * Restore a snapshot by UUID or numeric ID.
	 *
	 * @param string|int $identifier  Snapshot UUID or ID.
	 * @param int        $restored_by Acting user ID.
	 * @return array|\WP_Error
	 */
	public static function restore( $identifier, $restored_by = 0 ) {
		global $wpdb;

		$table = $wpdb->prefix . 'praisonai_mcp_snapshots';
		if ( is_numeric( $identifier ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$row = $wpdb->get_row(
				$wpdb->prepare(
					'SELECT * FROM %i WHERE id = %d LIMIT %d',
					$table,
					absint( $identifier ),
					1
				),
				ARRAY_A
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$row = $wpdb->get_row(
				$wpdb->prepare(
					'SELECT * FROM %i WHERE snapshot_uuid = %s LIMIT %d',
					$table,
					sanitize_text_field( (string) $identifier ),
					1
				),
				ARRAY_A
			);
		}

		if ( ! $row ) {
			return new \WP_Error( 'not_found', __( 'Snapshot not found.', 'praisonai-mcp' ) );
		}
		if ( strtotime( $row['expires_at'] ) < time() ) {
			return new \WP_Error( 'expired', __( 'Snapshot has expired.', 'praisonai-mcp' ) );
		}

		$state = json_decode( (string) $row['before_state'], true );
		if ( ! is_array( $state ) ) {
			return new \WP_Error( 'corrupt_snapshot', __( 'Snapshot payload is unreadable.', 'praisonai-mcp' ) );
		}

		if ( 'post' === $row['entity_type'] ) {
			$post_data = $state['post'] ?? array();
			$post_id   = absint( $post_data['ID'] ?? $row['entity_id'] );
			if ( ! current_user_can( 'edit_post', $post_id ) && ! current_user_can( 'manage_options' ) ) {
				return new \WP_Error( 'forbidden', __( 'Insufficient permissions to restore this post.', 'praisonai-mcp' ) );
			}
			$update_args = array(
				'ID'           => $post_id,
				'post_title'   => $post_data['post_title'] ?? '',
				'post_content' => $post_data['post_content'] ?? '',
				'post_excerpt' => $post_data['post_excerpt'] ?? '',
				'post_status'  => $post_data['post_status'] ?? 'draft',
				'post_name'    => $post_data['post_name'] ?? '',
			);
			$res = wp_update_post( wp_slash( $update_args ), true );
			if ( is_wp_error( $res ) ) {
				return $res;
			}
			if ( ! empty( $state['meta'] ) && is_array( $state['meta'] ) ) {
				foreach ( $state['meta'] as $meta_key => $values ) {
					if ( 0 === strpos( $meta_key, '_edit_' ) ) {
						continue;
					}
					if ( is_array( $values ) && count( $values ) === 1 ) {
						update_post_meta( $post_id, $meta_key, maybe_unserialize( $values[0] ) );
					}
				}
			}
		} elseif ( 'option' === $row['entity_type'] ) {
			if ( ! current_user_can( 'manage_options' ) ) {
				return new \WP_Error( 'forbidden', __( 'Administrator privileges required to restore options.', 'praisonai-mcp' ) );
			}
			$opt_name = (string) ( $state['option_name'] ?? $row['entity_id'] );
			if ( ! empty( $state['existed'] ) ) {
				update_option( $opt_name, $state['value'] );
			} else {
				delete_option( $opt_name );
			}
		} else {
			return new \WP_Error( 'unsupported_entity', __( 'Unsupported snapshot entity type.', 'praisonai-mcp' ) );
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			array(
				'restored_at' => current_time( 'mysql', true ),
				'restored_by' => absint( $restored_by ?: get_current_user_id() ),
			),
			array( 'id' => (int) $row['id'] ),
			array( '%s', '%d' ),
			array( '%d' )
		);

		return array(
			'restored'      => true,
			'snapshot_uuid' => $row['snapshot_uuid'],
			'entity_type'   => $row['entity_type'],
			'entity_id'     => $row['entity_id'],
		);
	}
}
