<?php
/**
 * 72-Hour Undo / Rollback Snapshot Engine (built-in pre-mutation state capture & recovery).
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

use PraisonAI_MCP\Tools\Tools_Site_Admin;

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
	 * @param int|array  $limit Max rows or args array containing 'limit'.
	 * @param array|null $auth  Optional MCP auth context.
	 * @return array
	 */
	public static function list_snapshots( $limit = 50, $auth = null ) {
		global $wpdb;
		$table = $wpdb->prefix . 'praisonai_mcp_snapshots';
		if ( is_array( $limit ) ) {
			$limit = absint( $limit['limit'] ?? 50 );
		}
		$limit = min( 200, max( 1, (int) $limit ) );

		if ( current_user_can( 'manage_options' ) ) {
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

		$user_id = ( is_array( $auth ) && ! empty( $auth['user_id'] ) ) ? absint( $auth['user_id'] ) : get_current_user_id();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, snapshot_uuid, user_id, tool_name, entity_type, entity_id, restored_at, restored_by, expires_at, created_at FROM %i WHERE expires_at >= %s AND user_id = %d AND entity_type = %s ORDER BY id DESC LIMIT %d',
				$table,
				current_time( 'mysql', true ),
				$user_id,
				'post',
				$limit
			),
			ARRAY_A
		);

		$filtered = array();
		foreach ( $rows as $row ) {
			if ( current_user_can( 'edit_post', absint( $row['entity_id'] ?? 0 ) ) ) {
				$filtered[] = $row;
			}
		}
		return $filtered;
	}

	/**
	 * Restore a snapshot by UUID or numeric ID.
	 *
	 * @param string|int $identifier  Snapshot UUID or ID.
	 * @param int|array  $restored_by Acting user ID, or MCP $auth context array.
	 * @param array|null $auth        Optional MCP auth context when $restored_by is a user ID.
	 * @return array|\WP_Error
	 */
	public static function restore( $identifier, $restored_by = 0, $auth = null ) {
		global $wpdb;

		if ( is_array( $restored_by ) ) {
			$auth        = $restored_by;
			$restored_by = absint( $auth['user_id'] ?? 0 );
		}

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

			$current_post = get_post( $post_id );
			if ( $current_post ) {
				$writable = Security::assert_drafts_only_post_writable( $current_post );
				if ( is_wp_error( $writable ) ) {
					return $writable;
				}
			}

			$restored_status = sanitize_key( (string) ( $post_data['post_status'] ?? 'draft' ) );
			if ( in_array( $restored_status, array( 'publish', 'future', 'private' ), true ) ) {
				$settings = Security::get_settings();
				if ( ! empty( $settings['drafts_only_mode'] ) ) {
					return new \WP_Error( 'drafts_only', __( 'Cannot restore a snapshot to a live post status while Drafts-Only Safe Mode is active.', 'praisonai-mcp' ) );
				}
				$post_type   = (string) ( $post_data['post_type'] ?? ( $current_post ? $current_post->post_type : 'post' ) );
				$pto         = get_post_type_object( $post_type );
				$publish_cap = ( $pto && ! empty( $pto->cap->publish_posts ) ) ? $pto->cap->publish_posts : 'publish_posts';
				if ( ! current_user_can( $publish_cap ) && ! current_user_can( 'publish_post', $post_id ) ) {
					return new \WP_Error( 'forbidden', __( 'Insufficient permissions to restore this post to a published status.', 'praisonai-mcp' ) );
				}
			}

			$update_args = array(
				'ID'           => $post_id,
				'post_title'   => $post_data['post_title'] ?? '',
				'post_content' => $post_data['post_content'] ?? '',
				'post_excerpt' => $post_data['post_excerpt'] ?? '',
				'post_status'  => $restored_status,
				'post_name'    => $post_data['post_name'] ?? '',
			);
			$res = wp_update_post( wp_slash( $update_args ), true );
			if ( is_wp_error( $res ) ) {
				return $res;
			}
			if ( ! empty( $state['meta'] ) && is_array( $state['meta'] ) ) {
				$is_admin                  = current_user_can( 'manage_options' );
				$can_edit_post             = current_user_can( 'edit_post', $post_id );
				$allowed_protected_restore = array(
					'_elementor_data',
					'_aiseo_meta_title',
					'_aiseo_meta_description',
					'_aiseo_focus_keyword',
					'_aiseo_canonical_url',
					'_aiseo_robots',
					'_yoast_wpseo_title',
					'_yoast_wpseo_metadesc',
					'_yoast_wpseo_focuskw',
					'_yoast_wpseo_canonical',
					'_yoast_wpseo_meta-robots-noindex',
					'_seopress_titles_title',
					'_seopress_titles_desc',
					'_seopress_analysis_target_kw',
					'_seopress_robots_canonical',
					'_seopress_robots_index',
					'_mervin_seo_canonical',
				);

				foreach ( $state['meta'] as $meta_key => $values ) {
					if ( ! is_string( $meta_key ) || '' === $meta_key ) {
						continue;
					}
					if (
						0 === strpos( $meta_key, '_edit_' )
						|| 0 === strpos( $meta_key, '_wp_trash_' )
						|| in_array( $meta_key, array( '_pingme', '_encloseme' ), true )
					) {
						continue;
					}
					if ( ! $is_admin && is_protected_meta( $meta_key, 'post' ) ) {
						$is_known_tool_key = $can_edit_post && in_array( $meta_key, $allowed_protected_restore, true );
						if ( ! $is_known_tool_key && ! current_user_can( 'edit_post_meta', $post_id, $meta_key ) ) {
							continue;
						}
					}
					if ( is_array( $values ) && count( $values ) === 1 ) {
						$decoded = self::safe_maybe_unserialize( $values[0] );
						if ( is_wp_error( $decoded ) ) {
							continue;
						}
						update_post_meta( $post_id, wp_slash( $meta_key ), wp_slash( $decoded ) );
					}
				}
			}
		} elseif ( 'option' === $row['entity_type'] ) {
			if ( is_array( $auth ) && ! in_array( 'mcp:admin', (array) ( $auth['scopes'] ?? array() ), true ) ) {
				return new \WP_Error( 'forbidden', __( 'The mcp:admin scope is required to restore option snapshots.', 'praisonai-mcp' ) );
			}
			if ( ! current_user_can( 'manage_options' ) ) {
				return new \WP_Error( 'forbidden', __( 'Administrator privileges required to restore options.', 'praisonai-mcp' ) );
			}
			$opt_name = sanitize_key( (string) ( $state['option_name'] ?? $row['entity_id'] ) );
			if ( '' === $opt_name || ! Tools_Site_Admin::is_allowed_option( $opt_name ) ) {
				return new \WP_Error( 'blocked_option', __( 'Restoring this site option via snapshot is blocked.', 'praisonai-mcp' ) );
			}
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

		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'restored'      => true,
			'snapshot_uuid' => $row['snapshot_uuid'],
			'entity_type'   => $row['entity_type'],
			'entity_id'     => $row['entity_id'],
		);
	}

	/**
	 * Safely unserialize a stored post meta value only when it is actually serialized,
	 * disabling PHP class instantiation and rejecting any __PHP_Incomplete_Class payload.
	 *
	 * @param mixed $value Stored meta value.
	 * @return mixed|\WP_Error
	 */
	private static function safe_maybe_unserialize( $value ) {
		if ( ! is_string( $value ) || ! is_serialized( $value ) ) {
			return $value;
		}
		$trimmed = trim( $value );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize, WordPress.PHP.NoSilencedErrors.Discouraged -- Restricted with allowed_classes => false to prevent PHP object injection.
		$decoded = @unserialize( $trimmed, array( 'allowed_classes' => false ) );
		if ( false === $decoded && 'b:0;' !== $trimmed ) {
			return new \WP_Error( 'unserialize_failed', __( 'Serialized snapshot meta could not be safely decoded.', 'praisonai-mcp' ) );
		}
		if ( self::contains_incomplete_class( $decoded ) ) {
			return new \WP_Error( 'incomplete_class', __( 'Serialized PHP object skipped during snapshot restore.', 'praisonai-mcp' ) );
		}
		return $decoded;
	}

	/**
	 * Recursively detect __PHP_Incomplete_Class instances produced by allowed_classes => false.
	 *
	 * @param mixed $val   Decoded value.
	 * @param int   $depth Current recursion depth.
	 * @return bool
	 */
	private static function contains_incomplete_class( $val, $depth = 0 ) {
		if ( $depth > 20 ) {
			return true;
		}
		if ( $val instanceof \__PHP_Incomplete_Class ) {
			return true;
		}
		if ( is_array( $val ) ) {
			foreach ( $val as $item ) {
				if ( self::contains_incomplete_class( $item, $depth + 1 ) ) {
					return true;
				}
			}
		}
		return false;
	}
}
