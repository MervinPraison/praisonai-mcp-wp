<?php
/**
 * Core WordPress Content, Taxonomies, Post Meta, Media & Expiring Draft Preview Tools.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP\Tools;

use PraisonAI_MCP\Security;
use PraisonAI_MCP\Snapshots;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Provides WordPress core content management MCP tools.
 */
class Tools_Core_Content implements Tool_Provider {

	/**
	 * Always available on any WordPress site.
	 *
	 * @return bool
	 */
	public function is_available() {
		return true;
	}

	/**
	 * Register core content tools.
	 *
	 * @return array
	 */
	public function get_tools() {
		return array(
			array(
				'name'        => 'list_posts',
				'module'      => 'core_content',
				'description' => 'List or search WordPress posts, pages, or custom post types with pagination and status filtering.',
				'capability'  => 'read',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'post_type'   => array( 'type' => 'string', 'default' => 'post' ),
						'post_status' => array( 'type' => 'string', 'default' => 'any' ),
						'search'      => array( 'type' => 'string' ),
						'per_page'    => array( 'type' => 'integer', 'default' => 20, 'maximum' => 100 ),
						'page'        => array( 'type' => 'integer', 'default' => 1 ),
					),
				),
				'callback'    => array( $this, 'tool_list_posts' ),
			),
			array(
				'name'        => 'get_post',
				'module'      => 'core_content',
				'description' => 'Retrieve full details of a WordPress post, page, or CPT by ID, including terms and safe metadata.',
				'capability'  => 'read',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id' => array( 'type' => 'integer' ),
					),
				),
				'callback'    => array( $this, 'tool_get_post' ),
			),
			array(
				'name'        => 'create_post',
				'module'      => 'core_content',
				'description' => 'Create a new WordPress post, page, or custom post type (defaults safely to draft).',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'title' ),
					'properties' => array(
						'title'      => array( 'type' => 'string' ),
						'content'    => array( 'type' => 'string', 'default' => '' ),
						'excerpt'    => array( 'type' => 'string', 'default' => '' ),
						'post_type'  => array( 'type' => 'string', 'default' => 'post' ),
						'status'     => array( 'type' => 'string', 'default' => 'draft', 'enum' => array( 'draft', 'pending', 'publish', 'private', 'future' ) ),
						'slug'       => array( 'type' => 'string' ),
						'categories' => array( 'type' => 'array', 'items' => array( 'type' => 'integer' ) ),
						'tags'       => array( 'type' => 'array', 'items' => array( 'type' => 'string' ) ),
					),
				),
				'callback'    => array( $this, 'tool_create_post' ),
			),
			array(
				'name'        => 'update_post',
				'module'      => 'core_content',
				'description' => 'Update an existing post, page, or CPT. Automatically captures a 72-hour rollback snapshot and flushes cache.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id' => array( 'type' => 'integer' ),
						'title'   => array( 'type' => 'string' ),
						'content' => array( 'type' => 'string' ),
						'excerpt' => array( 'type' => 'string' ),
						'status'  => array( 'type' => 'string', 'enum' => array( 'draft', 'pending', 'publish', 'private', 'future' ) ),
						'slug'    => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_update_post' ),
			),
			array(
				'name'        => 'delete_post',
				'module'      => 'core_content',
				'description' => 'Trash or permanently delete a WordPress post (captures 72-hour rollback snapshot; HITL-gated by default).',
				'capability'  => 'delete_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id'      => array( 'type' => 'integer' ),
						'force_delete' => array( 'type' => 'boolean', 'default' => false ),
					),
				),
				'callback'    => array( $this, 'tool_delete_post' ),
			),
			array(
				'name'        => 'list_post_types',
				'module'      => 'core_content',
				'description' => 'List registered WordPress public and custom post types.',
				'capability'  => 'read',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_list_post_types' ),
			),
			array(
				'name'        => 'create_preview_link',
				'module'      => 'core_content',
				'description' => 'Generate a cryptographically signed, expiring preview URL so stakeholders can review an AI-edited draft without logging in.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id'       => array( 'type' => 'integer' ),
						'expires_hours' => array( 'type' => 'integer', 'default' => 24, 'minimum' => 1, 'maximum' => 168 ),
					),
				),
				'callback'    => array( $this, 'tool_create_preview_link' ),
			),
			array(
				'name'        => 'list_terms',
				'module'      => 'core_content',
				'description' => 'List categories, tags, or custom taxonomy terms.',
				'capability'  => 'read',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'taxonomy'   => array( 'type' => 'string', 'default' => 'category' ),
						'hide_empty' => array( 'type' => 'boolean', 'default' => false ),
						'search'     => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_list_terms' ),
			),
			array(
				'name'        => 'create_term',
				'module'      => 'core_content',
				'description' => 'Create a category, tag, or custom taxonomy term.',
				'capability'  => 'manage_categories',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'name' ),
					'properties' => array(
						'name'        => array( 'type' => 'string' ),
						'taxonomy'    => array( 'type' => 'string', 'default' => 'category' ),
						'slug'        => array( 'type' => 'string' ),
						'description' => array( 'type' => 'string' ),
						'parent'      => array( 'type' => 'integer', 'default' => 0 ),
					),
				),
				'callback'    => array( $this, 'tool_create_term' ),
			),
			array(
				'name'        => 'get_post_meta',
				'module'      => 'core_content',
				'description' => 'Read safe custom fields / post metadata for a given post ID.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id'  => array( 'type' => 'integer' ),
						'meta_key' => array( 'type' => 'string' ), // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- JSON Schema property name, not a WP_Query argument.
					),
				),
				'callback'    => array( $this, 'tool_get_post_meta' ),
			),
			array(
				'name'        => 'update_post_meta',
				'module'      => 'core_content',
				'description' => 'Update a custom field / post meta value (captures 72-hour rollback snapshot).',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id', 'meta_key', 'meta_value' ),
					'properties' => array(
						'post_id'    => array( 'type' => 'integer' ),
						'meta_key'   => array( 'type' => 'string' ), // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- JSON Schema property name, not a WP_Query argument.
						'meta_value' => array( 'type' => 'string' ), // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- JSON Schema property name, not a WP_Query argument.
					),
				),
				'callback'    => array( $this, 'tool_update_post_meta' ),
			),
			array(
				'name'        => 'list_media',
				'module'      => 'core_content',
				'description' => 'Search and list Media Library attachments with URLs, alt text, and MIME types.',
				'capability'  => 'upload_files',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'search'    => array( 'type' => 'string' ),
						'mime_type' => array( 'type' => 'string' ),
						'per_page'  => array( 'type' => 'integer', 'default' => 20, 'maximum' => 100 ),
					),
				),
				'callback'    => array( $this, 'tool_list_media' ),
			),
			array(
				'name'        => 'list_post_revisions',
				'module'      => 'core_content',
				'description' => 'List WordPress post revisions so an AI agent can inspect edit history and compare changes.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id' => array( 'type' => 'integer' ),
						'limit'   => array( 'type' => 'integer', 'default' => 10, 'maximum' => 50 ),
					),
				),
				'callback'    => array( $this, 'tool_list_post_revisions' ),
			),
			array(
				'name'        => 'restore_post_revision',
				'module'      => 'core_content',
				'description' => 'Restore a post to a specific WordPress revision ID (captures a 72h snapshot before restoring).',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'revision_id' ),
					'properties' => array(
						'revision_id' => array( 'type' => 'integer' ),
					),
				),
				'callback'    => array( $this, 'tool_restore_post_revision' ),
			),
			array(
				'name'        => 'upload_media_from_url',
				'module'      => 'core_content',
				'description' => 'Safely download and import an image/document into the Media Library (SSRF-checked, MIME & 10MB size limited).',
				'capability'  => 'upload_files',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => false, 'openWorldHint' => true ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'url' ),
					'properties' => array(
						'url'         => array( 'type' => 'string', 'format' => 'uri' ),
						'title'       => array( 'type' => 'string' ),
						'alt_text'    => array( 'type' => 'string' ),
						'post_parent' => array( 'type' => 'integer', 'default' => 0 ),
					),
				),
				'callback'    => array( $this, 'tool_upload_media_from_url' ),
			),
		);
	}

	/**
	 * Tool: list_posts.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_posts( $args ) {
		$post_type = sanitize_key( $args['post_type'] ?? 'post' );
		$status    = sanitize_key( $args['post_status'] ?? 'any' );
		$per_page  = min( 100, max( 1, absint( $args['per_page'] ?? 20 ) ) );
		$page      = max( 1, absint( $args['page'] ?? 1 ) );

		// Non-editors can only list published posts unless they can edit posts.
		if ( ! current_user_can( 'edit_posts' ) ) {
			$status = 'publish';
		}

		$query_args = array(
			'post_type'      => $post_type,
			'post_status'    => $status,
			'posts_per_page' => $per_page,
			'paged'          => $page,
			's'              => sanitize_text_field( (string) ( $args['search'] ?? '' ) ),
		);

		$posts = get_posts( $query_args );
		$items = array();
		foreach ( $posts as $post ) {
			if ( ( 'publish' !== $post->post_status || ! empty( $post->post_password ) ) && ! current_user_can( 'edit_post', $post->ID ) ) {
				continue;
			}
			$items[] = array(
				'id'       => (int) $post->ID,
				'title'    => $post->post_title,
				'slug'     => $post->post_name,
				'status'   => $post->post_status,
				'type'     => $post->post_type,
				'author'   => (int) $post->post_author,
				'date_gmt' => $post->post_date_gmt,
				'url'      => get_permalink( $post->ID ),
			);
		}

		return array(
			'count' => count( $items ),
			'page'  => $page,
			'posts' => $items,
		);
	}

	/**
	 * Tool: get_post.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_get_post( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		$post    = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ( 'publish' !== $post->post_status || ! empty( $post->post_password ) ) && ! current_user_can( 'edit_post', $post->ID ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to view this post.', 'praisonai-mcp' ) );
		}

		return array(
			'id'           => (int) $post->ID,
			'title'        => $post->post_title,
			'slug'         => $post->post_name,
			'status'       => $post->post_status,
			'type'         => $post->post_type,
			'content'      => $post->post_content,
			'excerpt'      => $post->post_excerpt,
			'author'       => (int) $post->post_author,
			'date_gmt'     => $post->post_date_gmt,
			'modified_gmt' => $post->post_modified_gmt,
			'url'          => get_permalink( $post->ID ),
		);
	}

	/**
	 * Tool: create_post.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_create_post( $args ) {
		$post_type = sanitize_key( $args['post_type'] ?? 'post' );
		$pto       = get_post_type_object( $post_type );
		if ( ! $pto ) {
			return new \WP_Error( 'invalid_post_type', __( 'Unknown post type.', 'praisonai-mcp' ) );
		}
		$create_cap = $pto->cap->create_posts ?? 'edit_posts';
		if ( ! current_user_can( $create_cap ) && ! current_user_can( $pto->cap->edit_posts ?? 'edit_posts' ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to create this post type.', 'praisonai-mcp' ) );
		}

		$settings = Security::get_settings();
		$status   = sanitize_key( $args['status'] ?? 'draft' );
		if ( ! empty( $settings['drafts_only_mode'] ) ) {
			$status = 'draft';
		} elseif ( 'publish' === $status && ! current_user_can( 'publish_posts' ) ) {
			$status = 'pending';
		}

		$post_data = array(
			'post_title'   => sanitize_text_field( (string) ( $args['title'] ?? '' ) ),
			'post_content' => wp_kses_post( (string) ( $args['content'] ?? '' ) ),
			'post_excerpt' => sanitize_textarea_field( (string) ( $args['excerpt'] ?? '' ) ),
			'post_type'    => $post_type,
			'post_status'  => $status,
			'post_author'  => get_current_user_id(),
		);
		if ( ! empty( $args['slug'] ) ) {
			$post_data['post_name'] = sanitize_title( (string) $args['slug'] );
		}
		if ( ! empty( $args['categories'] ) && is_array( $args['categories'] ) ) {
			$post_data['post_category'] = array_map( 'absint', $args['categories'] );
		}

		$post_id = wp_insert_post( $post_data, true );
		if ( is_wp_error( $post_id ) ) {
			return $post_id;
		}

		if ( ! empty( $args['tags'] ) && is_array( $args['tags'] ) ) {
			wp_set_post_tags( $post_id, array_map( 'sanitize_text_field', $args['tags'] ) );
		}

		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'post_id'  => (int) $post_id,
			'status'   => $status,
			'url'      => get_permalink( $post_id ),
			'edit_url' => admin_url( 'post.php?post=' . $post_id . '&action=edit' ),
		);
	}

	/**
	 * Tool: update_post (captures 72h snapshot).
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_update_post( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		if ( ! $post_id || ! get_post( $post_id ) ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to edit this post.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'update_post' );

		$update = array( 'ID' => $post_id );
		if ( isset( $args['title'] ) ) {
			$update['post_title'] = sanitize_text_field( (string) $args['title'] );
		}
		if ( isset( $args['content'] ) ) {
			$update['post_content'] = wp_kses_post( (string) $args['content'] );
		}
		if ( isset( $args['excerpt'] ) ) {
			$update['post_excerpt'] = sanitize_textarea_field( (string) $args['excerpt'] );
		}
		if ( isset( $args['status'] ) ) {
			$settings = Security::get_settings();
			$status   = sanitize_key( (string) $args['status'] );
			if ( ! empty( $settings['drafts_only_mode'] ) && 'draft' !== $status ) {
				return new \WP_Error( 'drafts_only', __( 'Cannot change post status away from draft while Drafts-Only Safe Mode is active.', 'praisonai-mcp' ) );
			}
			if ( 'publish' === $status && ! current_user_can( 'publish_posts' ) ) {
				return new \WP_Error( 'forbidden', __( 'User cannot publish posts.', 'praisonai-mcp' ) );
			}
			$update['post_status'] = $status;
		}
		if ( isset( $args['slug'] ) ) {
			$update['post_name'] = sanitize_title( (string) $args['slug'] );
		}

		$res = wp_update_post( $update, true );
		if ( is_wp_error( $res ) ) {
			return $res;
		}

		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'updated'      => true,
			'post_id'      => (int) $post_id,
			'_snapshot_id' => $snapshot_id,
			'url'          => get_permalink( $post_id ),
		);
	}

	/**
	 * Tool: delete_post (captures 72h snapshot).
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_delete_post( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		if ( ! $post_id || ! get_post( $post_id ) ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'delete_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to delete this post.', 'praisonai-mcp' ) );
		}

		$snapshot_id  = Snapshots::capture_post( $post_id, 'delete_post' );
		$force_delete = ! empty( $args['force_delete'] );
		$deleted      = wp_delete_post( $post_id, $force_delete );
		if ( ! $deleted ) {
			return new \WP_Error( 'delete_failed', __( 'Could not delete post.', 'praisonai-mcp' ) );
		}

		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'deleted'      => true,
			'post_id'      => $post_id,
			'permanent'    => $force_delete,
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: list_post_types.
	 *
	 * @return array
	 */
	public function tool_list_post_types() {
		$types = get_post_types( array( 'public' => true ), 'objects' );
		$out   = array();
		foreach ( $types as $slug => $obj ) {
			$out[] = array(
				'slug'  => $slug,
				'label' => is_object( $obj ) && isset( $obj->label ) ? $obj->label : $slug,
			);
		}
		return array( 'post_types' => $out );
	}

	/**
	 * Tool: create_preview_link (HMAC-signed time-limited preview link).
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_create_preview_link( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		if ( ! $post_id || ! get_post( $post_id ) ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		$hours   = min( 168, max( 1, absint( $args['expires_hours'] ?? 24 ) ) );
		$expires = time() + ( $hours * HOUR_IN_SECONDS );
		$sig     = self::sign_preview_token( $post_id, $expires );

		$url = add_query_arg(
			array(
				'p'                      => $post_id,
				'preview'                => 'true',
				'praisonai_preview_exp'  => $expires,
				'praisonai_preview_sig'  => $sig,
			),
			home_url( '/' )
		);

		return array(
			'post_id'     => $post_id,
			'preview_url' => $url,
			'expires_at'  => gmdate( 'Y-m-d H:i:s', $expires ) . ' UTC',
		);
	}

	/**
	 * Compute HMAC signature for an expiring draft preview link.
	 *
	 * @param int $post_id Post ID.
	 * @param int $expires Unix expiration timestamp.
	 * @return string
	 */
	public static function sign_preview_token( $post_id, $expires ) {
		$payload = sprintf( 'preview:%d:%d', absint( $post_id ), absint( $expires ) );
		return hash_hmac( 'sha256', $payload, Security::get_signing_key() );
	}

	/**
	 * Verify an expiring draft preview token.
	 *
	 * @param int    $post_id Post ID.
	 * @param int    $expires Expiration timestamp.
	 * @param string $sig     HMAC signature.
	 * @return bool
	 */
	public static function verify_preview_token( $post_id, $expires, $sig ) {
		if ( absint( $expires ) < time() || ! is_string( $sig ) || '' === $sig ) {
			return false;
		}
		$expected = self::sign_preview_token( $post_id, $expires );
		return hash_equals( $expected, $sig );
	}

	/**
	 * WordPress posts_results filter to render draft posts when a valid expiring preview token is present.
	 *
	 * @param array     $posts Query posts.
	 * @param \WP_Query $query WP_Query instance.
	 * @return array
	 */
	public static function maybe_allow_preview_token( $posts, $query ) {
		if ( empty( $posts ) || ! $query->is_main_query() || ! $query->is_preview() ) {
			return $posts;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Authenticated via HMAC-SHA256 signed expiring token.
		$exp = isset( $_GET['praisonai_preview_exp'] ) ? absint( $_GET['praisonai_preview_exp'] ) : 0;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$sig = isset( $_GET['praisonai_preview_sig'] ) ? sanitize_text_field( wp_unslash( $_GET['praisonai_preview_sig'] ) ) : '';

		if ( $exp && $sig && isset( $posts[0]->ID ) && self::verify_preview_token( (int) $posts[0]->ID, $exp, $sig ) ) {
			$posts[0]->post_status = 'publish';
			header( 'X-Robots-Tag: noindex, nofollow', true );
			header( 'Cache-Control: no-store, no-cache', true );
		}
		return $posts;
	}

	/**
	 * Tool: list_terms.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_list_terms( $args ) {
		$taxonomy = sanitize_key( $args['taxonomy'] ?? 'category' );
		$terms    = get_terms(
			array(
				'taxonomy'   => $taxonomy,
				'hide_empty' => ! empty( $args['hide_empty'] ),
				'search'     => sanitize_text_field( (string) ( $args['search'] ?? '' ) ),
			)
		);
		if ( is_wp_error( $terms ) ) {
			return $terms;
		}
		$out = array();
		foreach ( $terms as $term ) {
			$out[] = array(
				'term_id' => (int) $term->term_id,
				'name'    => $term->name,
				'slug'    => $term->slug,
				'count'   => (int) $term->count,
			);
		}
		return array( 'taxonomy' => $taxonomy, 'terms' => $out );
	}

	/**
	 * Tool: create_term.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_create_term( $args ) {
		$res = wp_insert_term(
			sanitize_text_field( (string) ( $args['name'] ?? '' ) ),
			sanitize_key( $args['taxonomy'] ?? 'category' ),
			array(
				'slug'        => sanitize_title( (string) ( $args['slug'] ?? '' ) ),
				'description' => sanitize_textarea_field( (string) ( $args['description'] ?? '' ) ),
				'parent'      => absint( $args['parent'] ?? 0 ),
			)
		);
		return is_wp_error( $res ) ? $res : array( 'term_id' => (int) $res['term_id'] );
	}

	/**
	 * Tool: get_post_meta.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_get_post_meta( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}
		if ( ! empty( $args['meta_key'] ) ) {
			$key = sanitize_text_field( (string) $args['meta_key'] );
			return array(
				'post_id'    => $post_id,
				'meta_key'   => $key, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- JSON response field name.
				'meta_value' => get_post_meta( $post_id, $key, true ), // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- JSON response field name.
			);
		}
		return array(
			'post_id' => $post_id,
			'meta'    => get_post_meta( $post_id ),
		);
	}

	/**
	 * Tool: update_post_meta.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_update_post_meta( $args ) {
		$post_id  = absint( $args['post_id'] ?? 0 );
		$meta_key = sanitize_text_field( (string) ( $args['meta_key'] ?? '' ) );
		if ( ! $post_id || ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}
		if ( '' === $meta_key || 0 === strpos( $meta_key, '_wp_' ) ) {
			return new \WP_Error( 'protected_meta', __( 'Modifying internal _wp_ meta keys directly is blocked.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'update_post_meta' );
		update_post_meta( $post_id, $meta_key, sanitize_text_field( (string) ( $args['meta_value'] ?? '' ) ) );

		return array(
			'updated'      => true,
			'post_id'      => $post_id,
			'meta_key'     => $meta_key, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- JSON response field name.
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: list_media.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_media( $args ) {
		$query_args = array(
			'post_type'      => 'attachment',
			'post_status'    => 'inherit',
			'posts_per_page' => min( 100, max( 1, absint( $args['per_page'] ?? 20 ) ) ),
			's'              => sanitize_text_field( (string) ( $args['search'] ?? '' ) ),
		);
		if ( ! empty( $args['mime_type'] ) ) {
			$query_args['post_mime_type'] = sanitize_mime_type( (string) $args['mime_type'] );
		}
		$attachments = get_posts( $query_args );
		$items       = array();
		foreach ( $attachments as $att ) {
			$items[] = array(
				'id'        => (int) $att->ID,
				'title'     => $att->post_title,
				'mime_type' => $att->post_mime_type,
				'alt_text'  => (string) get_post_meta( $att->ID, '_wp_attachment_image_alt', true ),
				'url'       => wp_get_attachment_url( $att->ID ),
			);
		}
		return array( 'count' => count( $items ), 'media' => $items );
	}

	/**
	 * Tool: list_post_revisions.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_list_post_revisions( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		if ( ! $post_id || ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied or invalid post ID.', 'praisonai-mcp' ) );
		}
		if ( ! function_exists( 'wp_get_post_revisions' ) ) {
			return array( 'post_id' => $post_id, 'revisions' => array() );
		}
		$limit     = min( 50, max( 1, absint( $args['limit'] ?? 10 ) ) );
		$revisions = array_slice( wp_get_post_revisions( $post_id ), 0, $limit );
		$items     = array();
		foreach ( $revisions as $rev ) {
			$items[] = array(
				'revision_id' => (int) $rev->ID,
				'title'       => $rev->post_title,
				'author'      => (int) $rev->post_author,
				'date_gmt'    => $rev->post_date_gmt,
				'excerpt'     => substr( wp_strip_all_tags( $rev->post_content ), 0, 180 ),
			);
		}
		return array( 'post_id' => $post_id, 'count' => count( $items ), 'revisions' => $items );
	}

	/**
	 * Tool: restore_post_revision.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_restore_post_revision( $args ) {
		$rev_id = absint( $args['revision_id'] ?? 0 );
		$rev    = function_exists( 'wp_get_post_revision' ) ? wp_get_post_revision( $rev_id ) : null;
		if ( ! $rev ) {
			return new \WP_Error( 'not_found', __( 'Revision not found.', 'praisonai-mcp' ) );
		}
		$parent_id = (int) $rev->post_parent;
		if ( ! current_user_can( 'edit_post', $parent_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}
		$snapshot_id = Snapshots::capture_post( $parent_id, 'restore_post_revision' );
		$restored    = wp_restore_post_revision( $rev_id );
		if ( ! $restored ) {
			return new \WP_Error( 'restore_failed', __( 'Could not restore revision.', 'praisonai-mcp' ) );
		}
		Tools_Site_Admin::maybe_auto_flush_cache();
		return array( 'restored' => true, 'post_id' => $parent_id, 'revision_id' => $rev_id, '_snapshot_id' => $snapshot_id );
	}

	/**
	 * Tool: upload_media_from_url (SSRF-validated, strict MIME allowlist, 10MB max, unique filename).
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_upload_media_from_url( $args ) {
		$url = esc_url_raw( (string) ( $args['url'] ?? '' ) );
		$ssrf = Security::validate_external_url( $url, true );
		if ( is_wp_error( $ssrf ) ) {
			return $ssrf;
		}

		// Strict allowlist of safe media MIME types (no SVG/HTML/PHP/executables).
		$allowed_mimes = array(
			'jpg|jpeg|jpe' => 'image/jpeg',
			'png'          => 'image/png',
			'gif'          => 'image/gif',
			'webp'         => 'image/webp',
			'pdf'          => 'application/pdf',
		);

		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'            => 15,
				'redirection'        => 2,
				'reject_unsafe_urls' => true,
				'limit_response_size' => 10 * 1024 * 1024, // 10MB hard limit.
			)
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return new \WP_Error( 'download_failed', __( 'Failed to fetch media from URL.', 'praisonai-mcp' ) );
		}

		$body = wp_remote_retrieve_body( $response );
		if ( '' === $body || strlen( $body ) > 10 * 1024 * 1024 ) {
			return new \WP_Error( 'invalid_size', __( 'Media file is empty or exceeds the 10MB limit.', 'praisonai-mcp' ) );
		}

		if ( ! function_exists( 'wp_handle_sideload' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
			require_once ABSPATH . 'wp-admin/includes/media.php';
			require_once ABSPATH . 'wp-admin/includes/image.php';
		}

		$tmp_file = wp_tempnam( 'pmcp_upload' );
		if ( ! $tmp_file || false === file_put_contents( $tmp_file, $body ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			return new \WP_Error( 'tmp_failed', __( 'Could not stage temporary upload.', 'praisonai-mcp' ) );
		}

		$path_ext  = strtolower( pathinfo( (string) wp_parse_url( $url, PHP_URL_PATH ), PATHINFO_EXTENSION ) );
		$safe_name = 'pmcp-' . Security::generate_uuid() . ( $path_ext ? '.' . preg_replace( '/[^a-z0-9]/', '', $path_ext ) : '.bin' );

		// Validate magic bytes & real file type against allowlist.
		$checked = wp_check_filetype_and_ext( $tmp_file, $safe_name, $allowed_mimes );
		if ( empty( $checked['ext'] ) || empty( $checked['type'] ) ) {
			wp_delete_file( $tmp_file );
			return new \WP_Error( 'disallowed_mime', __( 'File type failed server-side content validation or is not in the allowed media list.', 'praisonai-mcp' ) );
		}

		$file_array = array(
			'name'     => 'pmcp-' . Security::generate_uuid() . '.' . $checked['ext'],
			'tmp_name' => $tmp_file,
		);

		$attachment_id = media_handle_sideload(
			$file_array,
			absint( $args['post_parent'] ?? 0 ),
			sanitize_text_field( (string) ( $args['title'] ?? '' ) ),
			array( 'test_form' => false, 'mimes' => $allowed_mimes )
		);

		if ( is_wp_error( $attachment_id ) ) {
			wp_delete_file( $tmp_file );
			return $attachment_id;
		}

		if ( ! empty( $args['alt_text'] ) ) {
			update_post_meta( $attachment_id, '_wp_attachment_image_alt', sanitize_text_field( (string) $args['alt_text'] ) );
		}

		// TODO(security): Optional antivirus/malware scanning hook for uploaded media.
		do_action( 'praisonai_mcp_media_uploaded', $attachment_id );

		return array(
			'attachment_id' => (int) $attachment_id,
			'mime_type'     => $checked['type'],
			'url'           => wp_get_attachment_url( $attachment_id ),
		);
	}
}
