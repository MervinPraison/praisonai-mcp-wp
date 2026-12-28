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
	 * Internal WordPress non-content post types blocked from MCP content & block tools.
	 *
	 * @var string[]
	 */
	private static $blocked_post_types = array(
		'attachment',
		'revision',
		'nav_menu_item',
		'custom_css',
		'customize_changeset',
		'oembed_cache',
		'user_request',
		'wp_global_styles',
		'wp_navigation',
		'wp_font_family',
		'wp_font_face',
	);

	/**
	 * Sensitive FSE, WooCommerce order/coupon, form, and ACF post types forbidden in generic MCP content & block tools.
	 *
	 * @var string[]
	 */
	private static $restricted_post_types = array(
		'wp_template',
		'wp_template_part',
		'wp_block',
		'shop_order',
		'shop_order_refund',
		'shop_coupon',
		'wpcf7_contact_form',
		'wpforms',
		'acf-field-group',
		'acf-field',
	);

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
						'number'     => array( 'type' => 'integer', 'default' => 50, 'maximum' => 100 ),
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
	 * Check whether a post type is an internal/sensitive CPT blocked from generic content & block tools.
	 *
	 * @param string $post_type Post type slug.
	 * @return bool
	 */
	private static function is_blocked_post_type( $post_type ) {
		return '' === $post_type || 'any' === $post_type || in_array( $post_type, self::$blocked_post_types, true );
	}

	/**
	 * Assert that a post type is allowed for generic content/block tools under the caller's OAuth scope context.
	 *
	 * @param string $post_type Post type slug.
	 * @param array  $context   Optional MCP auth context containing 'scopes'.
	 * @return true|\WP_Error
	 */
	public static function assert_post_type_allowed( $post_type, $context = array() ) {
		$post_type = sanitize_key( (string) $post_type );
		if ( self::is_blocked_post_type( $post_type ) ) {
			return new \WP_Error(
				'invalid_post_type',
				__( 'This internal post type is not accessible via generic MCP content or block tools.', 'praisonai-mcp' )
			);
		}
		if ( in_array( $post_type, self::$restricted_post_types, true ) ) {
			return new \WP_Error(
				'forbidden',
				__( 'This specialized post type is restricted and not accessible via generic MCP content or block tools.', 'praisonai-mcp' )
			);
		}

		if ( in_array( $post_type, array( 'product', 'product_variation' ), true ) && is_array( $context ) && array_key_exists( 'scopes', $context ) ) {
			$scopes = (array) $context['scopes'];
			if ( ! in_array( 'mcp:woocommerce', $scopes, true ) && ! in_array( 'mcp:admin', $scopes, true ) ) {
				return new \WP_Error(
					'praisonai_mcp_insufficient_scope',
					__( 'The mcp:woocommerce scope is required to access WooCommerce products.', 'praisonai-mcp' ),
					array(
						'status'         => 403,
						'required_scope' => 'mcp:woocommerce',
					)
				);
			}
		}

		return true;
	}

	/**
	 * Determine whether a post type is blocked or restricted for the given auth context.
	 *
	 * @param string $post_type Post type slug.
	 * @param array  $context   Optional MCP auth context containing 'scopes'.
	 * @return bool
	 */
	public static function is_blocked_or_restricted_post_type( $post_type, $context = array() ) {
		return is_wp_error( self::assert_post_type_allowed( $post_type, $context ) );
	}

	/**
	 * Check whether the current user may read a post object via MCP content tools.
	 *
	 * @param mixed $post    Post object.
	 * @param array $context Optional MCP auth context.
	 * @return bool
	 */
	private static function can_read_post_object( $post, $context = array() ) {
		if ( ! is_object( $post ) || empty( $post->ID ) ) {
			return false;
		}
		if ( self::is_blocked_or_restricted_post_type( (string) ( $post->post_type ?? '' ), $context ) ) {
			return false;
		}
		$is_public_readable = is_post_type_viewable( $post->post_type )
			&& 'publish' === $post->post_status
			&& empty( $post->post_password )
			&& current_user_can( 'read_post', $post->ID );
		return $is_public_readable || current_user_can( 'edit_post', $post->ID );
	}

	/**
	 * Tool: list_posts.
	 *
	 * @param array $args Args.
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_list_posts( $args, $auth = array() ) {
		$post_type = sanitize_key( Security::string_arg( $args['post_type'] ?? 'post', '' ) );
		$allowed   = self::assert_post_type_allowed( $post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		$pto = get_post_type_object( $post_type );
		if ( ! $pto ) {
			return new \WP_Error( 'invalid_post_type', __( 'Unknown post type.', 'praisonai-mcp' ) );
		}

		$edit_cap = ! empty( $pto->cap->edit_posts ) ? $pto->cap->edit_posts : 'edit_posts';
		if ( ! is_post_type_viewable( $pto ) && ! current_user_can( $edit_cap ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to list this post type.', 'praisonai-mcp' ) );
		}

		$allowed_statuses = array( 'any', 'publish', 'draft', 'pending', 'private', 'future' );
		$status           = sanitize_key( Security::string_arg( $args['post_status'] ?? 'any', '' ) );
		if ( ! in_array( $status, $allowed_statuses, true ) ) {
			return new \WP_Error( 'invalid_status', __( 'Unsupported post_status filter.', 'praisonai-mcp' ) );
		}

		$per_page = Security::bounded_int( $args['per_page'] ?? 20, 20, 1, 100 );
		$page     = Security::bounded_int( $args['page'] ?? 1, 1, 1, PHP_INT_MAX );

		// Users without this post type's edit capability can only query published posts.
		if ( ! current_user_can( $edit_cap ) ) {
			$status = 'publish';
		}

		$query_args = array(
			'post_type'      => $post_type,
			'post_status'    => $status,
			'posts_per_page' => $per_page,
			'paged'          => $page,
			's'              => sanitize_text_field( Security::string_arg( $args['search'] ?? '' ) ),
		);

		$posts = get_posts( $query_args );
		$items = array();
		foreach ( $posts as $post ) {
			if ( ! self::can_read_post_object( $post, is_array( $auth ) ? $auth : array() ) ) {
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
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_get_post( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = self::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! self::can_read_post_object( $post, is_array( $auth ) ? $auth : array() ) ) {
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
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_create_post( $args, $auth = array() ) {
		$post_type = sanitize_key( Security::string_arg( $args['post_type'] ?? 'post', '' ) );
		$allowed   = self::assert_post_type_allowed( $post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		$pto = get_post_type_object( $post_type );
		if ( ! $pto ) {
			return new \WP_Error( 'invalid_post_type', __( 'Unknown post type.', 'praisonai-mcp' ) );
		}
		if ( ! is_post_type_viewable( $pto ) && ( empty( $pto->show_ui ) || empty( $pto->show_in_rest ) ) ) {
			return new \WP_Error( 'forbidden', __( 'This post type cannot be created via MCP.', 'praisonai-mcp' ) );
		}

		$create_cap = ! empty( $pto->cap->create_posts ) ? $pto->cap->create_posts : ( ! empty( $pto->cap->edit_posts ) ? $pto->cap->edit_posts : 'edit_posts' );
		if ( ! current_user_can( $create_cap ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to create this post type.', 'praisonai-mcp' ) );
		}

		$allowed_statuses = array( 'draft', 'pending', 'publish', 'private', 'future' );
		$status           = sanitize_key( Security::string_arg( $args['status'] ?? 'draft', '' ) );
		if ( ! in_array( $status, $allowed_statuses, true ) ) {
			return new \WP_Error( 'invalid_status', __( 'Invalid post status.', 'praisonai-mcp' ) );
		}

		$settings    = Security::get_settings();
		$publish_cap = ! empty( $pto->cap->publish_posts ) ? $pto->cap->publish_posts : 'publish_posts';
		if ( ! empty( $settings['drafts_only_mode'] ) ) {
			$status = 'draft';
		} elseif ( in_array( $status, array( 'publish', 'future', 'private' ), true ) && ! current_user_can( $publish_cap ) ) {
			$status = 'pending';
		}

		$post_data = array(
			'post_title'   => wp_slash( sanitize_text_field( Security::string_arg( $args['title'] ?? '' ) ) ),
			'post_content' => wp_slash( wp_kses_post( Security::string_arg( $args['content'] ?? '' ) ) ),
			'post_excerpt' => wp_slash( sanitize_textarea_field( Security::string_arg( $args['excerpt'] ?? '' ) ) ),
			'post_type'    => $post_type,
			'post_status'  => $status,
			'post_author'  => get_current_user_id(),
		);
		$slug = Security::string_arg( $args['slug'] ?? '' );
		if ( '' !== $slug ) {
			$post_data['post_name'] = sanitize_title( $slug );
		}
		if ( ! empty( $args['categories'] ) && is_array( $args['categories'] ) ) {
			$cat_ids = array();
			foreach ( $args['categories'] as $cat_raw ) {
				$cat_id = Security::strict_int( $cat_raw );
				if ( null !== $cat_id && $cat_id >= 1 ) {
					$cat_ids[] = $cat_id;
				}
			}
			if ( ! empty( $cat_ids ) ) {
				$post_data['post_category'] = $cat_ids;
			}
		}

		$post_id = wp_insert_post( $post_data, true );
		if ( is_wp_error( $post_id ) ) {
			return $post_id;
		}

		if ( ! empty( $args['tags'] ) && is_array( $args['tags'] ) && is_object_in_taxonomy( $post_type, 'post_tag' ) ) {
			$clean_tags = array();
			foreach ( $args['tags'] as $tag_raw ) {
				$tag = sanitize_text_field( Security::string_arg( $tag_raw ) );
				if ( '' !== $tag ) {
					$clean_tags[] = $tag;
				}
			}
			if ( ! empty( $clean_tags ) ) {
				wp_set_post_tags( $post_id, $clean_tags );
			}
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
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_update_post( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = self::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to edit this post.', 'praisonai-mcp' ) );
		}

		$writable = Security::assert_drafts_only_post_writable( $post );
		if ( is_wp_error( $writable ) ) {
			return $writable;
		}

		$update = array( 'ID' => $post_id );
		if ( isset( $args['status'] ) ) {
			$allowed_statuses = array( 'draft', 'pending', 'publish', 'private', 'future' );
			$settings         = Security::get_settings();
			$status           = sanitize_key( Security::string_arg( $args['status'] ) );
			if ( ! in_array( $status, $allowed_statuses, true ) ) {
				return new \WP_Error( 'invalid_status', __( 'Invalid post status.', 'praisonai-mcp' ) );
			}
			if ( ! empty( $settings['drafts_only_mode'] ) && ! in_array( $status, array( 'draft', 'pending' ), true ) ) {
				return new \WP_Error( 'drafts_only', __( 'Cannot change post status away from draft while Drafts-Only Safe Mode is active.', 'praisonai-mcp' ) );
			}
			$pto         = get_post_type_object( $post->post_type );
			$publish_cap = ( $pto && ! empty( $pto->cap->publish_posts ) ) ? $pto->cap->publish_posts : 'publish_posts';
			if ( in_array( $status, array( 'publish', 'future', 'private' ), true ) && ! current_user_can( $publish_cap ) && ! current_user_can( 'publish_post', $post_id ) ) {
				return new \WP_Error( 'forbidden', __( 'User cannot publish posts of this type.', 'praisonai-mcp' ) );
			}
			$update['post_status'] = $status;
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'update_post' );

		if ( isset( $args['title'] ) ) {
			$update['post_title'] = wp_slash( sanitize_text_field( Security::string_arg( $args['title'] ) ) );
		}
		if ( isset( $args['content'] ) ) {
			$update['post_content'] = wp_slash( wp_kses_post( Security::string_arg( $args['content'] ) ) );
		}
		if ( isset( $args['excerpt'] ) ) {
			$update['post_excerpt'] = wp_slash( sanitize_textarea_field( Security::string_arg( $args['excerpt'] ) ) );
		}
		if ( isset( $args['slug'] ) ) {
			$update['post_name'] = sanitize_title( Security::string_arg( $args['slug'] ) );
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
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_delete_post( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = self::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! current_user_can( 'delete_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to delete this post.', 'praisonai-mcp' ) );
		}

		$writable = Security::assert_drafts_only_post_writable( $post );
		if ( is_wp_error( $writable ) ) {
			return $writable;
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
				'label' => '' !== $obj->label ? $obj->label : $slug,
			);
		}
		return array( 'post_types' => $out );
	}

	/**
	 * Tool: create_preview_link (HMAC-signed time-limited preview link).
	 *
	 * @param array $args Args.
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_create_preview_link( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = self::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}
		if (
			! in_array( $post->post_status, array( 'draft', 'pending', 'future' ), true )
			|| ! empty( $post->post_password )
			|| ! is_post_type_viewable( $post->post_type )
		) {
			return new \WP_Error( 'preview_not_allowed', __( 'Preview links are only permitted for non-password-protected draft, pending, or scheduled viewable posts.', 'praisonai-mcp' ) );
		}

		$hours   = Security::bounded_int( $args['expires_hours'] ?? 24, 24, 1, 168 );
		$expires = time() + ( $hours * HOUR_IN_SECONDS );
		$sig     = self::sign_preview_token( $post_id, $expires );

		$url = add_query_arg(
			array(
				'p'                     => $post_id,
				'preview'               => 'true',
				'praisonai_preview_exp' => $expires,
				'praisonai_preview_sig' => $sig,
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
		$exp_raw = ( isset( $_GET['praisonai_preview_exp'] ) && is_scalar( $_GET['praisonai_preview_exp'] ) ) ? Security::strict_int( sanitize_text_field( wp_unslash( $_GET['praisonai_preview_exp'] ) ) ) : null;
		$exp     = ( null !== $exp_raw && $exp_raw > 0 ) ? $exp_raw : 0;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Authenticated via HMAC-SHA256 signed expiring preview token.
		$sig = ( isset( $_GET['praisonai_preview_sig'] ) && is_scalar( $_GET['praisonai_preview_sig'] ) ) ? sanitize_text_field( wp_unslash( $_GET['praisonai_preview_sig'] ) ) : '';

		if (
			$exp
			&& $sig
			&& isset( $posts[0]->ID )
			&& in_array( $posts[0]->post_status, array( 'draft', 'pending', 'future' ), true )
			&& empty( $posts[0]->post_password )
			&& is_post_type_viewable( $posts[0]->post_type )
			&& self::verify_preview_token( (int) $posts[0]->ID, $exp, $sig )
		) {
			$posts[0]->post_status = 'publish';
			if ( ! headers_sent() ) {
				header( 'X-Robots-Tag: noindex, nofollow', true );
				header( 'Cache-Control: no-store, no-cache', true );
			}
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
		$taxonomy = sanitize_key( Security::string_arg( $args['taxonomy'] ?? 'category', '' ) );
		$tax      = get_taxonomy( $taxonomy );
		if ( ! $tax ) {
			return new \WP_Error( 'invalid_taxonomy', __( 'Unknown taxonomy.', 'praisonai-mcp' ) );
		}
		if ( ! is_taxonomy_viewable( $tax ) ) {
			$manage_cap = ! empty( $tax->cap->manage_terms ) ? $tax->cap->manage_terms : 'manage_categories';
			$assign_cap = ! empty( $tax->cap->assign_terms ) ? $tax->cap->assign_terms : 'edit_posts';
			if ( ! current_user_can( $manage_cap ) && ! current_user_can( $assign_cap ) ) {
				return new \WP_Error( 'forbidden', __( 'You do not have permission to view terms in this taxonomy.', 'praisonai-mcp' ) );
			}
		}

		$terms = get_terms(
			array(
				'taxonomy'   => $taxonomy,
				'hide_empty' => ! empty( $args['hide_empty'] ),
				'search'     => sanitize_text_field( Security::string_arg( $args['search'] ?? '' ) ),
				'number'     => Security::bounded_int( $args['number'] ?? 50, 50, 1, 100 ),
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
		$taxonomy = sanitize_key( Security::string_arg( $args['taxonomy'] ?? 'category', '' ) );
		$tax      = get_taxonomy( $taxonomy );
		if ( ! $tax ) {
			return new \WP_Error( 'invalid_taxonomy', __( 'Unknown taxonomy.', 'praisonai-mcp' ) );
		}
		$edit_cap = ! empty( $tax->cap->edit_terms ) ? $tax->cap->edit_terms : 'manage_categories';
		if ( ! current_user_can( $edit_cap ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to create terms in this taxonomy.', 'praisonai-mcp' ) );
		}

		$parent = 0;
		if ( isset( $args['parent'] ) ) {
			$parsed_parent = Security::strict_int( $args['parent'] );
			if ( null === $parsed_parent || $parsed_parent < 0 ) {
				return new \WP_Error( 'invalid_param', __( 'parent must be a non-negative integer.', 'praisonai-mcp' ) );
			}
			$parent = $parsed_parent;
		}

		$res = wp_insert_term(
			sanitize_text_field( Security::string_arg( $args['name'] ?? '' ) ),
			$taxonomy,
			array(
				'slug'        => sanitize_title( Security::string_arg( $args['slug'] ?? '' ) ),
				'description' => sanitize_textarea_field( Security::string_arg( $args['description'] ?? '' ) ),
				'parent'      => $parent,
			)
		);
		return is_wp_error( $res ) ? $res : array( 'term_id' => (int) $res['term_id'] );
	}

	/**
	 * Tool: get_post_meta.
	 *
	 * @param array $args Args.
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_get_post_meta( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = self::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! self::can_read_post_object( $post, is_array( $auth ) ? $auth : array() ) || ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		if ( isset( $args['meta_key'] ) ) {
			if ( ! is_scalar( $args['meta_key'] ) ) {
				return new \WP_Error( 'invalid_param', __( 'meta_key must be a string.', 'praisonai-mcp' ) );
			}
			$key = Security::string_arg( $args['meta_key'] );
			if ( '' !== $key ) {
				if ( ! preg_match( '/^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,190}$/', $key ) || is_protected_meta( $key, 'post' ) ) {
					return new \WP_Error( 'protected_meta', __( 'Reading protected or invalid meta keys is blocked.', 'praisonai-mcp' ) );
				}
				if ( ! current_user_can( 'edit_post_meta', $post_id, $key ) ) {
					return new \WP_Error( 'forbidden', __( 'You do not have permission to read this meta key.', 'praisonai-mcp' ) );
				}
				return array(
					'post_id'    => $post_id,
					'meta_key'   => $key, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- JSON response field name.
					'meta_value' => get_post_meta( $post_id, $key, true ), // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- JSON response field name.
				);
			}
		}

		$all_meta  = get_post_meta( $post_id );
		$safe_meta = array();
		foreach ( (array) $all_meta as $k => $v ) {
			if ( ! is_string( $k ) || is_protected_meta( $k, 'post' ) || ! current_user_can( 'edit_post_meta', $post_id, $k ) ) {
				continue;
			}
			$safe_meta[ $k ] = $v;
		}
		return array(
			'post_id' => $post_id,
			'meta'    => $safe_meta,
		);
	}

	/**
	 * Tool: update_post_meta.
	 *
	 * @param array $args Args.
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_update_post_meta( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		if ( isset( $args['meta_key'] ) && ! is_scalar( $args['meta_key'] ) ) {
			return new \WP_Error( 'invalid_param', __( 'meta_key must be a string.', 'praisonai-mcp' ) );
		}
		if ( isset( $args['meta_value'] ) && ! is_scalar( $args['meta_value'] ) ) {
			return new \WP_Error( 'invalid_param', __( 'meta_value must be a scalar value.', 'praisonai-mcp' ) );
		}
		$post     = get_post( $post_id );
		$meta_key = Security::string_arg( $args['meta_key'] ?? '' );

		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = self::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		$writable = Security::assert_drafts_only_post_writable( $post );
		if ( is_wp_error( $writable ) ) {
			return $writable;
		}

		if ( ! preg_match( '/^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,190}$/', $meta_key ) || is_protected_meta( $meta_key, 'post' ) ) {
			return new \WP_Error( 'protected_meta', __( 'Modifying protected or invalid meta keys directly is blocked.', 'praisonai-mcp' ) );
		}

		$meta_cap = metadata_exists( 'post', $post_id, $meta_key ) ? 'edit_post_meta' : 'add_post_meta';
		if ( ! current_user_can( $meta_cap, $post_id, $meta_key ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to modify this meta key.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'update_post_meta' );
		$meta_value  = sanitize_text_field( Security::string_arg( $args['meta_value'] ?? '' ) );
		update_post_meta( $post_id, wp_slash( $meta_key ), wp_slash( $meta_value ) );
		Tools_Site_Admin::maybe_auto_flush_cache();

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
			'posts_per_page' => Security::bounded_int( $args['per_page'] ?? 20, 20, 1, 100 ),
			's'              => sanitize_text_field( Security::string_arg( $args['search'] ?? '' ) ),
		);
		$mime_type = Security::string_arg( $args['mime_type'] ?? '' );
		if ( '' !== $mime_type ) {
			$query_args['post_mime_type'] = sanitize_mime_type( $mime_type );
		}
		$attachments = get_posts( $query_args );
		$items       = array();
		foreach ( $attachments as $att ) {
			if ( ! empty( $att->post_parent ) ) {
				$parent = get_post( (int) $att->post_parent );
				if ( $parent ) {
					$parent_public = is_post_type_viewable( $parent->post_type )
						&& 'publish' === $parent->post_status
						&& empty( $parent->post_password )
						&& current_user_can( 'read_post', $parent->ID );
					if ( ! $parent_public && ! current_user_can( 'edit_post', $parent->ID ) ) {
						continue;
					}
				}
			}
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
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_list_post_revisions( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );
		if ( $post ) {
			$allowed = self::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
			if ( is_wp_error( $allowed ) ) {
				return $allowed;
			}
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied or invalid post ID.', 'praisonai-mcp' ) );
		}
		if ( ! function_exists( 'wp_get_post_revisions' ) ) {
			return array( 'post_id' => $post_id, 'revisions' => array() );
		}
		$limit     = Security::bounded_int( $args['limit'] ?? 10, 10, 1, 50 );
		$revisions = wp_get_post_revisions( $post_id, array( 'posts_per_page' => $limit ) );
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
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_restore_post_revision( $args, $auth = array() ) {
		$rev_id = Security::strict_int( $args['revision_id'] ?? null );
		if ( null === $rev_id || $rev_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'revision_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$rev = function_exists( 'wp_get_post_revision' ) ? wp_get_post_revision( $rev_id ) : null;
		if ( ! $rev ) {
			return new \WP_Error( 'not_found', __( 'Revision not found.', 'praisonai-mcp' ) );
		}
		$parent_id   = (int) $rev->post_parent;
		$parent_post = get_post( $parent_id );
		if ( ! $parent_post ) {
			return new \WP_Error( 'not_found', __( 'Parent post not found.', 'praisonai-mcp' ) );
		}
		$allowed = self::assert_post_type_allowed( (string) $parent_post->post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! current_user_can( 'edit_post', $parent_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		$writable = Security::assert_drafts_only_post_writable( $parent_post );
		if ( is_wp_error( $writable ) ) {
			return $writable;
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
		$post_parent = 0;
		if ( isset( $args['post_parent'] ) ) {
			$parsed_parent = Security::strict_int( $args['post_parent'] );
			if ( null === $parsed_parent || $parsed_parent < 0 ) {
				return new \WP_Error( 'invalid_param', __( 'post_parent must be a non-negative integer.', 'praisonai-mcp' ) );
			}
			$post_parent = $parsed_parent;
		}
		if ( $post_parent > 0 ) {
			$parent_post = get_post( $post_parent );
			if ( ! $parent_post || ! current_user_can( 'edit_post', $post_parent ) ) {
				return new \WP_Error( 'forbidden', __( 'You do not have permission to attach media to this post.', 'praisonai-mcp' ) );
			}
		}

		$url = esc_url_raw( Security::string_arg( $args['url'] ?? '' ), array( 'https' ) );

		// Strict allowlist of safe media MIME types (no SVG/HTML/PHP/executables).
		$allowed_mimes = array(
			'jpg|jpeg|jpe' => 'image/jpeg',
			'png'          => 'image/png',
			'gif'          => 'image/gif',
			'webp'         => 'image/webp',
			'pdf'          => 'application/pdf',
		);

		$current_url = $url;
		$response    = null;
		for ( $hop = 0; $hop <= 2; $hop++ ) {
			$ssrf = Security::validate_external_url( $current_url, true );
			if ( is_wp_error( $ssrf ) ) {
				return $ssrf;
			}

			$response = wp_safe_remote_get(
				$current_url,
				array(
					'timeout'             => 15,
					'redirection'         => 0,
					'reject_unsafe_urls'  => true,
					'limit_response_size' => 10 * 1024 * 1024, // 10MB hard limit.
				)
			);
			if ( is_wp_error( $response ) ) {
				return new \WP_Error( 'download_failed', __( 'Failed to fetch media from URL.', 'praisonai-mcp' ) );
			}

			$status_code = (int) wp_remote_retrieve_response_code( $response );
			if ( in_array( $status_code, array( 301, 302, 303, 307, 308 ), true ) && $hop < 2 ) {
				$location = wp_remote_retrieve_header( $response, 'location' );
				if ( is_array( $location ) ) {
					$location = (string) reset( $location );
				}
				$location = trim( (string) $location );
				if ( '' === $location ) {
					return new \WP_Error( 'download_failed', __( 'Redirect response missing Location header.', 'praisonai-mcp' ) );
				}
				if ( 0 === strpos( $location, '//' ) ) {
					$location = 'https:' . $location;
				} elseif ( 0 === strpos( $location, '/' ) ) {
					$location = Security::extract_origin( $current_url ) . $location;
				}
				$current_url = esc_url_raw( $location, array( 'https' ) );
				continue;
			}
			break;
		}

		if ( ! is_array( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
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
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Staging downloaded media bytes into a wp_tempnam() temporary file for media_handle_sideload().
		if ( ! $tmp_file || false === file_put_contents( $tmp_file, $body ) ) {
			if ( $tmp_file && file_exists( $tmp_file ) ) {
				wp_delete_file( $tmp_file );
			}
			return new \WP_Error( 'tmp_failed', __( 'Could not stage temporary upload.', 'praisonai-mcp' ) );
		}

		$path_ext  = strtolower( pathinfo( (string) wp_parse_url( $current_url, PHP_URL_PATH ), PATHINFO_EXTENSION ) );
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

		$mime_filter = static function () use ( $allowed_mimes ) {
			return $allowed_mimes;
		};
		add_filter( 'upload_mimes', $mime_filter, PHP_INT_MAX );
		$attachment_id = null;
		try {
			$attachment_id = media_handle_sideload(
				$file_array,
				$post_parent,
				sanitize_text_field( Security::string_arg( $args['title'] ?? '' ) ),
				array()
			);
		} finally {
			remove_filter( 'upload_mimes', $mime_filter, PHP_INT_MAX );
			if ( ( null === $attachment_id || is_wp_error( $attachment_id ) ) && file_exists( $tmp_file ) ) {
				wp_delete_file( $tmp_file );
			}
		}

		if ( is_wp_error( $attachment_id ) ) {
			return $attachment_id;
		}

		$alt_text = Security::string_arg( $args['alt_text'] ?? '' );
		if ( '' !== $alt_text ) {
			update_post_meta( $attachment_id, '_wp_attachment_image_alt', wp_slash( sanitize_text_field( $alt_text ) ) );
		}

		do_action( 'praisonai_mcp_media_uploaded', $attachment_id );

		return array(
			'attachment_id' => (int) $attachment_id,
			'mime_type'     => $checked['type'],
			'url'           => wp_get_attachment_url( $attachment_id ),
		);
	}
}
