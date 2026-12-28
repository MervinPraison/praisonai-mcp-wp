<?php
/**
 * Gutenberg Block-by-Block Editor Tools (surgical component editing without rewriting the whole page).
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
 * Enables safe block-by-block inspection, update, insertion, deletion, and reordering.
 */
class Tools_Blocks implements Tool_Provider {

	/**
	 * Always available on WordPress 6.4+.
	 *
	 * @return bool
	 */
	public function is_available() {
		return true;
	}

	/**
	 * Register block editor tools.
	 *
	 * @return array
	 */
	public function get_tools() {
		return array(
			array(
				'name'        => 'get_post_blocks',
				'module'      => 'block_editor',
				'description' => 'Parse a post or page into an indexed Gutenberg block tree (paths like "0", "1", "1.0") for surgical block-by-block editing.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id' => array( 'type' => 'integer' ),
					),
				),
				'callback'    => array( $this, 'tool_get_post_blocks' ),
			),
			array(
				'name'        => 'update_post_block',
				'module'      => 'block_editor',
				'description' => 'Update a single Gutenberg block by index path (e.g. "0" or "2.1") without touching surrounding blocks. Captures a 72h snapshot and auto-flushes cache.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id', 'block_path' ),
					'properties' => array(
						'post_id'    => array( 'type' => 'integer' ),
						'block_path' => array( 'type' => 'string', 'description' => 'Dot-delimited block index path from get_post_blocks (e.g. "0" or "1.2").' ),
						'inner_html' => array( 'type' => 'string', 'description' => 'Replacement sanitized HTML for this block.' ),
						'attrs'      => array( 'type' => 'object', 'description' => 'Block attributes to merge.' ),
					),
				),
				'callback'    => array( $this, 'tool_update_post_block' ),
			),
			array(
				'name'        => 'insert_post_block',
				'module'      => 'block_editor',
				'description' => 'Insert a new Gutenberg block at a specific index in a post/page without rewriting the rest of the page.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id', 'block_name', 'inner_html' ),
					'properties' => array(
						'post_id'    => array( 'type' => 'integer' ),
						'block_name' => array( 'type' => 'string', 'description' => 'Block type name, e.g. core/paragraph, core/heading, core/button.' ),
						'inner_html' => array( 'type' => 'string' ),
						'attrs'      => array( 'type' => 'object' ),
						'position'   => array( 'type' => 'integer', 'description' => '0-based insert position (-1 appends to end).', 'default' => -1 ),
					),
				),
				'callback'    => array( $this, 'tool_insert_post_block' ),
			),
			array(
				'name'        => 'delete_post_block',
				'module'      => 'block_editor',
				'description' => 'Remove a single top-level block by index from a post/page (captures 72h snapshot).',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id', 'block_index' ),
					'properties' => array(
						'post_id'     => array( 'type' => 'integer' ),
						'block_index' => array( 'type' => 'integer', 'minimum' => 0 ),
					),
				),
				'callback'    => array( $this, 'tool_delete_post_block' ),
			),
			array(
				'name'        => 'list_block_patterns',
				'module'      => 'block_editor',
				'description' => 'List registered Gutenberg block patterns available on this WordPress site.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'search' => array( 'type' => 'string' ),
						'limit'  => array( 'type' => 'integer', 'default' => 30 ),
					),
				),
				'callback'    => array( $this, 'tool_list_block_patterns' ),
			),
		);
	}

	/**
	 * Tool: get_post_blocks.
	 *
	 * @param array $args Args.
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_get_post_blocks( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = Tools_Core_Content::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		$blocks = self::filter_non_empty_blocks( parse_blocks( $post->post_content ) );
		return array(
			'post_id' => $post_id,
			'title'   => $post->post_title,
			'count'   => count( $blocks ),
			'blocks'  => self::format_block_tree( $blocks, '' ),
		);
	}

	/**
	 * Tool: update_post_block.
	 *
	 * @param array $args Args.
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_update_post_block( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$path = trim( Security::string_arg( $args['block_path'] ?? '' ) );
		$post = get_post( $post_id );

		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = Tools_Core_Content::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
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

		if ( ! preg_match( '/^\d+(?:\.\d+)*$/', $path ) ) {
			return new \WP_Error( 'invalid_path', __( 'block_path must be a dot-delimited non-negative index path like "0" or "1.2".', 'praisonai-mcp' ) );
		}

		$blocks  = self::filter_non_empty_blocks( parse_blocks( $post->post_content ) );
		$indices = array_map( 'intval', explode( '.', $path ) );

		$ref  = &$blocks;
		$last = count( $indices ) - 1;
		for ( $i = 0; $i <= $last; $i++ ) {
			$idx = $indices[ $i ];
			if ( ! isset( $ref[ $idx ] ) ) {
				return new \WP_Error( 'block_not_found', __( 'Specified block_path does not exist.', 'praisonai-mcp' ) );
			}
			if ( $i === $last ) {
				$target = &$ref[ $idx ];
			} else {
				$ref = &$ref[ $idx ]['innerBlocks'];
			}
		}

		$target_name      = (string) ( $target['blockName'] ?? '' );
		$allow_unfiltered = current_user_can( 'unfiltered_html' );
		if ( in_array( $target_name, array( 'core/html', 'core/shortcode' ), true ) && ! $allow_unfiltered ) {
			return new \WP_Error( 'forbidden', __( 'Updating core/html or core/shortcode blocks requires the unfiltered_html capability.', 'praisonai-mcp' ) );
		}
		if ( isset( $args['inner_html'] ) && ! empty( $target['innerBlocks'] ) ) {
			return new \WP_Error( 'container_block_protected', __( 'Cannot replace inner_html on a container block with innerBlocks; update child blocks by path instead.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'update_post_block' );

		if ( isset( $args['attrs'] ) && is_array( $args['attrs'] ) ) {
			$clean_attrs     = self::sanitize_block_attrs( $args['attrs'], $allow_unfiltered );
			$target['attrs'] = array_merge( (array) ( $target['attrs'] ?? array() ), $clean_attrs );
		}
		if ( isset( $args['inner_html'] ) ) {
			$clean_html             = wp_kses_post( Security::string_arg( $args['inner_html'] ) );
			$target['innerHTML']    = $clean_html;
			$target['innerContent'] = array( $clean_html );
		}

		$serialized = serialize_blocks( $blocks );
		$res        = wp_update_post(
			array(
				'ID'           => $post_id,
				'post_content' => wp_slash( $serialized ),
			),
			true
		);
		if ( is_wp_error( $res ) ) {
			return $res;
		}

		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'updated'      => true,
			'post_id'      => $post_id,
			'block_path'   => $path,
			'block_name'   => $target['blockName'] ?? '',
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: insert_post_block.
	 *
	 * @param array $args Args.
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_insert_post_block( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$block_name = sanitize_text_field( Security::string_arg( $args['block_name'] ?? '' ) );
		$post       = get_post( $post_id );

		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = Tools_Core_Content::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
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

		if ( ! preg_match( '/^[a-z0-9\-]+\/[a-z0-9\-]+$/', $block_name ) ) {
			return new \WP_Error( 'invalid_block_name', __( 'Invalid Gutenberg block_name format (expected namespace/block).', 'praisonai-mcp' ) );
		}

		$allow_unfiltered = current_user_can( 'unfiltered_html' );
		if ( in_array( $block_name, array( 'core/html', 'core/shortcode' ), true ) && ! $allow_unfiltered ) {
			return new \WP_Error( 'forbidden', __( 'Inserting core/html or core/shortcode blocks requires the unfiltered_html capability.', 'praisonai-mcp' ) );
		}

		$pos = -1;
		if ( isset( $args['position'] ) ) {
			$parsed_pos = Security::strict_int( $args['position'] );
			if ( null === $parsed_pos || $parsed_pos < -1 ) {
				return new \WP_Error( 'invalid_param', __( 'position must be -1 (append) or a non-negative integer.', 'praisonai-mcp' ) );
			}
			$pos = $parsed_pos;
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'insert_post_block' );
		$blocks      = self::filter_non_empty_blocks( parse_blocks( $post->post_content ) );
		$clean_html  = wp_kses_post( Security::string_arg( $args['inner_html'] ?? '' ) );
		$clean_attrs = isset( $args['attrs'] ) && is_array( $args['attrs'] ) ? self::sanitize_block_attrs( $args['attrs'], $allow_unfiltered ) : array();
		$new_block   = array(
			'blockName'    => $block_name,
			'attrs'        => $clean_attrs,
			'innerBlocks'  => array(),
			'innerHTML'    => $clean_html,
			'innerContent' => array( $clean_html ),
		);

		if ( $pos < 0 || $pos >= count( $blocks ) ) {
			$blocks[] = $new_block;
			$pos      = count( $blocks ) - 1;
		} else {
			array_splice( $blocks, $pos, 0, array( $new_block ) );
		}

		$res = wp_update_post(
			array(
				'ID'           => $post_id,
				'post_content' => wp_slash( serialize_blocks( $blocks ) ),
			),
			true
		);
		if ( is_wp_error( $res ) ) {
			return $res;
		}

		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'inserted'     => true,
			'post_id'      => $post_id,
			'block_path'   => (string) $pos,
			'block_name'   => $block_name,
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: delete_post_block.
	 *
	 * @param array $args Args.
	 * @param array $auth Optional MCP auth context.
	 * @return array|\WP_Error
	 */
	public function tool_delete_post_block( $args, $auth = array() ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$index = Security::strict_int( $args['block_index'] ?? null );
		if ( null === $index || $index < 0 ) {
			return new \WP_Error( 'invalid_param', __( 'block_index must be a non-negative integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );

		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		$allowed = Tools_Core_Content::assert_post_type_allowed( (string) $post->post_type, is_array( $auth ) ? $auth : array() );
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

		$blocks = self::filter_non_empty_blocks( parse_blocks( $post->post_content ) );
		if ( ! isset( $blocks[ $index ] ) ) {
			return new \WP_Error( 'block_not_found', __( 'Block index out of range.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'delete_post_block' );
		$removed     = $blocks[ $index ]['blockName'] ?? '';
		array_splice( $blocks, $index, 1 );

		$res = wp_update_post(
			array(
				'ID'           => $post_id,
				'post_content' => wp_slash( serialize_blocks( $blocks ) ),
			),
			true
		);
		if ( is_wp_error( $res ) ) {
			return $res;
		}

		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'deleted'      => true,
			'post_id'      => $post_id,
			'removed_name' => $removed,
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: list_block_patterns.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_block_patterns( $args ) {
		if ( ! class_exists( 'WP_Block_Patterns_Registry' ) ) {
			return array( 'patterns' => array() );
		}
		$search   = strtolower( sanitize_text_field( Security::string_arg( $args['search'] ?? '' ) ) );
		$limit    = Security::bounded_int( $args['limit'] ?? 30, 30, 1, 100 );
		$patterns = \WP_Block_Patterns_Registry::get_instance()->get_all_registered();
		$out      = array();
		foreach ( $patterns as $pattern ) {
			if ( $search && false === stripos( ( $pattern['title'] ?? '' ) . ' ' . ( $pattern['name'] ?? '' ), $search ) ) {
				continue;
			}
			$out[] = array(
				'name'        => $pattern['name'] ?? '',
				'title'       => $pattern['title'] ?? '',
				'categories'  => $pattern['categories'] ?? array(),
				'description' => $pattern['description'] ?? '',
			);
			if ( count( $out ) >= $limit ) {
				break;
			}
		}
		return array( 'count' => count( $out ), 'patterns' => $out );
	}

	/**
	 * Recursively sanitize Gutenberg block attributes (strips HTML tags, dangerous URI schemes, and style.css without unfiltered_html).
	 *
	 * @param array  $attrs            Raw block attributes.
	 * @param bool   $allow_unfiltered Whether current user holds unfiltered_html.
	 * @param string $parent_key       Parent attribute key.
	 * @param int    $depth            Current recursion depth.
	 * @return array
	 */
	private static function sanitize_block_attrs( $attrs, $allow_unfiltered = false, $parent_key = '', $depth = 0 ) {
		if ( ! is_array( $attrs ) || $depth > 10 ) {
			return array();
		}
		$clean = array();
		foreach ( $attrs as $key => $val ) {
			$clean_key = is_int( $key ) ? $key : sanitize_text_field( (string) $key );
			if ( ! $allow_unfiltered && 'style' === $parent_key && 'css' === strtolower( (string) $clean_key ) ) {
				continue;
			}
			if ( is_array( $val ) ) {
				$clean[ $clean_key ] = self::sanitize_block_attrs( $val, $allow_unfiltered, strtolower( (string) $clean_key ), $depth + 1 );
			} elseif ( is_string( $val ) ) {
				$sanitized = wp_strip_all_tags( $val );
				$collapsed = preg_replace( '/[\x00-\x20]+/', '', $sanitized );
				if ( is_string( $collapsed ) && preg_match( '/^(?:javascript|vbscript|data):/i', $collapsed ) ) {
					$sanitized = '';
				}
				$clean[ $clean_key ] = $sanitized;
			} elseif ( is_bool( $val ) || is_int( $val ) || is_float( $val ) || null === $val ) {
				$clean[ $clean_key ] = $val;
			}
		}
		return $clean;
	}

	/**
	 * Remove whitespace-only freeform blocks produced by parse_blocks().
	 *
	 * @param array $blocks Parsed blocks.
	 * @return array
	 */
	private static function filter_non_empty_blocks( $blocks ) {
		$out = array();
		foreach ( $blocks as $block ) {
			if ( empty( $block['blockName'] ) && '' === trim( (string) ( $block['innerHTML'] ?? '' ) ) ) {
				continue;
			}
			$out[] = $block;
		}
		return $out;
	}

	/**
	 * Format parsed blocks into a readable indexed tree.
	 *
	 * @param array  $blocks Parsed blocks.
	 * @param string $prefix Path prefix.
	 * @return array
	 */
	private static function format_block_tree( $blocks, $prefix ) {
		$out = array();
		foreach ( $blocks as $idx => $block ) {
			$path = '' === $prefix ? (string) $idx : $prefix . '.' . $idx;
			$item = array(
				'path'       => $path,
				'block_name' => ! empty( $block['blockName'] ) ? $block['blockName'] : 'core/freeform',
				'attrs'      => $block['attrs'] ?? array(),
				'inner_html' => trim( (string) ( $block['innerHTML'] ?? '' ) ),
			);
			if ( ! empty( $block['innerBlocks'] ) ) {
				$item['inner_blocks'] = self::format_block_tree( $block['innerBlocks'], $path );
			}
			$out[] = $item;
		}
		return $out;
	}
}
