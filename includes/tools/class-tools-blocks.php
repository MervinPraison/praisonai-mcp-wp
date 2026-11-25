<?php
/**
 * Gutenberg Block-by-Block Editor Tools (surgical component editing without rewriting the whole page).
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP\Tools;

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
	 * @return array|\WP_Error
	 */
	public function tool_get_post_blocks( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		$post    = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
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
	 * @return array|\WP_Error
	 */
	public function tool_update_post_block( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		$path    = trim( (string) ( $args['block_path'] ?? '' ) );
		$post    = get_post( $post_id );

		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}
		if ( ! preg_match( '/^\d+(?:\.\d+)*$/', $path ) ) {
			return new \WP_Error( 'invalid_path', __( 'block_path must be a dot-delimited non-negative index path like "0" or "1.2".', 'praisonai-mcp' ) );
		}

		$blocks  = self::filter_non_empty_blocks( parse_blocks( $post->post_content ) );
		$indices = array_map( 'intval', explode( '.', $path ) );

		$ref = &$blocks;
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

		$snapshot_id = Snapshots::capture_post( $post_id, 'update_post_block' );

		if ( isset( $args['attrs'] ) && is_array( $args['attrs'] ) ) {
			$target['attrs'] = array_merge( (array) ( $target['attrs'] ?? array() ), $args['attrs'] );
		}
		if ( isset( $args['inner_html'] ) ) {
			$clean_html             = wp_kses_post( (string) $args['inner_html'] );
			$target['innerHTML']    = $clean_html;
			$target['innerContent'] = array( $clean_html );
		}

		$serialized = serialize_blocks( $blocks );
		$res        = wp_update_post(
			array(
				'ID'           => $post_id,
				'post_content' => $serialized,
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
	 * @return array|\WP_Error
	 */
	public function tool_insert_post_block( $args ) {
		$post_id    = absint( $args['post_id'] ?? 0 );
		$block_name = sanitize_text_field( (string) ( $args['block_name'] ?? '' ) );
		$post       = get_post( $post_id );

		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}
		if ( ! preg_match( '/^[a-z0-9-]+\/[a-z0-9-]+$/', $block_name ) ) {
			return new \WP_Error( 'invalid_block_name', __( 'Invalid Gutenberg block_name format (expected namespace/block).', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'insert_post_block' );
		$blocks      = self::filter_non_empty_blocks( parse_blocks( $post->post_content ) );
		$clean_html  = wp_kses_post( (string) ( $args['inner_html'] ?? '' ) );
		$new_block   = array(
			'blockName'    => $block_name,
			'attrs'        => isset( $args['attrs'] ) && is_array( $args['attrs'] ) ? $args['attrs'] : array(),
			'innerBlocks'  => array(),
			'innerHTML'    => $clean_html,
			'innerContent' => array( $clean_html ),
		);

		$pos = isset( $args['position'] ) ? (int) $args['position'] : -1;
		if ( $pos < 0 || $pos >= count( $blocks ) ) {
			$blocks[] = $new_block;
			$pos      = count( $blocks ) - 1;
		} else {
			array_splice( $blocks, $pos, 0, array( $new_block ) );
		}

		$res = wp_update_post(
			array(
				'ID'           => $post_id,
				'post_content' => serialize_blocks( $blocks ),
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
	 * @return array|\WP_Error
	 */
	public function tool_delete_post_block( $args ) {
		$post_id = absint( $args['post_id'] ?? 0 );
		$index   = absint( $args['block_index'] ?? 0 );
		$post    = get_post( $post_id );

		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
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
				'post_content' => serialize_blocks( $blocks ),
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
		$search   = strtolower( sanitize_text_field( (string) ( $args['search'] ?? '' ) ) );
		$limit    = min( 100, max( 1, absint( $args['limit'] ?? 30 ) ) );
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
		return array_values( $out );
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
				'block_name' => $block['blockName'] ?: 'core/freeform',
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
