<?php
/**
 * WordPress Site Inspection, Comments, Allowlisted Options, Diagnostics & Cache Flushing Tools.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP\Tools;

use PraisonAI_MCP\Prompt_Guard;
use PraisonAI_MCP\Security;
use PraisonAI_MCP\Snapshots;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Provides governed site inspection, comment moderation, allowlisted option, and cache management MCP tools.
 */
class Tools_Site_Admin implements Tool_Provider {

	/**
	 * Site options that may be read or updated via MCP (non-sensitive display and editorial settings only).
	 *
	 * @var array
	 */
	private static $allowed_options = array(
		'blogname',
		'blogdescription',
		'date_format',
		'time_format',
		'timezone_string',
		'start_of_week',
		'default_category',
		'posts_per_page',
		'comments_per_page',
		'default_comment_status',
		'default_ping_status',
		'thumbnail_size_w',
		'thumbnail_size_h',
		'medium_size_w',
		'medium_size_h',
		'large_size_w',
		'large_size_h',
	);

	/**
	 * Always available.
	 *
	 * @return bool
	 */
	public function is_available() {
		return true;
	}

	/**
	 * Register site admin tools.
	 *
	 * @return array
	 */
	public function get_tools() {
		return array(
			array(
				'name'        => 'list_comments',
				'module'      => 'site_admin',
				'description' => 'List comments with status filtering. Visitor comment bodies are wrapped with untrusted-data prompt guard markers.',
				'capability'  => 'moderate_comments',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'post_id' => array( 'type' => 'integer' ),
						'status'  => array( 'type' => 'string', 'default' => 'all', 'enum' => array( 'all', 'approve', 'hold', 'spam', 'trash' ) ),
						'number'  => array( 'type' => 'integer', 'default' => 20, 'maximum' => 100 ),
					),
				),
				'callback'    => array( $this, 'tool_list_comments' ),
			),
			array(
				'name'        => 'moderate_comment',
				'module'      => 'site_admin',
				'description' => 'Approve, hold, spam, or trash a WordPress comment.',
				'capability'  => 'moderate_comments',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'comment_id', 'status' ),
					'properties' => array(
						'comment_id' => array( 'type' => 'integer' ),
						'status'     => array( 'type' => 'string', 'enum' => array( 'approve', 'hold', 'spam', 'trash' ) ),
					),
				),
				'callback'    => array( $this, 'tool_moderate_comment' ),
			),
			array(
				'name'        => 'list_menus',
				'module'      => 'site_admin',
				'description' => 'List registered WordPress navigation menus and their menu items.',
				'capability'  => 'edit_theme_options',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_list_menus' ),
			),
			array(
				'name'        => 'list_widgets',
				'module'      => 'site_admin',
				'description' => 'List active WordPress sidebars and their assigned widgets.',
				'capability'  => 'edit_theme_options',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_list_widgets' ),
			),
			array(
				'name'        => 'list_users',
				'module'      => 'site_admin',
				'description' => 'List WordPress users and their roles (read-only; emails automatically masked when DLP is enabled).',
				'capability'  => 'list_users',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'role'   => array( 'type' => 'string' ),
						'number' => array( 'type' => 'integer', 'default' => 25, 'maximum' => 100 ),
					),
				),
				'callback'    => array( $this, 'tool_list_users' ),
			),
			array(
				'name'        => 'list_plugins',
				'module'      => 'site_admin',
				'description' => 'List installed WordPress plugins with active status and version (read-only).',
				'capability'  => 'activate_plugins',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_list_plugins' ),
			),
			array(
				'name'        => 'list_themes',
				'module'      => 'site_admin',
				'description' => 'List installed WordPress themes and highlight the active theme.',
				'capability'  => 'switch_themes',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_list_themes' ),
			),
			array(
				'name'        => 'get_site_option',
				'module'      => 'site_admin',
				'description' => 'Read a non-sensitive WordPress site option (e.g. blogname, blogdescription, posts_per_page).',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'option_name' ),
					'properties' => array(
						'option_name' => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_get_site_option' ),
			),
			array(
				'name'        => 'update_site_option',
				'module'      => 'site_admin',
				'description' => 'Update a safe WordPress site option (captures 72h rollback snapshot; HITL-gated by default).',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'option_name', 'value' ),
					'properties' => array(
						'option_name' => array( 'type' => 'string' ),
						'value'       => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_update_site_option' ),
			),
			array(
				'name'        => 'get_site_health',
				'module'      => 'site_admin',
				'description' => 'Return WordPress site health summary: versions, HTTPS status, active theme, plugin count, and MCP governance stats.',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_get_site_health' ),
			),
			array(
				'name'        => 'flush_all_caches',
				'module'      => 'site_admin',
				'description' => 'Flush WordPress object cache and detected page cache plugins (WP Rocket, W3TC, LiteSpeed, WP Super Cache, SG Optimizer, Elementor CSS).',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_flush_all_caches' ),
			),
			array(
				'name'        => 'list_cron_events',
				'module'      => 'site_admin',
				'description' => 'Inspect scheduled WordPress WP-Cron events, hooks, recurrence schedules, and next execution timestamps.',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'limit' => array( 'type' => 'integer', 'default' => 50, 'maximum' => 200 ),
					),
				),
				'callback'    => array( $this, 'tool_list_cron_events' ),
			),
			array(
				'name'        => 'read_debug_log',
				'module'      => 'site_admin',
				'description' => 'Safely tail the last N lines of wp-content/debug.log for troubleshooting (read-only; secrets & PII automatically masked by DLP).',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'lines' => array( 'type' => 'integer', 'default' => 50, 'minimum' => 1, 'maximum' => 200 ),
					),
				),
				'callback'    => array( $this, 'tool_read_debug_log' ),
			),
			array(
				'name'        => 'db_list_tables',
				'module'      => 'site_admin',
				'description' => 'Inspect WordPress database tables, estimated row counts, and table sizes safely (read-only schema overview; no arbitrary SQL).',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_db_list_tables' ),
			),
		);
	}

	/**
	 * Auto-flush caches when enabled in plugin settings.
	 *
	 * @return array Flushed cache backends.
	 */
	public static function maybe_auto_flush_cache() {
		$settings = Security::get_settings();
		if ( empty( $settings['auto_flush_cache'] ) ) {
			return array();
		}
		return self::flush_caches_internal();
	}

	/**
	 * Flush WordPress object cache and popular page caching plugins.
	 *
	 * @return array
	 */
	public static function flush_caches_internal() {
		$flushed = array();

		if ( function_exists( 'wp_cache_flush' ) ) {
			wp_cache_flush();
			$flushed[] = 'wp_object_cache';
		}
		if ( function_exists( 'rocket_clean_domain' ) ) {
			rocket_clean_domain();
			$flushed[] = 'wp_rocket';
		}
		if ( function_exists( 'w3tc_flush_all' ) ) {
			w3tc_flush_all();
			$flushed[] = 'w3_total_cache';
		}
		if ( function_exists( 'wp_cache_clear_cache' ) ) {
			wp_cache_clear_cache();
			$flushed[] = 'wp_super_cache';
		}
		if ( class_exists( 'LiteSpeed_Cache_API' ) && method_exists( 'LiteSpeed_Cache_API', 'purge_all' ) ) {
			\LiteSpeed_Cache_API::purge_all();
			$flushed[] = 'litespeed_cache';
		}
		if ( function_exists( 'sg_cachepress_purge_cache' ) ) {
			sg_cachepress_purge_cache();
			$flushed[] = 'sg_optimizer';
		}
		if ( class_exists( '\Elementor\Plugin' ) && isset( \Elementor\Plugin::$instance->files_manager ) ) {
			\Elementor\Plugin::$instance->files_manager->clear_cache();
			$flushed[] = 'elementor_css';
		}

		do_action( 'praisonai_mcp_caches_flushed', $flushed );
		return $flushed;
	}

	/**
	 * Tool: list_comments.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_list_comments( $args ) {
		$allowed_statuses = array( 'all', 'approve', 'hold', 'spam', 'trash' );
		$status           = sanitize_key( Security::string_arg( $args['status'] ?? 'all', '' ) );
		if ( ! in_array( $status, $allowed_statuses, true ) ) {
			return new \WP_Error( 'invalid_status', __( 'Invalid comment status filter.', 'praisonai-mcp' ) );
		}

		$post_id_filter = 0;
		if ( isset( $args['post_id'] ) ) {
			$parsed_post_id = Security::strict_int( $args['post_id'] );
			if ( null === $parsed_post_id || $parsed_post_id < 0 ) {
				return new \WP_Error( 'invalid_param', __( 'post_id must be a non-negative integer.', 'praisonai-mcp' ) );
			}
			$post_id_filter = $parsed_post_id;
		}

		$comments = get_comments(
			array(
				'post_id'  => $post_id_filter,
				'status'   => $status,
				'type__in' => array( 'comment', 'pingback', 'trackback' ),
				'number'   => Security::bounded_int( $args['number'] ?? 20, 20, 1, 100 ),
			)
		);
		$out = array();
		foreach ( $comments as $c ) {
			$post_id = (int) $c->comment_post_ID;
			if ( $post_id > 0 ) {
				$parent = get_post( $post_id );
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
			$out[] = array(
				'id'       => (int) $c->comment_ID,
				'post_id'  => $post_id,
				'author'   => Prompt_Guard::wrap_untrusted_content( (string) $c->comment_author, 'wordpress_comment_author' ),
				'email'    => $c->comment_author_email,
				'status'   => $c->comment_approved,
				'date_gmt' => $c->comment_date_gmt,
				'content'  => Prompt_Guard::wrap_untrusted_content( (string) $c->comment_content, 'wordpress_comment' ),
			);
		}
		return array( 'count' => count( $out ), 'comments' => $out );
	}

	/**
	 * Tool: moderate_comment.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_moderate_comment( $args ) {
		$id = Security::strict_int( $args['comment_id'] ?? null );
		if ( null === $id || $id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'comment_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$status           = sanitize_key( Security::string_arg( $args['status'] ?? '' ) );
		$allowed_statuses = array( 'approve', 'hold', 'spam', 'trash' );

		if ( ! in_array( $status, $allowed_statuses, true ) ) {
			return new \WP_Error( 'invalid_status', __( 'Invalid comment moderation status.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'moderate_comments' ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to moderate comments.', 'praisonai-mcp' ) );
		}

		$comment = get_comment( $id );
		if ( ! $comment ) {
			return new \WP_Error( 'not_found', __( 'Comment not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_comment', $id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to moderate this comment.', 'praisonai-mcp' ) );
		}
		if ( ! in_array( Security::string_arg( $comment->comment_type ?? '' ), array( 'comment', 'pingback', 'trackback', '' ), true ) ) {
			return new \WP_Error( 'forbidden_comment_type', __( 'Moderating internal or non-comment record types via MCP is blocked.', 'praisonai-mcp' ) );
		}

		$ok = wp_set_comment_status( $id, $status );
		if ( ! $ok ) {
			return new \WP_Error( 'comment_update_failed', __( 'Could not update comment status.', 'praisonai-mcp' ) );
		}
		return array( 'comment_id' => $id, 'status' => $status );
	}

	/**
	 * Tool: list_menus.
	 *
	 * @return array
	 */
	public function tool_list_menus() {
		$menus = wp_get_nav_menus();
		$out   = array();
		foreach ( $menus as $menu ) {
			$items = wp_get_nav_menu_items( $menu->term_id );
			$out[] = array(
				'id'    => (int) $menu->term_id,
				'name'  => $menu->name,
				'slug'  => $menu->slug,
				'items' => array_map(
					static function ( $i ) {
						return array(
							'id'     => (int) $i->ID,
							'title'  => $i->title,
							'url'    => $i->url,
							'parent' => (int) $i->menu_item_parent,
						);
					},
					is_array( $items ) ? $items : array()
				),
			);
		}
		return array( 'menus' => $out );
	}

	/**
	 * Tool: list_widgets.
	 *
	 * @return array
	 */
	public function tool_list_widgets() {
		$sidebars = get_option( 'sidebars_widgets', array() );
		if ( is_array( $sidebars ) ) {
			unset( $sidebars['array_version'] );
		}
		return array( 'sidebars' => is_array( $sidebars ) ? $sidebars : array() );
	}

	/**
	 * Tool: list_users.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_users( $args ) {
		$users = get_users(
			array(
				'role'   => sanitize_key( Security::string_arg( $args['role'] ?? '' ) ),
				'number' => Security::bounded_int( $args['number'] ?? 25, 25, 1, 100 ),
			)
		);
		$out = array();
		foreach ( $users as $u ) {
			$out[] = array(
				'id'           => (int) $u->ID,
				'login'        => $u->user_login,
				'display_name' => $u->display_name,
				'email'        => $u->user_email,
				'roles'        => (array) $u->roles,
			);
		}
		return array( 'count' => count( $out ), 'users' => $out );
	}

	/**
	 * Tool: list_plugins.
	 *
	 * @return array
	 */
	public function tool_list_plugins() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$all    = get_plugins();
		$active = (array) get_option( 'active_plugins', array() );
		$out    = array();
		foreach ( $all as $file => $meta ) {
			$out[] = array(
				'plugin'  => $file,
				'name'    => $meta['Name'] ?? $file,
				'version' => $meta['Version'] ?? '',
				'active'  => in_array( $file, $active, true ),
			);
		}
		return array( 'count' => count( $out ), 'plugins' => $out );
	}

	/**
	 * Tool: list_themes.
	 *
	 * @return array
	 */
	public function tool_list_themes() {
		$themes = wp_get_themes();
		$active = get_stylesheet();
		$out    = array();
		foreach ( $themes as $slug => $theme ) {
			$out[] = array(
				'slug'    => $slug,
				'name'    => $theme->get( 'Name' ),
				'version' => $theme->get( 'Version' ),
				'active'  => ( $slug === $active ),
			);
		}
		return array( 'themes' => $out );
	}

	/**
	 * Tool: get_site_option.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_get_site_option( $args ) {
		$key = sanitize_key( Security::string_arg( $args['option_name'] ?? '' ) );
		if ( '' === $key || ! self::is_allowed_option( $key ) ) {
			return new \WP_Error( 'blocked_option', __( 'Reading this site option via MCP is forbidden. Only a small allowlist of display and editorial settings is permitted.', 'praisonai-mcp' ) );
		}
		return array(
			'option_name' => $key,
			'value'       => get_option( $key, null ),
		);
	}

	/**
	 * Tool: update_site_option.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_update_site_option( $args ) {
		$key = sanitize_key( Security::string_arg( $args['option_name'] ?? '' ) );
		if ( '' === $key || ! self::is_allowed_option( $key ) ) {
			return new \WP_Error( 'blocked_option', __( 'Modifying this site option via MCP is forbidden. Only a small allowlist of display and editorial settings is permitted.', 'praisonai-mcp' ) );
		}

		$validated = self::validate_allowed_option_value( $key, $args['value'] ?? '' );
		if ( is_wp_error( $validated ) ) {
			return $validated;
		}

		$snapshot_id = Snapshots::capture_option( $key, 'update_site_option' );
		update_option( $key, $validated );
		self::maybe_auto_flush_cache();

		return array(
			'updated'      => true,
			'option_name'  => $key,
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: get_site_health.
	 *
	 * @return array
	 */
	public function tool_get_site_health() {
		return array(
			'site_name'      => get_bloginfo( 'name' ),
			'site_url'       => home_url(),
			'is_ssl'         => is_ssl(),
			'wp_version'     => get_bloginfo( 'version' ),
			'php_version'    => PHP_VERSION,
			'active_plugins' => count( (array) get_option( 'active_plugins', array() ) ),
			'mcp_stats'      => \PraisonAI_MCP\Audit_Log::get_stats(),
		);
	}

	/**
	 * Tool: flush_all_caches.
	 *
	 * @return array
	 */
	public function tool_flush_all_caches() {
		$flushed = self::flush_caches_internal();
		return array(
			'flushed' => true,
			'targets' => $flushed,
		);
	}

	/**
	 * Tool: list_cron_events.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_cron_events( $args ) {
		$limit  = Security::bounded_int( $args['limit'] ?? 50, 50, 1, 200 );
		$crons  = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
		$events = array();

		if ( is_array( $crons ) ) {
			foreach ( $crons as $timestamp => $hooks ) {
				foreach ( (array) $hooks as $hook => $instances ) {
					foreach ( (array) $instances as $inst ) {
						$events[] = array(
							'hook'      => $hook,
							'schedule'  => ! empty( $inst['schedule'] ) ? $inst['schedule'] : 'once',
							'next_run'  => gmdate( 'Y-m-d H:i:s', (int) $timestamp ) . ' UTC',
						);
						if ( count( $events ) >= $limit ) {
							break 3;
						}
					}
				}
			}
		}

		return array( 'count' => count( $events ), 'events' => $events );
	}

	/**
	 * Tool: read_debug_log (strict path boundary check inside WP_CONTENT_DIR, bounded 256 KB EOF seek, path redaction & Prompt Guard wrapping).
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_read_debug_log( $args ) {
		if ( is_multisite() && ! is_super_admin() ) {
			return new \WP_Error( 'forbidden', __( 'Only Multisite Network Administrators may read the shared debug.log.', 'praisonai-mcp' ) );
		}

		$lines       = Security::bounded_int( $args['lines'] ?? 50, 50, 1, 200 );
		$content_dir = defined( 'WP_CONTENT_DIR' ) ? realpath( WP_CONTENT_DIR ) : false;
		if ( ! $content_dir ) {
			return new \WP_Error( 'unavailable', __( 'WP_CONTENT_DIR is unavailable.', 'praisonai-mcp' ) );
		}
		$log_path = realpath( $content_dir . DIRECTORY_SEPARATOR . 'debug.log' );
		if ( ! $log_path || 0 !== strpos( $log_path, $content_dir . DIRECTORY_SEPARATOR ) || ! is_file( $log_path ) || ! is_readable( $log_path ) ) {
			return array( 'exists' => false, 'count' => 0, 'content' => '', 'message' => 'No readable wp-content/debug.log found.' );
		}

		$max_bytes = 262144; // 256 KB EOF tail bound.
		$size      = (int) filesize( $log_path );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Bounded 256 KB tail read of local debug.log.
		$fh = fopen( $log_path, 'rb' );
		if ( ! $fh ) {
			return new \WP_Error( 'unreadable', __( 'Could not open debug.log for reading.', 'praisonai-mcp' ) );
		}
		$truncated = false;
		if ( $size > $max_bytes ) {
			fseek( $fh, -$max_bytes, SEEK_END );
			$truncated = true;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Bounded 256 KB tail read of local debug.log.
		$chunk = (string) fread( $fh, $max_bytes );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		fclose( $fh );

		$file_lines = '' === $chunk ? array() : preg_split( '/\r\n|\r|\n/', $chunk );
		if ( ! is_array( $file_lines ) ) {
			$file_lines = array();
		}
		if ( $truncated && count( $file_lines ) > 1 ) {
			array_shift( $file_lines ); // Discard partial leading line after EOF seek.
		}
		if ( ! empty( $file_lines ) && '' === end( $file_lines ) ) {
			array_pop( $file_lines );
		}
		$tail = array_slice( $file_lines, -$lines );

		$replacements = array(
			rtrim( $content_dir, DIRECTORY_SEPARATOR ) => '[WP_CONTENT_DIR]',
		);
		if ( defined( 'WP_CONTENT_DIR' ) ) {
			$replacements[ rtrim( WP_CONTENT_DIR, '/\\' ) ] = '[WP_CONTENT_DIR]';
		}
		$abspath_real = realpath( ABSPATH );
		if ( $abspath_real ) {
			$replacements[ rtrim( $abspath_real, DIRECTORY_SEPARATOR ) ] = '[ABSPATH]';
		}
		$replacements[ rtrim( ABSPATH, '/\\' ) ] = '[ABSPATH]';

		$redacted = array();
		foreach ( $tail as $line ) {
			$redacted[] = str_replace( array_keys( $replacements ), array_values( $replacements ), (string) $line );
		}

		return array(
			'exists'  => true,
			'count'   => count( $redacted ),
			'content' => Prompt_Guard::wrap_untrusted_content( implode( "\n", $redacted ), 'debug_log' ),
		);
	}

	/**
	 * Tool: db_list_tables (safe read-only schema overview scoped to this site's table prefix).
	 *
	 * @return array
	 */
	public function tool_db_list_tables() {
		global $wpdb;
		if ( ! defined( 'DB_NAME' ) ) {
			return array( 'tables' => array() );
		}
		$prefix_like = $wpdb->esc_like( $wpdb->prefix ) . '%';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT TABLE_NAME AS name, ENGINE AS engine, TABLE_ROWS AS est_rows, ROUND((DATA_LENGTH + INDEX_LENGTH) / 1024 / 1024, 2) AS size_mb FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_NAME LIKE %s ORDER BY TABLE_NAME ASC',
				DB_NAME,
				$prefix_like
			),
			ARRAY_A
		);
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_main_site' ) && is_main_site() && ! is_super_admin() ) {
			$subsite_pattern = '/^' . preg_quote( (string) $wpdb->prefix, '/' ) . '[0-9]+_/';
			$rows            = array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $subsite_pattern ) {
						$table_name = (string) ( $row['name'] ?? '' );
						return 1 !== preg_match( $subsite_pattern, $table_name );
					}
				)
			);
		}
		return array( 'count' => count( $rows ), 'tables' => $rows );
	}

	/**
	 * Check whether an option key is on the MCP allowlist.
	 *
	 * @param string $option_name Option key.
	 * @return bool
	 */
	public static function is_allowed_option( $option_name ) {
		return in_array( Security::string_arg( $option_name ), self::$allowed_options, true );
	}

	/**
	 * Strictly validate and normalize the value for each of the 17 allowlisted site options.
	 *
	 * @param string $key       Allowlisted option key.
	 * @param mixed  $raw_value Raw input value.
	 * @return string|int|\WP_Error
	 */
	private static function validate_allowed_option_value( $key, $raw_value ) {
		if ( ! is_scalar( $raw_value ) && null !== $raw_value ) {
			return new \WP_Error( 'invalid_option_value', __( 'Option value must be a scalar string or number.', 'praisonai-mcp' ) );
		}
		$str = trim( (string) $raw_value );

		switch ( $key ) {
			case 'posts_per_page':
				if ( ! preg_match( '/^\d+$/', $str ) || (int) $str < 1 || (int) $str > 100 ) {
					return new \WP_Error( 'invalid_option_value', __( 'posts_per_page must be an integer between 1 and 100.', 'praisonai-mcp' ) );
				}
				return (int) $str;

			case 'comments_per_page':
				if ( ! preg_match( '/^\d+$/', $str ) || (int) $str < 1 || (int) $str > 200 ) {
					return new \WP_Error( 'invalid_option_value', __( 'comments_per_page must be an integer between 1 and 200.', 'praisonai-mcp' ) );
				}
				return (int) $str;

			case 'start_of_week':
				if ( ! preg_match( '/^\d+$/', $str ) || (int) $str < 0 || (int) $str > 6 ) {
					return new \WP_Error( 'invalid_option_value', __( 'start_of_week must be an integer between 0 and 6.', 'praisonai-mcp' ) );
				}
				return (int) $str;

			case 'default_category':
				if ( ! preg_match( '/^\d+$/', $str ) || (int) $str < 1 ) {
					return new \WP_Error( 'invalid_option_value', __( 'default_category must be a positive category term ID.', 'praisonai-mcp' ) );
				}
				$term_id = (int) $str;
				if ( function_exists( 'term_exists' ) && ! term_exists( $term_id, 'category' ) ) {
					return new \WP_Error( 'invalid_option_value', __( 'default_category must reference an existing category term ID.', 'praisonai-mcp' ) );
				}
				return $term_id;

			case 'default_comment_status':
			case 'default_ping_status':
				$val = strtolower( $str );
				if ( ! in_array( $val, array( 'open', 'closed' ), true ) ) {
					return new \WP_Error( 'invalid_option_value', __( 'Status option must be "open" or "closed".', 'praisonai-mcp' ) );
				}
				return $val;

			case 'timezone_string':
				if ( '' !== $str && ! in_array( $str, timezone_identifiers_list(), true ) ) {
					return new \WP_Error( 'invalid_option_value', __( 'timezone_string must be empty or a valid IANA timezone identifier.', 'praisonai-mcp' ) );
				}
				return $str;

			case 'thumbnail_size_w':
			case 'thumbnail_size_h':
			case 'medium_size_w':
			case 'medium_size_h':
			case 'large_size_w':
			case 'large_size_h':
				if ( ! preg_match( '/^\d+$/', $str ) || (int) $str < 0 || (int) $str > 4096 ) {
					return new \WP_Error( 'invalid_option_value', __( 'Image size option must be an integer between 0 and 4096.', 'praisonai-mcp' ) );
				}
				return (int) $str;

			case 'date_format':
			case 'time_format':
				$clean = sanitize_text_field( $str );
				if ( '' === $clean || strlen( $clean ) > 64 ) {
					return new \WP_Error( 'invalid_option_value', __( 'Date/time format must be between 1 and 64 characters.', 'praisonai-mcp' ) );
				}
				return $clean;

			case 'blogname':
				$clean = sanitize_text_field( $str );
				if ( strlen( $clean ) > 200 ) {
					return new \WP_Error( 'invalid_option_value', __( 'blogname must not exceed 200 characters.', 'praisonai-mcp' ) );
				}
				return $clean;

			case 'blogdescription':
				$clean = sanitize_text_field( $str );
				if ( strlen( $clean ) > 300 ) {
					return new \WP_Error( 'invalid_option_value', __( 'blogdescription must not exceed 300 characters.', 'praisonai-mcp' ) );
				}
				return $clean;

			default:
				return new \WP_Error( 'blocked_option', __( 'Option is not allowlisted.', 'praisonai-mcp' ) );
		}
	}
}
