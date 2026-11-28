<?php
/**
 * WordPress Site Admin, Comments, Menus, Widgets, Users, Plugins, Themes, Safe Options & Cache Flushing Tools.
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
 * Provides administrative and operational WordPress MCP tools.
 */
class Tools_Site_Admin implements Tool_Provider {

	/**
	 * Site options that may be read or updated via MCP when remote admin tools are enabled.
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
				'description' => 'List WordPress users and their roles (emails automatically masked when DLP is enabled).',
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
				'name'        => 'update_user_role',
				'module'      => 'site_admin',
				'description' => 'Change a WordPress user role (high-risk; HITL approval gated by default).',
				'capability'  => 'promote_users',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'user_id', 'role' ),
					'properties' => array(
						'user_id' => array( 'type' => 'integer' ),
						'role'    => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_update_user_role' ),
			),
			array(
				'name'        => 'delete_user',
				'module'      => 'site_admin',
				'description' => 'Delete a WordPress user and optionally reassign their posts (high-risk; HITL-gated).',
				'capability'  => 'delete_users',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'user_id' ),
					'properties' => array(
						'user_id'  => array( 'type' => 'integer' ),
						'reassign' => array( 'type' => 'integer' ),
					),
				),
				'callback'    => array( $this, 'tool_delete_user' ),
			),
			array(
				'name'        => 'list_plugins',
				'module'      => 'site_admin',
				'description' => 'List installed WordPress plugins with active status and version.',
				'capability'  => 'activate_plugins',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_list_plugins' ),
			),
			array(
				'name'        => 'toggle_plugin',
				'module'      => 'site_admin',
				'description' => 'Activate or deactivate a WordPress plugin (high-risk; HITL-gated).',
				'capability'  => 'activate_plugins',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'plugin', 'action' ),
					'properties' => array(
						'plugin' => array( 'type' => 'string', 'description' => 'Plugin file path relative to plugins directory, e.g. seo-wordpress/seo-wordpress.php' ),
						'action' => array( 'type' => 'string', 'enum' => array( 'activate', 'deactivate' ) ),
					),
				),
				'callback'    => array( $this, 'tool_toggle_plugin' ),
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
				'scope'       => 'mcp:read',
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
				'name'        => 'flush_rewrite_rules',
				'module'      => 'site_admin',
				'description' => 'Flush and regenerate WordPress permalink rewrite rules (HITL-gated by default).',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => static function () {
					flush_rewrite_rules();
					return array( 'flushed' => true );
				},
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
	 * @return array
	 */
	public function tool_list_comments( $args ) {
		$comments = get_comments(
			array(
				'post_id' => absint( $args['post_id'] ?? 0 ),
				'status'  => sanitize_key( $args['status'] ?? 'all' ),
				'number'  => min( 100, max( 1, absint( $args['number'] ?? 20 ) ) ),
			)
		);
		$out = array();
		foreach ( $comments as $c ) {
			$out[] = array(
				'id'       => (int) $c->comment_ID,
				'post_id'  => (int) $c->comment_post_ID,
				'author'   => $c->comment_author,
				'email'    => $c->comment_author_email,
				'status'   => $c->comment_approved,
				'date_gmt' => $c->comment_date_gmt,
				'content'  => Prompt_Guard::wrap_untrusted_content( $c->comment_content, 'wordpress_comment' ),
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
		$id     = absint( $args['comment_id'] ?? 0 );
		$status = sanitize_key( $args['status'] ?? '' );
		$ok     = wp_set_comment_status( $id, $status );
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
				'role'   => sanitize_key( $args['role'] ?? '' ),
				'number' => min( 100, max( 1, absint( $args['number'] ?? 25 ) ) ),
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
	 * Tool: update_user_role.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_update_user_role( $args ) {
		$user_id = absint( $args['user_id'] ?? 0 );
		$role    = sanitize_key( $args['role'] ?? '' );
		$user    = get_user_by( 'id', $user_id );
		if ( ! $user ) {
			return new \WP_Error( 'not_found', __( 'User not found.', 'praisonai-mcp' ) );
		}
		if ( $user_id === get_current_user_id() ) {
			return new \WP_Error( 'self_modify_blocked', __( 'Cannot modify your own role via MCP.', 'praisonai-mcp' ) );
		}
		$user->set_role( $role );
		return array( 'user_id' => $user_id, 'role' => $role );
	}

	/**
	 * Tool: delete_user.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_delete_user( $args ) {
		$user_id  = absint( $args['user_id'] ?? 0 );
		$reassign = isset( $args['reassign'] ) ? absint( $args['reassign'] ) : null;
		if ( ! $user_id || $user_id === get_current_user_id() ) {
			return new \WP_Error( 'invalid_user', __( 'Cannot delete yourself or invalid user ID.', 'praisonai-mcp' ) );
		}
		if ( ! function_exists( 'wp_delete_user' ) ) {
			require_once ABSPATH . 'wp-admin/includes/user.php';
		}
		$ok = wp_delete_user( $user_id, $reassign );
		return $ok ? array( 'deleted' => true, 'user_id' => $user_id ) : new \WP_Error( 'delete_failed', __( 'Could not delete user.', 'praisonai-mcp' ) );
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
	 * Tool: toggle_plugin.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_toggle_plugin( $args ) {
		$plugin = sanitize_text_field( (string) ( $args['plugin'] ?? '' ) );
		$action = sanitize_key( $args['action'] ?? '' );

		if ( PRAISONAI_MCP_BASENAME === $plugin ) {
			return new \WP_Error( 'self_deactivate_blocked', __( 'Cannot deactivate PraisonAI MCP Server from within itself.', 'praisonai-mcp' ) );
		}
		if ( ! function_exists( 'activate_plugin' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( 'activate' === $action ) {
			$res = activate_plugin( $plugin );
			return is_wp_error( $res ) ? $res : array( 'plugin' => $plugin, 'active' => true );
		}
		if ( 'deactivate' === $action ) {
			deactivate_plugins( $plugin );
			return array( 'plugin' => $plugin, 'active' => false );
		}
		return new \WP_Error( 'invalid_action', __( 'Action must be activate or deactivate.', 'praisonai-mcp' ) );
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
		$key = sanitize_key( (string) ( $args['option_name'] ?? '' ) );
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
		$key = sanitize_key( (string) ( $args['option_name'] ?? '' ) );
		if ( '' === $key || ! self::is_allowed_option( $key ) ) {
			return new \WP_Error( 'blocked_option', __( 'Modifying this site option via MCP is forbidden. Only a small allowlist of display and editorial settings is permitted.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_option( $key, 'update_site_option' );
		update_option( $key, sanitize_text_field( (string) ( $args['value'] ?? '' ) ) );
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
		$limit  = min( 200, max( 1, absint( $args['limit'] ?? 50 ) ) );
		$crons  = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
		$events = array();

		if ( is_array( $crons ) ) {
			foreach ( $crons as $timestamp => $hooks ) {
				foreach ( (array) $hooks as $hook => $instances ) {
					foreach ( (array) $instances as $inst ) {
						$events[] = array(
							'hook'      => $hook,
							'schedule'  => $inst['schedule'] ?: 'once',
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
	 * Tool: read_debug_log (strict path boundary check inside WP_CONTENT_DIR).
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_read_debug_log( $args ) {
		$lines       = min( 200, max( 1, absint( $args['lines'] ?? 50 ) ) );
		$content_dir = defined( 'WP_CONTENT_DIR' ) ? realpath( WP_CONTENT_DIR ) : false;
		if ( ! $content_dir ) {
			return new \WP_Error( 'unavailable', __( 'WP_CONTENT_DIR is unavailable.', 'praisonai-mcp' ) );
		}
		$log_path = realpath( $content_dir . DIRECTORY_SEPARATOR . 'debug.log' );
		if ( ! $log_path || 0 !== strpos( $log_path, $content_dir . DIRECTORY_SEPARATOR ) || ! is_readable( $log_path ) ) {
			return array( 'exists' => false, 'lines' => array(), 'message' => 'No readable wp-content/debug.log found.' );
		}

		$file_lines = file( $log_path, FILE_IGNORE_NEW_LINES );
		$tail       = is_array( $file_lines ) ? array_slice( $file_lines, -$lines ) : array();

		return array(
			'exists' => true,
			'count'  => count( $tail ),
			'lines'  => $tail,
		);
	}

	/**
	 * Tool: db_list_tables (safe read-only schema overview).
	 *
	 * @return array
	 */
	public function tool_db_list_tables() {
		global $wpdb;
		if ( ! defined( 'DB_NAME' ) ) {
			return array( 'tables' => array() );
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT TABLE_NAME AS name, ENGINE AS engine, TABLE_ROWS AS est_rows, ROUND((DATA_LENGTH + INDEX_LENGTH) / 1024 / 1024, 2) AS size_mb FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s ORDER BY TABLE_NAME ASC',
				DB_NAME
			),
			ARRAY_A
		);
		return array( 'count' => count( $rows ), 'tables' => $rows );
	}

	/**
	 * Check whether an option key is on the MCP allowlist.
	 *
	 * @param string $key Option key.
	 * @return bool
	 */
	private static function is_allowed_option( $key ) {
		return in_array( $key, self::$allowed_options, true );
	}
}
