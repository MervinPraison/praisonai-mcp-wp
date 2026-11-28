<?php
/**
 * Granular Role-Based Access Control (RBAC) & per-tool governance engine.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Enforces Read-Only Safe Mode, global tool toggles, per-role tool matrices, OAuth scopes, and WP capabilities.
 */
class RBAC {

	/**
	 * MCP tools that perform remote site administration (disabled unless explicitly opted in).
	 *
	 * @return string[]
	 */
	public static function get_remote_admin_tool_names() {
		return array(
			'toggle_plugin',
			'update_user_role',
			'delete_user',
			'update_site_option',
			'get_site_option',
			'flush_rewrite_rules',
			'rest_call_endpoint',
			'read_debug_log',
			'db_list_tables',
		);
	}

	/**
	 * @param string $tool_name Tool name.
	 * @return bool
	 */
	public static function is_remote_admin_tool( $tool_name ) {
		return in_array( (string) $tool_name, self::get_remote_admin_tool_names(), true );
	}

	/**
	 * Get RBAC configuration merged with defaults.
	 *
	 * @return array
	 */
	public static function get_policy() {
		$saved = get_option( 'praisonai_mcp_rbac', array() );
		return wp_parse_args( is_array( $saved ) ? $saved : array(), Installer::get_default_rbac() );
	}

	/**
	 * Check if a user/auth context is allowed to see and execute a tool.
	 * Fail-closed by default.
	 *
	 * @param array $tool Tool definition array.
	 * @param array $auth Auth context ['user_id', 'scopes', 'client_id'].
	 * @return true|\WP_Error
	 */
	public static function can_execute_tool( $tool, $auth ) {
		$settings = Security::get_settings();
		$policy   = self::get_policy();
		$name     = (string) ( $tool['name'] ?? '' );

		if ( '' === $name ) {
			return new \WP_Error( 'praisonai_mcp_invalid_tool', __( 'Invalid tool specification.', 'praisonai-mcp' ) );
		}

		// 1. Global kill-switch per tool.
		if ( in_array( $name, (array) ( $policy['disabled_tools'] ?? array() ), true ) ) {
			return new \WP_Error( 'praisonai_mcp_tool_disabled', __( 'This tool is disabled by site policy.', 'praisonai-mcp' ) );
		}

		// 1b. Remote site administration tools require explicit administrator opt-in (off by default).
		if ( self::is_remote_admin_tool( $name ) && empty( $settings['remote_admin_tools_enabled'] ) ) {
			return new \WP_Error(
				'praisonai_mcp_remote_admin_disabled',
				__( 'This remote site administration tool is disabled. Enable it under PraisonAI MCP → Security only if you intend to delegate admin actions to a connected AI client.', 'praisonai-mcp' )
			);
		}

		// 2. Read-only Safe Mode blocks all mutating tools.
		$is_read_only   = ! empty( $tool['annotations']['readOnlyHint'] );
		$is_destructive = ! empty( $tool['annotations']['destructiveHint'] );
		if ( ! empty( $settings['read_only_mode'] ) && ! $is_read_only ) {
			return new \WP_Error( 'praisonai_mcp_read_only_mode', __( 'Write tool blocked: MCP server is in Read-Only Safe Mode.', 'praisonai-mcp' ) );
		}

		// 2b. Drafts-Only Safe Mode blocks destructive/admin mutations and restricts content writes to drafts.
		if ( ! empty( $settings['drafts_only_mode'] ) && $is_destructive ) {
			return new \WP_Error( 'praisonai_mcp_drafts_only_mode', __( 'Destructive tool blocked: MCP server is in Drafts-Only Safe Mode.', 'praisonai-mcp' ) );
		}

		// 3. OAuth scope validation.
		$required_scope = (string) ( $tool['scope'] ?? ( $is_read_only ? 'mcp:read' : 'mcp:write' ) );
		$granted_scopes = (array) ( $auth['scopes'] ?? array() );
		if ( ! in_array( $required_scope, $granted_scopes, true ) && ! in_array( 'mcp:admin', $granted_scopes, true ) ) {
			return new \WP_Error(
				'praisonai_mcp_insufficient_scope',
				sprintf(
					/* translators: %s: required OAuth scope */
					__( 'Insufficient OAuth scope. Required scope: %s', 'praisonai-mcp' ),
					$required_scope
				),
				array(
					'status'         => 403,
					'required_scope' => $required_scope,
				)
			);
		}

		// 4. WordPress user & capability validation (principle of least privilege).
		$user_id = absint( $auth['user_id'] ?? 0 );
		$user    = $user_id ? get_user_by( 'id', $user_id ) : null;
		if ( ! $user ) {
			return new \WP_Error( 'praisonai_mcp_no_user', __( 'Authenticated user required.', 'praisonai-mcp' ) );
		}

		$required_cap = (string) ( $tool['capability'] ?? 'read' );
		if ( ! user_can( $user, $required_cap ) ) {
			return new \WP_Error(
				'praisonai_mcp_forbidden_cap',
				sprintf(
					/* translators: %s: WordPress capability */
					__( 'User lacks required WordPress capability: %s', 'praisonai-mcp' ),
					$required_cap
				)
			);
		}

		// 5. Role-based MCP tool policy check.
		$roles         = (array) $user->roles;
		$role_policies = (array) ( $policy['role_policies'] ?? array() );
		$role_allowed  = false;

		foreach ( $roles as $role ) {
			if ( ! isset( $role_policies[ $role ] ) ) {
				continue;
			}
			$rp   = $role_policies[ $role ];
			$mode = $rp['mode'] ?? 'allowlist';
			$list = (array) ( $rp['tools'] ?? array() );

			if ( 'all' === $mode ) {
				$role_allowed = true;
				break;
			}
			if ( 'allowlist' === $mode && in_array( $name, $list, true ) ) {
				$role_allowed = true;
				break;
			}
			if ( 'denylist' === $mode && ! in_array( $name, $list, true ) ) {
				$role_allowed = true;
				break;
			}
		}

		if ( ! $role_allowed ) {
			return new \WP_Error(
				'praisonai_mcp_role_denied',
				__( 'Access denied: your WordPress role is not permitted to invoke this MCP tool.', 'praisonai-mcp' )
			);
		}

		return true;
	}

	/**
	 * Determine whether a tool requires Human-in-the-Loop (HITL) approval before execution.
	 *
	 * @param array $tool Tool definition.
	 * @return bool
	 */
	public static function requires_hitl_approval( $tool ) {
		$settings = Security::get_settings();
		if ( empty( $settings['hitl_enabled'] ) ) {
			return false;
		}
		$policy     = self::get_policy();
		$hitl_tools = (array) ( $policy['hitl_tools'] ?? array() );
		return in_array( (string) ( $tool['name'] ?? '' ), $hitl_tools, true );
	}

	/**
	 * Compute SHA-256 anti-tool-poisoning integrity fingerprint for a tool definition.
	 *
	 * @param array $tool Tool definition.
	 * @return string Short 16-char hex fingerprint.
	 */
	public static function compute_tool_fingerprint( $tool ) {
		$canonical = wp_json_encode(
			array(
				'name'        => $tool['name'] ?? '',
				'description' => $tool['description'] ?? '',
				'inputSchema' => $tool['inputSchema'] ?? array(),
				'annotations' => $tool['annotations'] ?? array(),
			)
		);
		return substr( hash( 'sha256', (string) $canonical ), 0, 16 );
	}
}
