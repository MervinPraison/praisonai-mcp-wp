<?php
/**
 * Tool provider contract for modular MCP tool groups.
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP\Tools;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Every tool module implements Tool_Provider so third-party integrations auto-enable when their plugins are active.
 */
interface Tool_Provider {

	/**
	 * Return true if this module's underlying WordPress/plugin dependencies are active.
	 *
	 * @return bool
	 */
	public function is_available();

	/**
	 * Return an array of MCP tool definitions.
	 *
	 * Each definition supports:
	 * - name (string)
	 * - module (string)
	 * - description (string)
	 * - capability (string) WordPress capability required
	 * - scope (string) OAuth scope required (mcp:read, mcp:write, mcp:admin, mcp:seo, mcp:woocommerce, mcp:rest)
	 * - annotations (array) readOnlyHint, destructiveHint, idempotentHint, openWorldHint
	 * - inputSchema (array) JSON Schema
	 * - callback (callable) function( array $args, array $auth )
	 *
	 * @return array
	 */
	public function get_tools();
}
