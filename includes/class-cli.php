<?php
/**
 * WP-CLI STDIO MCP Server & Governance Commands (`wp praisonai-mcp`).
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Provides native STDIO MCP transport and CLI management commands via WP-CLI.
 */
class CLI {

	/**
	 * Register WP-CLI command namespace.
	 */
	public static function register() {
		if ( ! class_exists( 'WP_CLI' ) ) {
			return;
		}
		\WP_CLI::add_command( 'praisonai-mcp', __CLASS__ );
	}

	/**
	 * Start a JSON-RPC 2.0 MCP server over STDIN/STDOUT (STDIO transport).
	 * Use WP-CLI's global --user=<id|login> flag to select the acting WordPress user.
	 *
	 * ## OPTIONS
	 *
	 * [--as-user=<id|login>]
	 * : Optional WordPress user ID or login override (defaults to WP-CLI --user or first administrator).
	 *
	 * ## EXAMPLES
	 *
	 *     wp praisonai-mcp serve --user=admin
	 *
	 * @param array $args       Positional args.
	 * @param array $assoc_args Flag args.
	 */
	public function serve( $args, $assoc_args ) {
		$user = $this->resolve_cli_user( $assoc_args['as-user'] ?? '' );
		if ( ! $user ) {
			\WP_CLI::error( 'Could not resolve a WordPress user for STDIO MCP session.' );
		}

		wp_set_current_user( (int) $user->ID );
		$auth = array(
			'user_id'   => (int) $user->ID,
			'client_id' => 'wp-cli-stdio',
			'scopes'    => OAuth_Server::get_supported_scopes(),
			'auth_type' => 'wp_cli',
		);

		$server     = Plugin::instance()->mcp_server();
		$session_id = Security::generate_uuid();
		$settings   = Security::get_settings();
		$max_bytes  = max( 1024, (int) ( $settings['max_request_bytes'] ?? 524288 ) );

		// Read bounded line-delimited JSON-RPC 2.0 frames from STDIN.
		while ( true ) {
			$chunk = fgets( STDIN, $max_bytes + 2 );
			if ( false === $chunk ) {
				break;
			}
			$has_newline = ( '' !== $chunk && "\n" === substr( $chunk, -1 ) );
			$line_raw    = rtrim( $chunk, "\r\n" );
			if ( strlen( $line_raw ) > $max_bytes || ( ! $has_newline && ! feof( STDIN ) ) ) {
				if ( ! $has_newline ) {
					while ( ! feof( STDIN ) ) {
						$discard = fgets( STDIN, 8192 );
						if ( false === $discard || ( '' !== $discard && "\n" === substr( $discard, -1 ) ) ) {
							break;
						}
					}
				}
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Streaming JSON-RPC 2.0 error frame to STDOUT for MCP STDIO transport.
				fwrite(
					STDOUT,
					wp_json_encode(
						array(
							'jsonrpc' => '2.0',
							'id'      => null,
							'error'   => array( 'code' => -32600, 'message' => 'Request exceeds maximum allowed size.' ),
						)
					) . "\n"
				);
				fflush( STDOUT );
				continue;
			}

			$line = trim( $line_raw );
			if ( '' === $line ) {
				continue;
			}
			$msg = json_decode( $line, true );
			if ( ! is_array( $msg ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Streaming JSON-RPC 2.0 frame to STDOUT for MCP STDIO transport.
				fwrite(
					STDOUT,
					wp_json_encode(
						array(
							'jsonrpc' => '2.0',
							'id'      => null,
							'error'   => array( 'code' => -32700, 'message' => 'Parse error' ),
						)
					) . "\n"
				);
				fflush( STDOUT );
				continue;
			}

			$response = $server->handle_jsonrpc_message( $msg, $auth, $session_id );
			if ( null !== $response ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Streaming JSON-RPC 2.0 frame to STDOUT for MCP STDIO transport.
				fwrite( STDOUT, wp_json_encode( $response ) . "\n" );
				fflush( STDOUT );
			}
		}
	}

	/**
	 * List all registered MCP tools.
	 *
	 * @subcommand tools
	 */
	public function tools() {
		$tools = Plugin::instance()->mcp_server()->get_all_tools();
		$rows  = array();
		foreach ( $tools as $tool ) {
			$rows[] = array(
				'name'       => $tool['name'],
				'module'     => $tool['module'] ?? 'core',
				'scope'      => $tool['scope'] ?? 'mcp:read',
				'capability' => $tool['capability'] ?? 'read',
				'read_only'  => ! empty( $tool['annotations']['readOnlyHint'] ) ? 'yes' : 'no',
				'hitl'       => RBAC::requires_hitl_approval( $tool ) ? 'yes' : 'no',
			);
		}
		\WP_CLI\Utils\format_items( 'table', $rows, array( 'name', 'module', 'scope', 'capability', 'read_only', 'hitl' ) );
	}

	/**
	 * Create a scoped Personal Access Token (PAT) from WP-CLI.
	 * Use WP-CLI's global --user=<id|login> flag or --as-user=<id|login>.
	 *
	 * ## OPTIONS
	 *
	 * [--as-user=<id|login>]
	 * : WordPress user ID or login (defaults to global --user or first administrator).
	 *
	 * [--label=<label>]
	 * : Human-readable token label.
	 *
	 * [--scopes=<scopes>]
	 * : Space-separated OAuth scopes.
	 *
	 * [--days=<days>]
	 * : Expiry in days (default 90, max 365).
	 *
	 * @subcommand create-token
	 * @param array $args       Args.
	 * @param array $assoc_args Flags.
	 */
	public function create_token( $args, $assoc_args ) {
		$user = $this->resolve_cli_user( $assoc_args['as-user'] ?? '' );
		if ( ! $user ) {
			\WP_CLI::error( 'Valid --user is required.' );
		}
		$res = OAuth_Server::create_personal_access_token(
			(int) $user->ID,
			$assoc_args['label'] ?? 'WP-CLI Token',
			$assoc_args['scopes'] ?? 'mcp:read mcp:write mcp:seo',
			absint( $assoc_args['days'] ?? 90 )
		);
		if ( is_wp_error( $res ) ) {
			\WP_CLI::error( $res->get_error_message() );
		}
		\WP_CLI::success( 'Personal Access Token created (copy now, it will not be shown again):' );
		\WP_CLI::line( $res['token'] );
	}

	/**
	 * List recent audit log entries.
	 *
	 * ## OPTIONS
	 *
	 * [--limit=<n>]
	 * : Number of entries (default 25).
	 *
	 * @subcommand audit
	 * @param array $args       Args.
	 * @param array $assoc_args Flags.
	 */
	public function audit( $args, $assoc_args ) {
		$rows = Audit_Log::query( array( 'limit' => absint( $assoc_args['limit'] ?? 25 ) ) );
		\WP_CLI\Utils\format_items( 'table', $rows, array( 'id', 'created_at', 'user_id', 'client_id', 'tool_name', 'status', 'duration_ms' ) );
	}

	/**
	 * Verify cryptographic HMAC-SHA256 hash-chain integrity of the audit log.
	 *
	 * @subcommand verify-audit
	 */
	public function verify_audit() {
		$check = Audit_Log::verify_chain_integrity( 500 );
		if ( ! empty( $check['valid'] ) ) {
			\WP_CLI::success( sprintf( 'Audit hash chain INTACT (%d entries cryptographically verified).', (int) $check['checked'] ) );
		} else {
			\WP_CLI::error( sprintf( 'Audit hash chain TAMPER DETECTED at log ID #%d!', (int) $check['broken_id'] ) );
		}
	}

	/**
	 * Print live server diagnostics & security posture score.
	 *
	 * @subcommand status
	 */
	public function status() {
		$posture = Security::get_security_posture();
		$tools   = Plugin::instance()->mcp_server()->get_all_tools();
		\WP_CLI::line( sprintf( 'PraisonAI MCP v%s | Protocol: %s', PRAISONAI_MCP_VERSION, PRAISONAI_MCP_PROTOCOL_VERSION ) );
		\WP_CLI::line( sprintf( 'Endpoint: %s', rest_url( PRAISONAI_MCP_REST_NAMESPACE . '/mcp' ) ) );
		\WP_CLI::line( sprintf( 'Tools Registered: %d | Security Posture: %d/100 (%s)', count( $tools ), (int) $posture['score'], $posture['grade'] ) );
	}

	/**
	 * Resolve user by ID, login, or default administrator.
	 *
	 * @param string $spec User ID or login.
	 * @return \WP_User|null
	 */
	private function resolve_cli_user( $spec ) {
		if ( is_numeric( $spec ) ) {
			$user = get_user_by( 'id', absint( $spec ) );
			return $user instanceof \WP_User ? $user : null;
		}
		if ( '' !== $spec ) {
			$user = get_user_by( 'login', sanitize_user( $spec ) );
			return $user instanceof \WP_User ? $user : null;
		}
		$current_id = get_current_user_id();
		if ( $current_id > 0 ) {
			$user = get_user_by( 'id', $current_id );
			return $user instanceof \WP_User ? $user : null;
		}
		$admins = get_users( array( 'role' => 'administrator', 'number' => 1 ) );
		return ! empty( $admins[0] ) ? $admins[0] : null;
	}
}
