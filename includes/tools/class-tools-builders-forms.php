<?php
/**
 * Page Builders (Elementor), ACF (Advanced Custom Fields) & Form Builders (CF7, WPForms, Gravity Forms, Fluent Forms) Tools.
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
 * Dynamically registers ecosystem tools for active page builders, custom fields, and form plugins.
 */
class Tools_Builders_Forms implements Tool_Provider {

	/**
	 * Always inspect available integrations dynamically inside get_tools().
	 *
	 * @return bool
	 */
	public function is_available() {
		return defined( 'ELEMENTOR_VERSION' )
			|| function_exists( 'get_field' )
			|| defined( 'WPCF7_VERSION' )
			|| defined( 'WPFORMS_VERSION' )
			|| class_exists( 'GFAPI' )
			|| defined( 'FLUENTFORM' );
	}

	/**
	 * Register tools matching active third-party plugins.
	 *
	 * @return array
	 */
	public function get_tools() {
		$tools = array();

		// Elementor surgical widget tools.
		if ( defined( 'ELEMENTOR_VERSION' ) ) {
			$tools[] = array(
				'name'        => 'elementor_get_page_structure',
				'module'      => 'elementor',
				'description' => 'Inspect an Elementor page JSON widget tree (IDs, widget types, and headings/text content).',
				'capability'  => 'edit_pages',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array( 'post_id' => array( 'type' => 'integer' ) ),
				),
				'callback'    => array( $this, 'tool_elementor_get_structure' ),
			);
			$tools[] = array(
				'name'        => 'elementor_update_widget_text',
				'module'      => 'elementor',
				'description' => 'Surgically update a specific Elementor widget setting (e.g. title or editor text) by element_id without breaking page layout. Captures 72h snapshot and clears Elementor CSS cache.',
				'capability'  => 'edit_pages',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id', 'element_id', 'setting_key', 'value' ),
					'properties' => array(
						'post_id'     => array( 'type' => 'integer' ),
						'element_id'  => array( 'type' => 'string' ),
						'setting_key' => array( 'type' => 'string', 'enum' => array( 'title', 'editor', 'text', 'description_text', 'title_text', 'button_text' ) ),
						'value'       => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_elementor_update_widget' ),
			);
		}

		// ACF (Advanced Custom Fields).
		if ( function_exists( 'get_field' ) && function_exists( 'update_field' ) ) {
			$tools[] = array(
				'name'        => 'acf_get_fields',
				'module'      => 'acf',
				'description' => 'Read all Advanced Custom Fields (ACF) values for a WordPress post, page, or CPT.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array( 'post_id' => array( 'type' => 'integer' ) ),
				),
				'callback'    => array( $this, 'tool_acf_get_fields' ),
			);
			$tools[] = array(
				'name'        => 'acf_update_field',
				'module'      => 'acf',
				'description' => 'Update a specific ACF field value on a post (captures 72h rollback snapshot).',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:write',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id', 'field_name', 'value' ),
					'properties' => array(
						'post_id'    => array( 'type' => 'integer' ),
						'field_name' => array( 'type' => 'string' ),
						'value'      => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_acf_update_field' ),
			);
		}

		// Forms (CF7, WPForms, Gravity Forms, Fluent Forms).
		if ( defined( 'WPCF7_VERSION' ) || defined( 'WPFORMS_VERSION' ) || class_exists( 'GFAPI' ) || defined( 'FLUENTFORM' ) ) {
			$tools[] = array(
				'name'        => 'forms_list_all',
				'module'      => 'forms',
				'description' => 'List forms across active WordPress form plugins (Contact Form 7, WPForms, Gravity Forms, Fluent Forms).',
				'capability'  => 'edit_pages',
				'scope'       => 'mcp:read',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_forms_list_all' ),
			);
			$tools[] = array(
				'name'        => 'forms_get_entries',
				'module'      => 'forms',
				'description' => 'Read recent form submissions for Gravity Forms or Fluent Forms (wrapped in untrusted-data markers & PII masked by DLP).',
				'capability'  => 'manage_options',
				'scope'       => 'mcp:admin',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'provider', 'form_id' ),
					'properties' => array(
						'provider' => array( 'type' => 'string', 'enum' => array( 'gravity_forms', 'fluent_forms' ) ),
						'form_id'  => array( 'type' => 'integer' ),
						'limit'    => array( 'type' => 'integer', 'default' => 20, 'maximum' => 100 ),
					),
				),
				'callback'    => array( $this, 'tool_forms_get_entries' ),
			);
		}

		return $tools;
	}

	/**
	 * Tool: elementor_get_page_structure.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_elementor_get_structure( $args ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}
		$raw  = get_post_meta( $post_id, '_elementor_data', true );
		$data = is_string( $raw ) ? json_decode( $raw, true ) : ( is_array( $raw ) ? $raw : array() );
		if ( ! is_array( $data ) ) {
			return new \WP_Error( 'not_elementor', __( 'No Elementor data found for this post.', 'praisonai-mcp' ) );
		}
		$widgets = array();
		self::extract_elementor_widgets( $data, $widgets );
		return array( 'post_id' => $post_id, 'widgets' => $widgets );
	}

	/**
	 * Tool: elementor_update_widget_text.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_elementor_update_widget( $args ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$element_id   = sanitize_text_field( Security::string_arg( $args['element_id'] ?? '' ) );
		$setting_key  = sanitize_key( Security::string_arg( $args['setting_key'] ?? '' ) );
		$value        = wp_kses_post( Security::string_arg( $args['value'] ?? '' ) );
		$allowed_keys = array( 'title', 'editor', 'text', 'description_text', 'title_text', 'button_text' );

		if ( ! in_array( $setting_key, $allowed_keys, true ) ) {
			return new \WP_Error( 'invalid_setting_key', __( 'Unsupported Elementor widget setting_key.', 'praisonai-mcp' ) );
		}

		$post = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		$writable = Security::assert_drafts_only_post_writable( $post );
		if ( is_wp_error( $writable ) ) {
			return $writable;
		}

		$raw  = get_post_meta( $post_id, '_elementor_data', true );
		$data = is_string( $raw ) ? json_decode( $raw, true ) : array();
		if ( ! is_array( $data ) ) {
			return new \WP_Error( 'not_elementor', __( 'No Elementor data found.', 'praisonai-mcp' ) );
		}

		$blocked = false;
		$found   = self::mutate_elementor_widget( $data, $element_id, $setting_key, $value, $blocked );
		if ( $blocked ) {
			return new \WP_Error( 'forbidden_widget', __( 'Modifying raw HTML or shortcode Elementor widgets via MCP is blocked.', 'praisonai-mcp' ) );
		}
		if ( ! $found ) {
			return new \WP_Error( 'widget_not_found', __( 'Elementor widget ID not found.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'elementor_update_widget_text' );
		update_post_meta( $post_id, '_elementor_data', wp_slash( wp_json_encode( $data ) ) );
		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'updated'      => true,
			'post_id'      => $post_id,
			'element_id'   => $element_id,
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: acf_get_fields.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_acf_get_fields( $args ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}
		$fields = function_exists( 'get_fields' ) ? get_fields( $post_id ) : array();
		return array( 'post_id' => $post_id, 'fields' => is_array( $fields ) ? $fields : array() );
	}

	/**
	 * Tool: acf_update_field.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_acf_update_field( $args ) {
		if ( ! function_exists( 'update_field' ) ) {
			return new \WP_Error( 'acf_unavailable', __( 'Advanced Custom Fields is not active.', 'praisonai-mcp' ) );
		}
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$field_name = Security::string_arg( $args['field_name'] ?? '' );
		$post       = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		$writable = Security::assert_drafts_only_post_writable( $post );
		if ( is_wp_error( $writable ) ) {
			return $writable;
		}

		if ( ! preg_match( '/^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,190}$/', $field_name ) || is_protected_meta( $field_name, 'post' ) ) {
			return new \WP_Error( 'protected_meta', __( 'Updating protected or invalid ACF field keys is blocked.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post_meta', $post_id, $field_name ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to edit this field.', 'praisonai-mcp' ) );
		}
		if ( ! function_exists( 'get_field_object' ) || ! is_array( get_field_object( $field_name, $post_id, false, false ) ) ) {
			return new \WP_Error( 'unregistered_field', __( 'Target field is not a registered ACF field on this post.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $post_id, 'acf_update_field' );
		update_field( $field_name, wp_kses_post( Security::string_arg( $args['value'] ?? '' ) ), $post_id );
		Tools_Site_Admin::maybe_auto_flush_cache();

		return array( 'updated' => true, 'post_id' => $post_id, 'field_name' => $field_name, '_snapshot_id' => $snapshot_id );
	}

	/**
	 * Tool: forms_list_all.
	 *
	 * @return array
	 */
	public function tool_forms_list_all() {
		$forms = array();

		if ( defined( 'WPCF7_VERSION' ) && ( current_user_can( 'wpcf7_read_contact_forms' ) || current_user_can( 'manage_options' ) ) ) {
			foreach ( get_posts( array( 'post_type' => 'wpcf7_contact_form', 'numberposts' => 50 ) ) as $f ) {
				$forms[] = array( 'provider' => 'contact_form_7', 'id' => (int) $f->ID, 'title' => $f->post_title );
			}
		}
		if ( defined( 'WPFORMS_VERSION' ) && ( current_user_can( 'wpforms_view_forms' ) || current_user_can( 'manage_options' ) ) ) {
			foreach ( get_posts( array( 'post_type' => 'wpforms', 'numberposts' => 50 ) ) as $f ) {
				$forms[] = array( 'provider' => 'wpforms', 'id' => (int) $f->ID, 'title' => $f->post_title );
			}
		}
		if ( class_exists( 'GFAPI' ) && method_exists( 'GFAPI', 'get_forms' ) && ( current_user_can( 'gravityforms_edit_forms' ) || current_user_can( 'manage_options' ) ) ) {
			foreach ( \GFAPI::get_forms() as $f ) {
				$forms[] = array( 'provider' => 'gravity_forms', 'id' => (int) ( $f['id'] ?? 0 ), 'title' => (string) ( $f['title'] ?? '' ) );
			}
		}
		if ( defined( 'FLUENTFORM' ) && ( current_user_can( 'fluentform_forms_manager' ) || current_user_can( 'manage_options' ) ) ) {
			global $wpdb;
			$table = $wpdb->prefix . 'fluentform_forms';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
			if ( $exists === $table ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, title FROM %i ORDER BY id DESC LIMIT %d', $table, 50 ), ARRAY_A );
				foreach ( (array) $rows as $row ) {
					$forms[] = array( 'provider' => 'fluent_forms', 'id' => (int) $row['id'], 'title' => (string) $row['title'] );
				}
			}
		}

		return array( 'count' => count( $forms ), 'forms' => $forms );
	}

	/**
	 * Tool: forms_get_entries.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_forms_get_entries( $args ) {
		$provider = sanitize_key( Security::string_arg( $args['provider'] ?? '' ) );
		$form_id  = Security::strict_int( $args['form_id'] ?? null );
		if ( null === $form_id || $form_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'form_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$limit    = Security::bounded_int( $args['limit'] ?? 20, 20, 1, 100 );
		$entries  = array();

		if ( 'gravity_forms' === $provider && class_exists( 'GFAPI' ) ) {
			$raw = \GFAPI::get_entries( $form_id, array(), null, array( 'offset' => 0, 'page_size' => $limit ) );
			if ( is_wp_error( $raw ) ) {
				return $raw;
			}
			foreach ( (array) $raw as $e ) {
				$entries[] = array(
					'id'           => (int) ( $e['id'] ?? 0 ),
					'date_created' => (string) ( $e['date_created'] ?? '' ),
					'payload'      => Prompt_Guard::wrap_untrusted_content( wp_json_encode( $e ), 'gravity_forms_entry' ),
				);
			}
		} elseif ( 'fluent_forms' === $provider && defined( 'FLUENTFORM' ) ) {
			global $wpdb;
			$table = $wpdb->prefix . 'fluentform_submissions';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
			if ( $exists !== $table ) {
				return new \WP_Error( 'table_missing', __( 'Fluent Forms submissions table does not exist.', 'praisonai-mcp' ) );
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					'SELECT id, response, created_at FROM %i WHERE form_id = %d ORDER BY id DESC LIMIT %d',
					$table,
					$form_id,
					$limit
				),
				ARRAY_A
			);
			foreach ( (array) $rows as $r ) {
				$entries[] = array(
					'id'         => (int) $r['id'],
					'created_at' => (string) $r['created_at'],
					'payload'    => Prompt_Guard::wrap_untrusted_content( (string) $r['response'], 'fluent_forms_entry' ),
				);
			}
		} else {
			return new \WP_Error( 'unsupported_provider', __( 'Requested form provider is not active.', 'praisonai-mcp' ) );
		}

		return array( 'provider' => $provider, 'form_id' => $form_id, 'entries' => $entries );
	}

	/**
	 * Flatten Elementor widgets into a compact list.
	 *
	 * @param array $nodes   Elementor tree nodes.
	 * @param array $widgets Output accumulator.
	 */
	private static function extract_elementor_widgets( $nodes, &$widgets ) {
		foreach ( $nodes as $node ) {
			if ( ! is_array( $node ) ) {
				continue;
			}
			if ( 'widget' === ( $node['elType'] ?? '' ) ) {
				$settings  = (array) ( $node['settings'] ?? array() );
				$excerpt   = array();
				foreach ( array( 'title', 'editor', 'text', 'title_text', 'description_text', 'button_text' ) as $k ) {
					if ( isset( $settings[ $k ] ) && is_string( $settings[ $k ] ) ) {
						$excerpt[ $k ] = $settings[ $k ];
					}
				}
				$widgets[] = array(
					'id'          => Security::string_arg( $node['id'] ?? '' ),
					'widget_type' => Security::string_arg( $node['widgetType'] ?? '' ),
					'content'     => $excerpt,
				);
			}
			if ( ! empty( $node['elements'] ) && is_array( $node['elements'] ) ) {
				self::extract_elementor_widgets( $node['elements'], $widgets );
			}
		}
	}

	/**
	 * Mutate a single Elementor widget by element ID.
	 *
	 * @param array  $nodes       Tree (by reference).
	 * @param string $element_id  Target element ID.
	 * @param string $setting_key Target setting key.
	 * @param string $value       New value.
	 * @param bool   $blocked     Set to true if target widget type is blocked.
	 * @return bool
	 */
	private static function mutate_elementor_widget( &$nodes, $element_id, $setting_key, $value, &$blocked = false ) {
		foreach ( $nodes as &$node ) {
			if ( ! is_array( $node ) ) {
				continue;
			}
			if ( ( $node['id'] ?? '' ) === $element_id && 'widget' === ( $node['elType'] ?? '' ) ) {
				$widget_type = strtolower( Security::string_arg( $node['widgetType'] ?? '' ) );
				if ( in_array( $widget_type, array( 'html', 'shortcode' ), true ) ) {
					$blocked = true;
					return false;
				}
				if ( ! isset( $node['settings'] ) || ! is_array( $node['settings'] ) ) {
					$node['settings'] = array();
				}
				$node['settings'][ $setting_key ] = $value;
				return true;
			}
			if ( ! empty( $node['elements'] ) && is_array( $node['elements'] ) ) {
				if ( self::mutate_elementor_widget( $node['elements'], $element_id, $setting_key, $value, $blocked ) ) {
					return true;
				}
				if ( $blocked ) {
					return false;
				}
			}
		}
		return false;
	}
}
