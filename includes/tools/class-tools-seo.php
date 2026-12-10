<?php
/**
 * Unified Multi-Plugin SEO MCP Tools.
 * Native first-class integration for Praison SEO WordPress (seo-wordpress), Yoast SEO, Rank Math, AIOSEO & SEOPress.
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
 * Exposes SEO metadata management and on-page SEO audits across all major WordPress SEO plugins.
 */
class Tools_SEO implements Tool_Provider {

	/**
	 * Always available (provides built-in SEO audit even without a third-party SEO plugin).
	 *
	 * @return bool
	 */
	public function is_available() {
		return true;
	}

	/**
	 * Detect active SEO plugins on this WordPress site.
	 *
	 * @return array
	 */
	public static function detect_active_seo_plugins() {
		$detected = array();
		if ( defined( 'AISEO_VERSION' ) ) {
			$detected[] = 'praison_aiseo';
		}
		if ( defined( 'SEO_PATH' ) || class_exists( 'seo_metabox_class' ) || class_exists( 'seo_data_class' ) ) {
			$detected[] = 'praison_seo';
		}
		if ( defined( 'WPSEO_VERSION' ) ) {
			$detected[] = 'yoast';
		}
		if ( defined( 'RANK_MATH_VERSION' ) ) {
			$detected[] = 'rank_math';
		}
		if ( defined( 'AIOSEO_VERSION' ) ) {
			$detected[] = 'aioseo';
		}
		if ( defined( 'SEOPRESS_VERSION' ) ) {
			$detected[] = 'seopress';
		}

		return array(
			'primary'  => ! empty( $detected ) ? $detected[0] : 'praison_seo',
			'detected' => $detected,
		);
	}

	/**
	 * Register SEO tools.
	 *
	 * @return array
	 */
	public function get_tools() {
		return array(
			array(
				'name'        => 'seo_detect_plugins',
				'module'      => 'seo',
				'description' => 'Detect active SEO plugins (Praison SEO WordPress, Yoast SEO, Rank Math, AIOSEO, SEOPress) and global SEO config.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:seo',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_detect_plugins' ),
			),
			array(
				'name'        => 'seo_get_post_meta',
				'module'      => 'seo',
				'description' => 'Read SEO title, meta description, focus keywords, canonical URL, and robots index settings for a post (Praison SEO WordPress, Yoast, Rank Math, AIOSEO, SEOPress).',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:seo',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id'  => array( 'type' => 'integer' ),
						'provider' => array( 'type' => 'string', 'enum' => array( 'auto', 'praison_aiseo', 'praison_seo', 'yoast', 'rank_math', 'aioseo', 'seopress' ), 'default' => 'auto' ),
					),
				),
				'callback'    => array( $this, 'tool_get_post_meta' ),
			),
			array(
				'name'        => 'seo_update_post_meta',
				'module'      => 'seo',
				'description' => 'Update SEO title, meta description, focus keywords, canonical URL, and robots directives (supports Praison SEO WordPress zeo_* keys, Yoast, Rank Math, AIOSEO, SEOPress). Captures 72h snapshot.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:seo',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id'     => array( 'type' => 'integer' ),
						'provider'    => array( 'type' => 'string', 'enum' => array( 'auto', 'praison_aiseo', 'praison_seo', 'yoast', 'rank_math', 'aioseo', 'seopress' ), 'default' => 'auto' ),
						'title'       => array( 'type' => 'string' ),
						'description' => array( 'type' => 'string' ),
						'keywords'    => array( 'type' => 'string' ),
						'canonical'   => array( 'type' => 'string', 'format' => 'uri' ),
						'robots'      => array( 'type' => 'string', 'enum' => array( 'index, follow', 'index, nofollow', 'noindex, follow', 'noindex, nofollow' ) ),
					),
				),
				'callback'    => array( $this, 'tool_update_post_meta' ),
			),
			array(
				'name'        => 'seo_audit_post',
				'module'      => 'seo',
				'description' => 'Run an automated on-page SEO audit on a WordPress post: scores title/description length, focus keyword usage, headings, word count, image alt tags, and links.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:seo',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'post_id' ),
					'properties' => array(
						'post_id'        => array( 'type' => 'integer' ),
						'target_keyword' => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_audit_post' ),
			),
			array(
				'name'        => 'seo_bulk_audit',
				'module'      => 'seo',
				'description' => 'Scan recent published posts/pages to identify missing SEO titles, missing meta descriptions, or thin content.',
				'capability'  => 'edit_posts',
				'scope'       => 'mcp:seo',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'post_type' => array( 'type' => 'string', 'default' => 'post' ),
						'limit'     => array( 'type' => 'integer', 'default' => 25, 'maximum' => 100 ),
					),
				),
				'callback'    => array( $this, 'tool_bulk_audit' ),
			),
		);
	}

	/**
	 * Tool: seo_detect_plugins.
	 *
	 * @return array
	 */
	public function tool_detect_plugins() {
		$info = self::detect_active_seo_plugins();
		if ( in_array( 'praison_seo', $info['detected'], true ) && current_user_can( 'manage_options' ) ) {
			$info['praison_seo_options'] = array(
				'sitemap'     => get_option( 'mervin_sitemap', array() ),
				'breadcrumbs' => get_option( 'mervin_breadcrumbs', array() ),
				'indexation'  => get_option( 'zeo_indexation', array() ),
			);
		}
		return $info;
	}

	/**
	 * Tool: seo_get_post_meta.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_get_post_meta( $args ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		if ( ! get_post( $post_id ) ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		$provider = sanitize_key( Security::string_arg( $args['provider'] ?? 'auto', 'auto' ) );
		if ( 'auto' === $provider ) {
			$provider = self::detect_active_seo_plugins()['primary'];
		}

		$keys       = self::get_meta_key_map( $provider );
		$raw_robots = get_post_meta( $post_id, $keys['robots'], true );

		return array(
			'post_id'     => $post_id,
			'provider'    => $provider,
			'title'       => Security::string_arg( get_post_meta( $post_id, $keys['title'], true ) ),
			'description' => Security::string_arg( get_post_meta( $post_id, $keys['description'], true ) ),
			'keywords'    => Security::string_arg( get_post_meta( $post_id, $keys['keywords'], true ) ),
			'canonical'   => Security::string_arg( get_post_meta( $post_id, $keys['canonical'], true ) ),
			'robots'      => self::format_robots_for_read( $provider, $raw_robots ),
		);
	}

	/**
	 * Tool: seo_update_post_meta.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_update_post_meta( $args ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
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

		$canonical_val = null;
		if ( isset( $args['canonical'] ) ) {
			if ( ! is_scalar( $args['canonical'] ) ) {
				return new \WP_Error( 'invalid_canonical', __( 'Canonical URL must be a valid HTTP or HTTPS URL.', 'praisonai-mcp' ) );
			}
			$raw_canonical = trim( Security::string_arg( $args['canonical'] ) );
			$canonical_val = '' === $raw_canonical ? '' : esc_url_raw( $raw_canonical, array( 'http', 'https' ) );
			if ( '' !== $raw_canonical && '' === $canonical_val ) {
				return new \WP_Error( 'invalid_canonical', __( 'Canonical URL must be a valid HTTP or HTTPS URL.', 'praisonai-mcp' ) );
			}
		}

		$provider = sanitize_key( Security::string_arg( $args['provider'] ?? 'auto', 'auto' ) );
		if ( 'auto' === $provider ) {
			$provider = self::detect_active_seo_plugins()['primary'];
		}

		$keys        = self::get_meta_key_map( $provider );
		$snapshot_id = Snapshots::capture_post( $post_id, 'seo_update_post_meta' );
		$updated     = array();

		if ( isset( $args['title'] ) ) {
			$val = sanitize_text_field( Security::string_arg( $args['title'] ) );
			update_post_meta( $post_id, wp_slash( $keys['title'] ), wp_slash( $val ) );
			$updated['title'] = $val;
		}
		if ( isset( $args['description'] ) ) {
			$val = sanitize_textarea_field( Security::string_arg( $args['description'] ) );
			update_post_meta( $post_id, wp_slash( $keys['description'] ), wp_slash( $val ) );
			$updated['description'] = $val;
		}
		if ( isset( $args['keywords'] ) ) {
			$val = sanitize_text_field( Security::string_arg( $args['keywords'] ) );
			update_post_meta( $post_id, wp_slash( $keys['keywords'] ), wp_slash( $val ) );
			$updated['keywords'] = $val;
		}
		if ( null !== $canonical_val ) {
			update_post_meta( $post_id, wp_slash( $keys['canonical'] ), wp_slash( $canonical_val ) );
			$updated['canonical'] = $canonical_val;
		}
		if ( isset( $args['robots'] ) ) {
			$allowed     = array( 'index, follow', 'index, nofollow', 'noindex, follow', 'noindex, nofollow' );
			$robots_raw  = Security::string_arg( $args['robots'] );
			$robots_norm = in_array( $robots_raw, $allowed, true ) ? $robots_raw : 'index, follow';
			$stored      = self::format_robots_for_storage( $provider, $robots_norm );
			update_post_meta( $post_id, wp_slash( $keys['robots'] ), wp_slash( $stored ) );
			$updated['robots'] = $robots_norm;
		}

		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'updated'      => true,
			'post_id'      => $post_id,
			'provider'     => $provider,
			'fields'       => $updated,
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: seo_audit_post.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_audit_post( $args ) {
		$post_id = Security::strict_int( $args['post_id'] ?? null );
		if ( null === $post_id || $post_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'post_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$post = get_post( $post_id );
		if ( ! $post ) {
			return new \WP_Error( 'not_found', __( 'Post not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $post_id ) ) {
			return new \WP_Error( 'forbidden', __( 'Permission denied.', 'praisonai-mcp' ) );
		}

		$seo = $this->tool_get_post_meta( array( 'post_id' => $post_id ) );
		if ( is_wp_error( $seo ) ) {
			return $seo;
		}
		$title    = '' !== $seo['title'] ? $seo['title'] : $post->post_title;
		$desc     = (string) $seo['description'];
		$keyword  = trim( Security::string_arg( $args['target_keyword'] ?? $seo['keywords'], (string) $seo['keywords'] ) );
		$html     = (string) $post->post_content;
		$plain    = trim( wp_strip_all_tags( $html ) );
		$words    = '' === $plain ? 0 : str_word_count( $plain );
		$issues   = array();
		$score    = 100;

		$title_len = strlen( $title );
		if ( $title_len < 30 || $title_len > 65 ) {
			$issues[] = sprintf( 'SEO title length is %d chars (recommended 30-65 chars).', $title_len );
			$score   -= 15;
		}
		$desc_len = strlen( $desc );
		if ( 0 === $desc_len ) {
			$issues[] = 'Missing SEO meta description.';
			$score   -= 20;
		} elseif ( $desc_len < 110 || $desc_len > 165 ) {
			$issues[] = sprintf( 'Meta description length is %d chars (recommended 110-165 chars).', $desc_len );
			$score   -= 10;
		}
		if ( $words < 300 ) {
			$issues[] = sprintf( 'Thin content: %d words (recommended 300+ words).', $words );
			$score   -= 15;
		}
		if ( '' !== $keyword ) {
			$primary_kw = trim( explode( ',', $keyword )[0] );
			if ( false === stripos( $title, $primary_kw ) ) {
				$issues[] = sprintf( 'Focus keyword "%s" not found in SEO title.', $primary_kw );
				$score   -= 10;
			}
			if ( '' !== $desc && false === stripos( $desc, $primary_kw ) ) {
				$issues[] = sprintf( 'Focus keyword "%s" not found in meta description.', $primary_kw );
				$score   -= 5;
			}
		}

		preg_match_all( '/<img\b[^>]*>/i', $html, $imgs );
		$missing_alt = 0;
		foreach ( $imgs[0] as $img_tag ) {
			if ( ! preg_match( '/\balt\s*=\s*["\'][^"\']+["\']/i', $img_tag ) ) {
				++$missing_alt;
			}
		}
		if ( $missing_alt > 0 ) {
			$issues[] = sprintf( '%d image(s) missing descriptive alt text.', $missing_alt );
			$score   -= min( 15, $missing_alt * 5 );
		}

		preg_match_all( '/<h2\b/i', $html, $h2s );
		if ( $words >= 300 && count( $h2s[0] ) === 0 ) {
			$issues[] = 'No H2 subheadings found; add structured subheadings for readability & SEO.';
			$score   -= 10;
		}

		return array(
			'post_id'     => $post_id,
			'provider'    => $seo['provider'],
			'score'       => max( 0, $score ),
			'metrics'     => array(
				'title_length'       => $title_len,
				'description_length' => $desc_len,
				'word_count'         => $words,
				'h2_count'           => count( $h2s[0] ),
				'images_total'       => count( $imgs[0] ),
				'images_missing_alt' => $missing_alt,
			),
			'issues'      => $issues,
		);
	}

	/**
	 * Tool: seo_bulk_audit.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_bulk_audit( $args ) {
		$post_type = sanitize_key( Security::string_arg( $args['post_type'] ?? 'post', '' ) );
		$pto       = get_post_type_object( $post_type );
		if ( ! $pto || ! is_post_type_viewable( $pto ) ) {
			return new \WP_Error( 'invalid_post_type', __( 'Post type must be a registered public viewable post type.', 'praisonai-mcp' ) );
		}

		$posts   = get_posts(
			array(
				'post_type'      => $post_type,
				'post_status'    => 'publish',
				'posts_per_page' => Security::bounded_int( $args['limit'] ?? 25, 25, 1, 100 ),
			)
		);
		$results = array();
		foreach ( $posts as $post ) {
			$audit = $this->tool_audit_post( array( 'post_id' => $post->ID ) );
			if ( ! is_wp_error( $audit ) ) {
				$results[] = array(
					'post_id'     => (int) $post->ID,
					'title'       => $post->post_title,
					'score'       => $audit['score'],
					'issue_count' => count( $audit['issues'] ),
					'issues'      => $audit['issues'],
				);
			}
		}
		return array( 'audited' => count( $results ), 'results' => $results );
	}

	/**
	 * Normalize a unified robots directive into each SEO plugin's native post meta format.
	 *
	 * @param string $provider    SEO provider slug.
	 * @param string $robots_norm Normalized directive ('index, follow', etc.).
	 * @return string|array
	 */
	private static function format_robots_for_storage( $provider, $robots_norm ) {
		$is_noindex  = 0 === strpos( $robots_norm, 'noindex' );
		$is_nofollow = false !== strpos( $robots_norm, 'nofollow' );

		switch ( $provider ) {
			case 'yoast':
			case 'aioseo':
				return $is_noindex ? '1' : '';
			case 'rank_math':
				return array(
					$is_noindex ? 'noindex' : 'index',
					$is_nofollow ? 'nofollow' : 'follow',
				);
			case 'seopress':
				return $is_noindex ? 'yes' : '';
			default:
				return $robots_norm;
		}
	}

	/**
	 * Format a provider's stored robots meta value into a readable string.
	 *
	 * @param string $provider   SEO provider slug.
	 * @param mixed  $raw_robots Stored meta value.
	 * @return string
	 */
	private static function format_robots_for_read( $provider, $raw_robots ) {
		if ( is_array( $raw_robots ) ) {
			return implode( ', ', array_map( array( Security::class, 'string_arg' ), $raw_robots ) );
		}
		$val = Security::string_arg( $raw_robots );
		if ( 'yoast' === $provider ) {
			return '1' === $val ? 'noindex' : ( '' === $val ? '' : $val );
		}
		if ( 'aioseo' === $provider ) {
			$lower = strtolower( $val );
			if ( '1' === $val || 'true' === $lower ) {
				return 'noindex';
			}
			if ( '' === $val || '0' === $val || 'false' === $lower ) {
				return '';
			}
			return $val;
		}
		if ( 'seopress' === $provider ) {
			return 'yes' === $val ? 'noindex' : ( '' === $val ? '' : $val );
		}
		return $val;
	}

	/**
	 * Map unified SEO fields to plugin-specific post meta keys.
	 *
	 * @param string $provider Provider slug.
	 * @return array
	 */
	private static function get_meta_key_map( $provider ) {
		switch ( $provider ) {
			case 'praison_aiseo':
				// Native Praison AI SEO (WordPressAISEO / aiseo).
				return array(
					'title'       => '_aiseo_meta_title',
					'description' => '_aiseo_meta_description',
					'keywords'    => '_aiseo_focus_keyword',
					'canonical'   => '_aiseo_canonical_url',
					'robots'      => '_aiseo_robots',
				);
			case 'yoast':
				return array(
					'title'       => '_yoast_wpseo_title',
					'description' => '_yoast_wpseo_metadesc',
					'keywords'    => '_yoast_wpseo_focuskw',
					'canonical'   => '_yoast_wpseo_canonical',
					'robots'      => '_yoast_wpseo_meta-robots-noindex',
				);
			case 'rank_math':
				return array(
					'title'       => 'rank_math_title',
					'description' => 'rank_math_description',
					'keywords'    => 'rank_math_focus_keyword',
					'canonical'   => 'rank_math_canonical_url',
					'robots'      => 'rank_math_robots',
				);
			case 'aioseo':
				return array(
					'title'       => '_aioseo_title',
					'description' => '_aioseo_description',
					'keywords'    => '_aioseo_keywords',
					'canonical'   => '_aioseo_canonical_url',
					'robots'      => '_aioseo_robots_noindex',
				);
			case 'seopress':
				return array(
					'title'       => '_seopress_titles_title',
					'description' => '_seopress_titles_desc',
					'keywords'    => '_seopress_analysis_target_kw',
					'canonical'   => '_seopress_robots_canonical',
					'robots'      => '_seopress_robots_index',
				);
			case 'praison_seo':
			default:
				// Native Praison SEO WordPress (~/seo-wordpress/seo-metabox-class.php).
				return array(
					'title'       => 'zeo_title',
					'description' => 'zeo_description',
					'keywords'    => 'zeo_keywords',
					'canonical'   => '_mervin_seo_canonical',
					'robots'      => 'zeo_index',
				);
		}
	}
}
