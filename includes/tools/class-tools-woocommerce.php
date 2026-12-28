<?php
/**
 * WooCommerce MCP Tools (Products, Pricing, Stock, Orders, Refunds, Coupons & Store Reports).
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
 * Exposes WooCommerce catalog, order, coupon, and analytics tools when WooCommerce is active.
 */
class Tools_WooCommerce implements Tool_Provider {

	/**
	 * Active only when WooCommerce is installed and active.
	 *
	 * @return bool
	 */
	public function is_available() {
		return class_exists( 'WooCommerce' ) && function_exists( 'wc_get_products' );
	}

	/**
	 * Register WooCommerce tools.
	 *
	 * @return array
	 */
	public function get_tools() {
		return array(
			array(
				'name'        => 'woo_list_products',
				'module'      => 'woocommerce',
				'description' => 'List or search WooCommerce products with SKU, price, stock status, and categories.',
				'capability'  => 'edit_products',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'search'       => array( 'type' => 'string' ),
						'status'       => array( 'type' => 'string', 'default' => 'publish' ),
						'stock_status' => array( 'type' => 'string', 'enum' => array( 'instock', 'outofstock', 'onbackorder' ) ),
						'limit'        => array( 'type' => 'integer', 'default' => 20, 'maximum' => 100 ),
						'page'         => array( 'type' => 'integer', 'default' => 1 ),
					),
				),
				'callback'    => array( $this, 'tool_list_products' ),
			),
			array(
				'name'        => 'woo_get_product',
				'module'      => 'woocommerce',
				'description' => 'Get detailed WooCommerce product info by product ID or SKU.',
				'capability'  => 'edit_products',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'product_id' => array( 'type' => 'integer' ),
						'sku'        => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_get_product' ),
			),
			array(
				'name'        => 'woo_create_product',
				'module'      => 'woocommerce',
				'description' => 'Create a new simple WooCommerce product (defaults to draft).',
				'capability'  => 'edit_products',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'name' ),
					'properties' => array(
						'name'              => array( 'type' => 'string' ),
						'regular_price'     => array( 'type' => 'string' ),
						'sale_price'        => array( 'type' => 'string' ),
						'sku'               => array( 'type' => 'string' ),
						'description'       => array( 'type' => 'string' ),
						'short_description' => array( 'type' => 'string' ),
						'stock_quantity'    => array( 'type' => 'integer' ),
						'status'            => array( 'type' => 'string', 'default' => 'draft', 'enum' => array( 'draft', 'publish', 'pending' ) ),
					),
				),
				'callback'    => array( $this, 'tool_create_product' ),
			),
			array(
				'name'        => 'woo_update_product',
				'module'      => 'woocommerce',
				'description' => 'Update WooCommerce product name, price, sale price, SKU, stock, or description (captures 72h snapshot).',
				'capability'  => 'edit_products',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'product_id' ),
					'properties' => array(
						'product_id'        => array( 'type' => 'integer' ),
						'name'              => array( 'type' => 'string' ),
						'regular_price'     => array( 'type' => 'string' ),
						'sale_price'        => array( 'type' => 'string' ),
						'stock_quantity'    => array( 'type' => 'integer' ),
						'stock_status'      => array( 'type' => 'string', 'enum' => array( 'instock', 'outofstock', 'onbackorder' ) ),
						'description'       => array( 'type' => 'string' ),
						'short_description' => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_update_product' ),
			),
			array(
				'name'        => 'woo_bulk_update_prices',
				'module'      => 'woocommerce',
				'description' => 'Adjust WooCommerce product prices by percentage across a list of product IDs (captures 72h snapshots).',
				'capability'  => 'edit_products',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'product_ids', 'percent_change' ),
					'properties' => array(
						'product_ids'    => array( 'type' => 'array', 'items' => array( 'type' => 'integer' ), 'maxItems' => 50 ),
						'percent_change' => array( 'type' => 'number', 'minimum' => -90, 'maximum' => 500 ),
					),
				),
				'callback'    => array( $this, 'tool_bulk_update_prices' ),
			),
			array(
				'name'        => 'woo_list_orders',
				'module'      => 'woocommerce',
				'description' => 'List recent WooCommerce orders (customer PII automatically masked when DLP is enabled).',
				'capability'  => 'edit_shop_orders',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'status' => array( 'type' => 'string', 'default' => 'any' ),
						'limit'  => array( 'type' => 'integer', 'default' => 20, 'maximum' => 100 ),
					),
				),
				'callback'    => array( $this, 'tool_list_orders' ),
			),
			array(
				'name'        => 'woo_get_order',
				'module'      => 'woocommerce',
				'description' => 'Get full line items and status of a WooCommerce order by order ID.',
				'capability'  => 'edit_shop_orders',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'order_id' ),
					'properties' => array(
						'order_id' => array( 'type' => 'integer' ),
					),
				),
				'callback'    => array( $this, 'tool_get_order' ),
			),
			array(
				'name'        => 'woo_update_order_status',
				'module'      => 'woocommerce',
				'description' => 'Update a WooCommerce order status and optionally add an order note.',
				'capability'  => 'edit_shop_orders',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'order_id', 'status' ),
					'properties' => array(
						'order_id' => array( 'type' => 'integer' ),
						'status'   => array( 'type' => 'string', 'enum' => array( 'pending', 'processing', 'on-hold', 'completed', 'cancelled', 'failed' ) ),
						'note'     => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_update_order_status' ),
			),
			array(
				'name'        => 'woo_refund_order',
				'module'      => 'woocommerce',
				'description' => 'Issue a WooCommerce order refund (high-risk financial action; HITL approval gated by default).',
				'capability'  => 'edit_shop_orders',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => true, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'order_id', 'amount' ),
					'properties' => array(
						'order_id' => array( 'type' => 'integer' ),
						'amount'   => array( 'type' => 'number', 'minimum' => 0.01 ),
						'reason'   => array( 'type' => 'string' ),
					),
				),
				'callback'    => array( $this, 'tool_refund_order' ),
			),
			array(
				'name'        => 'woo_list_coupons',
				'module'      => 'woocommerce',
				'description' => 'List active WooCommerce coupons and discount rules.',
				'capability'  => 'edit_shop_coupons',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'properties' => array(
						'limit' => array( 'type' => 'integer', 'default' => 20, 'maximum' => 100 ),
					),
				),
				'callback'    => array( $this, 'tool_list_coupons' ),
			),
			array(
				'name'        => 'woo_create_coupon',
				'module'      => 'woocommerce',
				'description' => 'Create a WooCommerce discount coupon.',
				'capability'  => 'edit_shop_coupons',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => false, 'destructiveHint' => false, 'idempotentHint' => false, 'openWorldHint' => false ),
				'inputSchema' => array(
					'type'       => 'object',
					'required'   => array( 'code', 'amount' ),
					'properties' => array(
						'code'          => array( 'type' => 'string' ),
						'amount'        => array( 'type' => 'string' ),
						'discount_type' => array( 'type' => 'string', 'default' => 'percent', 'enum' => array( 'percent', 'fixed_cart', 'fixed_product' ) ),
						'usage_limit'   => array( 'type' => 'integer' ),
					),
				),
				'callback'    => array( $this, 'tool_create_coupon' ),
			),
			array(
				'name'        => 'woo_store_report',
				'module'      => 'woocommerce',
				'description' => 'Return WooCommerce store overview: currency, published product count, low-stock count, and recent order totals.',
				'capability'  => 'view_woocommerce_reports',
				'scope'       => 'mcp:woocommerce',
				'annotations' => array( 'readOnlyHint' => true, 'destructiveHint' => false, 'idempotentHint' => true, 'openWorldHint' => false ),
				'inputSchema' => array( 'type' => 'object', 'properties' => new \stdClass() ),
				'callback'    => array( $this, 'tool_store_report' ),
			),
		);
	}

	/**
	 * Check whether the current user may read a WooCommerce product.
	 *
	 * @param int $product_id Product post ID.
	 * @return bool
	 */
	private static function can_read_product( $product_id ) {
		$post = get_post( $product_id );
		if ( ! $post ) {
			return false;
		}
		$is_public = 'publish' === $post->post_status && empty( $post->post_password );
		return $is_public || current_user_can( 'edit_post', $product_id );
	}

	/**
	 * Tool: woo_list_products.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_products( $args ) {
		$allowed_statuses = array( 'publish', 'draft', 'pending', 'private', 'any' );
		$status           = sanitize_key( Security::string_arg( $args['status'] ?? 'publish', 'publish' ) );
		if ( ! in_array( $status, $allowed_statuses, true ) ) {
			$status = 'publish';
		}

		$query = array(
			'status' => $status,
			'limit'  => Security::bounded_int( $args['limit'] ?? 20, 20, 1, 100 ),
			'page'   => Security::bounded_int( $args['page'] ?? 1, 1, 1, PHP_INT_MAX ),
		);
		$search = Security::string_arg( $args['search'] ?? '' );
		if ( '' !== $search ) {
			$query['s'] = sanitize_text_field( $search );
		}
		$stock_status = Security::string_arg( $args['stock_status'] ?? '' );
		if ( '' !== $stock_status ) {
			$query['stock_status'] = sanitize_key( $stock_status );
		}

		$products = wc_get_products( $query );
		$out      = array();
		foreach ( $products as $p ) {
			$pid = (int) $p->get_id();
			if ( ! self::can_read_product( $pid ) ) {
				continue;
			}
			$out[] = array(
				'id'             => $pid,
				'name'           => $p->get_name(),
				'sku'            => $p->get_sku(),
				'price'          => $p->get_price(),
				'regular_price'  => $p->get_regular_price(),
				'sale_price'     => $p->get_sale_price(),
				'stock_status'   => $p->get_stock_status(),
				'stock_quantity' => $p->get_stock_quantity(),
				'url'            => $p->get_permalink(),
			);
		}
		return array( 'count' => count( $out ), 'products' => $out );
	}

	/**
	 * Tool: woo_get_product.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_get_product( $args ) {
		$id = 0;
		if ( isset( $args['product_id'] ) ) {
			$parsed_id = Security::strict_int( $args['product_id'] );
			if ( null === $parsed_id || $parsed_id < 1 ) {
				return new \WP_Error( 'invalid_param', __( 'product_id must be a positive integer.', 'praisonai-mcp' ) );
			}
			$id = $parsed_id;
		} else {
			$sku = sanitize_text_field( Security::string_arg( $args['sku'] ?? '' ) );
			if ( '' !== $sku && function_exists( 'wc_get_product_id_by_sku' ) ) {
				$id = (int) wc_get_product_id_by_sku( $sku );
			}
		}
		$p = $id ? wc_get_product( $id ) : null;
		if ( ! $p ) {
			return new \WP_Error( 'not_found', __( 'WooCommerce product not found.', 'praisonai-mcp' ) );
		}
		if ( ! self::can_read_product( (int) $p->get_id() ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to view this product.', 'praisonai-mcp' ) );
		}
		return array(
			'id'                => (int) $p->get_id(),
			'name'              => $p->get_name(),
			'type'              => $p->get_type(),
			'sku'               => $p->get_sku(),
			'regular_price'     => $p->get_regular_price(),
			'sale_price'        => $p->get_sale_price(),
			'stock_status'      => $p->get_stock_status(),
			'stock_quantity'    => $p->get_stock_quantity(),
			'short_description' => $p->get_short_description(),
			'description'       => $p->get_description(),
			'url'               => $p->get_permalink(),
		);
	}

	/**
	 * Tool: woo_create_product.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_create_product( $args ) {
		$allowed_statuses = array( 'draft', 'pending', 'publish' );
		$status           = sanitize_key( Security::string_arg( $args['status'] ?? 'draft', '' ) );
		if ( ! in_array( $status, $allowed_statuses, true ) ) {
			return new \WP_Error( 'invalid_status', __( 'Invalid WooCommerce product status.', 'praisonai-mcp' ) );
		}

		$settings = Security::get_settings();
		if ( ! empty( $settings['drafts_only_mode'] ) ) {
			$status = 'draft';
		} elseif ( in_array( $status, array( 'publish', 'private', 'future' ), true ) && ! current_user_can( 'publish_products' ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to publish products.', 'praisonai-mcp' ) );
		}

		$stock_qty = null;
		if ( isset( $args['stock_quantity'] ) ) {
			$stock_qty = Security::strict_int( $args['stock_quantity'] );
			if ( null === $stock_qty ) {
				return new \WP_Error( 'invalid_param', __( 'stock_quantity must be an integer.', 'praisonai-mcp' ) );
			}
		}

		$product = new \WC_Product_Simple();
		$product->set_name( sanitize_text_field( Security::string_arg( $args['name'] ?? '' ) ) );
		$product->set_status( $status );
		if ( isset( $args['regular_price'] ) ) {
			$product->set_regular_price( sanitize_text_field( Security::string_arg( $args['regular_price'] ) ) );
		}
		if ( isset( $args['sale_price'] ) ) {
			$product->set_sale_price( sanitize_text_field( Security::string_arg( $args['sale_price'] ) ) );
		}
		if ( isset( $args['sku'] ) ) {
			$product->set_sku( sanitize_text_field( Security::string_arg( $args['sku'] ) ) );
		}
		if ( isset( $args['description'] ) ) {
			$product->set_description( wp_kses_post( Security::string_arg( $args['description'] ) ) );
		}
		if ( isset( $args['short_description'] ) ) {
			$product->set_short_description( wp_kses_post( Security::string_arg( $args['short_description'] ) ) );
		}
		if ( null !== $stock_qty ) {
			$product->set_manage_stock( true );
			$product->set_stock_quantity( $stock_qty );
		}

		$id = $product->save();
		return array( 'product_id' => (int) $id, 'status' => $status, 'url' => get_permalink( $id ) );
	}

	/**
	 * Tool: woo_update_product.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_update_product( $args ) {
		$id = Security::strict_int( $args['product_id'] ?? null );
		if ( null === $id || $id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'product_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$p = wc_get_product( $id );
		if ( ! $p ) {
			return new \WP_Error( 'not_found', __( 'Product not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_post', $id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to edit this product.', 'praisonai-mcp' ) );
		}

		$writable = Security::assert_drafts_only_post_writable( get_post( $id ) );
		if ( is_wp_error( $writable ) ) {
			return $writable;
		}

		$stock_qty = null;
		if ( isset( $args['stock_quantity'] ) ) {
			$stock_qty = Security::strict_int( $args['stock_quantity'] );
			if ( null === $stock_qty ) {
				return new \WP_Error( 'invalid_param', __( 'stock_quantity must be an integer.', 'praisonai-mcp' ) );
			}
		}

		$snapshot_id = Snapshots::capture_post( $id, 'woo_update_product' );

		if ( isset( $args['name'] ) ) {
			$p->set_name( sanitize_text_field( Security::string_arg( $args['name'] ) ) );
		}
		if ( isset( $args['regular_price'] ) ) {
			$p->set_regular_price( sanitize_text_field( Security::string_arg( $args['regular_price'] ) ) );
		}
		if ( isset( $args['sale_price'] ) ) {
			$p->set_sale_price( sanitize_text_field( Security::string_arg( $args['sale_price'] ) ) );
		}
		if ( null !== $stock_qty ) {
			$p->set_manage_stock( true );
			$p->set_stock_quantity( $stock_qty );
		}
		if ( isset( $args['stock_status'] ) ) {
			$p->set_stock_status( sanitize_key( Security::string_arg( $args['stock_status'] ) ) );
		}
		if ( isset( $args['description'] ) ) {
			$p->set_description( wp_kses_post( Security::string_arg( $args['description'] ) ) );
		}
		if ( isset( $args['short_description'] ) ) {
			$p->set_short_description( wp_kses_post( Security::string_arg( $args['short_description'] ) ) );
		}

		$p->save();
		Tools_Site_Admin::maybe_auto_flush_cache();

		return array(
			'updated'      => true,
			'product_id'   => $id,
			'_snapshot_id' => $snapshot_id,
		);
	}

	/**
	 * Tool: woo_bulk_update_prices.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_bulk_update_prices( $args ) {
		$raw_ids = isset( $args['product_ids'] ) && is_array( $args['product_ids'] ) ? array_slice( $args['product_ids'], 0, 50 ) : array();
		$ids     = array();
		foreach ( $raw_ids as $raw_id ) {
			$parsed_id = Security::strict_int( $raw_id );
			if ( null !== $parsed_id && $parsed_id >= 1 ) {
				$ids[] = $parsed_id;
			}
		}
		if ( ! isset( $args['percent_change'] ) || ! is_numeric( $args['percent_change'] ) ) {
			return new \WP_Error( 'invalid_param', __( 'percent_change must be a valid number.', 'praisonai-mcp' ) );
		}
		$percent = max( -90, min( 500, (float) $args['percent_change'] ) );
		$factor  = 1 + ( $percent / 100 );
		$updated = array();
		$skipped = array();

		foreach ( $ids as $id ) {
			$p    = $id ? wc_get_product( $id ) : null;
			$post = $id ? get_post( $id ) : null;
			if ( ! $p || ! $post || '' === $p->get_regular_price() ) {
				continue;
			}
			if ( ! current_user_can( 'edit_post', $id ) ) {
				$skipped[] = array( 'product_id' => $id, 'reason' => 'forbidden' );
				continue;
			}
			$writable = Security::assert_drafts_only_post_writable( $post );
			if ( is_wp_error( $writable ) ) {
				$skipped[] = array( 'product_id' => $id, 'reason' => $writable->get_error_code() );
				continue;
			}
			Snapshots::capture_post( $id, 'woo_bulk_update_prices' );
			$old = (float) $p->get_regular_price();
			$new = round( max( 0.01, $old * $factor ), 2 );
			$p->set_regular_price( (string) $new );
			$p->save();
			$updated[] = array( 'product_id' => $id, 'old_price' => $old, 'new_price' => $new );
		}

		if ( ! empty( $updated ) ) {
			Tools_Site_Admin::maybe_auto_flush_cache();
		}
		return array( 'updated_count' => count( $updated ), 'items' => $updated, 'skipped' => $skipped );
	}

	/**
	 * Tool: woo_list_orders.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_orders( $args ) {
		$query = array(
			'limit'   => Security::bounded_int( $args['limit'] ?? 20, 20, 1, 100 ),
			'orderby' => 'date',
			'order'   => 'DESC',
		);
		$status = Security::string_arg( $args['status'] ?? '' );
		if ( '' !== $status && 'any' !== $status ) {
			$query['status'] = sanitize_key( $status );
		}
		$orders = wc_get_orders( $query );
		$out    = array();
		foreach ( $orders as $order ) {
			$order_id = (int) $order->get_id();
			if ( ! current_user_can( 'edit_shop_order', $order_id ) && ! current_user_can( 'read_shop_order', $order_id ) ) {
				continue;
			}
			$out[] = array(
				'id'            => $order_id,
				'status'        => $order->get_status(),
				'total'         => $order->get_total(),
				'currency'      => $order->get_currency(),
				'billing_email' => $order->get_billing_email(),
				'date_created'  => $order->get_date_created() ? $order->get_date_created()->date( 'c' ) : '',
			);
		}
		return array( 'count' => count( $out ), 'orders' => $out );
	}

	/**
	 * Tool: woo_get_order.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_get_order( $args ) {
		$order_id = Security::strict_int( $args['order_id'] ?? null );
		if ( null === $order_id || $order_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'order_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$order = wc_get_order( $order_id );
		if ( ! $order ) {
			return new \WP_Error( 'not_found', __( 'Order not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_shop_order', $order_id ) && ! current_user_can( 'read_shop_order', $order_id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to view this order.', 'praisonai-mcp' ) );
		}
		$items = array();
		foreach ( $order->get_items() as $item ) {
			$items[] = array(
				'product_id' => (int) $item->get_product_id(),
				'name'       => $item->get_name(),
				'quantity'   => (int) $item->get_quantity(),
				'total'      => $item->get_total(),
			);
		}
		return array(
			'id'            => (int) $order->get_id(),
			'status'        => $order->get_status(),
			'total'         => $order->get_total(),
			'currency'      => $order->get_currency(),
			'billing_email' => $order->get_billing_email(),
			'items'         => $items,
		);
	}

	/**
	 * Tool: woo_update_order_status.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_update_order_status( $args ) {
		$settings = Security::get_settings();
		if ( ! empty( $settings['drafts_only_mode'] ) ) {
			return new \WP_Error( 'drafts_only', __( 'Updating WooCommerce order status is blocked while Drafts-Only Safe Mode is active.', 'praisonai-mcp' ) );
		}

		$order_id = Security::strict_int( $args['order_id'] ?? null );
		if ( null === $order_id || $order_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'order_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$order = wc_get_order( $order_id );
		if ( ! $order ) {
			return new \WP_Error( 'not_found', __( 'Order not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_shop_order', $order_id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to edit this order.', 'praisonai-mcp' ) );
		}

		$allowed_statuses = array( 'pending', 'processing', 'on-hold', 'completed', 'cancelled', 'failed' );
		$status           = sanitize_key( Security::string_arg( $args['status'] ?? '' ) );
		if ( ! in_array( $status, $allowed_statuses, true ) ) {
			return new \WP_Error( 'invalid_status', __( 'Invalid WooCommerce order status.', 'praisonai-mcp' ) );
		}

		$note = sanitize_text_field( Security::string_arg( $args['note'] ?? '' ) );
		$order->update_status( $status, $note );
		return array( 'order_id' => (int) $order->get_id(), 'status' => $order->get_status() );
	}

	/**
	 * Tool: woo_refund_order.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_refund_order( $args ) {
		$order_id = Security::strict_int( $args['order_id'] ?? null );
		if ( null === $order_id || $order_id < 1 ) {
			return new \WP_Error( 'invalid_param', __( 'order_id must be a positive integer.', 'praisonai-mcp' ) );
		}
		$order = wc_get_order( $order_id );
		if ( ! $order ) {
			return new \WP_Error( 'not_found', __( 'Order not found.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'edit_shop_order', $order_id ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to refund this order.', 'praisonai-mcp' ) );
		}

		if ( ! isset( $args['amount'] ) || ! is_numeric( $args['amount'] ) ) {
			return new \WP_Error( 'invalid_amount', __( 'Refund amount must be a valid positive number.', 'praisonai-mcp' ) );
		}
		$amount    = (float) $args['amount'];
		$remaining = (float) $order->get_remaining_refund_amount();
		if ( ! is_finite( $amount ) || $amount <= 0 || $amount > $remaining ) {
			return new \WP_Error( 'invalid_amount', __( 'Refund amount must be greater than zero and not exceed the remaining refundable amount.', 'praisonai-mcp' ) );
		}

		$reason = sanitize_text_field( Security::string_arg( $args['reason'] ?? 'Refund via PraisonAI MCP', 'Refund via PraisonAI MCP' ) );

		$refund = wc_create_refund(
			array(
				'order_id' => $order_id,
				'amount'   => $amount,
				'reason'   => $reason,
			)
		);
		if ( is_wp_error( $refund ) ) {
			return $refund;
		}
		return array( 'refund_id' => (int) $refund->get_id(), 'order_id' => $order_id, 'amount' => $amount );
	}

	/**
	 * Tool: woo_list_coupons.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_coupons( $args ) {
		$posts = get_posts(
			array(
				'post_type'      => 'shop_coupon',
				'post_status'    => 'publish',
				'posts_per_page' => Security::bounded_int( $args['limit'] ?? 20, 20, 1, 100 ),
			)
		);
		$out = array();
		foreach ( $posts as $post ) {
			$c     = new \WC_Coupon( $post->ID );
			$out[] = array(
				'id'            => (int) $post->ID,
				'code'          => $c->get_code(),
				'discount_type' => $c->get_discount_type(),
				'amount'        => $c->get_amount(),
				'usage_count'   => (int) $c->get_usage_count(),
			);
		}
		return array( 'coupons' => $out );
	}

	/**
	 * Tool: woo_create_coupon.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_create_coupon( $args ) {
		$settings = Security::get_settings();
		if ( ! empty( $settings['drafts_only_mode'] ) ) {
			return new \WP_Error( 'drafts_only', __( 'Creating live WooCommerce coupons is blocked while Drafts-Only Safe Mode is active.', 'praisonai-mcp' ) );
		}
		if ( ! current_user_can( 'publish_shop_coupons' ) ) {
			return new \WP_Error( 'forbidden', __( 'You do not have permission to publish coupons.', 'praisonai-mcp' ) );
		}

		$code = sanitize_text_field( trim( Security::string_arg( $args['code'] ?? '' ) ) );
		if ( '' === $code ) {
			return new \WP_Error( 'invalid_code', __( 'Coupon code is required.', 'praisonai-mcp' ) );
		}
		$discount_type = sanitize_key( Security::string_arg( $args['discount_type'] ?? 'percent', '' ) );
		if ( ! in_array( $discount_type, array( 'percent', 'fixed_cart', 'fixed_product' ), true ) ) {
			return new \WP_Error( 'invalid_discount_type', __( 'Invalid coupon discount type.', 'praisonai-mcp' ) );
		}
		if ( ! isset( $args['amount'] ) || ! is_numeric( $args['amount'] ) ) {
			return new \WP_Error( 'invalid_amount', __( 'Coupon amount must be a valid number.', 'praisonai-mcp' ) );
		}
		$amount = (float) $args['amount'];
		if ( ! is_finite( $amount ) || $amount <= 0 || ( 'percent' === $discount_type && $amount > 100 ) ) {
			return new \WP_Error( 'invalid_amount', __( 'Coupon amount must be positive (and at most 100 for percentage discounts).', 'praisonai-mcp' ) );
		}

		$usage_limit = null;
		if ( isset( $args['usage_limit'] ) && '' !== $args['usage_limit'] ) {
			$usage_limit = Security::strict_int( $args['usage_limit'] );
			if ( null === $usage_limit || $usage_limit < 0 ) {
				return new \WP_Error( 'invalid_param', __( 'usage_limit must be a non-negative integer.', 'praisonai-mcp' ) );
			}
		}

		$coupon = new \WC_Coupon();
		$coupon->set_code( $code );
		$coupon->set_amount( $amount );
		$coupon->set_discount_type( $discount_type );
		if ( null !== $usage_limit && $usage_limit > 0 ) {
			$coupon->set_usage_limit( $usage_limit );
		}
		$id = $coupon->save();
		return array( 'coupon_id' => (int) $id, 'code' => $coupon->get_code() );
	}

	/**
	 * Tool: woo_store_report.
	 *
	 * @return array
	 */
	public function tool_store_report() {
		$orders     = wc_get_orders( array( 'limit' => 50, 'status' => array( 'wc-processing', 'wc-completed' ) ) );
		$revenue    = 0.0;
		foreach ( $orders as $order ) {
			$revenue += (float) $order->get_total();
		}
		$low_stock = wc_get_products( array( 'limit' => 50, 'stock_status' => 'outofstock', 'return' => 'ids' ) );
		$counts    = wp_count_posts( 'product' );

		return array(
			'currency'              => function_exists( 'get_woocommerce_currency' ) ? get_woocommerce_currency() : 'USD',
			'published_products'    => (int) ( $counts->publish ?? 0 ),
			'out_of_stock_count'    => count( $low_stock ),
			'recent_orders_sampled' => count( $orders ),
			'recent_revenue_total'  => round( $revenue, 2 ),
		);
	}
}
