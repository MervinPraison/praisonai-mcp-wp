<?php
/**
 * WooCommerce MCP Tools (Products, Pricing, Stock, Orders, Refunds, Coupons & Store Reports).
 *
 * @package PraisonAI_MCP
 */

namespace PraisonAI_MCP\Tools;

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
	 * Tool: woo_list_products.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_products( $args ) {
		$query = array(
			'status' => sanitize_key( $args['status'] ?? 'publish' ),
			'limit'  => min( 100, max( 1, absint( $args['limit'] ?? 20 ) ) ),
			'page'   => max( 1, absint( $args['page'] ?? 1 ) ),
		);
		if ( ! empty( $args['search'] ) ) {
			$query['s'] = sanitize_text_field( (string) $args['search'] );
		}
		if ( ! empty( $args['stock_status'] ) ) {
			$query['stock_status'] = sanitize_key( (string) $args['stock_status'] );
		}

		$products = wc_get_products( $query );
		$out      = array();
		foreach ( $products as $p ) {
			$out[] = array(
				'id'             => (int) $p->get_id(),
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
		$id = absint( $args['product_id'] ?? 0 );
		if ( ! $id && ! empty( $args['sku'] ) && function_exists( 'wc_get_product_id_by_sku' ) ) {
			$id = (int) wc_get_product_id_by_sku( sanitize_text_field( (string) $args['sku'] ) );
		}
		$p = $id ? wc_get_product( $id ) : null;
		if ( ! $p ) {
			return new \WP_Error( 'not_found', __( 'WooCommerce product not found.', 'praisonai-mcp' ) );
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
		$product = new \WC_Product_Simple();
		$product->set_name( sanitize_text_field( (string) ( $args['name'] ?? '' ) ) );
		$product->set_status( sanitize_key( $args['status'] ?? 'draft' ) );
		if ( isset( $args['regular_price'] ) ) {
			$product->set_regular_price( sanitize_text_field( (string) $args['regular_price'] ) );
		}
		if ( isset( $args['sale_price'] ) ) {
			$product->set_sale_price( sanitize_text_field( (string) $args['sale_price'] ) );
		}
		if ( isset( $args['sku'] ) ) {
			$product->set_sku( sanitize_text_field( (string) $args['sku'] ) );
		}
		if ( isset( $args['description'] ) ) {
			$product->set_description( wp_kses_post( (string) $args['description'] ) );
		}
		if ( isset( $args['short_description'] ) ) {
			$product->set_short_description( wp_kses_post( (string) $args['short_description'] ) );
		}
		if ( isset( $args['stock_quantity'] ) ) {
			$product->set_manage_stock( true );
			$product->set_stock_quantity( (int) $args['stock_quantity'] );
		}

		$id = $product->save();
		return array( 'product_id' => (int) $id, 'url' => get_permalink( $id ) );
	}

	/**
	 * Tool: woo_update_product.
	 *
	 * @param array $args Args.
	 * @return array|\WP_Error
	 */
	public function tool_update_product( $args ) {
		$id = absint( $args['product_id'] ?? 0 );
		$p  = wc_get_product( $id );
		if ( ! $p ) {
			return new \WP_Error( 'not_found', __( 'Product not found.', 'praisonai-mcp' ) );
		}

		$snapshot_id = Snapshots::capture_post( $id, 'woo_update_product' );

		if ( isset( $args['name'] ) ) {
			$p->set_name( sanitize_text_field( (string) $args['name'] ) );
		}
		if ( isset( $args['regular_price'] ) ) {
			$p->set_regular_price( sanitize_text_field( (string) $args['regular_price'] ) );
		}
		if ( isset( $args['sale_price'] ) ) {
			$p->set_sale_price( sanitize_text_field( (string) $args['sale_price'] ) );
		}
		if ( isset( $args['stock_quantity'] ) ) {
			$p->set_manage_stock( true );
			$p->set_stock_quantity( (int) $args['stock_quantity'] );
		}
		if ( isset( $args['stock_status'] ) ) {
			$p->set_stock_status( sanitize_key( (string) $args['stock_status'] ) );
		}
		if ( isset( $args['description'] ) ) {
			$p->set_description( wp_kses_post( (string) $args['description'] ) );
		}
		if ( isset( $args['short_description'] ) ) {
			$p->set_short_description( wp_kses_post( (string) $args['short_description'] ) );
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
	 * @return array
	 */
	public function tool_bulk_update_prices( $args ) {
		$ids     = array_slice( array_map( 'absint', (array) ( $args['product_ids'] ?? array() ) ), 0, 50 );
		$percent = max( -90, min( 500, (float) ( $args['percent_change'] ?? 0 ) ) );
		$factor  = 1 + ( $percent / 100 );
		$updated = array();

		foreach ( $ids as $id ) {
			$p = wc_get_product( $id );
			if ( ! $p || '' === $p->get_regular_price() ) {
				continue;
			}
			Snapshots::capture_post( $id, 'woo_bulk_update_prices' );
			$old = (float) $p->get_regular_price();
			$new = round( max( 0.01, $old * $factor ), 2 );
			$p->set_regular_price( (string) $new );
			$p->save();
			$updated[] = array( 'product_id' => $id, 'old_price' => $old, 'new_price' => $new );
		}

		Tools_Site_Admin::maybe_auto_flush_cache();
		return array( 'updated_count' => count( $updated ), 'items' => $updated );
	}

	/**
	 * Tool: woo_list_orders.
	 *
	 * @param array $args Args.
	 * @return array
	 */
	public function tool_list_orders( $args ) {
		$query = array(
			'limit'   => min( 100, max( 1, absint( $args['limit'] ?? 20 ) ) ),
			'orderby' => 'date',
			'order'   => 'DESC',
		);
		if ( ! empty( $args['status'] ) && 'any' !== $args['status'] ) {
			$query['status'] = sanitize_key( (string) $args['status'] );
		}
		$orders = wc_get_orders( $query );
		$out    = array();
		foreach ( $orders as $order ) {
			$out[] = array(
				'id'            => (int) $order->get_id(),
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
		$order = wc_get_order( absint( $args['order_id'] ?? 0 ) );
		if ( ! $order ) {
			return new \WP_Error( 'not_found', __( 'Order not found.', 'praisonai-mcp' ) );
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
		$order = wc_get_order( absint( $args['order_id'] ?? 0 ) );
		if ( ! $order ) {
			return new \WP_Error( 'not_found', __( 'Order not found.', 'praisonai-mcp' ) );
		}
		$status = sanitize_key( (string) ( $args['status'] ?? '' ) );
		$note   = sanitize_text_field( (string) ( $args['note'] ?? '' ) );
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
		$order_id = absint( $args['order_id'] ?? 0 );
		$amount   = (float) ( $args['amount'] ?? 0 );
		$reason   = sanitize_text_field( (string) ( $args['reason'] ?? 'Refund via PraisonAI MCP' ) );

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
				'posts_per_page' => min( 100, max( 1, absint( $args['limit'] ?? 20 ) ) ),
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
	 * @return array
	 */
	public function tool_create_coupon( $args ) {
		$coupon = new \WC_Coupon();
		$coupon->set_code( sanitize_text_field( (string) ( $args['code'] ?? '' ) ) );
		$coupon->set_amount( (float) ( $args['amount'] ?? 0 ) );
		$coupon->set_discount_type( sanitize_key( $args['discount_type'] ?? 'percent' ) );
		if ( ! empty( $args['usage_limit'] ) ) {
			$coupon->set_usage_limit( absint( $args['usage_limit'] ) );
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
