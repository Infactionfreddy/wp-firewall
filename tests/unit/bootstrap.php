<?php
// Minimale WordPress-Stubs für Unit-Tests der reinen Logik.
define( 'ABSPATH', '/tmp/wp/' );
define( 'DAY_IN_SECONDS', 86400 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'FGS_DIR', dirname( __DIR__, 2 ) . '/' );
define( 'FGS_VERSION', 'test' );
define( 'AUTH_KEY', 'test-auth-key' );

$GLOBALS['__options'] = array();
$GLOBALS['__filters'] = array();
function get_option( $k, $d = false ) { return $GLOBALS['__options'][ $k ] ?? $d; }
function update_option( $k, $v ) { $GLOBALS['__options'][ $k ] = $v; return true; }
function add_filter( $h, $cb ) { $GLOBALS['__filters'][ $h ][] = $cb; }
function apply_filters( $h, $v, ...$a ) { foreach ( $GLOBALS['__filters'][ $h ] ?? array() as $cb ) { $v = $cb( $v, ...$a ); } return $v; }
function do_action() {}
function add_action() {}
function wp_parse_args( $a, $d ) { return array_merge( $d, (array) $a ); }
function wp_unslash( $v ) { return $v; }
function sanitize_key( $k ) { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( $k ) ); }
function sanitize_text_field( $v ) { return trim( strip_tags( (string) $v ) ); }
function sanitize_textarea_field( $v ) { return trim( strip_tags( (string) $v ) ); }
function wp_salt( $s = 'auth' ) { return 'salt-' . $s; }
function wp_json_encode( $d, $f = 0 ) { return json_encode( $d, $f ); }
function wp_strip_all_tags( $s ) { return strip_tags( $s ); }
function esc_html( $s ) { return htmlspecialchars( $s ); }
$GLOBALS['__transients'] = array();
if ( ! function_exists( 'get_transient' ) ) {
	function get_transient( $k ) { return $GLOBALS['__transients'][ $k ] ?? false; }
	function set_transient( $k, $v ) { $GLOBALS['__transients'][ $k ] = $v; return true; }
}
function wp_cache_get() { return false; }
function wp_cache_set() {}
function wp_cache_delete() {}
function get_current_user_id() { return 0; }
function home_url( $p = '' ) { return $GLOBALS['__home'] ?? 'https://shop.example.de' . $p; }
function site_url( $p = '' ) { return home_url( $p ); }
function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
function is_ssl() { return true; }

spl_autoload_register(
	static function ( $class ) {
		if ( 0 !== strpos( $class, 'FGShield\\' ) ) { return; }
		$name = strtolower( str_replace( '_', '-', substr( $class, 9 ) ) );
		require_once FGS_DIR . 'includes/class-' . $name . '.php';
	}
);

$GLOBALS['__fail'] = 0;
function check( $cond, $label ) {
	echo ( $cond ? "  ok   " : "  FAIL " ) . $label . "\n";
	if ( ! $cond ) { $GLOBALS['__fail']++; }
}
function done() { echo $GLOBALS['__fail'] ? "\n{$GLOBALS['__fail']} FEHLER\n" : "\nAlle Tests bestanden\n"; exit( $GLOBALS['__fail'] ? 1 : 0 ); }
