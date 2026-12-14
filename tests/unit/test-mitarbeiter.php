<?php
// Ergänzung 1: Mitarbeiter nie aussperren, WAF-Befreiung gezielt (XSS nur auf Redaktionspfaden).
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';

use FGShield\Blocklist;
use FGShield\Firewall;
use FGShield\Log;
use FGShield\Settings;

$GLOBALS['__caps'] = array(
	5 => array( 'edit_posts' => true ), // Autor/Mitarbeiter ohne Befreiungsrecht
	6 => array( 'manage_options' => true, 'edit_posts' => true, 'manage_woocommerce' => true ),
	7 => array(), // Kunde
	8 => array( 'manage_woocommerce' => true ), // Shop-Manager
	9 => array( 'unfiltered_html' => true ), // Redakteur
);
class WP_Session_Tokens {
	public static $destroyed = array();
	private $id;
	public static function get_instance( $id ) { $o = new self(); $o->id = $id; return $o; }
	public function destroy_all() { self::$destroyed[] = $this->id; }
}
function user_can( $id, $cap ) { return ! empty( $GLOBALS['__caps'][ $id ][ $cap ] ); }

$fw = Firewall::instance();
function body( $v ) { return array( 'path' => array(), 'query' => array(), 'cookie' => array(), 'ua' => array(), 'body' => array( 'x' => Firewall::normalize( $v ) ) ); }

echo "Befreiung nur für XSS, nur für Berechtigte, nur auf exakten Redaktionspfaden:\n";
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts/12', 8 ), 'Shop-Manager: REST-Beitrag lockert XSS' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts/12', 9 ), 'unfiltered_html: lockert XSS' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-admin/post.php', 8 ), 'post.php lockert XSS' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-admin/admin-ajax.php', 6 ), 'Admin: admin-ajax lockert XSS' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/index.php', 8, '/wp/v2/posts/3' ), 'rest_route=/wp/v2/... lockert XSS' );
check( array() === Firewall::staff_skip_groups( '/wp-admin/admin-ajax.php', 5 ), 'Autor (nur edit_posts): auch bei admin-ajax keine Lockerung' );
check( array() === Firewall::staff_skip_groups( '/wp-admin/admin-ajax.php', 7 ), 'Kunde: keine Lockerung bei admin-ajax' );
check( array() === Firewall::staff_skip_groups( '/wp-admin/admin-ajax.php', 0 ), 'Besucher: keine Lockerung bei admin-ajax' );
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 5 ), 'Autor: keine Lockerung per REST' );
check( array() === Firewall::staff_skip_groups( '/kasse/', 8 ), 'Kasse: keine Lockerung' );
check( array() === Firewall::staff_skip_groups( '/wp-admin/options.php', 6 ), 'Admin auf options.php: keine Lockerung' );
echo "Umgehungsversuche beim Pfad:\n";
foreach ( array( '/x/wp-admin/post.php', '/wp-admin/post.php/foo', '/wp-admin/post.php/', '/shop/wp-json/wp/v2/', '/x/wp-json/wp/v2/posts', '/wp-json/wp/v2/../../wp-admin/options.php', '/wp-admin//post.php', '/wp-admin/%70ost.php', '/wp-json/wp/v2%2f../x', '/wp-json%2fwp/v2/posts', '/wp-admin/post.php;x', '/wp-json/wp/v2x/posts', '/wp-admin\\post.php' ) as $bad ) {
	check( array() === Firewall::staff_skip_groups( $bad, 6 ), 'keine Befreiung: ' . $bad );
}
check( array() === Firewall::staff_skip_groups( '/blog', 6, '/wp/v2/posts' ), 'rest_route nur auf index.php' );
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 6, '/andere/route' ), 'Pfad wp/v2, aber rest_route=/andere/route: keine Befreiung' );
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 6, '/wc/v3/orders' ), 'Pfad wp/v2, rest_route=/wc/v3/orders: keine Befreiung' );
check( array() === Firewall::staff_skip_groups( '/wp-admin/post.php', 6, '/wp/v2/posts' ), 'post.php mit rest_route: keine Befreiung' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 6, '/wp/v2/posts/1' ), 'Pfad und Route beide wp/v2: befreit' );
check( array() === Firewall::staff_skip_groups( '/index.php', 6, '/ungültig' ), 'ungültige Route (Nicht-Text): keine Befreiung' );
check( array() === Firewall::staff_skip_groups( '/index.php', 6, '/wp/v2/../../x' ), 'rest_route mit .. abgelehnt' );
check( array() === Firewall::staff_skip_groups( '/index.php', 6, '/wc/v3/orders' ), 'rest_route anderer Namensraum: keine' );
$GLOBALS['__home'] = 'https://x.example/shop';
check( array( 'xss' ) === Firewall::staff_skip_groups( '/shop/wp-json/wp/v2/posts', 6 ), 'Unterverzeichnis: Pfad der Seite wird vorangestellt' );
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 6 ), 'Unterverzeichnis: Pfad ohne Seitenpfad keine Befreiung' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/shop/wp-admin/post.php', 6 ), 'Unterverzeichnis: post.php' );
unset( $GLOBALS['__home'] );
$GLOBALS['__options']['fgs_settings'] = array( 'waf_admin_bypass' => 0 ); Settings::flush();
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 6 ), 'Schalter aus: keine Lockerung' );
$GLOBALS['__options'] = array(); Settings::flush();
add_filter( 'fgs_waf_bypass_capability', function ( $c ) { $c[] = 'edit_others_posts'; return $c; } );
$GLOBALS['__caps'][10] = array( 'edit_others_posts' => true );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 10 ), 'Filter fgs_waf_bypass_capability erweitert die Berechtigten' );
$GLOBALS['__filters'] = array();

echo "Auswertung:\n";
$ctx = array( 'skip_groups' => array( 'xss' ) );
check( null === $fw->evaluate( body( '<svg viewBox="0 0 1 1"></svg><form></form><meta charset=x>' ), $ctx ), 'Block mit <svg>/<form>/<meta>: frei für Mitarbeiter' );
check( 'XSS-004' === ( $fw->evaluate( body( '<svg viewBox="0 0 1 1"></svg>' ) )['id'] ?? '' ), 'derselbe Body als Gast: blockiert' );
$h = $fw->evaluate( body( '<svg></svg> 1 UNION SELECT user_pass FROM wp_users' ), $ctx );
check( $h && 'sqli' === $h['group'], 'Admin + UNION SELECT: SQLi bleibt aktiv' );
$h = $fw->evaluate( body( '<script>x</script><?php system($_GET[1]); ?>' ), $ctx );
check( $h && 'rce' === $h['group'], 'RCE bleibt aktiv, auch wenn XSS davor steht' );
$h = $fw->evaluate( array( 'path' => array(), 'query' => array( 'f' => '../../../../etc/passwd' ), 'body' => array(), 'cookie' => array(), 'ua' => array() ), $ctx );
check( $h && 'lfi' === $h['group'], 'LFI bleibt aktiv' );

echo "Konto statt IP:\n";
$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
FGShield\IP::set_for_testing( '203.0.113.9' );
$hit = array( 'id' => 'XSS-004', 'group' => 'xss', 'desc' => 'Gefährliches HTML-Element', 'target' => 'body', 'param' => 'x', 'match' => '<svg' );
$scan = array( 'id' => 'SCAN-001', 'group' => 'scanner', 'desc' => 'Scanner', 'target' => 'ua', 'param' => 'ua', 'match' => 'sqlmap' );
unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
for ( $i = 0; $i < 6; $i++ ) { check( 'block' === $fw->hit_outcome( $hit, '203.0.113.9', 8 ), 'Shop-Manager-Treffer ' . ( $i + 1 ) . ' wird blockiert' ); }
check( array() === Blocklist::$added, 'sechs Treffer eines Mitarbeiter-Kontos sperren die IP nicht' );
check( 0 === Blocklist::count( 'waf:203.0.113.9' ) && 0 === Blocklist::count( 'waf:user:8' ), 'kein Zähler für Mitarbeiter-Konten' );
check( in_array( 'waf_block', Log::events(), true ) && 8 === Log::$rows[0]['args']['user_id'] && false !== strpos( Log::$rows[0]['message'], 'Konto 8' ), 'Protokoll: "Konto 8 löst Regel ... aus"' );
echo "Nicht-Mitarbeiter-Konto:\n";
Blocklist::clear(); Log::$rows = array(); $GLOBALS['__transients'] = array();
foreach ( array( null, 'same-origin', 'none', 'cross-site', 'same-site' ) as $site ) {
	Blocklist::clear();
	unset( $_SERVER['HTTP_SEC_FETCH_SITE'] ); if ( $site ) { $_SERVER['HTTP_SEC_FETCH_SITE'] = $site; }
	for ( $i = 0; $i < 30; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 5 ); }
	check( array() === Blocklist::$added && 0 === Blocklist::count( 'waf:203.0.113.9' ) && 0 === Blocklist::count( 'wafx:203.0.113.9' ), ( $site ?: 'ohne Header' ) . ': 30 Konto-Treffer speisen nie die IP-Sperre' );
}
echo "Zähler je Konto:\n";
foreach ( array( null, 'same-origin', 'none' ) as $site ) {
	Blocklist::clear(); Log::$rows = array(); $GLOBALS['__transients'] = array();
	unset( $_SERVER['HTTP_SEC_FETCH_SITE'] ); if ( $site ) { $_SERVER['HTTP_SEC_FETCH_SITE'] = $site; }
	for ( $i = 0; $i < 5; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 5 ); }
	check( 5 === Blocklist::count( 'waf:user:5' ) && 0 === Blocklist::count( 'wafx:user:5' ), ( $site ?: 'ohne Header (zählt normal)' ) . ': Zähler waf:user:5' );
	check( in_array( 'konto_auffaellig', Log::events(), true ) && ! empty( $GLOBALS['__transients']['fgs_konto_auffaellig'] ), ( $site ?: 'ohne Header' ) . ': Schwelle 5: Ereignis + Admin-Hinweis' );
}
foreach ( array( 'cross-site', 'same-site' ) as $site ) {
	Blocklist::clear(); Log::$rows = array(); $GLOBALS['__transients'] = array(); WP_Session_Tokens::$destroyed = array();
	$_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
	for ( $i = 0; $i < 4; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 5 ); }
	check( 4 === Blocklist::count( 'wafx:user:5' ) && 0 === Blocklist::count( 'waf:user:5' ) && ! in_array( 'konto_auffaellig', Log::events(), true ), $site . ': getrennter Zähler wafx:user:5, unter der Schwelle nichts' );
	for ( $i = 0; $i < 30; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 5 ); }
	check( 1 === count( array_keys( Log::events(), 'konto_auffaellig', true ) ), $site . ': Meldung genau einmal je Fenster' );
	check( array() === WP_Session_Tokens::$destroyed, $site . ': fremd + Konto: Sitzung bleibt' );
	check( array() === Blocklist::$added && ! empty( $GLOBALS['__transients']['fgs_konto_auffaellig'] ), $site . ': keine IP-Sperre, Admin-Hinweis' );
}
Blocklist::clear(); Log::$rows = array(); WP_Session_Tokens::$destroyed = array(); unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
for ( $i = 0; $i < 5; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 5 ); }
check( array( 5 ) === WP_Session_Tokens::$destroyed, 'nicht fremd: bei der Schwelle werden die Sitzungen des Kontos beendet' );
check( array() === Blocklist::$added, 'nicht fremd: trotzdem keine IP-Sperre' );
echo "Gedrosseltes Protokoll je Konto:\n";
Blocklist::clear(); Log::$rows = array();
unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
for ( $i = 0; $i < 100; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 8 ); }
check( 1 === count( Log::$rows ) && 100 === Blocklist::count( 'wb:user:8:XSS-004' ), '100 Treffer eines Kontos: eine Zeile, Zähler wb:user:8:XSS-004' );
Blocklist::clear(); Log::$rows = array();
$fw->hit_outcome( $scan, '203.0.113.9', 5 );
check( array() === Blocklist::$added, 'Scanner-Treffer eines angemeldeten Kontos: nie IP-Sperre' );
Blocklist::clear();
$fw->hit_outcome( $scan, '203.0.113.9', 8 );
check( array() === Blocklist::$added, 'Scanner-Treffer eines Mitarbeiters: keine IP-Sperre' );
unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
Blocklist::clear();
for ( $i = 0; $i < 5; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 0 ); }
check( 1 === count( Blocklist::$added ), 'fünf Treffer als Gast sperren die IP (unverändert)' );
Blocklist::clear();
$fw->hit_outcome( $scan, '203.0.113.9', 0 );
check( 1 === count( Blocklist::$added ), 'Scanner-Gruppe sperrt Gäste sofort' );

echo "Cookie ohne gültige Sitzung:\n";
$_COOKIE['wordpress_logged_in_x'] = 'gefälscht|1|2|3';
$m = new ReflectionMethod( $fw, 'cookie_user_id' ); $m->setAccessible( true );
check( 0 === $m->invoke( $fw ), 'ungeprüftes Cookie gilt als Gast' );
done();
