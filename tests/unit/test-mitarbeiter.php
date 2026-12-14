<?php
// Ergänzung 1: Mitarbeiter nie aussperren, WAF-Befreiung gezielt (XSS nur auf Redaktionspfaden).
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';

use FGShield\Blocklist;
use FGShield\Firewall;
use FGShield\Log;
use FGShield\Settings;

$GLOBALS['__caps'] = array(
	5 => array( 'edit_posts' => true ),
	6 => array( 'manage_options' => true, 'edit_posts' => true, 'manage_woocommerce' => true ),
	7 => array(), // Kunde
);
function user_can( $id, $cap ) { return ! empty( $GLOBALS['__caps'][ $id ][ $cap ] ); }

$fw = Firewall::instance();
function body( $v ) { return array( 'path' => array(), 'query' => array(), 'cookie' => array(), 'ua' => array(), 'body' => array( 'x' => Firewall::normalize( $v ) ) ); }

echo "Befreiung nur für XSS und nur auf Redaktionspfaden:\n";
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts/12', 5 ), 'Shop-Manager/Autor: REST-Beitrag lockert XSS' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-admin/post.php', 5 ), 'post.php lockert XSS' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-admin/admin-ajax.php', 6 ), 'Admin: admin-ajax lockert XSS' );
check( array() === Firewall::staff_skip_groups( '/kasse/', 5 ), 'Kasse: keine Lockerung' );
check( array() === Firewall::staff_skip_groups( '/wp-admin/options.php', 6 ), 'Admin auf options.php: keine Lockerung' );
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 7 ), 'Kunde ohne Rechte: keine Lockerung' );
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 0 ), 'Gast (ohne geprüfte Sitzung): keine Lockerung' );
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/../../../wp-admin/options.php', 5 ), 'Pfad mit ../ wird aufgelöst' );
$GLOBALS['__options']['fgs_settings'] = array( 'waf_admin_bypass' => 0 ); Settings::flush();
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 6 ), 'Schalter aus: keine Lockerung' );
$GLOBALS['__options'] = array(); Settings::flush();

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
for ( $i = 0; $i < 6; $i++ ) { check( 'block' === $fw->hit_outcome( $hit, '203.0.113.9', 5 ), 'Konto-Treffer ' . ( $i + 1 ) . ' wird blockiert' ); }
check( array() === Blocklist::$added, 'sechs Treffer eines Kontos sperren die IP nicht' );
check( 0 === Blocklist::count( 'waf:203.0.113.9' ), 'kein IP-Zähler für Konten' );
check( in_array( 'waf_block', Log::events(), true ) && 5 === Log::$rows[0]['args']['user_id'] && false !== strpos( Log::$rows[0]['message'], 'Konto 5' ), 'Protokoll: "Konto 5 löst Regel ... aus"' );
Blocklist::clear();
for ( $i = 0; $i < 5; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 0 ); }
check( 1 === count( Blocklist::$added ), 'fünf Treffer als Gast sperren die IP (unverändert)' );

echo "Cookie ohne gültige Sitzung:\n";
$_COOKIE['wordpress_logged_in_x'] = 'gefälscht|1|2|3';
$m = new ReflectionMethod( $fw, 'cookie_user_id' ); $m->setAccessible( true );
check( 0 === $m->invoke( $fw ), 'ungeprüftes Cookie gilt als Gast' );
done();
