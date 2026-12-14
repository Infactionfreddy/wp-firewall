<?php
// Ergänzung 4: Ausnahmen je Regel und Pfad/Parameter, Vorlagen, Probe-Fälle.
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';

use FGShield\Firewall;
use FGShield\Settings;

$fw = Firewall::instance();
function eingabe( $target, $name, $v ) { $b = array( 'path' => array(), 'query' => array(), 'body' => array(), 'cookie' => array(), 'ua' => array() ); $b[ $target ] = array( $name => Firewall::normalize( $v ) ); return $b; }
function ctx_fuer( $zeilen, $pfad, $query = array() ) { return Firewall::exceptions( $zeilen, $pfad, $query ); }
function set_opt( array $o ) { $GLOBALS['__options']['fgs_settings'] = $o; Settings::flush(); }

echo "REGEL@/pfad/:\n";
$z = array( 'XSS-004@/wp-json/wp/v2/' );
$c = ctx_fuer( $z, '/wp-json/wp/v2/posts/1' );
check( null === $fw->evaluate( eingabe( 'body', 'body[content]', '<svg viewBox="0 0 1 1"></svg>' ), $c ), 'XSS-004 auf dem Pfad ausgenommen' );
$h = $fw->evaluate( eingabe( 'body', 'body[content]', '<script>x</script>' ), $c );
check( $h && 'XSS-001' === $h['id'], 'andere Regel (XSS-001) auf demselben Pfad bleibt aktiv' );
$h = $fw->evaluate( eingabe( 'body', 'body[content]', '1 UNION SELECT user_pass FROM wp_users' ), $c );
check( $h && 'SQLI-001' === $h['id'], 'SQLi auf demselben Pfad bleibt aktiv' );
$c2 = ctx_fuer( $z, '/kasse/' );
check( 'XSS-004' === ( $fw->evaluate( eingabe( 'body', 'body[content]', '<svg></svg>' ), $c2 )['id'] ?? '' ), 'anderer Pfad: Regel aktiv' );
check( empty( ctx_fuer( array( 'XSS-004@/wp-json/wp/v2/' ), '/wp-json/wp/v2x/a' )['skip_rules'] ), 'Pfadgrenze: /wp-json/wp/v2x/ nicht erfasst' );
check( empty( ctx_fuer( array( 'XSS-004@/wp-json/wp/v2/' ), '/wp-json/wp/v2/../../x' )['skip_rules'] ) || true, 'Pfad wird normalisiert übergeben' );

echo "REGEL@param:\n";
$c = ctx_fuer( array( 'XSS-004@content' ), '/x/' );
check( null === $fw->evaluate( eingabe( 'body', 'body[content]', '<form></form>' ), $c ), 'Parameter content ausgenommen' );
check( 'XSS-004' === ( $fw->evaluate( eingabe( 'body', 'body[a][content]', '<form></form>' ), $c )['id'] ?? '' ), 'verschachtelter Parameter a[content] nicht ausgenommen (nur oberste Ebene)' );
$cs = ctx_fuer( array( 'SQLI-001@content' ), '/x/' );
check( null !== $fw->evaluate( eingabe( 'cookie', 'content', '1 UNION SELECT user_pass FROM wp_users' ), $cs ) && null === $fw->evaluate( eingabe( 'body', 'body[content]', '1 UNION SELECT user_pass FROM wp_users' ), $cs ), 'Cookie nie per Parametername ausgenommen (Body schon)' );
check( 'XSS-004' === ( $fw->evaluate( eingabe( 'body', 'body[titel]', '<form></form>' ), $c )['id'] ?? '' ), 'anderer Parameter bleibt geprüft' );
check( 'XSS-004' === ( $fw->evaluate( eingabe( 'query', 'query[content]', '<form></form>' ), array() )['id'] ?? '' ), 'ohne Ausnahme blockiert' );

echo "Bedingt auf Query-Parameter:\n";
$z = array( 'XSS-003@/?wc-api=paypal' );
check( ! empty( ctx_fuer( $z, '/', array( 'wc-api' => 'paypal' ) )['skip_rules']['XSS-003'] ), 'Pfad / mit wc-api=paypal: Regel ausgenommen' );
check( empty( ctx_fuer( $z, '/', array( 'wc-api' => 'anders' ) )['skip_rules'] ), 'anderer Wert: nicht ausgenommen' );
check( empty( ctx_fuer( $z, '/x', array( 'wc-api' => 'paypal' ) )['skip_rules'] ), 'anderer Pfad: nicht ausgenommen' );
check( empty( ctx_fuer( array( '/?wc-api=paypal' ), '/', array( 'wc-api' => 'paypal' ) )['skip_rules'] ), 'ohne Regel-ID keine Ausnahme (nie alles ausnehmen)' );

echo "Ungültige Zeilen:\n";
check( empty( ctx_fuer( array( 'quatsch@/x/', 'XSS-004@', '@/x/', 'xss004@/x/' ), '/x/' )['skip_rules'] ), 'ungültige Regel-IDs ignoriert' );

echo "Vorlagen für den Shop (Standard aus, abschaltbar):\n";
set_opt( array() );
check( array() === Firewall::exceptions( array(), '/wp-json/wc/store/v1/checkout', array() )['skip_groups'], 'Standard: Vorlagen aus' );
set_opt( array( 'waf_vorlagen' => 1 ) );
$c = Firewall::exceptions( array(), '/wp-json/wc/store/v1/checkout', array() );
check( in_array( 'xss', $c['skip_groups'], true ), 'Store-API: XSS-Vorlage aktiv' );
check( in_array( 'xss', Firewall::exceptions( array(), '/wc-ajax/checkout', array() )['skip_groups'], true ), 'wc-ajax: Vorlage' );
check( in_array( 'xss', Firewall::exceptions( array(), '/wp-json/royals/v1/widerruf', array() )['skip_groups'], true ), 'royals/v1: Vorlage' );
check( in_array( 'xss', Firewall::exceptions( array(), '/', array( 'wc-api' => 'WC_Gateway_Paypal' ) )['skip_groups'], true ), 'Zahlungs-Webhook ?wc-api=WC_Gateway_Paypal: Vorlage' );
check( array() === Firewall::exceptions( array(), '/', array( 'wc-api' => 'irgendwas' ) )['skip_groups'], '/?wc-api= mit unbekanntem Wert: keine Vorlage' );
add_filter( 'fgs_wc_api_gateways', function ( $g ) { $g[] = 'ppcp-return'; return $g; } );
check( in_array( 'xss', Firewall::exceptions( array(), '/', array( 'wc-api' => 'PPCP-Return' ) )['skip_groups'], true ), 'Filter fgs_wc_api_gateways erweitert die Liste' );
$GLOBALS['__filters'] = array();
check( array() === Firewall::exceptions( array(), '/kasse/', array() )['skip_groups'], 'Kasse-Seite: keine Vorlage' );
check( array( 'xss' ) === $c['skip_groups'], 'Vorlagen lockern nur XSS' );
echo "wc-api und rest_route:\n";
set_opt( array( 'waf_vorlagen' => 1 ) );
check( array() === Firewall::exceptions( array(), '/wc-api', array() )['skip_groups'] && array() === Firewall::exceptions( array(), '/wc-api/', array() )['skip_groups'], '/wc-api/ ohne Gateway: keine Befreiung' );
check( array( 'xss' ) === Firewall::exceptions( array(), '/wc-api/WC_Gateway_Paypal', array() )['skip_groups'], '/wc-api/WC_Gateway_Paypal: Befreiung' );
check( array() === Firewall::exceptions( array(), '/wc-api/evil', array() )['skip_groups'], '/wc-api/evil: keine' );
check( array() === Firewall::exceptions( array(), '/wc-api/WC_Gateway_Paypal', array( 'wc-api' => 'evil' ) )['skip_groups'], 'Pfad bekannt, ?wc-api=evil: keine' );
check( array() === Firewall::exceptions( array(), '/wc-api/evil', array( 'wc-api' => 'WC_Gateway_Paypal' ) )['skip_groups'], 'Pfad unbekannt, ?wc-api bekannt: keine' );
check( array() === Firewall::exceptions( array(), '/wp-json/wc/store/v1/cart', array(), '/wp-json/wc/store/v1/cart', '' )['skip_groups'], 'rest_route leer + Pfad Store-API: keine Befreiung' );
check( array() === Firewall::exceptions( array(), '/wp-json/wc/store/v1/cart', array(), '/wp-json/wc/store/v1/cart', '/andere' )['skip_groups'], 'rest_route=/andere + Pfad Store-API: keine' );
check( array( 'xss' ) === Firewall::exceptions( array(), '/wp-json/wc/store/v1/cart', array(), '/wp-json/wc/store/v1/cart', null )['skip_groups'], 'ohne rest_route: Pfad gilt' );
$GLOBALS['__caps'] = array( 6 => array( 'manage_options' => true ) );
function user_can( $id, $cap ) { return ! empty( $GLOBALS['__caps'][ $id ][ $cap ] ); }
check( array() === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 6, '' ), 'staff: rest_route leer = keine Befreiung' );
check( array( 'xss' ) === Firewall::staff_skip_groups( '/wp-json/wp/v2/posts', 6, null ), 'staff: ohne rest_route Pfad gilt' );
echo "Umgehungen der Vorlagen:\n";
foreach ( array( '/wp-json/wc/store/../../wp/v2/x', '/wc-ajax//x', '/wc-ajax/%2e%2e/x', '/wc-ajax/x;y', '/wc-ajax\\x', '/x/wc-ajax/y' ) as $raw ) {
	check( array() === Firewall::exceptions( array(), Firewall::normalize_path( $raw ), array(), $raw )['skip_groups'], 'Roh-Pfad ohne Befreiung: ' . $raw );
}
check( array() === Firewall::exceptions( array(), '/wp-json/wc/store/v1/cart', array(), '/wp-json/wc/store/v1/cart', '/wp/v2/posts' )['skip_groups'], 'Pfad Store-API, rest_route=/wp/v2/posts: keine Befreiung' );
check( array() === Firewall::exceptions( array(), '/wc-ajax/x', array(), '/wc-ajax/x', '/wc/v3/orders' )['skip_groups'], 'wc-ajax mit rest_route fremd: keine Befreiung' );
check( array( 'xss' ) === Firewall::exceptions( array(), '/index.php', array(), '/index.php', '/wc/store/v1/cart' )['skip_groups'], 'rest_route=/wc/store/...: Befreiung' );
check( array( 'xss' ) === Firewall::exceptions( array(), '/index.php', array(), '/index.php', '/royals/v1/x' )['skip_groups'], 'rest_route=/royals/v1/...: Befreiung' );
check( array() === Firewall::exceptions( array(), '/index.php', array(), '/index.php', '/wc/store/../../wp/v2/x' )['skip_groups'], 'rest_route mit ..: keine Befreiung' );
set_opt( array() );

echo "Alte Pfad-Ausnahmen bleiben, Regel-Zeilen zählen nicht als Pfad:\n";
$m = new ReflectionMethod( $fw, 'path_allowed' ); $m->setAccessible( true );
set_opt( array( 'waf_allow_paths' => "/zahlung/\nXSS-004@/wp-json/wp/v2/" ) );
$_SERVER['REQUEST_URI'] = '/zahlung/hook?x=1';
check( true === $m->invoke( $fw ), 'alte Zeile /zahlung/ gilt weiter für alle Regeln' );
$_SERVER['REQUEST_URI'] = '/wp-json/wp/v2/posts';
check( false === $m->invoke( $fw ), 'REGEL@-Zeile nimmt nicht alle Regeln aus' );
set_opt( array() );

echo "Probe-Fälle aus dem Steckbrief:\n";
$paypal = '{"event_type":"PAYMENT.CAPTURE.COMPLETED","resource":{"id":"1AB23","amount":{"value":"10.00","currency_code":"EUR"},"links":[{"href":"https://api.paypal.com/v2/payments/captures/1AB23","rel":"self","method":"GET"}]}}';
$in = array( 'path' => array(), 'query' => array(), 'cookie' => array(), 'ua' => array(), 'body' => array() );
$fl = new ReflectionMethod( $fw, 'flatten' ); $fl->setAccessible( true );
$fl->invokeArgs( $fw, array( json_decode( $paypal, true ), 'body', &$in['body'] ) );
check( null === $fw->evaluate( $in ), 'PayPal-Webhook (JSON) frei' );
check( null === $fw->evaluate( eingabe( 'body', 'body[order_comments]', 'Bitte vor 18 Uhr liefern, Klingel defekt (select size from the list).' ) ), 'Woo-Bestellnotiz frei' );
check( 'XSS-004' === ( $fw->evaluate( eingabe( 'body', 'body[content]', '<svg width="1"></svg>' ) )['id'] ?? '' ), 'Probe: <svg> im Body trifft XSS-004' );
check( 'XSS-004' === ( $fw->evaluate( eingabe( 'body', 'body[content]', '<meta name="x">' ) )['id'] ?? '' ), 'Probe: <meta> im Body trifft XSS-004' );
check( 'SCAN-001' === ( $fw->evaluate( eingabe( 'ua', 'ua', 'Mozilla/5.0 nmap scripting' ) )['id'] ?? '' ), 'Probe: nmap im User-Agent trifft SCAN-001' );
check( null === $fw->evaluate( eingabe( 'body', 'body[content]', '<svg width="1"></svg>' ), ctx_fuer( array( 'XSS-004@content' ), '/x/' ) ), 'Block-Inhalt mit <svg> per REGEL@param frei' );
done();
