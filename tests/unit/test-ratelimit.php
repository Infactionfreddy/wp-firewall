<?php
// Ergänzung 5: Rate-Limit je Gruppe (nach der Pfad-Ausnahme), Login-Bremse je Konto, "Passwort vergessen".
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';
require __DIR__ . '/fremd-stubs.php';
function get_user_by() { return false; }
function is_email( $s ) { return false !== strpos( $s, '@' ); }

use FGShield\Blocklist;
use FGShield\Firewall;
use FGShield\IP;
use FGShield\Log;
use FGShield\Login_Guard;
use FGShield\Settings;

function set_opt( array $o ) { $GLOBALS['__options']['fgs_settings'] = $o; Settings::flush(); Blocklist::clear(); Log::$rows = array(); }
$fw = Firewall::instance();

echo "Gruppen:\n";
check( 'login' === Firewall::rate_class( '/wp-login.php', array() ), 'wp-login.php = login' );
check( 'ajax' === Firewall::rate_class( '/wc-ajax/get_refreshed_fragments', array() ), 'wc-ajax = ajax' );
check( 'ajax' === Firewall::rate_class( '/wp-admin/admin-ajax.php', array() ), 'admin-ajax = ajax' );
check( 'rest' === Firewall::rate_class( '/wp-json/wc/store/v1/cart', array() ), 'REST = rest' );
check( 'rest' === Firewall::rate_class( '/index.php', array( 'rest_route' => '/wp/v2/posts' ) ), 'rest_route = rest' );
check( 'login' === Firewall::rate_class( '/wp-login.php/foo', array() ), '/wp-login.php/foo (PATH_INFO) = login' );
check( 'ajax' === Firewall::rate_class( '/wp-admin/admin-ajax.php/x', array() ), 'admin-ajax.php/x = ajax' );
check( 'ajax' === Firewall::rate_class( '/', array( 'wc-ajax' => 'get_refreshed_fragments' ) ), '?wc-ajax=... = ajax' );
check( 'general' === Firewall::rate_class( '/produkt/x/', array() ), 'Seite = general' );

echo "Limit je Gruppe:\n";
set_opt( array( 'rate_limit_enabled' => 1, 'rate_limit_login_rpm' => 30, 'rate_limit_rpm' => 240, 'waf_mode' => 'protect' ) );
$r = null;
for ( $i = 0; $i < 30; $i++ ) { $r = $fw->rate_decision( '203.0.113.5', '/wp-login.php', array(), 'Mozilla/5.0' ); }
check( null === $r, '30 Anfragen an wp-login.php: unter der Grenze' );
check( 'throttle' === $fw->rate_decision( '203.0.113.5', '/wp-login.php', array(), 'Mozilla/5.0' ), 'die 31.: drosseln (429)' );
check( null === $fw->rate_decision( '203.0.113.5', '/produkt/', array(), 'Mozilla/5.0' ), 'andere Gruppe zählt getrennt' );
check( 1 === count( Log::$rows ) && 'rate_limit' === Log::$rows[0]['event'], 'eine Protokollzeile' );
set_opt( array( 'rate_limit_enabled' => 1, 'rate_limit_login_rpm' => 30, 'rate_limit_action' => 'block', 'waf_mode' => 'protect' ) );
for ( $i = 0; $i < 31; $i++ ) { $r = $fw->rate_decision( '203.0.113.5', '/wp-login.php', array(), 'x' ); }
check( 'block' === $r && 1 === count( Blocklist::$added ), 'Aktion "sperren": IP wird gesperrt' );
set_opt( array( 'rate_limit_enabled' => 1, 'rate_limit_login_rpm' => 30, 'rate_limit_action' => 'block', 'waf_mode' => 'protect' ) );
foreach ( array( 'cross-site', 'same-site' ) as $site ) {
	Blocklist::clear(); $_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
	for ( $i = 0; $i < 60; $i++ ) { $r = $fw->rate_decision( '203.0.113.5', '/wp-login.php', array(), 'x' ); }
	check( 'throttle' === $r && array() === Blocklist::$added, "Aktion sperren: $site nur gedrosselt, nie IP-Sperre" );
}
unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
set_opt( array( 'rate_limit_enabled' => 1, 'rate_limit_login_rpm' => 30, 'waf_mode' => 'learning' ) );
for ( $i = 0; $i < 40; $i++ ) { $r = $fw->rate_decision( '203.0.113.5', '/wp-login.php', array(), 'x' ); }
check( null === $r && array() === Blocklist::$added, 'Lernmodus: nur protokollieren' );

echo "Nie drosseln: Zahlungsdienste, Suchmaschinen:\n";
set_opt( array( 'rate_limit_enabled' => 1, 'rate_limit_rpm' => 30, 'waf_mode' => 'protect' ) );
for ( $i = 0; $i < 100; $i++ ) { $r = $fw->rate_decision( '203.0.113.6', '/wc-api/WC_Gateway_Paypal', array(), 'PayPal/AUHD' ); }
check( null === $r, 'Zahlungs-Webhook /wc-api/ nie gedrosselt' );
for ( $i = 0; $i < 100; $i++ ) { $r = $fw->rate_decision( '203.0.113.6', '/', array( 'wc-api' => 'WC_Gateway_Paypal' ), 'PayPal' ); }
check( null === $r, '/?wc-api= nie gedrosselt' );
add_filter( 'fgs_rdns_lookup', function ( $v, $ip ) { return '66.249.66.1' === $ip ? 'crawl-66-249-66-1.googlebot.com' : 'evil.example.net'; } );
add_filter( 'fgs_dns_forward', function ( $v, $host ) { return 'crawl-66-249-66-1.googlebot.com' === $host ? array( '66.249.66.1' ) : array( '203.0.113.99' ); } );
for ( $i = 0; $i < 100; $i++ ) { $r = $fw->rate_decision( '66.249.66.1', '/produkt/', array(), 'Mozilla/5.0 (compatible; Googlebot/2.1)' ); }
check( null === $r, 'echter Googlebot (Rückwärts- und Vorwärtsauflösung) nie gedrosselt' );
for ( $i = 0; $i < 100; $i++ ) { $r = $fw->rate_decision( '203.0.113.50', '/produkt/', array(), 'Mozilla/5.0 (compatible; Googlebot/2.1)' ); }
check( 'throttle' === $r, 'falscher Googlebot (nur User-Agent) wird gedrosselt' );
$GLOBALS['__filters'] = array();

echo "Reihenfolge: Rate-Limit nach der Pfad-Ausnahme:\n";
$src = file_get_contents( FGS_DIR . 'includes/class-firewall.php' );
$inspect = substr( $src, strpos( $src, 'public function inspect()' ) );
check( strpos( $inspect, 'path_allowed()' ) < strpos( $inspect, 'rate_decision(' ), 'in inspect(): path_allowed() vor rate_decision()' );

echo "Login: Verzögerung je Konto und IP:\n";
check( 0 === Login_Guard::delay_seconds( 4 ) && 1 === Login_Guard::delay_seconds( 5 ) && 2 === Login_Guard::delay_seconds( 6 ) && 5 === Login_Guard::delay_seconds( 500 ), 'Verzögerung steigt, Obergrenze 5 s' );
$GLOBALS['__pausen'] = array();
add_filter( 'fgs_login_pause', function ( $v, $sec ) { $GLOBALS['__pausen'][] = $sec; return false; } );
set_opt( array( 'waf_mode' => 'protect', 'login_max_failures' => 100 ) ); // die bestehende IP-Sperre bleibt außen vor
$g = Login_Guard::instance();
for ( $i = 1; $i <= 12; $i++ ) { IP::set_for_testing( '198.51.100.' . $i ); $g->register_failure( 'maria' ); }
check( array() === $GLOBALS['__pausen'], '12 Fremde (je 1 Fehlversuch von 12 IPs) verlangsamen das Konto nicht' );
IP::set_for_testing( '198.51.100.200' );
for ( $i = 1; $i <= 7; $i++ ) { $g->register_failure( 'maria' ); }
check( array( 1, 2, 3 ) === $GLOBALS['__pausen'], 'dieselbe IP: ab dem 5. Fehlversuch 1, 2, 3 s zusätzliche Wartezeit' );
check( in_array( 'login_konto_bremse', Log::events(), true ), 'Protokoll' );
$user = new stdClass();
$res  = $g->authenticate( $user, 'maria', 'richtig' );
check( $res === $user, 'richtiges Passwort wird auch nach vielen Fehlversuchen nie abgelehnt' );
IP::set_for_testing( '198.51.100.201' );
$GLOBALS['__pausen'] = array();
$g->register_failure( 'maria' );
check( array() === $GLOBALS['__pausen'], 'andere IP: keine zusätzliche Wartezeit' );
$GLOBALS['__pausen'] = array(); set_opt( array( 'waf_mode' => 'learning' ) );
IP::set_for_testing( '198.51.100.210' );
for ( $i = 1; $i <= 8; $i++ ) { $g->register_failure( 'lena' ); }
check( array() === $GLOBALS['__pausen'] && in_array( 'login_konto_bremse', Log::events(), true ), 'Lernmodus: keine Wartezeit, nur Protokoll' );
$GLOBALS['__filters'] = array();

echo "Kontoweiter Zähler (nur melden):\n";
$GLOBALS['__pausen'] = array(); $GLOBALS['__transients'] = array();
set_opt( array( 'waf_mode' => 'protect', 'login_max_failures' => 100 ) );
add_filter( 'fgs_login_pause', function () { return false; } );
for ( $i = 1; $i <= 40; $i++ ) { IP::set_for_testing( '192.0.2.' . $i ); $g->register_failure( 'verteilt' ); }
$n = count( array_filter( Log::$rows, function ( $r ) { return false !== strpos( $r['message'], 'vielen IPs' ); } ) );
check( 1 === $n && ! empty( $GLOBALS['__transients']['fgs_konto_auffaellig'] ), 'ab 30 Fehlversuchen über viele IPs: genau eine Warnung + Admin-Hinweis' );
IP::set_for_testing( '192.0.2.250' );
check( $user === $g->authenticate( $user, 'verteilt', 'richtig' ), 'richtiges Passwort wird auch dann nicht abgelehnt' );
$GLOBALS['__filters'] = array();

echo "Passwort vergessen:\n";
set_opt( array( 'waf_mode' => 'protect' ) );
IP::set_for_testing( '198.51.100.9' );
$ok = 0; for ( $i = 0; $i < 8; $i++ ) { if ( $g->pw_reset_allowed( 'a' . $i ) ) { $ok++; } }
check( 5 === $ok, 'je IP höchstens 5 pro Stunde' );
set_opt( array( 'waf_mode' => 'protect' ) );
IP::set_for_testing( '198.51.100.20' );
$ok = 0; for ( $i = 0; $i < 6; $i++ ) { if ( $g->pw_reset_allowed( 'maria' ) ) { $ok++; } }
check( 3 === $ok, 'je Konto und IP höchstens 3 pro Stunde' );
check( false === $g->pw_filter( true, 'maria' ), 'diese IP: Mail unterdrückt (Antwort bleibt gleich)' );
IP::set_for_testing( '198.51.100.21' );
check( true === $g->pw_filter( true, 'maria' ), 'andere IP: Konto-Postfach bekommt weiter Mails (kein Fremd-Aussperren)' );
check( false === $g->pw_filter( false, 'maria' ), 'Filter fügt nie selbst eine Mail hinzu' );
set_opt( array( 'waf_mode' => 'protect' ) );
$ok = 0; for ( $i = 1; $i <= 14; $i++ ) { IP::set_for_testing( '192.0.3.' . $i ); if ( $g->pw_reset_allowed( 'viele' ) ) { $ok++; } }
check( 14 === $ok, 'jede neue IP bekommt ihre erste Anfrage durch (Besitzer kommt an seine Mail)' );
IP::set_for_testing( '192.0.3.1' );
check( false === $g->pw_reset_allowed( 'viele' ), 'über der kontoweiten Grenze (10/h): zweite Anfrage derselben IP abgelehnt (gleiche neutrale Antwort, keine Mail)' );
add_filter( 'fgs_pw_konto_max', function () { return 100; } );
check( true === $g->pw_reset_allowed( 'viele' ), 'Filter fgs_pw_konto_max hebt die Grenze an' );
$GLOBALS['__filters'] = array();
IP::set_for_testing( '203.0.113.5' );
for ( $i = 0; $i < 50; $i++ ) { $g->pw_reset_allowed( 'einzel' ); }
check( 3 === Blocklist::count( 'pw:kontoall:' . 'neinzel' ), 'eine IP mit 50 Anfragen verbraucht die kontoweite Grenze nicht (nur gesendete Mails zählen: 3)' );
for ( $i = 1; $i <= 10; $i++ ) { IP::set_for_testing( '203.0.113.' . ( 100 + $i ) ); $g->pw_reset_allowed( 'zehn' ); }
check( 10 === Blocklist::count( 'pw:kontoall:' . 'nzehn' ), '10 verschiedene IPs mit je 1 Anfrage erreichen die Grenze' );
IP::set_for_testing( '203.0.113.1' );
$g->pw_reset_allowed( 'zehn' );
check( false === $g->pw_reset_allowed( 'zehn' ), 'danach darf eine weitere IP nur noch ihre erste Anfrage' );
set_opt( array( 'waf_mode' => 'learning' ) );
IP::set_for_testing( '198.51.100.10' );
$ok = 0; for ( $i = 0; $i < 8; $i++ ) { if ( $g->pw_reset_allowed( 'b' . $i ) ) { $ok++; } }
check( 8 === $ok && in_array( 'pw_limit', Log::events(), true ), 'Lernmodus: nur protokollieren' );

echo "Setup-Fehler umgehen die Regel-Engine nicht:\n";
class WebFw extends TestFw { protected function is_cli() { return false; } }
define( 'LOGGED_IN_COOKIE', 'wordpress_logged_in_x' );
function wp_validate_auth_cookie() { throw new TypeError( 'kaputt' ); }
set_opt( array( 'waf_mode' => 'protect' ) );
$_SERVER['REQUEST_URI'] = '/?s=x'; $_SERVER['REQUEST_METHOD'] = 'GET'; $_SERVER['REMOTE_ADDR'] = '203.0.113.77'; IP::set_for_testing( '203.0.113.77' );
$_GET = array( 's' => "1' UNION SELECT user_pass FROM wp_users-- -" );
foreach ( array( 'Array-Cookie' => array( 'x' ), 'Cookie löst Setup-Fehler aus' => 'boom' ) as $name => $val ) {
	$_COOKIE = array( LOGGED_IN_COOKIE => $val );
	$f = ( new ReflectionClass( 'WebFw' ) )->newInstanceWithoutConstructor();
	$st = 0; try { $f->inspect(); } catch ( \Exception $e ) { $st = $e->status; }
	check( 403 === $st, $name . ' + SQLi-Nutzlast: 403' );
}
done();
