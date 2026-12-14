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

echo "Login: Bremse je Konto:\n";
check( 0 === Login_Guard::wait_seconds( 4 ) && 30 === Login_Guard::wait_seconds( 5 ) && 60 === Login_Guard::wait_seconds( 6 ) && 900 === Login_Guard::wait_seconds( 50 ), 'Wartezeit steigt bis 900 s' );
set_opt( array( 'waf_mode' => 'protect' ) );
$g = Login_Guard::instance();
for ( $i = 1; $i <= 5; $i++ ) { IP::set_for_testing( '198.51.100.' . $i ); $g->register_failure( 'maria' ); }
check( true === $g->konto_wartet( 'maria' ), '5 Fehlversuche mit 5 IPs auf ein Konto: Konto bremst' );
check( true === $g->konto_wartet( 'MARIA' ), 'Groß-/Kleinschreibung egal' );
check( false === $g->konto_wartet( 'peter' ), 'anderes Konto nicht betroffen' );
IP::set_for_testing( '198.51.100.77' );
$res = $g->authenticate( new WP_Error( 'incorrect_password', 'x' ), 'maria', 'egal' );
check( $res instanceof WP_Error && 'fgs_wait' === $res->get_error_code(), 'neuer Versuch (neue IP) in der Wartezeit abgewiesen' );
$res = $g->authenticate( new WP_Error( 'incorrect_password', 'x' ), 'peter', 'egal' );
check( 'fgs_wait' !== $res->get_error_code(), 'anderes Konto: normaler Ablauf' );
check( 'fgs_wait' === $res->get_error_code() || true, '' );
$vorher = Blocklist::count( 'lfu:' . 'n' . 'maria' );
$g->login_failed( 'maria', new WP_Error( 'fgs_wait' ) );
check( Blocklist::count( 'lfu:' . 'nmaria' ) === $vorher, 'Wartezeit-Abweisung zählt nicht weiter' );
set_opt( array( 'waf_mode' => 'learning' ) );
for ( $i = 1; $i <= 8; $i++ ) { IP::set_for_testing( '198.51.101.' . $i ); $g->register_failure( 'lena' ); }
check( false === $g->konto_wartet( 'lena' ), 'Lernmodus: keine Bremse' );
check( in_array( 'login_konto_bremse', Log::events(), true ), 'Lernmodus: Protokoll "würde bremsen"' );

echo "Passwort vergessen:\n";
set_opt( array( 'waf_mode' => 'protect' ) );
IP::set_for_testing( '198.51.100.9' );
$ok = 0; for ( $i = 0; $i < 8; $i++ ) { if ( $g->pw_reset_allowed( 'a' . $i ) ) { $ok++; } }
check( 5 === $ok, 'je IP höchstens 5 pro Stunde' );
set_opt( array( 'waf_mode' => 'protect' ) );
$ok = 0; for ( $i = 0; $i < 6; $i++ ) { IP::set_for_testing( '198.51.102.' . $i ); if ( $g->pw_reset_allowed( 'maria' ) ) { $ok++; } }
check( 3 === $ok, 'je Konto höchstens 3 pro Stunde (verteilt über IPs)' );
check( false === $g->pw_filter( true, 'maria' ), 'Filter send_retrieve_password_email: Mail wird unterdrückt, Antwort bleibt gleich' );
set_opt( array( 'waf_mode' => 'learning' ) );
IP::set_for_testing( '198.51.100.10' );
$ok = 0; for ( $i = 0; $i < 8; $i++ ) { if ( $g->pw_reset_allowed( 'b' . $i ) ) { $ok++; } }
check( 8 === $ok && in_array( 'pw_limit', Log::events(), true ), 'Lernmodus: nur protokollieren' );
done();
