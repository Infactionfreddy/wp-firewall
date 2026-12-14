<?php
// Unabhängiger Review: rest_route-Verankerung der Pfad-Ausnahmen, PayPal-Webhook, Höchstversion, Eraser, Drosseln.
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';
require __DIR__ . '/fremd-stubs.php';
function delete_option( $k ) { unset( $GLOBALS['__options'][ $k ] ); }
function human_time_diff() { return 'x'; }
function wp_date( $f, $t = null ) { return gmdate( $f, $t ?? time() ); }
function wp_mail() { return true; }

use FGShield\Firewall;
use FGShield\IP;
use FGShield\Log;
use FGShield\Selbstcheck;
use FGShield\Settings;
use FGShield\Updater;

function set_opt( array $o ) { $GLOBALS['__options']['fgs_settings'] = $o; Settings::flush(); }
function eingabe( $target, $name, $v ) { $b = array( 'path' => array(), 'query' => array(), 'body' => array(), 'cookie' => array(), 'ua' => array() ); $b[ $target ] = array( $name => Firewall::normalize( $v ) ); return $b; }
$fw = Firewall::instance();

echo "Pfad-Ausnahme und rest_route:\n";
$z = array( 'XSS-004@/erlaubter-pfad/' );
check( ! empty( Firewall::exceptions( $z, '/erlaubter-pfad/', array() )['skip_rules'] ), 'ohne rest_route gilt die Ausnahme' );
check( empty( Firewall::exceptions( $z, '/erlaubter-pfad/', array(), null, '/wp/v2/users' )['skip_rules'] ), '/erlaubter-pfad/?rest_route=/wp/v2/users: keine Ausnahme' );
check( empty( Firewall::exceptions( $z, '/erlaubter-pfad/', array(), null, '' )['skip_rules'] ), 'leere rest_route: keine Ausnahme' );
check( ! empty( Firewall::exceptions( array( 'XSS-004@/wp-json/paypal/' ), '/index.php', array(), null, '/paypal/v1/incoming' )['skip_rules'] ), 'Route selbst passt zur ausgenommenen Route: Ausnahme gilt' );
check( null === Firewall::effective_path( '/x/', '/a//b' ), 'Route mit // : keine Pfad-Ausnahme' );

echo "PayPal-Webhook:\n";
$_SERVER['REQUEST_METHOD'] = 'POST';
check( Firewall::is_payment_hook( '/wp-json/paypal/v1/incoming', array() ), 'REST-Pfad /wp-json/paypal/v1/incoming = Webhook' );
check( Firewall::is_payment_hook( '/', array( 'rest_route' => '/paypal/v1/incoming' ) ), '?rest_route=/paypal/v1/incoming = Webhook' );
check( ! Firewall::is_payment_hook( '/wp-json/paypal/v1/incoming', array( 'rest_route' => '/wp/v2/users' ) ), 'rest_route gewinnt: fremde Route zählt nicht' );
check( ! Firewall::is_payment_hook( '/wc-api/wc_gateway_paypal/', array( 'rest_route' => '/wp/v2/users' ) ), 'wc-api-Pfad mit fremder rest_route zählt nicht' );
$_SERVER['REQUEST_METHOD'] = 'DELETE';
check( ! Firewall::is_payment_hook( '/wc-api/wc_gateway_paypal/', array() ), 'wc-api nur bei GET/POST' );
$_SERVER['REQUEST_METHOD'] = 'GET';
check( ! Firewall::is_payment_hook( '/wp-json/paypal/v1/incoming', array() ), 'REST-Webhook nur per POST' );
$_SERVER['REQUEST_METHOD'] = 'POST';
set_opt( array( 'waf_vorlagen' => 1 ) );
$c = Firewall::exceptions( array(), '/wp-json/paypal/v1/incoming', array(), '/wp-json/paypal/v1/incoming', null );
$body = '{"event_type":"PAYMENT.CAPTURE.COMPLETED","resource":{"payer":{"name":"Hans O\'Brien <Müller> & Söhne"},"note":"a<b & c"}}';
check( null === $fw->evaluate( eingabe( 'body', 'body[resource][payer][name]', $body ), $c ), 'Webhook mit Apostroph, < und &: XSS-Vorlage lässt durch' );
$h = $fw->evaluate( eingabe( 'body', 'body[x]', "1 UNION SELECT user_pass FROM wp_users" ), $c );
check( $h && 'SQLI-001' === $h['id'], 'SQLi im Webhook bleibt aktiv' );
$c = Firewall::exceptions( array(), '/', array( 'rest_route' => '/paypal/v1/incoming' ), '/index.php', '/paypal/v1/incoming' );
check( null === $fw->evaluate( eingabe( 'body', 'body[name]', 'O\'Brien <b> & Co' ), $c ), 'auch über ?rest_route= (index.php)' );
$c = Firewall::exceptions( array(), '/wp-json/paypal/v1/incoming', array(), '/wp-json/paypal/v1/incoming', '/wp/v2/users' );
check( 'XSS' === strtoupper( substr( $fw->evaluate( eingabe( 'body', 'body[name]', '<script>x</script>' ), $c )['id'] ?? '', 0, 3 ) ), 'Webhook-Pfad mit fremder rest_route: keine Befreiung' );

echo "Rate-Limit-Ausnahme:\n";
set_opt( array( 'rate_limit_enabled' => 1, 'rate_limit_rest_rpm' => 2, 'waf_mode' => 'protect' ) );
IP::set_for_testing( '198.51.100.55' );
\FGShield\Blocklist::clear();
$r = null; for ( $i = 0; $i < 6; $i++ ) { $r = $fw->rate_decision( '198.51.100.55', '/wp-json/paypal/v1/incoming', array(), 'x' ); }
check( null === $r, 'PayPal-Webhook wird nie gedrosselt' );
$r = null; for ( $i = 0; $i < 6; $i++ ) { $r = $fw->rate_decision( '198.51.100.56', '/wp-json/paypal/v1/incoming', array( 'rest_route' => '/wp/v2/users' ), 'x' ); }
check( null !== $r, 'mit fremder rest_route: normales Limit' );

echo "Mitarbeiter-Befreiung und fremd:\n";
check( true === method_exists( 'FGShield\IP', 'seite_fremd' ), 'IP::seite_fremd vorhanden' );
$src = file_get_contents( FGS_DIR . 'includes/class-firewall.php' );
check( 1 === preg_match( '/function staff_skip_groups.*?seite_fremd/s', $src ), 'staff_skip_groups prüft seite_fremd()' );

echo "Höchstversion und Alter:\n";
$alt = sodium_crypto_sign_keypair();
$GLOBALS['__filters']['fgs_update_public_keys'] = array( function () use ( $alt ) { return array( base64_encode( sodium_crypto_sign_publickey( $alt ) ) ); } );
function zipb( $v ) { $f = tempnam( sys_get_temp_dir(), 'fgz' ); $z = new ZipArchive(); $z->open( $f, ZipArchive::OVERWRITE ); $z->addFromString( 'wp-firewall/wp-firewall.php', "<?php\n/**\n * Version: $v\n */" ); $z->close(); return $f; }
function pm( $v, $zip, $extra = array() ) { $m = json_encode( array_merge( array( 'version' => $v, 'file' => "wp-firewall-$v.zip", 'sha256' => hash_file( 'sha256', $zip ) ), $extra ) ); return Updater::pruefe_paket( $zip, $v, '1.0.0', $m, base64_encode( sodium_crypto_sign_detached( $m, sodium_crypto_sign_secretkey( $GLOBALS['alt'] ) ) ) ); }
$GLOBALS['alt'] = $alt;
$z17 = zipb( '1.7.0' ); $z15 = zipb( '1.5.0' );
check( pm( '1.7.0', $z17 )['ok'] && '1.7.0' === get_option( 'fgs_version_max' ), 'verifizierte Version 1.7.0 wird als Höchstversion gemerkt' );
$r = pm( '1.5.0', $z15 );
check( ! $r['ok'] && false !== strpos( $r['grund'], '1.7.0' ), 'signiertes 1.5.0 (Replay) bei installierter 1.0.0: abgelehnt' );
$z18 = zipb( '1.8.0' );
$r = pm( '1.8.0', $z18, array( 'released' => time() - 400 * DAY_IN_SECONDS ) );
check( $r['ok'] && false !== strpos( $r['hinweis'], 'veraltet' ), 'Manifest älter als 180 Tage: Hinweis, aber nicht abgelehnt' );
$r = pm( '1.8.0', $z18, array( 'released' => time() ) );
check( $r['ok'] && '' === $r['hinweis'], 'frisches Manifest: kein Hinweis' );
check( false !== strpos( file_get_contents( FGS_DIR . 'bin/build-release.sh' ), '"released" => time()' ), 'Release-Skript schreibt released' );

echo "Fehler-Drossel und rDNS-Drossel:\n";
unset( $GLOBALS['__options']['fgs_fehler'], $GLOBALS['__transients']['fgs_fehler_t'] );
Log::$rows = array();
Selbstcheck::fehler_melden( 'a' ); $t1 = get_option( 'fgs_fehler' )['zeit'];
$GLOBALS['__options']['fgs_fehler']['zeit'] = 1;
Selbstcheck::fehler_melden( 'b' );
check( 1 === get_option( 'fgs_fehler' )['zeit'] && 1 === count( Log::$rows ), 'Fehler-Sturm: Option und Protokoll höchstens alle 5 Minuten' );
$GLOBALS['__transients']['fgs_rdns_n'] = 30; $GLOBALS['__rdns_calls'] = 0;
add_filter( 'fgs_rdns_lookup', function () { $GLOBALS['__rdns_calls']++; return 'crawl-1.googlebot.com'; } );
check( false === Firewall::is_search_engine( '203.0.113.200', 'Googlebot/2.1' ) && 0 === $GLOBALS['__rdns_calls'], 'über 30 Auflösungen/Minute: kein Lookup, Nicht-Bot' );

echo "Weitere Härtungen:\n";
$g = file_get_contents( FGS_DIR . 'includes/class-login-guard.php' );
check( false === strpos( $g, "'Login für %s gesperrt: %s', \$ip" ), 'Login-Sperre schreibt keine IP in die Meldung' );
$f = file_get_contents( FGS_DIR . 'includes/class-firewall.php' );
check( 1 === preg_match( '/function register\(\).*?FGS_DISABLE_FIREWALL.*?function/s', $f ) && 1 === preg_match( '/function track_404\(\)\s*\{\s*if \( \( defined\( .FGS_DISABLE_FIREWALL/s', $f ), 'FGS_DISABLE_FIREWALL schaltet register() und track_404() ab' );
check( 1 === preg_match( '/\$check = true; \/\/ fail-closed/', $f ), 'early(): $check = true vor dem Setup' );
done();
