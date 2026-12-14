<?php
// Ergänzung 2: Allowlist/Proxy-Eingaben prüfen, "Meine IP" absichern, Scharf-Check.
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';

use FGShield\Blocklist;
use FGShield\IP;
use FGShield\Selbstcheck;
use FGShield\Settings;

function set_opt( array $o ) { $GLOBALS['__options']['fgs_settings'] = $o; Settings::flush(); }

echo "Eingabeprüfung Allowlist:\n";
check( '' === IP::list_error( '203.0.113.5', true ), 'Einzel-IP angenommen' );
check( '' === IP::list_error( '198.51.100.0/24', true ), '/24 angenommen' );
check( '' === IP::list_error( '10.0.0.0/16', true ), '/16 angenommen' );
check( '' === IP::list_error( '2001:db8::/32', true ), 'IPv6 /32 angenommen' );
check( '' !== IP::list_error( '0.0.0.0/0', true ), '0.0.0.0/0 abgelehnt' );
check( '' !== IP::list_error( '::/0', true ), '::/0 abgelehnt' );
check( '' !== IP::list_error( '10.0.0.0/8', true ), '10.0.0.0/8 abgelehnt (zu breit)' );
check( '' !== IP::list_error( '2001:db8::/16', true ), 'IPv6 /16 abgelehnt' );
check( '' !== IP::list_error( 'abc', true ), 'Text abgelehnt' );
check( '' !== IP::list_error( '1.2.3.4/33', true ), '/33 abgelehnt' );
check( '' !== IP::list_error( '1.2.3.4/-1', true ), '/-1 abgelehnt' );
check( '' === IP::list_error( '10.0.0.0/8', false ), 'Proxy-Liste: /8 erlaubt' );
check( '' !== IP::list_error( '0.0.0.0/0', false ), 'Proxy-Liste: /0 abgelehnt' );
check( '' !== IP::list_error( '::/0', false ), 'Proxy-Liste: ::/0 abgelehnt' );
check( 3 === count( IP::list_errors( "203.0.113.5\n198.51.100.0/24 # Büro\n10.0.0.0/8\n::/0\nabc\n\n", true ) ), 'Liste: drei Fehler gefunden, Kommentare ignoriert' );

echo "Laufzeit: /0 öffnet nie die Firewall:\n";
set_opt( array( 'ip_allowlist' => "0.0.0.0/0\n::/0" ) );
IP::set_for_testing( null );
check( false === IP::is_allowlisted( '8.8.8.8' ), 'alte 0.0.0.0/0-Zeile wirkt nicht als Allowlist' );
set_opt( array( 'ip_allowlist' => "0.0.0.0/0\n203.0.113.5" ) );
check( true === IP::is_allowlisted( '203.0.113.5' ), 'gültige Zeile daneben bleibt wirksam' );
set_opt( array( 'ip_source' => 'x_forwarded_for', 'trusted_proxies' => '0.0.0.0/0' ) );
check( false === IP::is_trusted_proxy( '8.8.8.8' ), '/0 als Proxy-Liste wirkt nicht' );

echo "\"Meine IP\":\n";
set_opt( array() );
$_SERVER['REMOTE_ADDR'] = '10.0.0.2';
unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );
IP::set_for_testing( '10.0.0.2' );
check( '' === IP::self_allow_problem(), 'ohne Proxy-Header erlaubt' );
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.20';
IP::set_for_testing( '10.0.0.2' );
$p = IP::self_allow_problem();
check( '' !== $p && false !== strpos( $p, 'IP-Quelle' ), 'hinter nicht eingestelltem Proxy verweigert, Hinweis "IP-Quelle"' );
set_opt( array( 'ip_source' => 'x_forwarded_for', 'trusted_proxies' => '10.0.0.2' ) );
IP::set_for_testing( '198.51.100.20' );
check( '' === IP::self_allow_problem(), 'mit eingestelltem Proxy erlaubt' );
unset( $_SERVER['HTTP_X_FORWARDED_FOR'], $_SERVER['REMOTE_ADDR'] );
set_opt( array() );
IP::set_for_testing( '0.0.0.0' );
check( '' !== IP::self_allow_problem(), 'keine erkannte IP: verweigert' );

echo "Scharf-Check:\n";
$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
IP::set_for_testing( '203.0.113.9' );
set_opt( array( 'ip_allowlist' => '203.0.113.9' ) );
$ok = Selbstcheck::lauf( array( 'config' => "// define( 'FGS_DISABLE_FIREWALL', true );\n", 'loader' => true ) );
check( 0 === count( array_filter( $ok, function ( $r ) { return 'bad' === $r[0]; } ) ), 'alles in Ordnung: kein Fehler' );
Blocklist::$blocked['203.0.113.9'] = array( 'id' => 1 );
$r = Selbstcheck::lauf( array( 'config' => "// FGS_DISABLE_FIREWALL\n", 'loader' => true ) );
check( 1 <= count( array_filter( $r, function ( $x ) { return 'bad' === $x[0] && false !== strpos( $x[1], 'gesperrt' ); } ) ), 'gesperrte eigene IP erkannt' );
Blocklist::$blocked = array();
set_opt( array( 'ip_allowlist' => '10.0.0.0/8' ) );
$r = Selbstcheck::lauf( array( 'config' => "FGS_DISABLE_FIREWALL", 'loader' => true ) );
check( 1 <= count( array_filter( $r, function ( $x ) { return 'bad' === $x[0] && false !== strpos( $x[1], 'Allowlist' ); } ) ), 'ungültige Allowlist erkannt' );
set_opt( array() );
$r = Selbstcheck::lauf( array( 'config' => "<?php // nichts", 'loader' => false ) );
check( 2 <= count( array_filter( $r, function ( $x ) { return 'ok' !== $x[0]; } ) ), 'fehlender Loader und fehlende Notaus-Zeile gemeldet' );
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.20';
$r = Selbstcheck::lauf( array( 'config' => "FGS_DISABLE_FIREWALL", 'loader' => true ) );
check( 1 <= count( array_filter( $r, function ( $x ) { return 'bad' === $x[0] && false !== strpos( $x[1], 'IP-Quelle' ); } ) ), 'unkonfigurierter Proxy erkannt' );
done();
