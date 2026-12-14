<?php
// Review #222 S2: von fremden Seiten ausgelöste Anfragen (Sec-Fetch-Site: cross-site) dürfen keine IP sperren.
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/fremd-stubs.php';

use FGShield\Blocklist;
use FGShield\IP;
use FGShield\Login_Guard;
use FGShield\Log;

IP::set_for_testing( '203.0.113.7' );
$fw    = ( new ReflectionClass( 'TestFw' ) )->newInstanceWithoutConstructor();
$guard = Login_Guard::instance();
$hit   = array( 'id' => 'SQLI-001', 'group' => 'sqli', 'target' => 'query', 'param' => 'x', 'match' => 'union select', 'desc' => 'UNION SELECT' );
$scan  = array( 'id' => 'SCAN-001', 'group' => 'scanner', 'target' => 'ua', 'param' => 'ua', 'match' => 'sqlmap', 'desc' => 'Bekanntes Angriffswerkzeug' );

function neu( $site ) {
	$GLOBALS['__bl'] = array( 'count' => array(), 'blocked' => array() );
	$GLOBALS['__log'] = array();
	unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
	if ( null !== $site ) {
		$_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
	}
}
function waf( $fw, $hit ) {
	$m = new ReflectionMethod( $fw, 'handle_hit' );
	$m->setAccessible( true );
	try { $m->invoke( $fw, $hit, IP::get() ); return 0; } catch ( DenyEx $e ) { return $e->status; }
}
function f404( $fw, $n ) {
	for ( $i = 0; $i < $n; $i++ ) {
		try { $fw->track_404(); } catch ( DenyEx $e ) { return $e->status; }
	}
	return 0;
}
function gesperrt() { return ! empty( $GLOBALS['__bl']['blocked'] ); }
function lock_zaehler() { return $GLOBALS['__bl']['count']['lock:203.0.113.7'] ?? 0; }

echo "WAF:\n";
foreach ( array( 'cross-site', 'Cross-Site' ) as $h ) {
	neu( $h );
	$st = 0;
	for ( $i = 0; $i < 6; $i++ ) { $st = waf( $fw, $hit ); }
	check( 403 === $st, "$h: weiter 403" );
	check( ! isset( $GLOBALS['__bl']['count']['waf:203.0.113.7'] ), "$h: kein waf-Zähler" );
	check( ! gesperrt(), "$h: keine Sperre" );
	check( false !== strpos( implode( '|', $GLOBALS['__log'] ), 'fremd ausgelöst' ), "$h: Log vermerkt fremd ausgelöst" );
}
neu( 'cross-site' ); waf( $fw, $scan );
check( ! gesperrt(), 'cross-site: Scanner-Treffer (auch UA) sperrt nie' );
foreach ( array( 'cross-site', 'same-site' ) as $h ) {
	foreach ( array( 'query', 'path', 'body', 'cookie', 'ua' ) as $ziel ) {
		neu( $h );
		$t = array_merge( $hit, array( 'target' => $ziel ) );
		for ( $i = 0; $i < 60; $i++ ) { $st = waf( $fw, $t ); }
		check( 403 === $st && ! gesperrt(), "$h + Ziel $ziel: 60 Treffer, immer 403, nie eine Sperre" );
	}
	neu( $h );
	for ( $i = 0; $i < 5; $i++ ) { waf( $fw, $hit ); }
	check( 5 === ( $GLOBALS['__bl']['count']['wafx:203.0.113.7'] ?? 0 ) && ! isset( $GLOBALS['__bl']['count']['waf:203.0.113.7'] ), "$h: Zähler wafx:" );
	check( 1 === count( array_filter( $GLOBALS['__log'], function ( $l ) { return 0 === strpos( $l, 'konto_auffaellig' ); } ) ), "$h: Schwelle: genau eine Meldung" );
	neu( $h );
	waf( $fw, array_merge( $scan, array( 'target' => 'path' ) ) );
	waf( $fw, $scan );
	check( ! gesperrt(), "$h + Scanner (Pfad und User-Agent): keine Sperre" );
}
neu( null );
waf( $fw, array_merge( $scan, array( 'target' => 'path' ) ) );
check( ! gesperrt(), 'nicht fremd: Scanner-Treffer auf dem Pfad zählt normal (keine Sofortsperre)' );
foreach ( array( null, 'same-origin', 'none' ) as $h ) {
	neu( $h );
	for ( $i = 0; $i < 5; $i++ ) { waf( $fw, $hit ); }
	check( gesperrt(), ( $h ?? 'ohne Header' ) . ': nach 5 Treffern gesperrt (wie bisher)' );
}
neu( null ); waf( $fw, $scan );
check( gesperrt(), 'ohne Header: Scanner sperrt ab 1 Treffer' );

echo "\n404:\n";
neu( 'cross-site' );
f404( $fw, 60 );
check( ! gesperrt() && ! isset( $GLOBALS['__bl']['count']['nf:203.0.113.7'] ), 'cross-site: 60x 404 zählen nicht, keine Sperre' );
foreach ( array( null, 'same-origin' ) as $h ) {
	neu( $h );
	$st = f404( $fw, 60 );
	check( 403 === $st && gesperrt(), ( $h ?? 'ohne Header' ) . ': 404-Flut sperrt (wie bisher)' );
}

echo "\nLogin:\n";
$err = new WP_Error( 'invalid_username', 'x' );
neu( 'cross-site' );
$r = $guard->authenticate( $err, 'admin', 'x' );
check( is_wp_error( $r ), 'cross-site: Anmeldung abgewiesen (WP_Error)' );
check( 0 === lock_zaehler() && ! gesperrt(), 'cross-site, gesperrter Benutzername: keine Sperre' );
check( ! isset( $GLOBALS['__bl']['count']['lockcount:203.0.113.7'] ), 'cross-site: kein Eskalationszähler' );
for ( $i = 0; $i < 10; $i++ ) {
	$r = $guard->authenticate( $err, 'kunde', 'falsch' );
	$guard->login_failed( 'kunde', $r );
}
check( 0 === lock_zaehler() && ! isset( $GLOBALS['__bl']['count']['lf:203.0.113.7'] ), 'cross-site: 10 Fehlversuche zählen nicht' );
check( false !== strpos( implode( '|', $GLOBALS['__log'] ), 'fremd ausgelöst' ), 'cross-site: protokolliert' );
foreach ( array( null, 'same-origin' ) as $h ) {
	neu( $h );
	$guard->authenticate( $err, 'admin', 'x' );
	check( lock_zaehler() > 0, ( $h ?? 'ohne Header' ) . ': gesperrter Benutzername sperrt (wie bisher)' );
	neu( $h );
	for ( $i = 0; $i < 5; $i++ ) { $r = $guard->authenticate( $err, 'kunde', 'falsch' ); $guard->login_failed( 'kunde', $r ); }
	check( lock_zaehler() > 0, ( $h ?? 'ohne Header' ) . ': 5 Fehlversuche sperren (wie bisher)' );
}
done();
