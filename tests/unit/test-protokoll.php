<?php
// Ergänzung 3: Protokoll – Datenschutz und Flut drosseln.
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';
$GLOBALS['__transients'] = array();
function get_transient( $k ) { return $GLOBALS['__transients'][ $k ] ?? false; }
function set_transient( $k, $v ) { $GLOBALS['__transients'][ $k ] = $v; return true; }

use FGShield\Blocklist;
use FGShield\Datenschutz;
use FGShield\Firewall;
use FGShield\Log;
use FGShield\Settings;

echo "URI ohne Werte:\n";
check( '/wp-login.php?action' === Datenschutz::safe_uri( '/wp-login.php?action=rp&key=abc123&login=max%40x.de' ), 'Passwort-Zurücksetzen: nur Schlüsselnamen, key/login nie' );
check( '/suche/?s&paged' === Datenschutz::safe_uri( '/suche/?s=Trikot+Mueller&paged=2' ), 'Suchbegriff nicht gespeichert, Name bleibt' );
check( '/a' === Datenschutz::safe_uri( '/a?token=1&code=2&KEY=3&Login=4' ), 'Token-Parameter (auch Großschreibung) nie' );
check( '/x' === Datenschutz::safe_uri( '/x' ), 'ohne Query unverändert' );
check( '/x?a[b]' === Datenschutz::safe_uri( '/x?a[b]=1' ), 'Array-Schlüssel bleibt' );
check( 255 >= strlen( Datenschutz::safe_uri( '/x?' . str_repeat( 'a=1&', 500 ) ) ), 'Länge begrenzt' );
check( false === strpos( Datenschutz::safe_uri( '/x?a=max@example.de' ), '@' ), 'keine Adresse' );

echo "match/param:\n";
check( 60 >= mb_strlen( Datenschutz::safe_text( str_repeat( 'ä', 300 ), 60 ) ), 'auf 60 Zeichen gekürzt' );
check( false === strpos( Datenschutz::safe_text( 'Lieferung an max.muster@example.de bitte', 60 ), '@' ), 'E-Mail-Adresse entfernt' );

echo "Benutzername kürzen:\n";
check( 'm***@…' === Datenschutz::mask_user( 'max@example.de' ), 'E-Mail: m***@…' );
check( 'a***' === Datenschutz::mask_user( 'admin' ), 'Name: a***' );
check( 'm***@…' === Datenschutz::mask_user( 'm***@…' ), 'schon gekürzt: unverändert' );
check( '' === Datenschutz::mask_user( '' ), 'leer bleibt leer' );

echo "waf_block drosseln:\n";
$fw  = Firewall::instance();
$hit = array( 'id' => 'SQLI-001', 'group' => 'sqli', 'desc' => 'UNION SELECT', 'target' => 'query', 'param' => 'q', 'match' => 'union select' );
$GLOBALS['__options']['fgs_settings'] = array( 'waf_autoblock' => 0 ); Settings::flush();
unset( $_SERVER['HTTP_SEC_FETCH_SITE'] );
for ( $i = 0; $i < 100; $i++ ) { $fw->hit_outcome( $hit, '203.0.113.9', 0 ); }
check( 1 === count( Log::$rows ), '100 Treffer = 1 Protokollzeile' );
check( false !== strpos( Log::$rows[0]['message'], '100-mal' ), 'Zähler im Eintrag: 100-mal' );
$fw->hit_outcome( array_merge( $hit, array( 'id' => 'SQLI-002' ) ), '203.0.113.9', 0 );
check( 2 === count( Log::$rows ), 'andere Regel = eigene Zeile' );
$fw->hit_outcome( $hit, '203.0.113.10', 0 );
check( 3 === count( Log::$rows ), 'andere IP = eigene Zeile' );
done();
