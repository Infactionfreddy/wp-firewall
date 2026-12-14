<?php
// Lernmodus-Auswertung (1.5.0): Aggregation aus Protokollzeilen, Zeiträume, Leerzustand, Ausnahme-Zeilen, Nonce/Recht, Scharf-Check-Zeile.
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';
require_once dirname( __DIR__, 2 ) . '/includes/class-lernauswertung.php';

use FGShield\Lernauswertung;
use FGShield\Selbstcheck;
use FGShield\Settings;
use FGShield\Log;

function set_opt( array $o ) { $GLOBALS['__options']['fgs_settings'] = $o; Settings::flush(); }
$now = 1800000000;
function zeile( $t, $ev, $uid, $kl, $uri, $id, $desc, $data ) {
	return array( 'created' => $t, 'event' => $ev, 'user_id' => $uid, 'klasse' => $kl, 'uri' => $uri, 'message' => "Regel $id ($desc) würde blockieren", 'data' => json_encode( $data ) );
}
$rows = array(
	zeile( $now - 3600, 'waf_learn', 0, 'gast', '/wp-json/wp/v2/posts', 'XSS-004', 'Gefährliches HTML (svg)', array( 'rule' => 'XSS-004', 'target' => 'body', 'param' => 'body[content]' ) ),
	zeile( $now - 7200, 'waf_learn', 5, 'admin', '/wp-json/wp/v2/posts?_locale=user', 'XSS-004', 'Gefährliches HTML (svg)', array( 'rule' => 'XSS-004', 'target' => 'body', 'param' => 'body[content]' ) ),
	zeile( $now - 8 * DAY_IN_SECONDS, 'waf_learn', 0, 'gast', '/kasse/', 'SQLI-002', 'Boolesche Injektion (OR/AND)', array( 'rule' => 'SQLI-002', 'target' => 'cookie', 'param' => 'x' ) ),
	zeile( $now - 3600, 'klasse_learn', 9, 'kunde', '/wp-admin/edit.php', 'K1', 'Kunde ruft Backend auf', array( 'regel' => 'K1' ) ),
	zeile( $now - 3700, 'klasse_learn', 9, 'kunde', '/wp-admin/edit.php', 'K1', 'Kunde ruft Backend auf', array( 'regel' => 'K1' ) ),
	zeile( $now - 40 * DAY_IN_SECONDS, 'waf_learn', 1, 'kunde', '/alt/', 'XSS-001', 'zu alt', array() ),
	array( 'created' => $now - 60, 'event' => 'waf_block', 'user_id' => 0, 'klasse' => 'gast', 'uri' => '/x', 'message' => 'Regel XSS-001 (x) würde blockieren', 'data' => '' ),
);
$a = Lernauswertung::aggregate( $rows, $now );
echo "Aggregation:\n";
check( 4 === $a[7]['anfragen'], '7 Tage: 4 Anfragen (alte und fremde Ereignisse zählen nicht)' );
check( 5 === $a[30]['anfragen'], '30 Tage: 5 Anfragen' );
check( 2 === $a[7]['regeln'][0]['c'] && 2 === $a[7]['regeln'][1]['c'] && 2 === count( $a[7]['regeln'] ), 'Top-Regeln: K1 und XSS-004 je 2' );
$d = array_column( $a[7]['regeln'], 'desc', 'id' );
check( 'Gefährliches HTML (svg)' === $d['XSS-004'] && 'Kunde ruft Backend auf' === $d['K1'], 'Beschreibung (auch mit Klammern) gelesen' );
check( in_array( '/wp-json/wp/v2/posts', array_column( $a[7]['pfade'], 'pfad' ), true ), 'Pfad ohne Parameter gespeichert' );
check( false === strpos( json_encode( $a ), '_locale' ), 'kein Parametername/-wert in der Auswertung' );
check( 2 === $a[7]['konten'], '7 Tage: 2 angemeldete Konten (Admin 5, Kunde 9)' );
check( 2 === $a[7]['klassen']['kunde'] && 1 === $a[7]['klassen']['gast'] && 1 === $a[7]['klassen']['admin'], 'Aufteilung nach Benutzerart' );
check( 2 === $a[30]['klassen']['gast'], '30 Tage: Gäste 2' );
$e = Lernauswertung::aggregate( array(), $now );
check( 0 === $e[7]['anfragen'] && array() === $e[7]['zeilen'] && 0 === $e[30]['konten'], 'Leerzustand: alles 0' );

echo "Ausnahme-Vorschläge:\n";
$z = array_values( array_filter( $a[7]['zeilen'], function ( $r ) { return 'XSS-004' === $r['regel']; } ) );
check( 'XSS-004@/wp-json/wp/v2/posts/' === $z[0]['vorschlag'][0]['zeile'], 'Pfad-Zeile fertig' );
check( 'XSS-004@content' === $z[0]['vorschlag'][1]['zeile'], 'Feld-Zeile fertig (body[content] -> content)' );
$k = array_values( array_filter( $a[7]['zeilen'], function ( $r ) { return 'K1' === $r['regel']; } ) );
check( array() === $k[0]['vorschlag'], 'Benutzerart-Regel K1: kein Vorschlag' );
check( '' === Lernauswertung::feldname( 'cookie', 'x' ), 'Cookie nie als Feld' );
check( '' === Lernauswertung::feldname( 'body', 'body[a][b]' ), 'verschachtelt: kein Feld' );

echo "Prüfung der Zeile:\n";
foreach ( array( 'XSS-004@/wp-json/wp/v2/', 'XSS-004@content', 'SQLI-001@/kasse/' ) as $g ) {
	check( '' === Lernauswertung::pruefe_zeile( $g ), "gültig: $g" );
}
foreach ( array( '/wp-json/', 'XSS-004', 'XSS-004@/', 'XSS-004@//', 'XSS-004@/0', 'XSS-004@/../x/', 'XSS-004@/a/../b', 'XSS-004@/a?x=1', 'XSS-004@/a,/b', 'XSS-004@a[b]', 'K1@/wp-admin/', 'NOPE-999@/kasse/', "XSS-004@/a\n/b", 'XSS-004@/a b/', 'XSS-004@/a#x', 'XSS-004@/wp-admin/', 'XSS-004@/WP-Admin/', 'XSS-004@/blog/wp-json/', 'XSS-004@/INDEX.PHP/', 'XSS-004@/index.php/', 'XSS-004@/wp-json/wp/', 'XSS-004@/a%2e%2e/b/', 'XSS-004@/a%2fb/', 'xss-004@/kasse/', 'XSS-004@' . str_repeat( 'a', 200 ) ) as $g ) {
	check( '' !== Lernauswertung::pruefe_zeile( $g ), 'abgelehnt: ' . str_replace( "\n", '\n', substr( $g, 0, 30 ) ) );
}

echo "Übernehmen:\n";
set_opt( array( 'waf_allow_paths' => '/alt/' ) );
$r = Lernauswertung::uebernehmen( 'XSS-004@/kasse/' );
check( 'success' === $r[1] && "/alt/\nXSS-004@/kasse/" === Settings::get( 'waf_allow_paths' ), 'gültige Zeile angehängt, Bestand bleibt' );
$r = Lernauswertung::uebernehmen( 'XSS-004@/kasse/' );
check( 'warning' === $r[1] && 1 === substr_count( Settings::get( 'waf_allow_paths' ), 'XSS-004@/kasse/' ), 'keine Doppelte' );
$vorher = Settings::get( 'waf_allow_paths' );
$r = Lernauswertung::uebernehmen( '/wp-json/' );
check( 'error' === $r[1] && $vorher === Settings::get( 'waf_allow_paths' ), 'pauschale Pfad-Ausnahme: nichts gespeichert' );
check( in_array( 'settings_changed', Log::events(), true ), 'Übernahme protokolliert' );

echo "Nonce und Recht (Handler):\n";
$src = file_get_contents( dirname( __DIR__, 2 ) . '/includes/class-admin.php' );
preg_match( '/function handle_lern_ausnahme\(\) \{(.*?)\n\t\}/s', $src, $m );
$b = $m[1] ?? '';
$p1 = strpos( $b, 'require_cap()' ); $p2 = strpos( $b, "check_admin_referer( 'fgs_lern_ausnahme' )" ); $p3 = strpos( $b, 'Lernauswertung::uebernehmen' );
check( false !== $p1 && false !== $p2 && false !== $p3 && $p1 < $p2 && $p2 < $p3, 'Recht, dann Nonce, dann Speichern' );
check( false !== strpos( $src, "'lern_ausnahme' )" ), 'Handler als admin_post registriert' );
check( false !== strpos( $src, "const CAP" ) && preg_match( "/const CAP\s*=\s*'manage_options'/", $src ), 'Recht = manage_options' );

echo "Scharf-Check-Zeile:\n";
$users = array(
	array( 'roles' => array( 'shop_worker' ), 'caps' => array( 'read' => true, 'edit_shop_orders' => true, 'shop_worker' => true ) ),
	array( 'roles' => array( 'shop_worker' ), 'caps' => array( 'read' => true, 'edit_shop_orders' => true ) ),
	array( 'roles' => array( 'customer' ), 'caps' => array( 'read' => true, 'customer' => true ) ),
	array( 'roles' => array( 'subscriber' ), 'caps' => array( 'read' => true, 'level_0' => true ) ),
	array( 'roles' => array( 'editor' ), 'caps' => array( 'read' => true, 'edit_posts' => true ) ),
	array( 'roles' => array( 'administrator' ), 'caps' => array( 'manage_options' => true, 'edit_shop_orders' => true ) ),
);
$r = Selbstcheck::konten_ohne_backend_recht( $users, array( 'manage_options', 'edit_posts', 'manage_woocommerce' ) );
check( array( 'shop_worker' => 2 ) === $r, 'nur Konten mit Backend-Recht ohne freie Rechte (2 Lager), Kunden/Abonnenten/Redakteure nicht' );
$zl = Selbstcheck::konten_zeile( $r );
check( 'warn' === $zl[0] && false !== strpos( $zl[1], '2 Konten' ) && false !== strpos( $zl[1], 'K1/K2' ) && false !== strpos( $zl[1], 'shop_worker 2' ), 'Warnzeile mit Zahl und Rollenname' );
check( 'ok' === Selbstcheck::konten_zeile( array() )[0], 'keine Konten: ok' );
$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
FGShield\IP::set_for_testing( '203.0.113.9' );
$l1 = Selbstcheck::lauf( array( 'loader' => true, 'config' => 'FGS_DISABLE_FIREWALL' ) );
$l2 = Selbstcheck::lauf( array( 'loader' => true, 'config' => 'FGS_DISABLE_FIREWALL', 'konten' => array( 'shop_worker' => 2 ) ) );
check( count( $l2 ) === count( $l1 ) + 1 && false !== strpos( end( $l2 )[1], 'Konten ohne Backend-Recht' ), 'lauf() hängt die Zeile an' );
done();
