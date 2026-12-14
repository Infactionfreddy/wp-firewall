<?php
// Ergänzung 7: Fehlerverhalten (fail-open/-closed), Gesundheitskarte, Leistung, Mail.
require __DIR__ . '/bootstrap.php';
defined( 'ARRAY_A' ) || define( 'ARRAY_A', 'ARRAY_A' );
function delete_option( $k ) { unset( $GLOBALS['__options'][ $k ] ); }
$GLOBALS['__mails'] = array();
function wp_mail( $to, $subject, $msg ) { $GLOBALS['__mails'][] = array( $to, $subject, $msg ); return true; }
function human_time_diff( $a, $b = 0 ) { return 'x'; }
function wp_date( $f, $t = null ) { return gmdate( $f, $t ?? time() ); }
$GLOBALS['__options']['admin_email'] = 'admin@example.de';

// Ersatz-Datenbank: Tabelle fehlt.
class FakeDb {
	public $prefix = 'wp_'; public $last_error = 'Table wp_fgs_blocks doesn\'t exist'; public $queries = 0;
	public function suppress_errors( $v = true ) { return false; }
	public function prepare( $q ) { return $q; }
	public function get_row() { $this->queries++; return null; }
	public function get_results() { $this->queries++; return array(); }
	public function get_var() { $this->queries++; return 0; }
	public function query() { $this->queries++; return 0; }
	public $insert_id = 1;
	public function insert() { $this->queries++; return 1; }
}
$GLOBALS['wpdb'] = new FakeDb();

use FGShield\Blocklist;
use FGShield\Firewall;
use FGShield\Selbstcheck;

echo "Sperrliste nicht erreichbar = fail-open mit Eintrag:\n";
check( null === Blocklist::find( '203.0.113.9' ), 'DB-Fehler: find() liefert null (Seite läuft weiter)' );
check( Blocklist::fehler_seit() > 0, 'Fehlerzeit gemerkt' );
$rows = Selbstcheck::gesundheit( array( 'tabellen' => array( 'fgs_log' => true, 'fgs_blocks' => false, 'fgs_counters' => true ), 'loader' => true, 'letzter_lauf' => time(), 'cron' => time() + 100, 'ext_cache' => false, 'zaehler' => 10 ) );
$txt = implode( ' | ', array_map( function ( $r ) { return $r[0] . ':' . $r[1]; }, $rows ) );
check( false !== strpos( $txt, 'Sperrliste nicht erreichbar seit' ), 'Karte: "Sperrliste nicht erreichbar seit …"' );
check( false !== strpos( $txt, 'bad:Tabelle' ), 'Karte: fehlende Tabelle als Fehler' );

echo "Gesundheitskarte:\n";
$GLOBALS['wpdb']->last_error = ''; delete_option( 'fgs_blocklist_fehler' );
$ok = Selbstcheck::gesundheit( array( 'tabellen' => array( 'fgs_log' => true, 'fgs_blocks' => true, 'fgs_counters' => true ), 'loader' => true, 'letzter_lauf' => time() - 3600, 'cron' => time() + 100, 'ext_cache' => true, 'zaehler' => 50 ) );
check( 0 === count( array_filter( $ok, function ( $r ) { return 'ok' !== $r[0]; } ) ), 'alles gesund: nur ok-Zeilen' );
$schlecht = Selbstcheck::gesundheit( array( 'tabellen' => array( 'fgs_log' => true, 'fgs_blocks' => true, 'fgs_counters' => true ), 'loader' => false, 'letzter_lauf' => time() - 4 * DAY_IN_SECONDS, 'cron' => false, 'ext_cache' => false, 'zaehler' => 500000 ) );
check( count( array_filter( $schlecht, function ( $r ) { return 'ok' !== $r[0]; } ) ) >= 4, 'Loader, Wartungslauf, Cron, Zähler-Tabelle gemeldet' );
check( true === ( function () use ( $rows ) { foreach ( $rows as $r ) { if ( false !== strpos( $r[1], 'Objekt-Cache' ) ) { return true; } } return false; } )(), 'Objekt-Cache ja/nein erscheint' );

echo "try/catch:\n";
$fw = Firewall::instance();
$GLOBALS['__mails'] = array();
$r = $fw->guarded( function () { throw new TypeError( 'kaputt 203.0.113.9' ); } );
check( false === $r, 'guarded(): Throwable wird gefangen (fail-open)' );
$f = get_option( 'fgs_fehler' );
check( is_array( $f ) && ! empty( $f['zeit'] ) && false === strpos( json_encode( $f ), '203.0.113.9' ), 'Fehler vermerkt, ohne IP' );
check( 1 === count( $GLOBALS['__mails'] ) && false === strpos( $GLOBALS['__mails'][0][1], '203.' ), 'Mail an Admin, ohne IP im Betreff' );
$fw->guarded( function () { throw new RuntimeException( 'nochmal' ); } );
check( 1 === count( $GLOBALS['__mails'] ), 'höchstens eine Mail je Tag' );
check( true === $fw->guarded( function () { return; } ), 'ohne Fehler: true' );
class BoomFw extends Firewall { public function evaluate( array $inputs, array $ctx = array() ) { throw new TypeError( 'x' ); } }
$boom = ( new ReflectionClass( 'BoomFw' ) )->newInstanceWithoutConstructor();
$h = $boom->evaluate_guarded( array(), array() );
check( is_array( $h ) && 'WAF-000' === $h['id'], 'Engine-Fehler bleibt fail-closed (Treffer WAF-000)' );

echo "Leistung:\n";
$src = file_get_contents( FGS_DIR . 'includes/class-firewall.php' );
check( false === strpos( $src, "str_repeat( ' ', self::MAX_BODY" ), 'kein str_repeat für Übergröße mehr' );
$_SERVER['CONTENT_TYPE'] = 'application/json'; $_SERVER['CONTENT_LENGTH'] = (string) ( Firewall::MAX_BODY + 5 ); $_POST = array(); $_GET = array();
$mem = memory_get_peak_usage();
$in = $fw->collect_inputs();
check( isset( $in['body']['body#oversize'] ) && memory_get_peak_usage() - $mem < 2 * 1024 * 1024, 'Übergröße wird markiert, ohne 8 MB anzulegen' );
unset( $_SERVER['CONTENT_TYPE'], $_SERVER['CONTENT_LENGTH'] );

$GLOBALS['wpdb'] = new FakeDb(); $GLOBALS['wpdb']->last_error = '';
$GLOBALS['__cache'] = array();
function wp_using_ext_object_cache() { return true; }
function wp_cache_add( $k, $v, $g = '', $e = 0 ) { if ( isset( $GLOBALS['__cache'][ $g . $k ] ) ) { return false; } $GLOBALS['__cache'][ $g . $k ] = $v; return true; }
function wp_cache_incr( $k, $n = 1, $g = '' ) { return $GLOBALS['__cache'][ $g . $k ] += $n; }
$q0 = $GLOBALS['wpdb']->queries;
for ( $i = 0; $i < 5; $i++ ) { $c = Blocklist::increment( 'rl:203.0.113.9', 60 ); }
check( 5 === $c && $q0 === $GLOBALS['wpdb']->queries, 'Zähler über persistenten Objekt-Cache: 5 Zählungen, keine DB-Abfrage' );
Blocklist::increment( 'lock:203.0.113.9', 60 );
check( $q0 < $GLOBALS['wpdb']->queries, 'Sperr-Zähler (lock:) bleiben in der Tabelle' );

echo "Bereichssperren in Option:\n";
$GLOBALS['wpdb'] = new FakeDb(); $GLOBALS['wpdb']->last_error = '';
delete_option( 'fgs_ranges' );
Blocklist::find( '198.51.100.1' ); $erste = $GLOBALS['wpdb']->queries;
Blocklist::find( '198.51.100.2' );
check( $GLOBALS['wpdb']->queries === $erste + 1, 'zweiter Aufruf: Bereiche aus der Option, nur noch die Einzel-IP-Abfrage' );

echo "Messwert:\n";
Selbstcheck::messwert( 4.0, true ); Selbstcheck::messwert( 8.0, true );
$m = get_option( 'fgs_messung' );
check( 2 === $m['n'] && abs( $m['avg'] - 6.0 ) < 0.01 && 8.0 === (float) $m['max'], 'ms je Anfrage: Anzahl, Mittel, Maximum' );
done();
