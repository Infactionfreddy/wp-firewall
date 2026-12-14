<?php
// Review: Eraser seitenweise und maskiert auch Meldung, Adresse und Zusatzdaten.
require __DIR__ . '/bootstrap.php';
use FGShield\Log;
function get_user_by() { return false; }
defined( 'ARRAY_A' ) || define( 'ARRAY_A', 'ARRAY_A' );
class ErDb {
	public $prefix = 'wp_'; public $rows = array(); public $updates = array(); public $sql = array();
	public function prepare( $q ) { return $q; }
	public function get_results( $q ) { $this->sql[] = $q; $out = array(); foreach ( $this->rows as $r ) { if ( ! preg_match( '/message <> /', $q ) || '[gelöscht]' !== $r['message'] ) { $out[] = $r; } } return array_slice( $out, 0, 200 ); }
	public function update( $t, $d, $w ) { $this->updates[] = $d; foreach ( $this->rows as $k => $r ) { if ( $r['id'] === $w['id'] ) { $this->rows[ $k ] = array_merge( $r, $d ); } } return 1; }
}
$db = new ErDb(); $GLOBALS['wpdb'] = $db;
for ( $i = 1; $i <= 450; $i++ ) { $db->rows[] = array( 'id' => $i, 'created' => 1, 'event' => 'x', 'message' => 'Login maria@example.de', 'username' => 'maria@example.de', 'ip' => '203.0.113.9' ); }
$e1 = Log::privacy_erase( 'maria@example.de', 1 );
check( 200 === $e1['items_removed'] && false === $e1['done'], 'Eraser: erste Seite 200, noch nicht fertig' );
$u = $db->updates[0];
check( '[gelöscht]' === $u['message'] && '' === $u['uri'] && null === $u['data'] && '***' === $u['username'], 'Eraser maskiert auch Meldung, Adresse und Zusatzdaten' );
$e2 = Log::privacy_erase( 'maria@example.de', 2 ); $e3 = Log::privacy_erase( 'maria@example.de', 3 );
check( 200 === $e2['items_removed'] && 50 === $e3['items_removed'] && true === $e3['done'], 'weitere Seiten bis alles durch, dann done=true' );
check( false !== strpos( implode( ' ', $db->sql ), 'LIMIT 200' ), 'Abfrage mit LIMIT 200 statt 500' );

done();
