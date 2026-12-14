<?php
// Auskunft/Löschung im Protokoll: nie leere Vergleiche, die fremde Zeilen träfen.
require __DIR__ . '/bootstrap.php';
use FGShield\Log;

$q = Log::privacy_where( '', '', 0 );
check( null === $q, 'ohne E-Mail und ohne Konto: kein Treffer, nichts exportiert/gelöscht' );
$q = Log::privacy_where( 'max@example.de', '', 0 );
check( $q && 'username = %s' === trim( $q[0], '()' ) && array( 'max@example.de' ) === $q[1], 'Nutzer ohne Konto: nur E-Mail als Benutzername' );
$q = Log::privacy_where( 'max@example.de', 'max', 7 );
check( $q && 3 === count( $q[1] ) && 'max@example.de' === $q[1][0] && 'max' === $q[1][1] && 7 === $q[1][2], 'mit Konto: E-Mail, Login, ID' );
$q = Log::privacy_where( '', 'max', 0 );
check( $q && array( 'max' ) === $q[1], 'leere E-Mail wird nicht verglichen' );
$q = Log::privacy_where( 'a@b.de', '', 0 );
check( false === strpos( $q[0], 'user_id' ), 'ohne Konto kein user_id-Vergleich (sonst würden Gäste mit user_id 0 getroffen)' );
foreach ( array( Log::privacy_where( '', '', 0 ), Log::privacy_where( 'a@b.de', '', 0 ), Log::privacy_where( '', 'x', 5 ) ) as $w ) {
	check( ! $w || ! preg_match( "/username = ''|user_id = 0/", $w[0] ), 'nie leerer Vergleich im SQL' );
}
done();
