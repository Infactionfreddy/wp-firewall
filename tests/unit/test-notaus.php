<?php
// Notausstieg bleibt funktionsfähig (Konstanten in der wp-config.php).
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/stubs-zaehler.php';
$GLOBALS['__actions'] = array();
define( 'FGS_DISABLE_FIREWALL', true );

use FGShield\Klassenregeln;
use FGShield\Selbstcheck;

$m = new ReflectionMethod( Klassenregeln::class, 'deaktiviert' ); $m->setAccessible( true );
check( true === $m->invoke( null ), 'FGS_DISABLE_FIREWALL schaltet die Benutzerart-Regeln ab' );
$r = Selbstcheck::lauf( array( 'config' => '', 'loader' => true ) );
check( 1 <= count( array_filter( $r, function ( $x ) { return 'warn' === $x[0] && false !== strpos( $x[1], 'Notaus' ) && false !== strpos( $x[1], 'aktiv' ); } ) ), 'Scharf-Check meldet aktiven Notaus' );
done();
