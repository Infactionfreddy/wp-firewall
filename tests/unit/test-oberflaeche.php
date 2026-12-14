<?php
// Ergänzung 8: Barrierefreiheit und Handy (Quelltext-Prüfung; Messung im Browser macht der Hauptagent).
require __DIR__ . '/bootstrap.php';
$f = function ( $p ) { return file_get_contents( FGS_DIR . $p ); };
$stat = $f( 'assets/js/statistik.js' ); $live = $f( 'assets/js/live.js' ); $opt = $f( 'assets/css/optik.css' ); $adm = $f( 'assets/css/admin.css' ); $php = $f( 'includes/class-admin.php' );

echo "Tooltip per Tastatur:\n";
check( false !== strpos( $stat, "'focusin'" ) && false !== strpos( $stat, "'focusout'" ), 'Tooltip reagiert auf Fokus' );
check( false !== strpos( $stat, 'tabindex="0"' ) && false !== strpos( $stat, 'aria-label=' ), 'Diagrammziele sind fokussierbar und haben ein Textlabel' );
check( false !== strpos( $stat, "'Escape'" ) && false !== strpos( $stat, "'click'" ), 'Escape schließt, Tippen öffnet (Touch)' );

echo "Live-Tabelle:\n";
check( false !== strpos( $php, 'id="fgsl-ansage" role="status" aria-live="polite"' ), 'Ansage-Bereich mit aria-live' );
check( false !== strpos( $live, 'ansage.textContent' ), 'neue Ereignisse werden angesagt' );
check( false !== strpos( $php, 'id="fgsl-fehler" role="alert"' ), 'Fehlermeldung role=alert' );
check( false !== strpos( $php, 'role="status">' ) || false !== strpos( $php, 'role="status"><p>' ), 'Rückmeldungen role=status' );

echo "Handy:\n";
check( 1 === preg_match( '/@media \(max-width:480px\)/', $opt ) && 1 === preg_match( '/@media \(max-width: 480px\)/', $adm ), 'zusätzlicher Haltepunkt 480 px' );
check( 1 === preg_match( '/min-height:44px/', $opt ) && 1 === preg_match( '/min-height: 44px/', $adm ), 'Touch-Ziele 44 px' );
check( false !== strpos( $opt, ':focus-visible' ), 'sichtbarer Fokus für Diagrammziele' );
check( false !== strpos( $php, 'name="duration" aria-label="Sperrdauer"' ) && false !== strpos( $php, 'aria-label="Notiz (optional)"' ), 'Sperrliste: Dauer und Notiz beschriftet' );
check( 1 === preg_match( '/\.fgso-lk\{min-height:44px/', $opt ), 'Tabellen-Knopf 44 px auf Handy' );
check( 1 === preg_match( '/\.fgs-panel input\.regular-text[^}]*max-width: 100%/', $adm ), 'Sperrliste: Felder laufen nicht über (480 px)' );
done();
