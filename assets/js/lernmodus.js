/* Lernmodus: Ausnahme-Zeile in die Zwischenablage kopieren (sonst keine Funktion; ohne Skript bleibt die Zeile markierbar). */
document.addEventListener( 'click', function ( e ) {
	var b = e.target.closest ? e.target.closest( '[data-kopie]' ) : null;
	if ( ! b ) { return; }
	var t = b.getAttribute( 'data-kopie' ), alt = b.textContent;
	var fertig = function () { b.textContent = 'Kopiert'; setTimeout( function () { b.textContent = alt; }, 1500 ); };
	if ( navigator.clipboard && navigator.clipboard.writeText ) {
		navigator.clipboard.writeText( t ).then( fertig );
	}
} );
