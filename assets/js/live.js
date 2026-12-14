/* WP Firewall: Live-Verkehr. Holt alle 5 Sekunden neue Protokollzeilen aus /fgs/v1/live (nur bei sichtbarem Reiter). */
(function () {
	var C = window.fgsLive, root = document.getElementById( 'fgso-live' );
	if ( ! C || ! root ) { return; }
	var esc = function ( s ) { return String( s ).replace( /[&<>"']/g, function ( c ) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ c ]; } ); };
	var body = document.getElementById( 'fgsl-body' ), leer = document.getElementById( 'fgsl-leer' ), fehler = document.getElementById( 'fgsl-fehler' ), pauseBtn = document.getElementById( 'fgsl-pause' ), ansage = document.getElementById( 'fgsl-ansage' );
	var KL = { gast: [ 'Gast', 'var(--gast)' ], kunde: [ 'Kunde', 'var(--kunde)' ], admin: [ 'Admin', 'var(--admin)' ], angemeldet: [ 'Angemeldet', 'var(--ink2)' ], unbekannt: [ 'unbekannt', 'var(--ink2)' ] };
	var filter = 'alle', nach = 0, pause = false, timer = null, zeilen = [];
	function zeit( t ) { return new Date( t * 1000 ).toLocaleTimeString( C.locale || 'de-DE', { hour: '2-digit', minute: '2-digit', second: '2-digit' } ); }
	function stufe( n ) { return n >= 3 ? [ '▲', 'kritisch' ] : n === 2 ? [ '●', 'Warnung' ] : [ '○', 'Info' ]; }
	function zeile( z ) {
		var k = KL[ z.klasse ] || KL.unbekannt, s = stufe( z.stufe );
		var ip = z.ip ? esc( z.ip ) + ' <a href="https://who.is/whois-ip/ip-address/' + encodeURIComponent( z.ip ) + '" target="_blank" rel="noopener noreferrer">Whois</a>' : '–';
		return '<tr class="s' + ( z.stufe | 0 ) + '"><td>' + esc( zeit( z.zeit ) ) + '</td><td><span title="' + s[ 1 ] + '">' + s[ 0 ] + '</span> ' + esc( z.text ) + ( z.info ? '<br><small>' + esc( z.info ) + '</small>' : '' ) + '</td><td><i class="fgsl-p" style="background:' + k[ 1 ] + '"></i>' + esc( k[ 0 ] ) + '</td><td>' + ( z.land ? esc( z.land ) : '–' ) + '</td><td>' + ip + '</td><td>' + ( z.konto ? esc( z.konto ) : '–' ) + '</td><td>' + ( z.pfad ? esc( z.pfad ) : '–' ) + '</td></tr>';
	}
	function zeichne() {
		body.innerHTML = zeilen.map( zeile ).join( '' );
		leer.hidden = zeilen.length > 0;
	}
	function hole( neu ) {
		if ( neu ) { nach = 0; zeilen = []; }
		fetch( C.url + '?filter=' + filter + '&nach=' + nach, { headers: { 'X-WP-Nonce': C.nonce }, credentials: 'same-origin' } ).then( function ( r ) {
			if ( ! r.ok ) { throw new Error( 'HTTP ' + r.status ); }
			return r.json();
		} ).then( function ( d ) {
			fehler.hidden = true;
			if ( d.reset ) { zeilen = []; }
			if ( d.zeilen.length || d.reset ) { zeilen = d.zeilen.concat( zeilen ).slice( 0, 100 ); nach = d.max_id; }
			zeichne();
		} ).catch( function ( e ) { fehler.hidden = false; fehler.textContent = 'Live-Daten nicht erreichbar (' + e.message + '). Neuer Versuch folgt.'; } );
	}
	function takt() { clearInterval( timer ); timer = setInterval( function () { if ( ! pause && ! document.hidden ) { hole( false ); } }, 5000 ); }
	Array.prototype.forEach.call( root.querySelectorAll( '[data-f]' ), function ( b ) {
		b.addEventListener( 'click', function () {
			filter = b.getAttribute( 'data-f' );
			Array.prototype.forEach.call( root.querySelectorAll( '[data-f]' ), function ( x ) { x.setAttribute( 'aria-pressed', x === b ? 'true' : 'false' ); } );
			hole( true );
		} );
	} );
	pauseBtn.addEventListener( 'click', function () { pause = ! pause; pauseBtn.textContent = pause ? 'Fortsetzen' : 'Pausieren'; pauseBtn.setAttribute( 'aria-pressed', pause ? 'true' : 'false' ); if ( ansage ) { ansage.textContent = pause ? 'Live-Ansicht pausiert' : 'Live-Ansicht läuft'; } if ( ! pause ) { hole( false ); } } );
	document.addEventListener( 'visibilitychange', function () { if ( ! document.hidden && ! pause ) { hole( false ); } } );
	hole( true ); takt();
}() );
