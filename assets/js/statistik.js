/* WP Firewall: Statistik-Reiter. Holt /fgs/v1/statistik und zeichnet Kacheln und Grafiken in der echten Breite. */
(function () {
	var C = window.fgsStat, root = document.getElementById( 'fgso' );
	if ( ! C || ! root ) { return; }
	var nf = new Intl.NumberFormat( C.locale || 'de-DE' ), WT = C.wochentage, data = null, zeit = 24;
	var esc = function ( s ) { return String( s ).replace( /[&<>"']/g, function ( c ) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ c ]; } ); };
	var q = function ( s ) { return root.querySelector( s ); };
	var SER = [ [ 'waf', 'Angriffsmuster', 'var(--c1)' ], [ 'login', 'Anmeldung', 'var(--c2)' ], [ 'rate', 'Rate-Limit', 'var(--c3)' ], [ 'notfound', '404-Flut', 'var(--c4)' ] ];
	var sw = function ( c ) { return '<i style="background:' + c + '"></i>'; };
	var T = function ( t, x, y, a, ex ) { return '<text x="' + x + '" y="' + y + '" text-anchor="' + ( a || 'end' ) + '" font-size="11" style="fill:var(--ink2)" ' + ( ex || '' ) + '>' + esc( t ) + '</text>'; };
	var sum = function ( a ) { return a.reduce( function ( p, v ) { return p + v; }, 0 ); };
	function ticks( max ) { var p = Math.pow( 10, Math.floor( Math.log10( ( max / 4 ) || 1 ) ) ), f = ( max / 4 ) / p, st = ( f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10 ) * p, t = [], v; for ( v = 0; v <= Math.ceil( max / st ) * st; v += st ) { t.push( v ); } return t; }
	/* Tooltip */
	var tip = document.createElement( 'div' ); tip.className = 'fgso-tip'; document.body.appendChild( tip );
	/* Tooltip auch per Tastatur (Fokus), Tippen (Touch) und Escape. Textfassung für Screenreader im aria-label. */
	var tipShow = function ( t, x, y ) { tip.innerHTML = t.getAttribute( 'data-tip' ); tip.style.opacity = 1; if ( x + tip.offsetWidth > innerWidth - 8 ) { x = x - tip.offsetWidth - 28; } tip.style.left = Math.max( 8, x ) + 'px'; tip.style.top = y + 'px'; };
	var tipAt = function ( t ) { var r = t.getBoundingClientRect(); tipShow( t, r.left + r.width / 2 + 14, Math.max( 8, r.top + 16 ) ); };
	tip.setAttribute( 'aria-hidden', 'true' );
	root.addEventListener( 'mousemove', function ( e ) { var t = e.target.closest( '[data-tip]' ); if ( ! t ) { tip.style.opacity = 0; return; } tipShow( t, e.clientX + 14, e.clientY + 16 ); } );
	root.addEventListener( 'mouseleave', function () { tip.style.opacity = 0; } );
	root.addEventListener( 'focusin', function ( e ) { var t = e.target.closest( '[data-tip]' ); if ( t ) { tipAt( t ); } } );
	root.addEventListener( 'focusout', function () { tip.style.opacity = 0; } );
	root.addEventListener( 'click', function ( e ) { var t = e.target.closest( '[data-tip]' ); if ( t ) { tipAt( t ); } } );
	document.addEventListener( 'keydown', function ( e ) { if ( 'Escape' === e.key ) { tip.style.opacity = 0; } } );
	var tipAttr = function ( h ) { return ' data-tip="' + esc( h ) + '" tabindex="0" role="img" aria-label="' + esc( h.replace( /<br>/g, ', ' ).replace( /<[^>]+>/g, '' ) ) + '"'; };
	/* Gestapelte Balken + Legende + Tabelle */
	function stack( id, labels, series, h ) {
		var el = q( '#' + id ), W = el.clientWidth; if ( ! W ) { return; }
		var H = h || 210, l = 34, r = 6, t = 20, b = 24, pw = W - l - r, ph = H - t - b, n = labels.length, slot = pw / n, bw = Math.min( slot * 0.66, 26 ), svg = '', i;
		var tot = labels.map( function ( _, i ) { return sum( series.map( function ( s ) { return s.v[ i ]; } ) ); } ), mx = Math.max.apply( null, tot.concat( 1 ) );
		if ( ! sum( tot ) ) { el.innerHTML = '<p class="fgso-leer">Keine Ereignisse in diesem Zeitraum.</p>'; return; }
		var tk = ticks( mx ), ymax = tk[ tk.length - 1 ], pk = tot.indexOf( Math.max.apply( null, tot ) ), every = Math.ceil( n / Math.max( 2, Math.floor( pw / 42 ) ) );
		tk.forEach( function ( v ) { var y = t + ph - ph * v / ymax; svg += '<line x1="' + l + '" x2="' + ( W - r ) + '" y1="' + y + '" y2="' + y + '" style="stroke:' + ( v ? 'var(--grid)' : 'var(--axis)' ) + '"/>' + T( nf.format( v ), l - 6, y + 4 ); } );
		for ( i = 0; i < n; i++ ) {
			var x = l + i * slot + ( slot - bw ) / 2, y = t + ph, top = -1;
			series.forEach( function ( s, k ) { if ( s.v[ i ] > 0 ) { top = k; } } );
			series.forEach( function ( s, k ) {
				var v = s.v[ i ]; if ( ! v ) { return; }
				var hh = Math.max( 2, ph * v / ymax ); y -= hh;
				svg += k === top ? '<path class="bar" d="M' + x + ' ' + ( y + hh ) + 'V' + ( y + 4 ) + 'a4 4 0 0 1 4-4h' + ( bw - 8 ) + 'a4 4 0 0 1 4 4V' + ( y + hh ) + 'Z" style="fill:' + s.c + '"/>' : '<rect class="bar" x="' + x + '" y="' + ( y + 1 ) + '" width="' + bw + '" height="' + Math.max( 1, hh - 1 ) + '" style="fill:' + s.c + '"/>';
			} );
			var tp = '<b>' + esc( labels[ i ] ) + '</b><br>' + series.map( function ( s ) { return sw( s.c ) + esc( s.n ) + ': <b>' + nf.format( s.v[ i ] ) + '</b>'; } ).join( '<br>' ) + ( series.length > 1 ? '<br>Summe: <b>' + nf.format( tot[ i ] ) + '</b>' : '' );
			svg += '<g class="pt"><rect class="hit" x="' + ( l + i * slot ) + '" y="' + t + '" width="' + slot + '" height="' + ph + '"' + tipAttr( tp ) + '/></g>';
			if ( i % every === 0 ) { svg += T( labels[ i ], l + i * slot + slot / 2, H - 7, 'middle' ); }
		}
		svg += T( 'Spitze ' + nf.format( tot[ pk ] ), l + pk * slot + slot / 2, t + ph - ph * tot[ pk ] / ymax - 6, pk > n * 0.8 ? 'end' : pk < n * 0.2 ? 'start' : 'middle', 'style="fill:var(--ink);font-weight:600"' );
		var open = el.getAttribute( 'data-tbl' ) === '1';
		var leg = series.map( function ( s ) { return '<span>' + sw( s.c ) + esc( s.n ) + ' <b>' + nf.format( sum( s.v ) ) + '</b></span>'; } ).join( '' );
		var tb = '<table class="fgso-t"><tr><th></th>' + series.map( function ( s ) { return '<th class="n">' + esc( s.n ) + '</th>'; } ).join( '' ) + '</tr>' + labels.map( function ( lb, i ) { return '<tr><td>' + esc( lb ) + '</td>' + series.map( function ( s ) { return '<td class="n">' + nf.format( s.v[ i ] ) + '</td>'; } ).join( '' ) + '</tr>'; } ).join( '' ) + '</table>';
		el.innerHTML = '<div' + ( open ? ' style="display:none"' : '' ) + '><svg viewBox="0 0 ' + W + ' ' + H + '" width="' + W + '" height="' + H + '" role="img" aria-label="' + esc( el.getAttribute( 'data-alt' ) || '' ) + '">' + svg + '</svg></div><div class="fgso-leg">' + leg + '</div><div class="fgso-dt"' + ( open ? ' style="display:block"' : '' ) + '>' + tb + '</div>';
	}
	/* Heatmap (eine Farbe) */
	function heat() {
		var el = q( '#fgso-hm' ), W = el.clientWidth; if ( ! W ) { return; }
		var M = data.heatmap, l = 24, gap = 2, cw = ( W - l ) / 24 - gap, ch = 18, H = 7 * ( ch + gap ) + 22, mx = Math.max.apply( null, [].concat.apply( [], M ).concat( 1 ) ), svg = '', d, k;
		if ( ! sum( [].concat.apply( [], M ) ) ) { el.innerHTML = '<p class="fgso-leer">Noch keine Angriffe in 30 Tagen.</p>'; return; }
		for ( d = 0; d < 7; d++ ) { svg += T( WT[ d ], 0, d * ( ch + gap ) + ch - 5, 'start' ); for ( k = 0; k < 24; k++ ) { var v = M[ d ][ k ]; svg += '<rect x="' + ( l + k * ( cw + gap ) ) + '" y="' + ( d * ( ch + gap ) ) + '" width="' + cw + '" height="' + ch + '" rx="3"' + tipAttr( '<b>' + WT[ d ] + ' ' + ( '0' + k ).slice( -2 ) + ':00</b><br>' + v + ' Ereignisse' ) + ' style="fill:color-mix(in oklab,var(--hi) ' + Math.round( v / mx * 100 ) + '%,var(--lo))"/>'; } }
		[ 0, 6, 12, 18, 23 ].forEach( function ( k ) { svg += T( k, l + k * ( cw + gap ) + cw / 2, H - 6, 'middle' ); } );
		el.innerHTML = '<svg viewBox="0 0 ' + W + ' ' + H + '" width="' + W + '" height="' + H + '" role="img" aria-label="Ereignisse nach Wochentag und Uhrzeit">' + svg + '</svg><div class="fgso-leg"><span>0</span><span style="width:110px;height:8px;border-radius:4px;background:linear-gradient(90deg,var(--lo),var(--hi))"></span><span>' + mx + ' pro Stunde</span></div>';
	}
	function rank( id, rows, code ) {
		var el = q( '#' + id ), m = Math.max.apply( null, rows.map( function ( x ) { return x[ 1 ]; } ).concat( 1 ) );
		el.innerHTML = rows.length ? rows.map( function ( x ) { return '<div class="fgso-rk"><div class="z"><span>' + ( code ? '<code>' + esc( x[ 0 ] ) + '</code>' : esc( x[ 0 ] ) ) + '</span><b>' + nf.format( x[ 1 ] ) + '</b></div><div class="t"><i style="width:' + ( x[ 1 ] / m * 100 ) + '%"></i></div></div>'; } ).join( '' ) : '<p class="fgso-leer">Keine Einträge.</p>';
	}
	function anteil() {
		var rows = SER.map( function ( s ) { return [ s[ 1 ], sum( data.reihe[ s[ 0 ] ] ), s[ 2 ] ]; } ), tot = sum( rows.map( function ( r ) { return r[ 1 ]; }) ), el = q( '#fgso-ev' );
		if ( ! tot ) { el.innerHTML = '<p class="fgso-leer">Keine Ereignisse in diesem Zeitraum.</p>'; return; }
		el.innerHTML = '<div class="fgso-seg" role="img" aria-label="Anteile der Ereignisse">' + rows.filter( function ( r ) { return r[ 1 ]; } ).map( function ( r ) { return '<i style="flex:' + r[ 1 ] + ';background:' + r[ 2 ] + '"' + tipAttr( '<b>' + esc( r[ 0 ] ) + '</b><br>' + r[ 1 ] + ' (' + Math.round( r[ 1 ] / tot * 100 ) + ' %)' ) + '></i>'; } ).join( '' ) + '</div><table class="fgso-ev">' + rows.map( function ( r ) { return '<tr><td>' + sw( r[ 2 ] ) + '</td><td>' + esc( r[ 0 ] ) + '</td><td class="n"><b>' + nf.format( r[ 1 ] ) + '</b></td><td class="n" style="color:var(--ink2)">' + Math.round( r[ 1 ] / tot * 100 ) + ' %</td></tr>'; } ).join( '' ) + '</table>';
	}
	function render() {
		if ( ! data ) { return; }
		var k = data.kacheln;
		[ 'angriffe', 'wuerde_blocken', 'login_ok', 'login_falsch' ].forEach( function ( n ) { var e = q( '[data-k="' + n + '"]' ); if ( e ) { e.textContent = nf.format( k[ n ] ); } } );
		var lbl = data.labels;
		stack( 'fgso-c1', lbl, SER.map( function ( s ) { return { n: s[ 1 ], c: s[ 2 ], v: data.reihe[ s[ 0 ] ] }; } ) );
		stack( 'fgso-c2', lbl, [ { n: '✓ bestanden', c: 'var(--good)', v: data.logins.ok }, { n: '! falsch', c: 'var(--warn)', v: data.logins.falsch }, { n: '✕ 2FA falsch', c: 'var(--crit)', v: data.logins.tfa_falsch } ], 190 );
		heat(); anteil();
		rank( 'fgso-ziele', data.ziele.map( function ( x ) { return [ x.pfad, x.treffer ]; } ), true );
		rank( 'fgso-muster', data.muster.map( function ( x ) { return [ x.muster, x.treffer ]; } ) );
		rank( 'fgso-ips', data.ips.map( function ( x ) { return [ x.ip, x.treffer ]; } ), true );
		var A = data.art, names = { gast: 'Gast (nicht angemeldet)', kunde: 'Kunde', admin: 'Admin', angemeldet: 'Angemeldet (Art vor WordPress nicht erkennbar)', unbekannt: 'Ohne Angabe (ältere Einträge)' };
		rank( 'fgso-art', Object.keys( names ).filter( function ( n ) { return A[ n ] > 0; } ).map( function ( n ) { return [ names[ n ], A[ n ] ]; } ) );
		var g = data.gesperrt, gn = { manual: 'manuell', bruteforce: 'Brute-Force', waf: 'Firewall', notfound: '404-Flut' };
		q( '#fgso-sperren' ).innerHTML = g.gesamt ? '<table class="fgso-t"><tr><th>Grund</th><th class="n">Anzahl</th></tr>' + Object.keys( g.gruende ).map( function ( n ) { return '<tr><td>' + esc( gn[ n ] || n ) + '</td><td class="n">' + g.gruende[ n ] + '</td></tr>'; } ).join( '' ) + '</table><p class="fgso-sub">davon dauerhaft: ' + g.dauerhaft + '</p>' : '<p class="fgso-leer">Keine aktiven Sperren.</p>';
	}
	function laden() {
		var u = new URL( C.url, location.href ); u.searchParams.set( 'zeitraum', zeit );
		fetch( u.toString(), { headers: { 'X-WP-Nonce': C.nonce }, credentials: 'same-origin' } ).then( function ( r ) { if ( ! r.ok ) { throw new Error( r.status ); } return r.json(); } ).then( function ( j ) { data = j; q( '#fgso-fehler' ).hidden = true; render(); } ).catch( function ( e ) { var f = q( '#fgso-fehler' ); f.hidden = false; f.textContent = 'Statistik konnte nicht geladen werden (' + e.message + ').'; } );
	}
	root.addEventListener( 'click', function ( e ) {
		var z = e.target.closest( '[data-z]' ), b = e.target.closest( '.fgso-lk' );
		if ( z ) { zeit = +z.getAttribute( 'data-z' ); root.querySelectorAll( '[data-z]' ).forEach( function ( x ) { x.setAttribute( 'aria-pressed', x === z ? 'true' : 'false' ); } ); laden(); }
		if ( b ) { var el = q( '#' + b.getAttribute( 'data-for' ) ); var o = el.getAttribute( 'data-tbl' ) === '1'; el.setAttribute( 'data-tbl', o ? '0' : '1' ); b.textContent = o ? 'Tabelle' : 'Grafik'; render(); }
	} );
	var rt; window.addEventListener( 'resize', function () { clearTimeout( rt ); rt = setTimeout( render, 120 ); } );
	setInterval( function () { if ( document.visibilityState === 'visible' ) { laden(); } }, 30000 );
	laden();
}() );
