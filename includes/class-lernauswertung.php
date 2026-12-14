<?php
/**
 * Lernmodus-Auswertung: „Was würde im Schutzmodus blockiert?“ (nur Lesen, aus dem Protokoll) und Ausnahme-Vorschläge.
 *
 * Es zählen nur die Ereignisse waf_learn (WAF-Regeln) und klasse_learn (Benutzerart-Regeln K1/K2). Gespeichert und
 * angezeigt werden nur Pfade ohne Parameterwerte (wie im Protokoll); keine IPs, keine Namen, keine Mailadressen.
 *
 * @package FGShield
 */
namespace FGShield;
defined( 'ABSPATH' ) || exit;
/**
 * Lernauswertung.
 */
class Lernauswertung {
	const EREIGNISSE = array( 'waf_learn', 'klasse_learn' );
	const TAGE       = array( 7, 30 );
	/** Obergrenze gelesener Zeilen (der Lernmodus protokolliert je IP und Regel nur alle 10 Minuten). */
	const MAX_ZEILEN = 20000;

	/**
	 * Zeilen der letzten 30 Tage lesen.
	 *
	 * @param int $since Unix-Zeit.
	 * @return array Zeilen mit created, event, user_id, klasse, uri, message, data.
	 */
	public static function rows( $since ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_log';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT created, event, user_id, klasse, uri, message, data FROM {$table} WHERE created >= %d AND event IN ('waf_learn','klasse_learn') ORDER BY created DESC LIMIT %d", $since, self::MAX_ZEILEN ), ARRAY_A );
	}

	/**
	 * Reine Rechnung ohne Datenbank (testbar).
	 *
	 * @param array $rows Zeilen aus rows().
	 * @param int   $now  Jetzt (Unix-Zeit).
	 * @return array Zeitraum in Tagen => anfragen, konten, regeln, pfade, klassen, zeilen.
	 */
	public static function aggregate( array $rows, $now ) {
		$out = array();
		foreach ( self::TAGE as $tage ) {
			$since = $now - $tage * DAY_IN_SECONDS;
			$p     = array( 'anfragen' => 0, 'regeln' => array(), 'pfade' => array(), 'kombi' => array(), 'klassen' => array( 'gast' => 0, 'kunde' => 0, 'admin' => 0, 'angemeldet' => 0 ), 'konten' => array() );
			foreach ( $rows as $r ) {
				if ( (int) $r['created'] < $since || ! in_array( (string) $r['event'], self::EREIGNISSE, true ) ) {
					continue;
				}
				$msg = (string) $r['message'];
				if ( ! preg_match( '/^Regel (\S+) \((.*)\) würde blockieren/u', $msg, $m ) ) {
					continue;
				}
				$id   = $m[1];
				$pfad = substr( (string) strtok( (string) $r['uri'], '?' ), 0, 80 );
				$d    = json_decode( (string) ( $r['data'] ?? '' ), true );
				$d    = is_array( $d ) ? $d : array();
				$name = self::feldname( (string) ( $d['target'] ?? '' ), (string) ( $d['param'] ?? '' ) );
				$p['anfragen']++;
				$p['regeln'][ $id ]['desc']  = $m[2];
				$p['regeln'][ $id ]['c']     = ( $p['regeln'][ $id ]['c'] ?? 0 ) + 1;
				$p['pfade'][ $pfad ]         = ( $p['pfade'][ $pfad ] ?? 0 ) + 1;
				$k                           = $id . '|' . $pfad;
				$p['kombi'][ $k ]['regel']   = $id;
				$p['kombi'][ $k ]['pfad']    = $pfad;
				$p['kombi'][ $k ]['c']       = ( $p['kombi'][ $k ]['c'] ?? 0 ) + 1;
				$p['kombi'][ $k ]['felder'][ $name ] = ( $p['kombi'][ $k ]['felder'][ $name ] ?? 0 ) + 1;
				$kl = (string) $r['klasse'];
				$p['klassen'][ isset( $p['klassen'][ $kl ] ) ? $kl : 'angemeldet' ]++;
				if ( (int) $r['user_id'] > 0 ) {
					$p['konten'][ (int) $r['user_id'] ] = true;
				}
			}
			uasort( $p['regeln'], static function ( $a, $b ) { return $b['c'] <=> $a['c']; } );
			arsort( $p['pfade'] );
			uasort( $p['kombi'], static function ( $a, $b ) { return $b['c'] <=> $a['c']; } );
			$zeilen = array();
			foreach ( array_slice( $p['kombi'], 0, 8 ) as $k ) {
				arsort( $k['felder'] );
				$feld     = (string) key( $k['felder'] );
				$zeilen[] = array( 'regel' => $k['regel'], 'pfad' => $k['pfad'], 'feld' => $feld, 'c' => $k['c'], 'vorschlag' => self::vorschlaege( $k['regel'], $k['pfad'], $feld ) );
			}
			$regeln = array();
			foreach ( array_slice( $p['regeln'], 0, 5, true ) as $id => $v ) {
				$regeln[] = array( 'id' => (string) $id, 'desc' => $v['desc'], 'c' => $v['c'] );
			}
			$pfade = array();
			foreach ( array_slice( $p['pfade'], 0, 5, true ) as $pf => $c ) {
				$pfade[] = array( 'pfad' => (string) $pf, 'c' => $c );
			}
			$out[ $tage ] = array( 'tage' => $tage, 'anfragen' => $p['anfragen'], 'konten' => count( $p['konten'] ), 'regeln' => $regeln, 'pfade' => $pfade, 'klassen' => $p['klassen'], 'zeilen' => $zeilen );
		}
		return $out;
	}

	/**
	 * Feldname der obersten Ebene (nur Query/Body, nur einfache Namen), sonst leer.
	 *
	 * @param string $target Eingabe-Gruppe.
	 * @param string $param  Parameter-Schlüssel.
	 * @return string
	 */
	public static function feldname( $target, $param ) {
		if ( ! in_array( $target, array( 'query', 'body' ), true ) ) {
			return '';
		}
		if ( preg_match( '/^(?:query|body)\[([A-Za-z0-9_\-]{1,60})\]$/', $param, $m ) || preg_match( '/^([A-Za-z0-9_\-]{1,60})$/', $param, $m ) ) {
			return $m[1];
		}
		return '';
	}

	/**
	 * Fertige Ausnahme-Zeilen für einen Treffer (nur gültige; Benutzerart-Regeln K1/K2 haben keine).
	 *
	 * @param string $regel Regel-ID.
	 * @param string $pfad  Pfad ohne Suchanteil.
	 * @param string $feld  Feldname oder leer.
	 * @return array[] Zeilen [ 'zeile' => ..., 'hinweis' => ... ].
	 */
	public static function vorschlaege( $regel, $pfad, $feld ) {
		$out = array();
		$p   = '/' === substr( $pfad, -1 ) ? $pfad : $pfad . '/';
		$z   = $regel . '@' . $p;
		if ( '' === self::pruefe_zeile( $z ) ) {
			$out[] = array( 'zeile' => $z, 'hinweis' => 'nur Regel ' . $regel . ', nur dieser Pfad (und darunter)' );
		}
		if ( '' !== $feld ) {
			$z = $regel . '@' . $feld;
			if ( '' === self::pruefe_zeile( $z ) ) {
				$out[] = array( 'zeile' => $z, 'hinweis' => 'nur Regel ' . $regel . ', aber dieses Feld auf ALLEN Seiten. Achtung: Treffer können von Fremden ausgelöst sein, nur nach Prüfung im Protokoll übernehmen' );
			}
		}
		return $out;
	}

	/**
	 * Eine Ausnahme-Zeile prüfen: bekannte WAF-Regel, genau eine Regel, konkreter Pfad oder einfacher Feldname.
	 * Keine Pfad-Ausnahme für alle Regeln, kein „/“ allein, keine Trickpfade, keine Kommas (trennen Zeilen), keine Suchanteile.
	 *
	 * @param string $zeile Zeile.
	 * @return string Leer = gültig, sonst Grund.
	 */
	public static function pruefe_zeile( $zeile ) {
		$zeile = (string) $zeile;
		if ( strlen( $zeile ) > 160 || ! preg_match( '/^([A-Z]+-\d{3})@(\S+)$/', $zeile, $m ) ) {
			return 'Format: REGEL@/pfad/ oder REGEL@feldname.';
		}
		$ids = array();
		foreach ( Firewall::rules() as $r ) {
			$ids[] = $r['id'];
		}
		if ( ! in_array( $m[1], $ids, true ) ) {
			return 'Unbekannte Regel (Benutzerart-Regeln K1/K2 haben keine Pfad-Ausnahme).';
		}
		$spec = $m[2];
		if ( '/' !== $spec[0] ) {
			return preg_match( '/^[A-Za-z0-9_\-]{1,60}$/', $spec ) ? '' : 'Feldname: nur Buchstaben, Ziffern, _ und -.';
		}
		if ( ! preg_match( '#^/[A-Za-z0-9_\-./~]*$#', $spec ) || false !== strpos( $spec, '..' ) || false !== strpos( $spec, '//' ) || preg_match( '#(^|/)\.(/|$)#', $spec ) ) {
			return 'Pfad enthält ungültige Zeichen oder Muster.';
		}
		if ( strlen( str_replace( '/', '', $spec ) ) < 2 ) {
			return 'Pfad zu allgemein.';
		}
		// Ein Pfad gilt als Präfix für alles darunter: Sammelpfade und einzelne Ordner nie ausnehmen.
		$seg = array_values( array_filter( explode( '/', $spec ), 'strlen' ) );
		$seg = array_map( 'strtolower', $seg );
		$ber = array_keys( array_intersect( $seg, array( 'wp-admin', 'wp-json', 'wp-content', 'wp-includes' ) ) );
		if ( 'index.php' === $seg[0] || ( $ber && count( $seg ) - $ber[0] < 3 ) ) {
			return 'Pfad zu allgemein (ganzer Bereich).';
		}
		return '';
	}

	/**
	 * Zeile an „Ausgenommene Pfade“ anhängen (ohne Doppelte).
	 *
	 * @param string $raw   Bisheriger Text.
	 * @param string $zeile Geprüfte Zeile.
	 * @return string
	 */
	public static function anfuegen( $raw, $zeile ) {
		if ( in_array( $zeile, Settings::split_lines( (string) $raw ), true ) ) {
			return (string) $raw;
		}
		return '' === trim( (string) $raw ) ? $zeile : rtrim( (string) $raw ) . "\n" . $zeile;
	}

	/**
	 * Ausnahme übernehmen: Recht und Nonce, dann Prüfung, dann Speichern. Rückgabe: Meldung [ Text, Typ ].
	 *
	 * @param string $zeile Zeile aus dem Formular.
	 * @return array
	 */
	public static function uebernehmen( $zeile ) {
		$fehler = self::pruefe_zeile( $zeile );
		if ( '' !== $fehler ) {
			return array( 'Nicht übernommen: ' . $fehler, 'error' );
		}
		$neu = self::anfuegen( (string) Settings::get( 'waf_allow_paths', '' ), $zeile );
		if ( $neu === (string) Settings::get( 'waf_allow_paths', '' ) ) {
			return array( 'Diese Ausnahme steht schon in der Liste.', 'warning' );
		}
		Settings::update( array( 'waf_allow_paths' => $neu ) );
		Log::add( 'settings_changed', 'Ausnahme übernommen: ' . $zeile, array( 'severity' => Log::INFO ) );
		return array( 'Ausnahme übernommen: ' . $zeile, 'success' );
	}

	/**
	 * Ausgabe des Reiters.
	 *
	 * @param int    $tage Zeitraum (7 oder 30).
	 * @param string $base Basis-URL des Reiters.
	 */
	public static function render( $tage, $base ) {
		$tage = in_array( $tage, self::TAGE, true ) ? $tage : 7;
		$all  = self::aggregate( self::rows( time() - 30 * DAY_IN_SECONDS ), time() );
		$d    = $all[ $tage ];
		$post = esc_url( admin_url( 'admin-post.php' ) );
		echo '<div class="fgso" id="fgsl"><div class="fgso-kopf"><span class="fgso-sub">Was würde im Schutzmodus blockiert? Es wird nichts zusätzlich blockiert.</span><span class="fgso-zeitraum" role="group" aria-label="Zeitraum">';
		foreach ( self::TAGE as $t ) {
			printf( '<a class="fgso-zl" href="%s" aria-pressed="%s">%s</a>', esc_url( add_query_arg( 'tage', $t, $base ) ), $t === $tage ? 'true' : 'false', esc_html( $t . ' Tage' ) );
		}
		echo '</span></div><div class="fgso-kacheln">';
		foreach ( array(
			array( number_format_i18n( $all[7]['anfragen'] ), 'betroffene Anfragen, 7 Tage' ),
			array( number_format_i18n( $all[30]['anfragen'] ), 'betroffene Anfragen, 30 Tage' ),
			array( number_format_i18n( $d['konten'] ), 'angemeldete Konten betroffen, ' . $tage . ' Tage' ),
		) as $k ) {
			printf( '<div class="fgso-kachel"><b>%1$s</b><span>%2$s</span></div>', esc_html( $k[0] ), esc_html( $k[1] ) );
		}
		echo '</div>';
		if ( 0 === $d['anfragen'] ) {
			echo '<div class="fgso-karte"><p class="fgso-leer">Noch keine Treffer im Lernmodus (' . esc_html( $tage ) . ' Tage).</p></div></div>';
			return;
		}
		echo '<div class="fgso-zwei">';
		self::karte( 'Top-Regeln, ' . $tage . ' Tage', array( 'Regel', 'Beschreibung', 'Anzahl' ), array_map( static function ( $r ) { return array( $r['id'], $r['desc'], $r['c'] ); }, $d['regeln'] ), $d['anfragen'] );
		self::karte( 'Top-Pfade, ' . $tage . ' Tage', array( 'Pfad (ohne Parameterwerte)', 'Anzahl' ), array_map( static function ( $r ) { return array( $r['pfad'], $r['c'] ); }, $d['pfade'] ), $d['anfragen'] );
		$namen = array( 'gast' => 'Gast', 'kunde' => 'Kunde (ohne Verwalter-Recht)', 'admin' => 'Admin', 'angemeldet' => 'Angemeldet (Art nicht bestimmbar)' );
		$kl    = array();
		foreach ( $d['klassen'] as $k => $c ) {
			if ( $c > 0 ) {
				$kl[] = array( $namen[ $k ], $c );
			}
		}
		self::karte( 'Nach Benutzerart, ' . $tage . ' Tage', array( 'Benutzerart', 'Anzahl' ), $kl, $d['anfragen'] );
		echo '</div>';

		echo '<div class="fgso-karte"><div class="fgso-kh"><h2>Ausnahme vorschlagen</h2></div><p class="fgso-sub">Zeigt die fertige Zeile für „Ausgenommene Pfade“ im Reiter Firewall. Es wird nichts automatisch geändert; „Übernehmen“ hängt genau diese eine Zeile an. Es wird immer nur die eine genannte Regel ausgenommen.</p><div class="fgso-tw"><table class="fgso-t"><caption class="screen-reader-text">Häufigste Treffer je Regel und Pfad mit Ausnahme-Vorschlag</caption><thead><tr><th>Regel</th><th>Pfad</th><th class="n">Anzahl</th><th>Ausnahme</th></tr></thead><tbody>';
		foreach ( $d['zeilen'] as $z ) {
			printf( '<tr><td>%1$s</td><td>%2$s</td><td class="n">%3$s</td><td>', esc_html( $z['regel'] ), esc_html( $z['pfad'] ), esc_html( number_format_i18n( $z['c'] ) ) );
			if ( ! $z['vorschlag'] ) {
				echo '<small>nicht möglich (Benutzerart-Regel: Rolle über den Filter <code>fgs_klassen_frei_caps</code> freigeben)</small>';
			} else {
				printf( '<details class="fgsl-v"><summary aria-label="%s">Ausnahme vorschlagen</summary>', esc_attr( 'Ausnahme vorschlagen für Regel ' . $z['regel'] . ' auf ' . $z['pfad'] ) );
				foreach ( $z['vorschlag'] as $v ) {
					printf(
						'<div class="fgsl-z"><code>%1$s</code> <button type="button" class="button" data-kopie="%1$s">Kopieren</button><form method="post" action="%2$s">%3$s<input type="hidden" name="action" value="fgs_lern_ausnahme"><input type="hidden" name="zeile" value="%1$s"><button class="button">Übernehmen</button></form><small>%4$s</small></div>',
						esc_attr( $v['zeile'] ),
						$post, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
						wp_nonce_field( 'fgs_lern_ausnahme', '_wpnonce', true, false ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
						esc_html( $v['hinweis'] )
					);
				}
				echo '</details>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table></div></div><p class="fgso-sub">Quelle: Protokoll-Ereignisse „würde blockieren“ (WAF und Benutzerart-Regeln) der letzten 30 Tage, höchstens ' . esc_html( number_format_i18n( self::MAX_ZEILEN ) ) . ' Zeilen. Der Lernmodus protokolliert je IP und Regel höchstens alle 10 Minuten; die Zahlen sind daher Untergrenzen. Keine IPs, Namen oder Parameterwerte.</p></div>';
	}

	/**
	 * Karte mit Balken und aufklappbarer Tabelle.
	 *
	 * @param string $titel  Titel.
	 * @param array  $kopf   Spaltenköpfe.
	 * @param array  $zeilen Zeilen (letzte Zelle = Anzahl).
	 * @param int    $summe  Bezugsgröße der Balken.
	 */
	private static function karte( $titel, array $kopf, array $zeilen, $summe ) {
		echo '<div class="fgso-karte"><div class="fgso-kh"><h2>' . esc_html( $titel ) . '</h2></div>';
		if ( ! $zeilen ) {
			echo '<p class="fgso-leer">Keine Daten.</p></div>';
			return;
		}
		foreach ( $zeilen as $z ) {
			$c = (int) end( $z );
			printf(
				'<div class="fgso-rk"><div class="z"><span>%1$s</span><b>%2$s</b></div><div class="t"><i style="width:%3$d%%"></i></div></div>',
				esc_html( (string) $z[0] ),
				esc_html( number_format_i18n( $c ) ),
				(int) round( 100 * $c / max( 1, (int) $summe ) )
			);
		}
		echo '<details class="fgsl-tab"><summary>Tabelle</summary><div class="fgso-tw"><table class="fgso-t"><thead><tr>';
		foreach ( $kopf as $i => $h ) {
			printf( '<th%s>%s</th>', $i === count( $kopf ) - 1 ? ' class="n"' : '', esc_html( $h ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		}
		echo '</tr></thead><tbody>';
		foreach ( $zeilen as $z ) {
			echo '<tr>';
			foreach ( $z as $i => $cell ) {
				printf( '<td%s>%s</td>', $i === count( $z ) - 1 ? ' class="n"' : '', esc_html( is_int( $cell ) ? number_format_i18n( $cell ) : (string) $cell ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			}
			echo '</tr>';
		}
		echo '</tbody></table></div></details></div>';
	}
}
