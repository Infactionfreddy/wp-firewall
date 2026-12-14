<?php
/**
 * Reiter „Anmeldeschutz“: Lage der Anmeldungen (aus dem Protokoll) und Zustand der Schutz-Einstellungen.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Anmeldeschutz-Auswertung und -Ausgabe (serverseitig, kein Skript nötig).
 */
class Anmeldeschutz {
	const ZEITRAEUME = array( 24, 168, 720 );

	/**
	 * Zahlen aus dem Protokoll.
	 *
	 * @param int $hours Zeitraum in Stunden.
	 * @return array
	 */
	public static function daten( $hours ) {
		global $wpdb;
		$t     = $wpdb->prefix . 'fgs_log';
		$since = time() - $hours * HOUR_IN_SECONDS;
		$fail  = "('login_failed','login_blocked_user')";
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$ev    = $wpdb->get_results( $wpdb->prepare( "SELECT event, COUNT(*) c FROM {$t} WHERE created >= %d AND event IN ('login_failed','login_blocked_user','login_lockout','login_success','tfa_failed','tfa_success','passkey_login','passkey_failed') GROUP BY event", $since ), OBJECT_K );
		$names = $wpdb->get_results( $wpdb->prepare( "SELECT username n, COUNT(*) c FROM {$t} WHERE created >= %d AND event IN {$fail} AND username <> '' GROUP BY username ORDER BY c DESC LIMIT 10", $since ), ARRAY_A );
		$ips   = $wpdb->get_results( $wpdb->prepare( "SELECT ip n, COUNT(*) c FROM {$t} WHERE created >= %d AND event IN {$fail} AND ip <> '' GROUP BY ip ORDER BY c DESC LIMIT 10", $since ), ARRAY_A );
		$art   = $wpdb->get_results( $wpdb->prepare( "SELECT klasse n, COUNT(*) c FROM {$t} WHERE created >= %d AND event = 'login_success' GROUP BY klasse ORDER BY c DESC", $since ), ARRAY_A );
		// phpcs:enable
		$z = static function ( $k ) use ( $ev ) {
			return isset( $ev[ $k ] ) ? (int) $ev[ $k ]->c : 0;
		};
		return array(
			'falsch'   => $z( 'login_failed' ) + $z( 'login_blocked_user' ),
			'ok'       => $z( 'login_success' ),
			'sperren'  => $z( 'login_lockout' ),
			'tfa_fail' => $z( 'tfa_failed' ) + $z( 'passkey_failed' ),
			'passkey'  => $z( 'passkey_login' ),
			'namen'    => (array) $names,
			'ips'      => (array) $ips,
			'art'      => (array) $art,
		);
	}

	/**
	 * Zustand der Einstellungen als Zeilen: [ Name, Wert, ok|warn ].
	 *
	 * @param array $cov Abdeckung 2FA: [ mit, gesamt ].
	 * @return array
	 */
	public static function zustand( array $cov ) {
		$rows = array();
		$rows[] = array( 'Sperre nach Fehlversuchen', sprintf( '%d Fehlversuche in %d Min. → %d Min. gesperrt', (int) Settings::get( 'login_max_failures' ), (int) Settings::get( 'login_window' ) / 60, (int) Settings::get( 'login_lockout' ) / 60 ), (int) Settings::get( 'login_max_failures' ) > 0 ? 'ok' : 'warn' );
		$rows[] = array( 'Neutrale Fehlermeldung', Settings::get( 'login_generic_errors' ) ? 'an (verrät nicht, ob ein Konto existiert)' : 'aus', Settings::get( 'login_generic_errors' ) ? 'ok' : 'warn' );
		$rows[] = array( 'Benutzer-Enumeration blockieren', Settings::get( 'block_user_enum' ) ? 'an' : 'aus', Settings::get( 'block_user_enum' ) ? 'ok' : 'warn' );
		$rows[] = array( 'Gesperrte Benutzernamen', count( Settings::lines( 'login_block_usernames' ) ) . ' Namen (z. B. admin)', Settings::lines( 'login_block_usernames' ) ? 'ok' : 'warn' );
		$x      = (string) Settings::get( 'xmlrpc_mode' );
		$rows[] = array( 'XML-RPC', array( 'disable' => 'abgeschaltet', 'no_multicall' => 'ohne Multicall', 'allow' => 'erlaubt' )[ $x ] ?? $x, 'disable' === $x ? 'ok' : 'warn' );
		$rows[] = array( 'Zwei-Faktor-Anmeldung', Settings::get( 'tfa_enabled' ) ? 'an, Pflicht für ' . count( (array) Settings::get( 'tfa_required_roles', array() ) ) . ' Rollen' : 'aus', Settings::get( 'tfa_enabled' ) ? 'ok' : 'warn' );
		$rows[] = array( 'Pflichtkonten mit 2FA', $cov[0] . ' von ' . $cov[1], $cov[0] === $cov[1] ? 'ok' : 'warn' );
		$rows[] = array( 'Passkeys', ( Settings::get( 'tfa_allow_passkey' ) ? 'erlaubt' : 'aus' ) . ( Settings::get( 'passkey_passwordless' ) ? ', Anmeldung ohne Passwort möglich' : '' ), Settings::get( 'tfa_allow_passkey' ) ? 'ok' : 'warn' );
		return $rows;
	}

	/**
	 * Rangliste als HTML (Namen werden maskiert ausgegeben).
	 *
	 * @param array    $rows   Zeilen n, c.
	 * @param callable $zusatz Optionaler Zusatztext je Name.
	 * @return string
	 */
	private static function rangliste( array $rows, $zusatz = null ) {
		if ( ! $rows ) {
			return '<p class="fgso-leer">Keine Ereignisse in diesem Zeitraum.</p>';
		}
		$max = max( 1, (int) $rows[0]['c'] );
		$out = '';
		foreach ( $rows as $r ) {
			$out .= sprintf(
				'<div class="fgso-rk"><div class="z"><span>%1$s%2$s</span><b>%3$s</b></div><div class="t"><i style="width:%4$d%%"></i></div></div>',
				esc_html( $r['n'] ),
				$zusatz ? ' <small>' . esc_html( $zusatz( $r['n'] ) ) . '</small>' : '',
				esc_html( number_format_i18n( (int) $r['c'] ) ),
				(int) round( 100 * $r['c'] / $max )
			);
		}
		return $out;
	}

	/**
	 * Reiter ausgeben.
	 *
	 * @param int   $hours Zeitraum.
	 * @param array $cov   2FA-Abdeckung.
	 * @param string $base Basis-URL des Reiters.
	 */
	public static function render( $hours, array $cov, $base ) {
		$d      = self::daten( $hours );
		$kachel = static function ( $zahl, $text, $klasse ) {
			printf( '<div class="fgso-kachel %1$s"><b>%2$s</b><span>%3$s</span></div>', esc_attr( $klasse ), esc_html( number_format_i18n( $zahl ) ), esc_html( $text ) );
		};
		$labels = array( 24 => '24 Std.', 168 => '7 Tage', 720 => '30 Tage' );
		echo '<div class="fgso"><div class="fgso-kopf"><span></span><span class="fgso-zeitraum" role="group" aria-label="Zeitraum">';
		foreach ( $labels as $h => $l ) {
			printf( '<a class="fgso-zl" href="%s" aria-pressed="%s">%s</a>', esc_url( add_query_arg( 'z', $h, $base ) ), $h === $hours ? 'true' : 'false', esc_html( $l ) );
		}
		echo '</span></div><div class="fgso-kacheln">';
		$kachel( $d['falsch'], 'falsche Anmeldungen', $d['falsch'] > 50 ? 'warn' : '' );
		$kachel( $d['sperren'], 'IPs nach Fehlversuchen gesperrt', $d['sperren'] ? 'warn' : 'ok' );
		$kachel( $d['ok'], 'erfolgreiche Anmeldungen', 'ok' );
		$kachel( $d['tfa_fail'], 'falsche 2FA-/Passkey-Prüfungen', $d['tfa_fail'] ? 'warn' : 'ok' );
		$kachel( $d['passkey'], 'Anmeldungen per Passkey', '' );
		echo '</div><div class="fgso-zwei">';
		echo '<div class="fgso-karte"><div class="fgso-kh"><h2>Häufigste falsche Benutzernamen</h2></div>';
		// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- rangliste() escaped alle Werte selbst
		echo self::rangliste(
			$d['namen'],
			static function ( $n ) {
				return ( username_exists( $n ) || email_exists( $n ) ) ? '· Konto existiert' : '· existiert nicht';
			}
		);
		echo '</div><div class="fgso-karte"><div class="fgso-kh"><h2>IPs mit den meisten Fehlversuchen</h2></div>';
		echo self::rangliste( $d['ips'] );
		echo '</div><div class="fgso-karte"><div class="fgso-kh"><h2>Erfolgreiche Anmeldungen nach Benutzerart</h2></div>';
		$namen = array( 'admin' => 'Admin', 'kunde' => 'Kunde', 'gast' => 'Gast', 'angemeldet' => 'Angemeldet', 'unbekannt' => 'unbekannt', '' => 'unbekannt' );
		echo self::rangliste(
			array_map(
				static function ( $r ) use ( $namen ) {
					return array( 'n' => $namen[ $r['n'] ] ?? $r['n'], 'c' => $r['c'] );
				},
				$d['art']
			)
		);
		// phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
		echo '</div><div class="fgso-karte"><div class="fgso-kh"><h2>Zustand der Schutz-Einstellungen</h2></div><table class="fgso-t"><tbody>';
		foreach ( self::zustand( $cov ) as $z ) {
			printf( '<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td></tr>', esc_html( $z[0] ), esc_html( $z[1] ), 'ok' === $z[2] ? '<span class="fgsa-ok">✔ gut</span>' : '<span class="fgsa-warn">⚠ prüfen</span>' );
		}
		echo '</tbody></table><p class="fgso-sub">Ändern unter „Anmeldung & 2FA“.</p></div></div></div>';
	}
}
