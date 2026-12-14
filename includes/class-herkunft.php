<?php
/**
 * Reiter „Herkunft“: Länder der protokollierten Ereignisse (nur mit eingeschalteter Länder-Erkennung).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Herkunft.
 */
class Herkunft {
	const ANGRIFFE = "'waf_block','waf_learn','rate_limit','notfound_flood','xmlrpc_blocked','user_enum_blocked','login_lockout'";

	/**
	 * Zahlen.
	 *
	 * @param int $hours Zeitraum.
	 * @return array
	 */
	public static function daten( $hours ) {
		global $wpdb;
		$t     = $wpdb->prefix . 'fgs_log';
		$since = time() - $hours * HOUR_IN_SECONDS;
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery
		$an   = (array) $wpdb->get_results( $wpdb->prepare( "SELECT land n, COUNT(*) c FROM {$t} WHERE created >= %d AND land <> '' AND event IN (" . self::ANGRIFFE . ') GROUP BY land ORDER BY c DESC LIMIT 12', $since ), ARRAY_A );
		$fa   = (array) $wpdb->get_results( $wpdb->prepare( "SELECT land n, COUNT(*) c FROM {$t} WHERE created >= %d AND land <> '' AND event IN ('login_failed','login_blocked_user') GROUP BY land ORDER BY c DESC LIMIT 12", $since ), ARRAY_A );
		$ges  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$t} WHERE created >= %d AND land <> ''", $since ) );
		$aus  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$t} WHERE created >= %d AND land <> '' AND land <> 'DE'", $since ) );
		$anz  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT land) FROM {$t} WHERE created >= %d AND land <> ''", $since ) );
		$logs = (array) $wpdb->get_results( $wpdb->prepare( "SELECT created, username, land, ip, klasse FROM {$t} WHERE created >= %d AND event = 'login_success' AND land <> '' AND land <> 'DE' ORDER BY id DESC LIMIT 15", $since ), ARRAY_A );
		// phpcs:enable
		return array( 'angriffe' => $an, 'falsch' => $fa, 'gesamt' => $ges, 'ausland' => $aus, 'laender' => $anz, 'logins' => $logs );
	}

	/**
	 * Rangliste.
	 *
	 * @param array $rows n (Code), c.
	 * @return string
	 */
	private static function rang( array $rows ) {
		if ( ! $rows ) {
			return '<p class="fgso-leer">Noch keine Ereignisse mit Land.</p>';
		}
		$max = max( 1, (int) $rows[0]['c'] );
		$out = '';
		foreach ( $rows as $r ) {
			$out .= sprintf(
				'<div class="fgso-rk"><div class="z"><span>%1$s <small>%2$s</small></span><b>%3$s</b></div><div class="t"><i style="width:%4$d%%"></i></div></div>',
				esc_html( Geoip::name( $r['n'] ) ),
				esc_html( $r['n'] ),
				esc_html( number_format_i18n( (int) $r['c'] ) ),
				(int) round( 100 * $r['c'] / $max )
			);
		}
		return $out;
	}

	/**
	 * Ausgabe.
	 *
	 * @param int    $hours Zeitraum.
	 * @param string $base  Basis-URL.
	 */
	public static function render( $hours, $base ) {
		echo '<div class="fgso">';
		$an = Settings::get( 'geoip_enabled' );
		if ( ! $an || ! Geoip::file_exists() ) {
			echo '<div class="fgso-karte"><div class="fgso-kh"><h2>Länder-Erkennung</h2></div><p>Zeigt, aus welchen Ländern Angriffe und Anmeldungen kommen. Die Zuordnung läuft <strong>lokal auf Ihrem Server</strong> mit der freien Datenbank „IP to Country Lite“ von DB-IP. Es wird keine Besucher-IP an Dritte gesendet; heruntergeladen wird nur die Datei (einmal, danach monatlich). Gespeichert wird nur der Ländercode.</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			wp_nonce_field( 'fgs_geoip' );
			echo '<input type="hidden" name="action" value="fgs_geoip"><input type="hidden" name="do" value="on"><button class="button button-primary">Länder-Erkennung einschalten und Datei laden</button></form>';
			echo '<p class="fgso-sub">Ältere Protokollzeilen haben kein Land; es zählt ab dem Einschalten. Die Datenschutz-Textbausteine stehen in DATENSCHUTZ.md.</p></div></div>';
			return;
		}
		$d      = self::daten( $hours );
		$labels = array( 24 => '24 Std.', 168 => '7 Tage', 720 => '30 Tage' );
		echo '<div class="fgso-kopf"><span></span><span class="fgso-zeitraum" role="group" aria-label="Zeitraum">';
		foreach ( $labels as $h => $l ) {
			printf( '<a class="fgso-zl" href="%s" aria-pressed="%s">%s</a>', esc_url( add_query_arg( 'z', $h, $base ) ), $h === $hours ? 'true' : 'false', esc_html( $l ) );
		}
		echo '</span></div><div class="fgso-kacheln">';
		$k = static function ( $z, $text, $c = '' ) {
			printf( '<div class="fgso-kachel %1$s"><b>%2$s</b><span>%3$s</span></div>', esc_attr( $c ), esc_html( $z ), esc_html( $text ) );
		};
		$k( number_format_i18n( $d['gesamt'] ), 'Ereignisse mit Land' );
		$k( $d['gesamt'] ? round( 100 * $d['ausland'] / $d['gesamt'] ) . ' %' : '–', 'davon aus dem Ausland', $d['gesamt'] && $d['ausland'] / $d['gesamt'] > 0.5 ? 'warn' : '' );
		$k( number_format_i18n( $d['laender'] ), 'verschiedene Länder' );
		$s = Geoip::stand();
		$k( $s ? wp_date( 'd.m.Y', $s ) : '–', 'Stand der Länder-Datenbank' );
		echo '</div><div class="fgso-zwei"><div class="fgso-karte"><div class="fgso-kh"><h2>Angriffe nach Land</h2></div>' . self::rang( $d['angriffe'] ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo '<div class="fgso-karte"><div class="fgso-kh"><h2>Falsche Anmeldungen nach Land</h2></div>' . self::rang( $d['falsch'] ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo '</div><div class="fgso-karte"><div class="fgso-kh"><h2>Erfolgreiche Anmeldungen aus dem Ausland</h2></div>';
		if ( ! $d['logins'] ) {
			echo '<p class="fgso-leer">Keine – alle erfolgreichen Anmeldungen kamen aus Deutschland.</p>';
		} else {
			echo '<div class="fgso-tw"><table class="fgso-t"><thead><tr><th>Zeit</th><th>Konto</th><th>Land</th><th>IP</th></tr></thead><tbody>';
			foreach ( $d['logins'] as $r ) {
				printf( '<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td><td>%4$s</td></tr>', esc_html( wp_date( 'd.m. H:i', (int) $r['created'] ) ), esc_html( $r['username'] ), esc_html( Geoip::name( $r['land'] ) ), esc_html( $r['ip'] ) );
			}
			echo '</tbody></table></div>';
		}
		echo '</div><div class="fgso-karte"><p class="fgso-sub">Länder-Zuordnung lokal, ohne Weitergabe von IPs. <a href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a> (CC BY 4.0). Die Genauigkeit auf Länderebene ist hoch, aber nicht fehlerfrei; VPN und Proxys zeigen das Land des Anbieters.</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline">';
		wp_nonce_field( 'fgs_geoip' );
		echo '<input type="hidden" name="action" value="fgs_geoip"><button class="button" name="do" value="update">Datenbank jetzt aktualisieren</button> <button class="button" name="do" value="off">Länder-Erkennung ausschalten</button></form></div></div>';
	}
}
