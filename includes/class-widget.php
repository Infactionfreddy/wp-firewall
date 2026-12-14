<?php
/**
 * WP-Dashboard-Widget „Firewall: Lage“ (nur für Verwalter): Zustand, Angriffe der letzten 24 Stunden, letzte Ereignisse.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Dashboard-Widget.
 */
class Widget {
	/**
	 * Hooks.
	 */
	public static function register() {
		add_action( 'wp_dashboard_setup', array( __CLASS__, 'add' ) );
	}

	/**
	 * Widget anmelden.
	 */
	public static function add() {
		if ( current_user_can( Admin::CAP ) ) {
			wp_add_dashboard_widget( 'fgs_lage', 'Firewall: Lage', array( __CLASS__, 'render' ) );
		}
	}

	/**
	 * Kleine Linie aus Zahlen (SVG, ohne Skript).
	 *
	 * @param int[] $v Werte.
	 * @return string
	 */
	public static function spark( array $v ) {
		$n   = count( $v );
		$max = max( 1, max( $v ) );
		if ( $n < 2 ) {
			return '';
		}
		$p = array();
		foreach ( $v as $i => $y ) {
			$p[] = round( 2 + $i * 296 / ( $n - 1 ), 1 ) . ',' . round( 38 - 34 * $y / $max, 1 );
		}
		return '<svg viewBox="0 0 300 40" preserveAspectRatio="none" width="100%" height="40" role="img" aria-label="Ereignisse je Stunde, 24 Stunden"><polyline fill="none" stroke="#f47230" stroke-width="2" vector-effect="non-scaling-stroke" stroke-linejoin="round" points="' . esc_attr( implode( ' ', $p ) ) . '"/></svg>';
	}

	/**
	 * Inhalt.
	 */
	public static function render() {
		$d     = Stats::cached( 24 );
		$summe = array_fill( 0, count( $d['labels'] ), 0 );
		foreach ( $d['reihe'] as $reihe ) {
			foreach ( $reihe as $i => $c ) {
				$summe[ $i ] += $c;
			}
		}
		$modi  = array( 'off' => array( 'Aus', 'bad' ), 'learning' => array( 'Lernmodus (blockt nicht)', 'warn' ), 'protect' => array( 'Schutzmodus', 'ok' ) );
		$modus = $modi[ $d['modus'] ] ?? array( (string) $d['modus'], 'warn' );
		$glyph = array( 'ok' => '✔', 'warn' => '⚠', 'bad' => '✖' );
		global $wpdb;
		$t = $wpdb->prefix . 'fgs_log';
		$letzte = get_transient( 'fgs_widget_letzte' );
		if ( ! is_array( $letzte ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- Tabellenname aus $wpdb->prefix
			$letzte = (array) $wpdb->get_results( $wpdb->prepare( "SELECT created, event, severity FROM {$t} WHERE severity >= %d ORDER BY id DESC LIMIT 4", Log::WARNING ) );
			set_transient( 'fgs_widget_letzte', $letzte, 30 );
		}
		$labels = Log::labels();
		echo '<style>.fgsw .z{display:flex;gap:16px;flex-wrap:wrap;margin:0 0 8px}.fgsw .z div{flex:1;min-width:90px}.fgsw .z b{display:block;font-size:22px;line-height:1.2}.fgsw .z span{color:#646970;font-size:12px}.fgsw ul{margin:8px 0 0}.fgsw li{display:flex;justify-content:space-between;gap:8px;margin:0 0 4px}.fgsw li span:last-child{color:#646970;white-space:nowrap}.fgsw-ok{color:#007017}.fgsw-warn{color:#8a5a00}.fgsw-bad{color:#b32d2e}</style>';
		$seit = Blocklist::fehler_seit();
		if ( $seit > 0 ) {
			echo '<p class="fgsw-bad" role="alert"><strong>' . esc_html( '✖ Sperrliste nicht erreichbar seit ' . wp_date( 'd.m. H:i', $seit ) ) . '</strong> – IP-Sperren sind außer Kraft, die Seite läuft weiter.</p>';
		}
		echo '<div class="fgsw"><p><strong class="fgsw-' . esc_attr( $modus[1] ) . '">' . esc_html( $glyph[ $modus[1] ] . ' ' . $modus[0] ) . '</strong></p><div class="z">';
		printf( '<div><b>%s</b><span>Angriffe erkannt (24 Std.)</span></div>', esc_html( number_format_i18n( $d['kacheln']['angriffe'] ) ) );
		if ( 'learning' === $d['modus'] ) {
			printf( '<div><b>%s</b><span>würde im Schutzmodus blocken</span></div>', esc_html( number_format_i18n( $d['kacheln']['wuerde_blocken'] ) ) );
		}
		printf( '<div><b>%s</b><span>falsche Anmeldungen</span></div>', esc_html( number_format_i18n( $d['kacheln']['login_falsch'] ) ) );
		printf( '<div><b>%s</b><span>aktive Sperren</span></div>', esc_html( number_format_i18n( (int) ( $d['gesperrt']['gesamt'] ?? 0 ) ) ) );
		echo '</div>' . self::spark( $summe ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		if ( $letzte ) {
			echo '<ul>';
			foreach ( $letzte as $r ) {
				printf( '<li><span>%1$s</span><span>%2$s</span></li>', esc_html( $labels[ $r->event ] ?? $r->event ), esc_html( human_time_diff( (int) $r->created ) ) );
			}
			echo '</ul>';
		}
		printf( '<p><a href="%1$s">Statistik</a> · <a href="%2$s">Live</a> · <a href="%3$s">Protokoll</a></p></div>', esc_url( admin_url( 'admin.php?page=' . Admin::SLUG . '&tab=statistik' ) ), esc_url( admin_url( 'admin.php?page=' . Admin::SLUG . '&tab=live' ) ), esc_url( admin_url( 'admin.php?page=' . Admin::SLUG . '&tab=log' ) ) );
	}
}
