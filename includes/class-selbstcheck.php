<?php
/**
 * „Vor dem Scharfschalten prüfen“: Aussperr-Risiken finden, bevor der Schutzmodus an geht.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Selbstcheck.
 */
class Selbstcheck {

	/**
	 * Prüfungen ausführen.
	 *
	 * @param array $opts loader (bool: Frühstart-Loader installiert), config (string|null: Inhalt der wp-config.php; wird nur nach dem Namen der Notaus-Konstante durchsucht).
	 * @return array[] Zeilen [ 'ok'|'warn'|'bad', Text ].
	 */
	public static function lauf( array $opts = array() ) {
		$rows = array();
		$ip   = IP::get();

		$proxy = IP::unconfigured_proxy_header();
		if ( '' === $ip || '0.0.0.0' === $ip || '::' === $ip ) {
			$rows[] = array( 'bad', 'Ihre IP wurde nicht erkannt.' );
		} elseif ( null !== $proxy ) {
			$rows[] = array( 'bad', 'Proxy/CDN erkannt (' . $proxy . '), IP-Quelle nicht eingestellt: erkannte IP ' . $ip . ' ist vermutlich die des Proxys.' );
		} else {
			$rows[] = array( 'ok', 'Eigene IP erkannt: ' . $ip );
		}

		$rows[] = Blocklist::find( $ip ) ? array( 'bad', 'Ihre IP ist aktuell gesperrt.' ) : array( 'ok', 'Ihre IP ist nicht gesperrt.' );

		$fehler = array_merge( IP::list_errors( (string) Settings::get( 'ip_allowlist', '' ), true ), IP::list_errors( (string) Settings::get( 'trusted_proxies', '' ), false ) );
		$rows[] = $fehler ? array( 'bad', 'Allowlist/Proxy-Liste enthält ungültige oder zu breite Einträge: ' . implode( '; ', $fehler ) ) : array( 'ok', 'Allowlist und Proxy-Liste sind gültig.' );

		$rows[] = ! empty( $opts['loader'] ) ? array( 'ok', 'Frühstart-Loader aktiv.' ) : array( 'warn', 'Frühstart-Loader nicht installiert.' );

		if ( ( defined( 'FGS_DISABLE_FIREWALL' ) && FGS_DISABLE_FIREWALL ) || ( defined( 'FGS_DISABLE' ) && FGS_DISABLE ) ) {
			$rows[] = array( 'warn', 'Notaus ist aktiv: die Firewall ist per Konstante ausgeschaltet.' );
		} elseif ( isset( $opts['config'] ) && false !== strpos( (string) $opts['config'], 'FGS_DISABLE_FIREWALL' ) ) {
			$rows[] = array( 'ok', 'Notaus-Zeile steht in der wp-config.php bereit.' );
		} else {
			$rows[] = array( 'warn', 'Notaus-Zeile fehlt in der wp-config.php. Empfohlen: // define( \'FGS_DISABLE_FIREWALL\', true );' );
		}
		return $rows;
	}

	/**
	 * Eingaben aus dem Dateisystem sammeln (nur Existenz des Loaders und der Name der Notaus-Konstante).
	 *
	 * @return array
	 */
	public static function umgebung() {
		$cfg = file_exists( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : dirname( ABSPATH ) . '/wp-config.php';
		return array(
			'loader' => defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/' . Admin::LOADER ),
			'config' => is_readable( $cfg ) ? (string) file_get_contents( $cfg ) : null, // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		);
	}
}
