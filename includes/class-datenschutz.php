<?php
/**
 * Datensparsame Aufbereitung für das Protokoll (Pfad ohne Werte, kurze Textstücke, gekürzte Benutzernamen).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Datenschutz-Helfer.
 */
class Datenschutz {

	/**
	 * Parameter, deren Name nie gespeichert wird (Zurücksetz-Links, Tokens).
	 */
	const TOKEN = array( 'key', 'login', 'token', 'code', 'pwd', 'password', 'pass', 'nonce', '_wpnonce', 'rp_key', 'reset_key', 'auth', 'secret' );

	/**
	 * Pfad plus Schlüsselnamen ohne Werte.
	 *
	 * @param string $uri Anfrage-URI.
	 * @return string Höchstens 255 Zeichen.
	 */
	public static function safe_uri( $uri ) {
		$uri   = (string) $uri;
		$path  = (string) strtok( $uri, '?' );
		$query = false === strpos( $uri, '?' ) ? '' : substr( $uri, strpos( $uri, '?' ) + 1 );
		$names = array();
		foreach ( explode( '&', (string) $query ) as $pair ) {
			$name = rawurldecode( (string) strtok( $pair, '=' ) );
			$name = preg_replace( '/[^A-Za-z0-9_\[\]\-.]/', '', $name );
			if ( '' === $name || in_array( strtolower( $name ), self::TOKEN, true ) ) {
				continue;
			}
			$names[ substr( $name, 0, 40 ) ] = true;
			if ( count( $names ) >= 10 ) {
				break;
			}
		}
		$out = self::safe_text( $path, 200 ) . ( $names ? '?' . implode( '&', array_keys( $names ) ) : '' );
		return mb_substr( $out, 0, 255 );
	}

	/**
	 * Kurzer Textausschnitt ohne E-Mail-Adressen.
	 *
	 * @param string $text  Text.
	 * @param int    $limit Zeichen.
	 * @return string
	 */
	public static function safe_text( $text, $limit = 60 ) {
		$text = preg_replace( '/[^\s@]+@[^\s@]+/u', '[Adresse]', (string) $text );
		return mb_substr( (string) $text, 0, (int) $limit );
	}

	/**
	 * Benutzername kürzen: „m***@…“ bzw. „a***“.
	 *
	 * @param string $name Name oder E-Mail-Adresse.
	 * @return string
	 */
	public static function mask_user( $name ) {
		$name = (string) $name;
		if ( '' === $name || false !== strpos( $name, '***' ) ) {
			return $name;
		}
		return mb_substr( $name, 0, 1 ) . ( false !== strpos( $name, '@' ) ? '***@…' : '***' );
	}
}
