<?php
/**
 * Client-IP-Ermittlung (spoofing-sicher) und CIDR-Abgleich für IPv4/IPv6.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * IP.
 */
class IP {

	/**
	 * Cache.
	 *
	 * @var string|null
	 */
	private static $ip = null;

	/**
	 * Liefert die Client-IP.
	 *
	 * Weitergeleitete Header werden nur ausgewertet, wenn die direkte Gegenstelle
	 * (REMOTE_ADDR) als vertrauenswürdiger Proxy eingetragen ist.
	 *
	 * @return string
	 */
	public static function get() {
		if ( null !== self::$ip ) {
			return self::$ip;
		}

		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? self::normalize( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$ip     = $remote;
		$source = Settings::get( 'ip_source', 'remote_addr' );

		if ( 'remote_addr' !== $source && '' !== $remote && self::is_trusted_proxy( $remote ) ) {
			$header = array(
				'x_forwarded_for'  => 'HTTP_X_FORWARDED_FOR',
				'cf_connecting_ip' => 'HTTP_CF_CONNECTING_IP',
				'x_real_ip'        => 'HTTP_X_REAL_IP',
			)[ $source ];

			if ( ! empty( $_SERVER[ $header ] ) ) {
				$raw = (string) wp_unslash( $_SERVER[ $header ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
				if ( 'HTTP_X_FORWARDED_FOR' === $header ) {
					// Von rechts lesen: erster Eintrag, der kein vertrauenswürdiger Proxy ist.
					$parts = array_reverse( array_map( 'trim', explode( ',', $raw ) ) );
					foreach ( $parts as $candidate ) {
						$candidate = self::normalize( $candidate );
						if ( '' === $candidate ) {
							break;
						}
						$ip = $candidate;
						if ( ! self::is_trusted_proxy( $candidate ) ) {
							break;
						}
					}
				} else {
					$candidate = self::normalize( $raw );
					if ( '' !== $candidate ) {
						$ip = $candidate;
					}
				}
			}
		}

		self::$ip = '' !== $ip ? $ip : '0.0.0.0';
		return self::$ip;
	}

	/**
	 * Hat eine fremde Webseite diese Anfrage im Browser des Besuchers ausgelöst?
	 *
	 * Browser setzen Sec-Fetch-Site (Forbidden Header, per Seiten-JS nicht fälschbar); Werkzeuge wie curl nicht.
	 * Solche Anfragen dürfen nie eine IP sperren (sonst sperrt eine fremde Seite per Bild-Tag Team und Kunden aus).
	 *
	 * @return bool
	 */
	public static function fremd_ausgeloest() {
		return 'cross-site' === strtolower( isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? (string) $_SERVER['HTTP_SEC_FETCH_SITE'] : '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
	}

	/**
	 * Hat der Browser die Anfrage von einer anderen Seite oder Subdomain gesendet (cross-site oder same-site)?
	 * Der Header ist für Werkzeuge frei wählbar: darum nur für getrennte Zähler mit höherer Schwelle, nie als Freibrief.
	 *
	 * @return bool
	 */
	public static function seite_fremd() {
		return in_array( strtolower( isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? (string) $_SERVER['HTTP_SEC_FETCH_SITE'] : '' ), array( 'cross-site', 'same-site' ), true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
	}

	/**
	 * Nur für Tests / CLI.
	 *
	 * @param string|null $ip IP.
	 */
	public static function set_for_testing( $ip ) {
		self::$ip = $ip;
	}

	/**
	 * Validiert und normalisiert eine IP (IPv4-mapped IPv6 → IPv4).
	 *
	 * @param string $ip Roh-IP.
	 * @return string Leerstring bei ungültiger IP.
	 */
	public static function normalize( $ip ) {
		$ip = trim( (string) $ip );
		// Port bei IPv4 ("1.2.3.4:5678") bzw. Klammern bei IPv6 entfernen.
		if ( preg_match( '/^\[([0-9a-f:.]+)\](?::\d+)?$/i', $ip, $m ) ) {
			$ip = $m[1];
		} elseif ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $ip, $m ) ) {
			$ip = $m[1];
		}
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return '';
		}
		if ( 16 === strlen( $bin ) && 0 === strncmp( $bin, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) ) {
			return inet_ntop( substr( $bin, 12 ) );
		}
		return inet_ntop( $bin );
	}

	/**
	 * Gültige IP oder CIDR?
	 *
	 * @param string $value Wert.
	 * @return bool
	 */
	public static function is_valid_ip_or_cidr( $value ) {
		$value = trim( (string) $value );
		if ( false !== strpos( $value, '/' ) ) {
			list( $net, $bits ) = explode( '/', $value, 2 );
			if ( '' === self::normalize( $net ) || ! ctype_digit( $bits ) ) {
				return false;
			}
			$max = false !== strpos( self::normalize( $net ), ':' ) ? 128 : 32;
			return (int) $bits >= 0 && (int) $bits <= $max;
		}
		return '' !== self::normalize( $value );
	}

	/**
	 * Prüft einen Listeneintrag (Allowlist, Proxys). Leerer Text = in Ordnung.
	 *
	 * Nie erlaubt: ungültige Einträge und alle Adressen (/0). Streng (Allowlist) zusätzlich: IPv4 größer als /16, IPv6 größer als /32.
	 *
	 * @param string $entry  IP oder CIDR.
	 * @param bool   $strict Allowlist-Regeln anwenden.
	 * @return string Fehlertext oder ''.
	 */
	public static function list_error( $entry, $strict = true ) {
		$entry = trim( (string) $entry );
		if ( ! self::is_valid_ip_or_cidr( $entry ) ) {
			return 'ungültig';
		}
		if ( false === strpos( $entry, '/' ) ) {
			return '';
		}
		$bits = (int) substr( $entry, strpos( $entry, '/' ) + 1 );
		if ( 0 === $bits ) {
			return 'würde alle Adressen umfassen';
		}
		$v6 = false !== strpos( (string) self::normalize( substr( $entry, 0, strpos( $entry, '/' ) ) ), ':' );
		if ( $strict && $bits < ( $v6 ? 32 : 16 ) ) {
			return 'zu großer Bereich (erlaubt: IPv4 ab /16, IPv6 ab /32)';
		}
		return '';
	}

	/**
	 * Alle Fehler eines Listentexts (Kommentare mit # werden ignoriert).
	 *
	 * @param string $text   Zeilentext.
	 * @param bool   $strict Allowlist-Regeln anwenden.
	 * @return string[] „Eintrag: Grund“.
	 */
	public static function list_errors( $text, $strict = true ) {
		$out = array();
		foreach ( Settings::split_lines( $text ) as $entry ) {
			$e = self::list_error( $entry, $strict );
			if ( '' !== $e ) {
				$out[] = $entry . ': ' . $e;
			}
		}
		return $out;
	}

	/**
	 * Einträge, die nie wirken dürfen (/0), aus einer gespeicherten Liste entfernen (Altwerte aus früheren Versionen).
	 *
	 * @param string[] $lines Einträge.
	 * @return string[]
	 */
	private static function without_open_nets( array $lines ) {
		return array_values(
			array_filter(
				$lines,
				static function ( $e ) {
					return '' === self::list_error( $e, false );
				}
			)
		);
	}

	/**
	 * Kann „Meine IP zur Allowlist“ sicher ausgeführt werden? Leerer Text = ja.
	 *
	 * Hinter einem nicht eingestellten Proxy/CDN wäre die erkannte IP die des Proxys: die Allowlist würde die Firewall für alle öffnen.
	 *
	 * @return string Hinweis oder ''.
	 */
	public static function self_allow_problem() {
		$ip = self::get();
		if ( '' === $ip || '0.0.0.0' === $ip || '::' === $ip ) {
			return 'Ihre IP konnte nicht erkannt werden.';
		}
		$header = self::unconfigured_proxy_header();
		if ( null !== $header ) {
			return 'Proxy/CDN erkannt (' . $header . '): erst die IP-Quelle einstellen, sonst würde die Allowlist die Firewall für alle Besucher öffnen.';
		}
		return '';
	}

	/**
	 * Liegt $ip in $cidr (oder ist gleich einer Einzel-IP)?
	 *
	 * @param string $ip   IP.
	 * @param string $cidr IP oder CIDR.
	 * @return bool
	 */
	public static function in_range( $ip, $cidr ) {
		$ip   = self::normalize( $ip );
		$cidr = trim( (string) $cidr );
		if ( '' === $ip || '' === $cidr ) {
			return false;
		}
		if ( false === strpos( $cidr, '/' ) ) {
			return self::normalize( $cidr ) === $ip;
		}
		list( $net, $bits ) = explode( '/', $cidr, 2 );
		$net = self::normalize( $net );
		if ( '' === $net || ! ctype_digit( $bits ) ) {
			return false;
		}
		$ip_bin  = inet_pton( $ip );
		$net_bin = inet_pton( $net );
		if ( strlen( $ip_bin ) !== strlen( $net_bin ) ) {
			return false;
		}
		$bits  = (int) $bits;
		$bytes = intdiv( $bits, 8 );
		$rest  = $bits % 8;
		if ( $bits > strlen( $ip_bin ) * 8 ) {
			return false;
		}
		if ( $bytes > 0 && 0 !== strncmp( $ip_bin, $net_bin, $bytes ) ) {
			return false;
		}
		if ( 0 === $rest ) {
			return true;
		}
		$mask = ( 0xff << ( 8 - $rest ) ) & 0xff;
		return ( ord( $ip_bin[ $bytes ] ) & $mask ) === ( ord( $net_bin[ $bytes ] ) & $mask );
	}

	/**
	 * Treffer in einer Liste von IPs/CIDRs?
	 *
	 * @param string   $ip   IP.
	 * @param string[] $list Liste.
	 * @return bool
	 */
	public static function in_list( $ip, array $list ) {
		foreach ( $list as $entry ) {
			if ( self::in_range( $ip, $entry ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Ist die IP ein vertrauenswürdiger Proxy?
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	public static function is_trusted_proxy( $ip ) {
		return self::in_list( $ip, self::without_open_nets( Settings::lines( 'trusted_proxies' ) ) );
	}

	/**
	 * Erkennt eine Reverse-Proxy-/CDN-Konstellation, die noch nicht konfiguriert ist.
	 * In dem Fall hätten alle Besucher dieselbe IP – Sperren würden alle treffen.
	 *
	 * @return string|null Name des gefundenen Headers oder null.
	 */
	public static function unconfigured_proxy_header() {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? self::normalize( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		if ( '' === $remote ) {
			return null;
		}
		$source = Settings::get( 'ip_source' );
		if ( 'remote_addr' !== $source && self::is_trusted_proxy( $remote ) ) {
			return null;
		}
		foreach ( array( 'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP', 'HTTP_X_FORWARDED_FOR' => 'X-Forwarded-For', 'HTTP_X_REAL_IP' => 'X-Real-IP' ) as $key => $label ) {
			if ( ! empty( $_SERVER[ $key ] ) ) {
				return $label;
			}
		}
		return null;
	}

	/**
	 * Steht die IP auf der Allowlist?
	 *
	 * @param string|null $ip IP (Standard: aktuelle).
	 * @return bool
	 */
	public static function is_allowlisted( $ip = null ) {
		$ip = null === $ip ? self::get() : $ip;
		return (bool) apply_filters( 'fgs_ip_allowlisted', self::in_list( $ip, self::without_open_nets( Settings::lines( 'ip_allowlist' ) ) ), $ip );
	}
}
