<?php
/**
 * IP-Sperrliste (temporär & permanent, Einzel-IPs und CIDR-Bereiche) und Zähler.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Blocklist.
 */
class Blocklist {

	/**
	 * Ist die IP gesperrt? Liefert die Sperre oder null.
	 *
	 * @param string $ip IP.
	 * @return array|null
	 */
	public static function find( $ip ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_blocks';
		$now   = time();

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row(
			$wpdb->prepare( "SELECT * FROM {$table} WHERE ip = %s AND is_range = 0 AND (expires = 0 OR expires > %d) ORDER BY expires = 0 DESC, expires DESC LIMIT 1", $ip, $now ),
			ARRAY_A
		);
		if ( ! $row && '' === (string) $wpdb->last_error ) {
			foreach ( self::ranges( $wpdb, $table, $now ) as $range ) {
				if ( IP::in_range( $ip, $range['ip'] ) ) {
					$row = $range;
					break;
				}
			}
		}
		// phpcs:enable
		// Tabelle fehlt oder DB-Fehler: fail-open (Seite läuft weiter), aber mit Vermerk für Gesundheitskarte und Widget.
		self::fehler_vermerken( '' !== (string) $wpdb->last_error );
		$wpdb->suppress_errors( $suppress );

		return $row ? $row : null;
	}

	/**
	 * Aktive Bereichssperren: Objekt-Cache, sonst die Option (5 Minuten), sonst Datenbank. Die Option ersetzt den flüchtigen Cache ohne persistenten Objekt-Cache.
	 *
	 * @param \wpdb $wpdb  Datenbank.
	 * @param string $table Tabelle.
	 * @param int    $now   Jetzt.
	 * @return array
	 */
	private static function ranges( $wpdb, $table, $now ) {
		$ranges = wp_cache_get( 'ranges', 'fgs' );
		if ( false !== $ranges ) {
			return (array) $ranges;
		}
		$opt = get_option( 'fgs_ranges' );
		if ( is_array( $opt ) && isset( $opt['t'], $opt['rows'] ) && (int) $opt['t'] > $now - 300 ) {
			$rows = array_values(
				array_filter(
					(array) $opt['rows'],
					static function ( $r ) use ( $now ) {
						return 0 === (int) $r['expires'] || (int) $r['expires'] > $now;
					}
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE is_range = 1 AND (expires = 0 OR expires > %d) LIMIT 500", $now ), ARRAY_A );
			if ( '' === (string) $wpdb->last_error ) {
				update_option( 'fgs_ranges', array( 't' => $now, 'rows' => $rows ), true );
			}
		}
		wp_cache_set( 'ranges', $rows, 'fgs', 300 );
		return $rows;
	}

	/**
	 * Gespeicherte Bereichssperren verwerfen (nach Änderungen).
	 */
	private static function ranges_verwerfen() {
		wp_cache_delete( 'ranges', 'fgs' );
		delete_option( 'fgs_ranges' );
	}

	/**
	 * DB-Fehler der Sperrliste vermerken bzw. aufheben.
	 *
	 * @param bool $fehler Fehler aufgetreten?
	 */
	private static function fehler_vermerken( $fehler ) {
		$alt = (int) get_option( 'fgs_blocklist_fehler', 0 );
		if ( $fehler && ! $alt ) {
			update_option( 'fgs_blocklist_fehler', time(), true );
		} elseif ( ! $fehler && $alt ) {
			update_option( 'fgs_blocklist_fehler', 0, true );
		}
	}

	/**
	 * Seit wann ist die Sperrliste nicht erreichbar? 0 = kein Fehler.
	 *
	 * @return int
	 */
	public static function fehler_seit() {
		return (int) get_option( 'fgs_blocklist_fehler', 0 );
	}

	/**
	 * Zähler im persistenten Objekt-Cache führen? Nur flüchtige Mengenzähler; Sperren und Anmelde-Zähler bleiben in der Tabelle.
	 *
	 * @param string $key Zählername.
	 * @return bool
	 */
	private static function cache_zaehler( $key ) {
		return function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() && function_exists( 'wp_cache_incr' ) && (bool) preg_match( '/^(?:rl:|waf:|wafx:|wb:|nf:|learn:)/', $key );
	}

	/**
	 * IP/Bereich sperren.
	 *
	 * @param string $ip       IP oder CIDR.
	 * @param string $reason   Grund-Schlüssel.
	 * @param int    $duration Sekunden, 0 = permanent.
	 * @param string $note     Notiz.
	 * @return bool
	 */
	public static function add( $ip, $reason = 'manual', $duration = 0, $note = '' ) {
		global $wpdb;
		$ip = trim( (string) $ip );
		if ( ! IP::is_valid_ip_or_cidr( $ip ) ) {
			return false;
		}
		$is_range = false !== strpos( $ip, '/' );
		if ( ! $is_range ) {
			$ip = IP::normalize( $ip );
		}

		// Niemals Allowlist-, Loopback- oder Server-IPs sperren (sonst Selbstaussperrung hinter lokalem Proxy/Cron).
		if ( ! $is_range && ( IP::is_allowlisted( $ip ) || self::is_protected( $ip ) ) ) {
			return false;
		}

		$table   = $wpdb->prefix . 'fgs_blocks';
		$expires = $duration > 0 ? time() + (int) $duration : 0;

		// Bestehende aktive Einzel-Sperre verlängern statt duplizieren.
		$existing = $is_range ? null : self::find( $ip );
		if ( $existing && ! (int) $existing['is_range'] ) {
			if ( 0 === (int) $existing['expires'] ) {
				return true;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->update(
				$table,
				array(
					'expires' => $expires,
					'reason'  => $reason,
				),
				array( 'id' => $existing['id'] )
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->insert(
				$table,
				array(
					'ip'       => $ip,
					'is_range' => $is_range ? 1 : 0,
					'reason'   => substr( sanitize_key( $reason ), 0, 40 ),
					'note'     => mb_substr( sanitize_text_field( $note ), 0, 255 ),
					'created'  => time(),
					'expires'  => $expires,
				)
			);
		}
		self::ranges_verwerfen();

		Log::add(
			'ip_blocked',
			sprintf( '%s gesperrt (%s%s)', $ip, $reason, $duration ? ', ' . human_time_diff( time(), $expires ) : ', permanent' ),
			array(
				'severity' => Log::WARNING,
				'user_id'  => 0,
				'data'     => array( 'target' => $ip ),
			)
		);
		do_action( 'fgs_ip_blocked', $ip, $reason, $duration );
		return true;
	}

	/**
	 * Geschützte Adressen: Loopback, Server-eigene IP, ungültige Platzhalter.
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	public static function is_protected( $ip ) {
		$ip = IP::normalize( $ip );
		if ( '' === $ip || '0.0.0.0' === $ip || '::' === $ip ) {
			return true;
		}
		if ( IP::in_range( $ip, '127.0.0.0/8' ) || '::1' === $ip ) {
			return (bool) apply_filters( 'fgs_protect_loopback', true );
		}
		$server = isset( $_SERVER['SERVER_ADDR'] ) ? IP::normalize( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		return '' !== $server && $server === $ip;
	}

	/**
	 * Sperre aufheben.
	 *
	 * @param int $id Datensatz.
	 */
	public static function remove( $id ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_blocks';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT ip FROM {$table} WHERE id = %d", $id ), ARRAY_A );
		if ( $row ) {
			$wpdb->delete( $table, array( 'id' => (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			self::ranges_verwerfen();
			Log::add( 'ip_unblocked', $row['ip'] . ' entsperrt' );
		}
	}

	/**
	 * Alle Sperren einer IP entfernen (z. B. nach erfolgreicher Anmeldung eines Admins).
	 *
	 * @param string $ip IP.
	 */
	public static function remove_ip( $ip ) {
		global $wpdb;
		$wpdb->delete( $wpdb->prefix . 'fgs_blocks', array( 'ip' => $ip, 'is_range' => 0 ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Treffer zählen.
	 *
	 * @param int $id Datensatz.
	 */
	public static function hit( $id ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_blocks';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET hits = hits + 1 WHERE id = %d", $id ) );
	}

	/**
	 * Aktive Sperren auflisten.
	 *
	 * @return array
	 */
	public static function active() {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_blocks';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE expires = 0 OR expires > %d ORDER BY created DESC LIMIT 500", time() ), ARRAY_A );
	}

	/**
	 * Atomarer Zähler mit festem Zeitfenster (eine Query pro Aufruf).
	 *
	 * @param string $key    Zählername.
	 * @param int    $window Fenster in Sekunden.
	 * @return int Aktueller Stand.
	 */
	public static function increment( $key, $window ) {
		if ( self::cache_zaehler( $key ) ) {
			wp_cache_add( $key, 0, 'fgs_cnt', (int) $window );
			$n = wp_cache_incr( $key, 1, 'fgs_cnt' );
			if ( false !== $n ) {
				return (int) $n;
			}
		}
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_counters';
		// nosemgrep: php.lang.security.weak-crypto.weak-crypto -- Schlüssel-Hash für den Zähler, kein Geheimnis
		$ckey  = sha1( $key );
		$now   = time();

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (ckey, cnt, expires) VALUES (%s, 1, %d)
				 ON DUPLICATE KEY UPDATE cnt = IF(expires < %d, 1, cnt + 1), expires = IF(expires < %d, VALUES(expires), expires)",
				$ckey,
				$now + (int) $window,
				$now,
				$now
			)
		);
		$count = (int) $wpdb->get_var( $wpdb->prepare( "SELECT cnt FROM {$table} WHERE ckey = %s", $ckey ) );
		// phpcs:enable
		$wpdb->suppress_errors( $suppress );
		return $count;
	}

	/**
	 * Atomare Einmal-Verwendung (z. B. TOTP-Zeitschritt, Backup-Code, WebAuthn-Challenge).
	 * Gibt nur für den ersten von mehreren gleichzeitigen Aufrufen true zurück.
	 *
	 * @param string $key Schlüssel.
	 * @param int    $ttl Gültigkeit der Sperre in Sekunden.
	 * @return bool
	 */
	public static function claim( $key, $ttl ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_counters';
		// nosemgrep: php.lang.security.weak-crypto.weak-crypto -- Schlüssel-Hash für den Zähler, kein Geheimnis
		$ckey  = sha1( 'claim|' . $key );
		$now   = time();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE ckey = %s AND expires < %d", $ckey, $now ) );
		$inserted = $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$table} (ckey, cnt, expires) VALUES (%s, 1, %d)", $ckey, $now + (int) $ttl ) );
		// phpcs:enable
		return 1 === (int) $inserted;
	}

	/**
	 * Zählerstand lesen (ohne Erhöhen).
	 *
	 * @param string $key Zählername.
	 * @return int
	 */
	public static function count( $key ) {
		if ( self::cache_zaehler( $key ) ) {
			return (int) wp_cache_get( $key, 'fgs_cnt' );
		}
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_counters';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT cnt FROM {$table} WHERE ckey = %s AND expires >= %d", sha1( $key ), time() ) ); // nosemgrep: php.lang.security.weak-crypto.weak-crypto -- Schlüssel-Hash, kein Geheimnis
	}

	/**
	 * Zähler zurücksetzen.
	 *
	 * @param string $key Zählername.
	 */
	public static function reset( $key ) {
		if ( self::cache_zaehler( $key ) ) {
			wp_cache_delete( $key, 'fgs_cnt' );
			return;
		}
		global $wpdb;
		// nosemgrep: php.lang.security.weak-crypto.weak-crypto -- Schlüssel-Hash für den Zähler, kein Geheimnis
		$wpdb->delete( $wpdb->prefix . 'fgs_counters', array( 'ckey' => sha1( $key ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Abgelaufene Zähler und Sperren aufräumen.
	 */
	public static function cleanup() {
		global $wpdb;
		$now = time();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}fgs_counters WHERE expires < %d", $now ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}fgs_blocks WHERE expires > 0 AND expires < %d", $now - DAY_IN_SECONDS ) );
		// phpcs:enable
		self::ranges_verwerfen();
	}
}
