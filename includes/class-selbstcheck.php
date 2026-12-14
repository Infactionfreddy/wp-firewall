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
	 * @param array $opts konten (Rolle => Anzahl, optional), loader (bool: Frühstart-Loader installiert), config (string|null: Inhalt der wp-config.php; wird nur nach dem Namen der Notaus-Konstante durchsucht).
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
		if ( isset( $opts['konten'] ) ) {
			$rows[] = self::konten_zeile( (array) $opts['konten'] );
		}
		return $rows;
	}

	/**
	 * Konten, die ein Backend-Recht haben (z. B. edit_shop_orders), aber keines der freien Rechte der Kunden-Regeln K1/K2.
	 * Reine Rechnung (testbar); Kunden und Abonnenten (nur „read“) zählen nicht.
	 *
	 * @param array[] $users Je Konto roles (Rollen-Schlüssel) und caps (Recht => bool).
	 * @param string[] $frei Freie Rechte (Klassenregeln::frei_caps()).
	 * @return int[] Rolle => Anzahl.
	 */
	public static function konten_ohne_backend_recht( array $users, array $frei ) {
		$out = array();
		foreach ( $users as $u ) {
			$caps = (array) ( $u['caps'] ?? array() );
			$rol  = (array) ( $u['roles'] ?? array() );
			foreach ( $frei as $f ) {
				if ( ! empty( $caps[ $f ] ) ) {
					continue 2;
				}
			}
			$eigene = false;
			foreach ( $caps as $cap => $ok ) {
				if ( $ok && ! in_array( (string) $cap, array_merge( $rol, array( 'read', 'level_0' ) ), true ) ) {
					$eigene = true;
					break;
				}
			}
			if ( $eigene ) {
				$name = $rol ? (string) reset( $rol ) : '(ohne Rolle)';
				$out[ $name ] = ( $out[ $name ] ?? 0 ) + 1;
			}
		}
		arsort( $out );
		return $out;
	}

	/**
	 * Zeile für den Scharf-Check (nur Zahl und Rollennamen).
	 *
	 * @param int[] $rollen Rolle => Anzahl.
	 * @return array [ 'ok'|'warn', Text ]
	 */
	public static function konten_zeile( array $rollen ) {
		$n = array_sum( $rollen );
		if ( ! $n ) {
			return array( 'ok', 'Keine Konten mit Backend-Recht ohne die freien Rechte der Kunden-Regeln K1/K2.' );
		}
		$t = array();
		foreach ( $rollen as $r => $c ) {
			$t[] = $r . ' ' . $c;
		}
		return array( 'warn', sprintf( '%d Konten ohne Backend-Recht (z. B. nur edit_shop_orders), die im Schutzmodus von den Kunden-Regeln K1/K2 betroffen wären (Rollen: %s). Rechte über den Filter fgs_klassen_frei_caps freigeben oder Rolle anpassen.', $n, implode( ', ', $t ) ) );
	}

	/**
	 * Konten sammeln (höchstens 500, nur Rollen und Rechte, keine Namen oder Mailadressen).
	 *
	 * @return int[] Rolle => Anzahl.
	 */
	public static function konten_sammeln() {
		$users = array();
		foreach ( get_users( array( 'number' => 500, 'fields' => 'ID' ) ) as $id ) {
			$u = get_userdata( (int) $id );
			if ( $u ) {
				$users[] = array( 'roles' => array_values( (array) $u->roles ), 'caps' => (array) $u->allcaps );
			}
		}
		return self::konten_ohne_backend_recht( $users, Klassenregeln::frei_caps() );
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
			'konten' => self::konten_sammeln(),
			'config' => is_readable( $cfg ) ? (string) file_get_contents( $cfg ) : null, // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		);
	}

	/**
	 * Gesundheitskarte: Zeilen [ 'ok'|'warn'|'bad', Text ] aus gesammelten Werten (testbar ohne WordPress-Umgebung).
	 *
	 * @param array $d tabellen (name => vorhanden), loader, letzter_lauf, cron (Zeit oder false), ext_cache, zaehler (Zeilen), messung (optional: n, avg, max).
	 * @return array[]
	 */
	public static function gesundheit( array $d ) {
		$rows = array();
		$seit = Blocklist::fehler_seit();
		$rows[] = $seit > 0 ? array( 'bad', 'Sperrliste nicht erreichbar seit ' . wp_date( 'd.m. H:i', $seit ) . ' – die Seite läuft ohne IP-Sperren weiter. Tabelle prüfen bzw. Plugin neu aktivieren.' ) : array( 'ok', 'Sperrliste erreichbar.' );
		foreach ( (array) ( $d['tabellen'] ?? array() ) as $name => $da ) {
			$rows[] = $da ? array( 'ok', 'Tabelle ' . $name . ' vorhanden.' ) : array( 'bad', 'Tabelle ' . $name . ' fehlt (Plugin neu aktivieren).' );
		}
		$rows[] = ! empty( $d['loader'] ) ? array( 'ok', 'Frühstart-Loader vorhanden.' ) : array( 'warn', 'Frühstart-Loader fehlt: die Firewall läuft erst nach anderen Plugins.' );
		$lauf   = (int) ( $d['letzter_lauf'] ?? 0 );
		$rows[] = ( $lauf > 0 && time() - $lauf < 3 * DAY_IN_SECONDS ) ? array( 'ok', 'Wartungslauf zuletzt vor ' . human_time_diff( $lauf, time() ) . '.' ) : array( 'warn', 'Wartungslauf (Protokoll aufräumen) lief seit über 3 Tagen nicht.' );
		$rows[] = ! empty( $d['cron'] ) ? array( 'ok', 'Geplante Wartung (Cron) eingetragen.' ) : array( 'warn', 'Geplante Wartung (Cron) fehlt oder ist aus; das Protokoll wird nur beim Aufrufen des Backends aufgeräumt.' );
		$rows[] = ! empty( $d['ext_cache'] ) ? array( 'ok', 'Objekt-Cache aktiv: Mengenzähler laufen ohne Datenbank.' ) : array( 'ok', 'Kein Objekt-Cache: Zähler laufen über die Datenbank (für kleine und mittlere Shops ausreichend).' );
		$z      = (int) ( $d['zaehler'] ?? 0 );
		$rows[] = $z > 100000 ? array( 'warn', 'Zähler-Tabelle ist groß (' . $z . ' Zeilen). Ein Objekt-Cache oder ein kürzeres Fenster entlastet sie.' ) : array( 'ok', 'Zähler-Tabelle klein (' . $z . ' Zeilen).' );
		$m = (array) ( $d['messung'] ?? array() );
		if ( ! empty( $m['n'] ) ) {
			$rows[] = array( ( $m['avg'] ?? 0 ) > 50 ? 'warn' : 'ok', sprintf( 'Laufzeit der Prüfung je Anfrage: Ø %.1f ms, Maximum %.1f ms (Stichprobe, %d Messungen).', $m['avg'], $m['max'], $m['n'] ) );
		}
		$f = get_option( 'fgs_fehler' );
		if ( is_array( $f ) && ! empty( $f['zeit'] ) && time() - (int) $f['zeit'] < 7 * DAY_IN_SECONDS ) {
			$rows[] = array( 'bad', 'Interner Fehler am ' . wp_date( 'd.m. H:i', (int) $f['zeit'] ) . ': ' . esc_html( (string) $f['text'] ) . ' – die Anfrage lief ohne Prüfung weiter.' );
		}
		return $rows;
	}

	/**
	 * Werte für gesundheit() aus der laufenden Installation.
	 *
	 * @return array
	 */
	public static function gesundheit_umgebung() {
		global $wpdb;
		$tabellen = array();
		foreach ( array( 'fgs_log', 'fgs_blocks', 'fgs_counters' ) as $t ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$tabellen[ $t ] = (bool) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $wpdb->prefix . $t ) ) );
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$zaehler = $tabellen['fgs_counters'] ? (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}fgs_counters" ) : 0;
		return array(
			'tabellen'     => $tabellen,
			'loader'       => defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/' . Admin::LOADER ),
			'letzter_lauf' => (int) get_option( 'fgs_last_prune', 0 ),
			'cron'         => wp_next_scheduled( 'fgs_daily_maintenance' ),
			'ext_cache'    => function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache(),
			'zaehler'      => $zaehler,
			'messung'      => (array) get_option( 'fgs_messung', array() ),
		);
	}

	/**
	 * Laufzeit einer Prüfung (ms) in der Stichprobe festhalten: Anzahl, gleitender Mittelwert, Maximum. Nur ein Optionswert, selten geschrieben.
	 *
	 * @param float $ms     Dauer.
	 * @param bool  $sample In die Stichprobe aufnehmen?
	 */
	public static function messwert( $ms, $sample ) {
		if ( ! $sample ) {
			return;
		}
		$m = (array) get_option( 'fgs_messung', array() );
		$n = (int) ( $m['n'] ?? 0 );
		update_option(
			'fgs_messung',
			array(
				'n'   => $n + 1,
				'avg' => ( (float) ( $m['avg'] ?? 0 ) * $n + $ms ) / ( $n + 1 ),
				'max' => max( (float) ( $m['max'] ?? 0 ), (float) $ms ),
			),
			false
		);
	}

	/**
	 * Internen Fehler vermerken (ohne IP) und höchstens einmal je Tag den Admin per Mail informieren (ohne IP im Betreff).
	 *
	 * @param string $text Kurztext, ohne personenbezogene Daten.
	 */
	public static function fehler_melden( $text ) {
		$text = Datenschutz::safe_text( preg_replace( '/\b\d{1,3}(?:\.\d{1,3}){3}\b/', '', (string) $text ), 120 );
		// Drossel: bei einem Fehler-Sturm höchstens alle 5 Minuten schreiben (Option + Protokoll), nicht bei jeder Anfrage.
		if ( ! get_transient( 'fgs_fehler_t' ) ) {
			set_transient( 'fgs_fehler_t', 1, 5 * MINUTE_IN_SECONDS );
			update_option( 'fgs_fehler', array( 'zeit' => time(), 'text' => $text ), false );
			self::fehler_protokoll( $text );
		}
		if ( get_transient( 'fgs_fehler_mail' ) ) {
			return;
		}
		self::fehler_mail( $text );
	}

	/**
	 * Fehler ins Protokoll (ein defektes Protokoll darf nie selbst zum Fehler werden).
	 *
	 * @param string $text Text.
	 */
	private static function fehler_protokoll( $text ) {
		try {
			Log::add( 'interner_fehler', 'Interner Fehler: ' . $text, array( 'severity' => Log::CRITICAL, 'user_id' => 0 ) );
		} catch ( \Throwable $e ) {
			unset( $e ); // Protokoll selbst defekt: der Vermerk in der Option und die Mail genügen.
		}
	}

	/**
	 * Admin-Mail, höchstens einmal je Tag.
	 *
	 * @param string $text Text.
	 */
	private static function fehler_mail( $text ) {
		set_transient( 'fgs_fehler_mail', 1, DAY_IN_SECONDS );
		$to = (string) get_option( 'admin_email' );
		if ( '' !== $to && function_exists( 'wp_mail' ) ) {
			wp_mail( $to, 'WP Firewall: interner Fehler', "Die Firewall hat einen internen Fehler abgefangen und die Anfrage ohne Prüfung weiterlaufen lassen (Regel-Engine-Fehler blockieren dagegen).\n\nFehler: " . $text . "\n\nDetails im Backend unter Sicherheit > Übersicht (Gesundheit) und im Protokoll. Diese Mail kommt höchstens einmal am Tag." );
		}
	}
}
