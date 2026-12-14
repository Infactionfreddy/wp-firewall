<?php
/**
 * Audit- und Sicherheitsprotokoll.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Log.
 */
class Log {

	const PRIVACY_PAGE = 200;

	const INFO     = 1;
	const WARNING  = 2;
	const CRITICAL = 3;

	/**
	 * Lesbare Event-Bezeichnungen.
	 *
	 * @return array
	 */
	public static function labels() {
		return array(
			'login_success'      => 'Anmeldung erfolgreich',
			'login_failed'       => 'Anmeldung fehlgeschlagen',
			'login_lockout'      => 'IP nach Fehlversuchen gesperrt',
			'login_unlock'       => 'Anmeldesperre aufgehoben',
			'login_passkey_only' => 'Passwort bei Passkey-Konto abgewiesen',
			'login_blocked_user' => 'Gesperrter Benutzername versucht',
			'tfa_challenge'      => '2FA angefordert',
			'tfa_success'        => '2FA bestanden',
			'tfa_failed'         => '2FA fehlgeschlagen',
			'tfa_enabled'        => '2FA eingerichtet',
			'tfa_disabled'       => '2FA entfernt',
			'tfa_reset'          => '2FA durch Admin zurückgesetzt',
			'tfa_locked'         => '2FA-Codes für Konto gesperrt',
			'backup_code_used'   => 'Backup-Code verwendet',
			'passkey_added'      => 'Passkey hinzugefügt',
			'passkey_removed'    => 'Passkey entfernt',
			'passkey_login'      => 'Passkey-Anmeldung',
			'passkey_failed'     => 'Passkey-Prüfung fehlgeschlagen',
			'waf_block'          => 'Firewall: Anfrage blockiert',
			'waf_learn'          => 'Firewall (Lernmodus): Treffer',
			'login_konto_bremse' => 'Konto-Bremse bei Fehlversuchen',
			'pw_limit'           => 'Passwort-vergessen-Grenze erreicht',
			'konto_auffaellig'   => 'Konto löst wiederholt Firewall-Regeln aus',
			'interner_fehler'    => 'Interner Fehler der Firewall',
			'klasse_learn'       => 'Benutzerart-Regel würde blockieren',
			'klasse_block'       => 'Benutzerart-Regel blockiert',
			'admin_aktion'       => 'Admin-Aktion',
			'ip_blocked'         => 'IP gesperrt',
			'ip_unblocked'       => 'IP entsperrt',
			'rate_limit'         => 'Rate-Limit überschritten',
			'notfound_flood'     => '404-Flut erkannt',
			'xmlrpc_blocked'     => 'XML-RPC blockiert',
			'user_enum_blocked'  => 'Benutzer-Enumeration blockiert',
			'settings_changed'   => 'Einstellungen geändert',
			'role_changed'       => 'Benutzerrolle geändert',
			'user_created'       => 'Benutzer angelegt',
			'user_deleted'       => 'Benutzer gelöscht',
			'plugin_activated'   => 'Plugin aktiviert',
			'plugin_deactivated' => 'Plugin deaktiviert',
			'password_reset'     => 'Passwort zurückgesetzt',
			'htaccess_baseline'  => '.htaccess-Referenz angelegt',
			'htaccess_auto'      => '.htaccess automatisch freigegeben',
			'htaccess_changed'   => '.htaccess verändert',
			'htaccess_accepted'  => '.htaccess freigegeben',
			'htaccess_restored'  => '.htaccess wiederhergestellt',
			'htaccess_rollback'  => '.htaccess-Rollback',
			'update_verified'    => 'Update-Signatur geprüft',
			'update_rejected'    => 'Update-Paket abgelehnt',
		);
	}

	/**
	 * Benutzerart zur Auswertung: gast, kunde, admin. Vor dem Laden von WordPress (Firewall im Loader) ist nur
	 * ein Anmelde-Cookie sichtbar, dann „angemeldet“ (Kunde oder Admin nicht unterscheidbar).
	 *
	 * @param int $user_id Benutzer-ID, 0 = nicht angemeldet.
	 * @return string
	 */
	public static function klasse( $user_id ) {
		$user_id = (int) $user_id;
		if ( $user_id > 0 ) {
			if ( function_exists( 'user_can' ) ) {
				return ( user_can( $user_id, 'manage_options' ) || ( function_exists( 'is_super_admin' ) && is_super_admin( $user_id ) ) ) ? 'admin' : 'kunde';
			}
			return 'angemeldet';
		}
		foreach ( array_keys( $_COOKIE ) as $name ) {
			if ( 0 === strpos( (string) $name, 'wordpress_logged_in_' ) ) {
				return 'angemeldet';
			}
		}
		return 'gast';
	}

	/**
	 * Eintrag schreiben.
	 *
	 * @param string $event    Event-Schlüssel.
	 * @param string $message  Text.
	 * @param array  $args     severity, user_id, username, data.
	 * @return int Datensatz-ID (0, wenn nichts geschrieben wurde).
	 */
	public static function add( $event, $message = '', array $args = array() ) {
		global $wpdb;

		$args = wp_parse_args(
			$args,
			array(
				'severity' => self::INFO,
				'user_id'  => function_exists( 'get_current_user_id' ) ? get_current_user_id() : 0,
				'username' => '',
				'data'     => null,
			)
		);

		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		$row = array(
			'created'  => time(),
			'event'    => substr( sanitize_key( $event ), 0, 40 ),
			'severity' => (int) $args['severity'],
			'ip'       => IP::get(),
			'user_id'  => (int) $args['user_id'],
			'username' => mb_substr( (string) $args['username'], 0, 60 ),
			'message'  => mb_substr( wp_strip_all_tags( (string) $message ), 0, 255 ),
			'uri'      => Datenschutz::safe_uri( $uri ),
			'data'     => null === $args['data'] ? null : wp_json_encode( $args['data'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR ),
		);
		// Spalte erst schreiben, wenn das Schema-Upgrade gelaufen ist (sonst ginge der ganze Eintrag verloren).
		if ( defined( 'FGS_DB_VERSION' ) && function_exists( 'get_option' ) && get_option( 'fgs_db_version' ) === FGS_DB_VERSION ) {
			$row['klasse'] = self::klasse( (int) $args['user_id'] );
			$row['land']   = Geoip::land( $row['ip'] );
		}

		$suppress = $wpdb->suppress_errors( true );
		$wpdb->insert( $wpdb->prefix . 'fgs_log', $row ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->suppress_errors( $suppress );

		$id = (int) $wpdb->insert_id;

		do_action( 'fgs_logged', $row );
		return $id;
	}

	/**
	 * Text eines Eintrags nachträglich ändern (Zähler „37-mal“).
	 *
	 * @param int    $id      Datensatz.
	 * @param string $message Neuer Text.
	 */
	public static function bump( $id, $message ) {
		global $wpdb;
		$wpdb->update( $wpdb->prefix . 'fgs_log', array( 'message' => mb_substr( wp_strip_all_tags( (string) $message ), 0, 255 ) ), array( 'id' => (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Einträge abrufen.
	 *
	 * @param array $args event, ip, severity, page, per_page.
	 * @return array{rows: array, total: int}
	 */
	public static function query( array $args = array() ) {
		global $wpdb;
		$args = wp_parse_args(
			$args,
			array(
				'event'    => '',
				'ip'       => '',
				'search'   => '',
				'severity' => 0,
				'page'     => 1,
				'per_page' => 50,
			)
		);

		$where  = array( '1=1' );
		$params = array();
		if ( '' !== $args['event'] ) {
			$where[]  = 'event = %s';
			$params[] = $args['event'];
		}
		if ( '' !== $args['ip'] ) {
			$where[]  = 'ip = %s';
			$params[] = $args['ip'];
		}
		if ( '' !== $args['search'] ) {
			$like     = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$where[]  = '(username LIKE %s OR message LIKE %s OR uri LIKE %s OR ip LIKE %s)';
			$params   = array_merge( $params, array( $like, $like, $like, $like ) );
		}
		if ( $args['severity'] > 0 ) {
			$where[]  = 'severity >= %d';
			$params[] = (int) $args['severity'];
		}

		$table = $wpdb->prefix . 'fgs_log';
		$sql   = implode( ' AND ', $where );
		$limit = max( 1, (int) $args['per_page'] );
		$off   = ( max( 1, (int) $args['page'] ) - 1 ) * $limit;

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$sql}";
		$rows_sql  = "SELECT * FROM {$table} WHERE {$sql} ORDER BY id DESC LIMIT %d OFFSET %d";
		// WHERE besteht ausschließlich aus festen Fragmenten mit Platzhaltern; alle Werte laufen über prepare().
		$total = (int) $wpdb->get_var( $params ? $wpdb->prepare( $count_sql, $params ) : $count_sql ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$rows  = $wpdb->get_results( $wpdb->prepare( $rows_sql, array_merge( $params, array( $limit, $off ) ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		// phpcs:enable

		return array(
			'rows'  => $rows ? $rows : array(),
			'total' => $total,
		);
	}

	/**
	 * Zählt Events seit Zeitpunkt.
	 *
	 * @param int $since Unix-Zeit.
	 * @return array event => count
	 */
	public static function counts_since( $since ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_log';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT event, COUNT(*) c FROM {$table} WHERE created >= %d GROUP BY event", $since ), ARRAY_A );
		$out  = array();
		foreach ( (array) $rows as $r ) {
			$out[ $r['event'] ] = (int) $r['c'];
		}
		return $out;
	}

	/**
	 * Top angreifende IPs.
	 *
	 * @param int $since Unix-Zeit.
	 * @param int $limit Anzahl.
	 * @return array
	 */
	public static function top_ips( $since, $limit = 10 ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_log';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT ip, COUNT(*) c FROM {$table} WHERE created >= %d AND severity >= %d AND ip NOT IN ('', '0.0.0.0', '127.0.0.1', '::1') AND event NOT LIKE %s GROUP BY ip ORDER BY c DESC LIMIT %d", $since, self::WARNING, 'htaccess%', $limit ), ARRAY_A );
	}

	/**
	 * Alte Einträge löschen.
	 */
	public static function prune() {
		global $wpdb;
		// Einmalig: der alte Standard 90 Tage wird auf den neuen Standard 30 gesetzt (Datenschutz, Dezember 2026).
		if ( ! get_option( 'fgs_retention_30' ) ) {
			update_option( 'fgs_retention_30', 1, false );
			if ( 90 === (int) Settings::get( 'log_retention_days' ) ) {
				Settings::update( array( 'log_retention_days' => 30 ) );
			}
		}
		$days  = (int) Settings::get( 'log_retention_days', 30 );
		$table = $wpdb->prefix . 'fgs_log';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created < %d", time() - $days * DAY_IN_SECONDS ) );
		self::enforce_cap();
		self::shorten_ips( (int) Settings::get( 'log_ip_shorten_days', 7 ) );
		self::shorten_usernames( (int) Settings::get( 'log_ip_shorten_days', 7 ) );
		update_option( 'fgs_last_prune', time(), false );
	}

	/**
	 * Aufbewahrung auch ohne funktionierenden WP-Cron: bei Adminaufruf aufräumen, wenn der letzte Lauf über 36 Stunden her ist.
	 */
	public static function maybe_prune() {
		if ( time() - (int) get_option( 'fgs_last_prune', 0 ) > 36 * HOUR_IN_SECONDS ) {
			update_option( 'fgs_last_prune', time(), false ); // Sperre gegen gleichzeitige Aufrufe.
			self::prune();
		}
	}

	/**
	 * Benutzernamen älterer Einträge kürzen (m***@…), wie die IP.
	 *
	 * @param int $days Alter in Tagen; 0 = nichts tun.
	 * @param int $max  Höchstzahl verschiedener Namen je Lauf.
	 * @return int Anzahl gekürzter Namen.
	 */
	public static function shorten_usernames( $days, $max = 1000 ) {
		global $wpdb;
		if ( $days < 1 ) {
			return 0;
		}
		$table = $wpdb->prefix . 'fgs_log';
		$cut   = time() - $days * DAY_IN_SECONDS;
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$names = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT username FROM {$table} WHERE created < %d AND username <> '' AND username NOT LIKE %s LIMIT %d", $cut, '%***%', $max ) );
		foreach ( (array) $names as $name ) {
			$mask = Datenschutz::mask_user( $name );
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET username = %s WHERE username = %s AND created < %d", $mask, $name, $cut ) );
			if ( strlen( $name ) >= 3 ) { // Name auch im Meldungstext ersetzen (zu kurze Namen würden fremde Wörter treffen).
				$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET message = REPLACE(message, %s, %s) WHERE created < %d AND message LIKE %s", $name, $mask, $cut, '%' . $wpdb->esc_like( $name ) . '%' ) );
			}
		}
		// phpcs:enable
		return count( (array) $names );
	}

	/**
	 * WordPress-Exporter für Auskunftsersuchen (Einträge zu Benutzername oder Konto).
	 *
	 * @param array $exporters Exporter.
	 * @return array
	 */
	public static function register_exporter( $exporters ) {
		$exporters['fgs-log'] = array(
			'exporter_friendly_name' => 'WP Firewall: Protokoll',
			'callback'               => array( self::class, 'privacy_export' ),
		);
		return $exporters;
	}

	/**
	 * WordPress-Eraser (Benutzername wird anonymisiert, die Zeile bleibt für Zählungen).
	 *
	 * @param array $erasers Eraser.
	 * @return array
	 */
	public static function register_eraser( $erasers ) {
		$erasers['fgs-log'] = array(
			'eraser_friendly_name' => 'WP Firewall: Protokoll',
			'callback'             => array( self::class, 'privacy_erase' ),
		);
		return $erasers;
	}

	/**
	 * Einträge zu einer E-Mail-Adresse (als Benutzername, Konto oder gekürzt nicht auffindbar).
	 *
	 * @param string $email E-Mail.
	 * @return array Zeilen.
	 */
	private static function privacy_rows( $email, $page = 1, $erase = false ) {
		global $wpdb;
		$user = get_user_by( 'email', $email );
		$q    = self::privacy_where( $email, $user ? (string) $user->user_login : '', $user ? (int) $user->ID : 0 );
		if ( null === $q ) {
			return array();
		}
		$table = $wpdb->prefix . 'fgs_log';
		// Seitenweise (200 je Aufruf); beim Löschen werden schon gelöschte Zeilen nicht erneut gewählt, die Seite bleibt also immer die erste.
		$extra = $erase ? " AND message <> '[gelöscht]'" : '';
		$off   = $erase ? 0 : max( 0, (int) $page - 1 ) * self::PRIVACY_PAGE;
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery -- WHERE aus privacy_where() mit Platzhaltern, Rest sind Konstanten/(int)
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, created, event, message, username, ip FROM {$table} WHERE " . $q[0] . $extra . ' ORDER BY id ASC LIMIT ' . self::PRIVACY_PAGE . ' OFFSET ' . $off, $q[1] ), ARRAY_A );
	}

	/**
	 * WHERE-Bedingung für Auskunft/Löschung: nur Bedingungen für vorhandene Angaben, nie ein leerer Vergleich (der fremde Zeilen träfe).
	 *
	 * @param string $email E-Mail-Adresse.
	 * @param string $login Benutzername des Kontos ('' = kein Konto).
	 * @param int    $id    Benutzer-ID (0 = kein Konto).
	 * @return array|null [ SQL-Fragment, Parameter ] oder null, wenn nichts zugeordnet werden kann.
	 */
	public static function privacy_where( $email, $login, $id ) {
		$cond   = array();
		$params = array();
		if ( '' !== (string) $email ) {
			$cond[]   = 'username = %s';
			$params[] = (string) $email;
		}
		if ( '' !== (string) $login ) {
			$cond[]   = 'username = %s';
			$params[] = (string) $login;
		}
		if ( (int) $id > 0 ) {
			$cond[]   = 'user_id = %d';
			$params[] = (int) $id;
		}
		return $cond ? array( '(' . implode( ' OR ', $cond ) . ')', $params ) : null;
	}

	/**
	 * Exporter.
	 *
	 * @param string $email E-Mail.
	 * @return array
	 */
	public static function privacy_export( $email, $page = 1 ) {
		$items = array();
		$rows  = self::privacy_rows( (string) $email, $page );
		foreach ( $rows as $r ) {
			$items[] = array(
				'group_id'    => 'fgs-log',
				'group_label' => 'Sicherheitsprotokoll',
				'item_id'     => 'fgs-log-' . $r['id'],
				'data'        => array(
					array( 'name' => 'Zeit', 'value' => wp_date( 'd.m.Y H:i', (int) $r['created'] ) ),
					array( 'name' => 'Ereignis', 'value' => $r['event'] ),
					array( 'name' => 'Benutzername', 'value' => $r['username'] ),
					array( 'name' => 'IP', 'value' => $r['ip'] ),
				),
			);
		}
		return array( 'data' => $items, 'done' => count( $rows ) < self::PRIVACY_PAGE );
	}

	/**
	 * Eraser.
	 *
	 * @param string $email E-Mail.
	 * @return array
	 */
	public static function privacy_erase( $email, $page = 1 ) {
		global $wpdb;
		$n    = 0;
		$rows = self::privacy_rows( (string) $email, 1, true );
		foreach ( $rows as $r ) {
			// Name, IP, Meldungstext (kann Name/Adresse enthalten), Adresse ohne Parameter und Zusatzdaten (z. B. User-Agent) entfernen; die Zeile bleibt für Zählungen.
			$wpdb->update( $wpdb->prefix . 'fgs_log', array( 'username' => '***', 'ip' => Stats::mask_ip( (string) $r['ip'] ), 'message' => '[gelöscht]', 'uri' => '', 'data' => null ), array( 'id' => (int) $r['id'] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			++$n;
		}
		return array( 'items_removed' => $n, 'items_retained' => 0, 'messages' => array(), 'done' => count( $rows ) < self::PRIVACY_PAGE );
	}
	/**
	 * IPs älterer Einträge kürzen (203.0.113.x). Die Zeile bleibt für Zählungen erhalten.
	 *
	 * @param int $days Alter in Tagen; 0 = nichts tun.
	 * @param int $max  Höchstzahl verschiedener IPs je Lauf.
	 * @return int Anzahl gekürzter IPs.
	 */
	public static function shorten_ips( $days, $max = 2000 ) {
		global $wpdb;
		if ( $days < 1 ) {
			return 0;
		}
		$table = $wpdb->prefix . 'fgs_log';
		$cut   = time() - $days * DAY_IN_SECONDS;
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$ips = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT ip FROM {$table} WHERE created < %d AND ip <> '' AND ip NOT LIKE %s AND ip NOT LIKE %s LIMIT %d", $cut, '%.x', '%:x', $max ) );
		$ende = microtime( true ) + 8; // höchstens 8 Sekunden je Lauf; Rest folgt am nächsten Tag.
		foreach ( (array) $ips as $ip ) {
			if ( microtime( true ) > $ende ) {
				break;
			}
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET ip = %s WHERE ip = %s AND created < %d", Stats::mask_ip( $ip ), $ip, $cut ) );
		}
		// phpcs:enable
		return count( (array) $ips );
	}

	/**
	 * Obergrenze für die Tabellengröße (Schutz vor Füll-Angriffen durch Anfragefluten).
	 */
	public static function enforce_cap() {
		global $wpdb;
		$max   = max( 1000, (int) apply_filters( 'fgs_log_max_rows', 200000 ) );
		$table = $wpdb->prefix . 'fgs_log';
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
		if ( $count > $max ) {
			$cut = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} ORDER BY id DESC LIMIT 1 OFFSET %d", $max - 1 ) );
			if ( $cut > 0 ) {
				$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE id < %d", $cut ) );
			}
		}
		// phpcs:enable
	}
}
