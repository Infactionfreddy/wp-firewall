<?php
/**
 * Brute-Force-Schutz, Benutzer-Enumeration, XML-RPC, Application Passwords, Passwortrichtlinie.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Login_Guard.
 */
class Login_Guard {

	/**
	 * Instanz.
	 *
	 * @var Login_Guard|null
	 */
	private static $instance = null;

	/**
	 * Singleton.
	 *
	 * @return Login_Guard
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Hooks.
	 */
	public function register() {
		add_filter( 'authenticate', array( $this, 'authenticate' ), 100, 3 );
		add_action( 'wp_login_failed', array( $this, 'login_failed' ), 10, 2 );
		add_action( 'wp_login', array( $this, 'login_success' ), 99, 2 );
		add_filter( 'send_retrieve_password_email', array( $this, 'pw_filter' ), 10, 2 );

		if ( Settings::get( 'login_generic_errors' ) ) {
			add_filter( 'login_errors', array( $this, 'generic_login_errors' ) );
		}

		// XML-RPC.
		$xmlrpc = Settings::get( 'xmlrpc_mode' );
		if ( 'disable' === $xmlrpc ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array', PHP_INT_MAX );
			add_filter( 'pings_open', '__return_false', PHP_INT_MAX );
			add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
			if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && ! IP::is_allowlisted() ) {
				Log::add( 'xmlrpc_blocked', 'XML-RPC-Zugriff abgewiesen', array( 'severity' => Log::INFO, 'user_id' => 0 ) );
				Firewall::instance()->deny( 403, 'XML-RPC ist auf dieser Website deaktiviert.', 0, 'xmlrpc' );
			}
		} elseif ( 'no_multicall' === $xmlrpc ) {
			add_filter( 'xmlrpc_methods', array( $this, 'strip_xmlrpc_methods' ) );
		}

		// Benutzer-Enumeration.
		if ( Settings::get( 'block_user_enum' ) ) {
			add_action( 'parse_request', array( $this, 'block_author_scan' ), 1 );
			add_filter( 'rest_pre_dispatch', array( $this, 'block_rest_users' ), 10, 3 );
			add_filter( 'oembed_response_data', array( $this, 'strip_oembed_author' ), 10, 1 );
			add_filter(
				'wp_sitemaps_add_provider',
				static function ( $provider, $name ) {
					return 'users' === $name ? false : $provider;
				},
				10,
				2
			);
		}

		if ( Settings::get( 'disable_app_passwords' ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}

		// Passwortrichtlinie für privilegierte Rollen.
		if ( (int) Settings::get( 'password_min_length' ) > 0 ) {
			add_action( 'user_profile_update_errors', array( $this, 'password_policy_profile' ), 10, 3 );
			add_action( 'validate_password_reset', array( $this, 'password_policy_reset' ), 10, 2 );
		}
	}

	/**
	 * Sperrschlüssel der aktuellen IP.
	 *
	 * @return string
	 */
	private function lock_key() {
		return 'lock:' . IP::get();
	}

	/**
	 * Ist die aktuelle IP für Anmeldungen gesperrt?
	 *
	 * @return bool
	 */
	public function is_locked() {
		if ( IP::is_allowlisted() ) {
			return false;
		}
		return Blocklist::count( $this->lock_key() ) > 0;
	}

	/**
	 * Fehlversuch zählen (auch von 2FA genutzt).
	 *
	 * @param string $username Benutzername.
	 * @param string $reason   Grund.
	 */
	public function register_failure( $username, $reason = 'password' ) {
		$ip = IP::get();
		if ( IP::is_allowlisted( $ip ) ) {
			return;
		}
		$fails = Blocklist::increment( 'lf:' . $ip, (int) Settings::get( 'login_window' ) );
		if ( $fails >= (int) Settings::get( 'login_max_failures' ) && ! $this->is_locked() ) {
			$this->lock( $username, sprintf( '%d Fehlversuche (%s)', $fails, $reason ) );
		}
		$this->konto_failure( $username );
	}

	/**
	 * Schlüssel des Kontos (nach Benutzer-ID, sonst nach getipptem Namen), damit Benutzername und E-Mail dasselbe Konto zählen.
	 *
	 * @param string $username Benutzername oder E-Mail.
	 * @return string
	 */
	private static function konto_key( $username ) {
		$username = strtolower( trim( (string) $username ) );
		$user     = function_exists( 'get_user_by' ) ? get_user_by( function_exists( 'is_email' ) && is_email( $username ) ? 'email' : 'login', $username ) : false;
		return $user ? 'u' . (int) $user->ID : 'n' . $username;
	}

	/**
	 * Zusätzliche Wartezeit (Sekunden) nach einem weiteren Fehlversuch: ab dem 5. Fehlversuch desselben Kontos von derselben IP
	 * 1 s, dann je Versuch eine Sekunde mehr, höchstens 5 s. Das Konto wird nie gesperrt und ein richtiges Passwort nie abgelehnt.
	 *
	 * @param int $fails Fehlversuche (Konto und IP) im Zeitfenster.
	 * @return int
	 */
	public static function delay_seconds( $fails ) {
		$fails = (int) $fails;
		return $fails < 5 ? 0 : min( 5, $fails - 4 );
	}

	/**
	 * Fehlversuch je Konto UND IP zählen (Fremde können ein Konto so nicht verlangsamen). Im Schutzmodus wird nur die Antwort auf den
	 * Fehlversuch dieser IP verzögert; im Lernmodus nur protokolliert.
	 *
	 * @param string $username Benutzername oder E-Mail.
	 */
	private function konto_failure( $username ) {
		if ( '' === trim( (string) $username ) ) {
			return;
		}
		// Kontoweiter Zähler über alle IPs: nur melden (Protokoll + Hinweis), nie ablehnen oder verzögern.
		$alle = Blocklist::increment( 'lfa:' . self::konto_key( $username ), (int) Settings::get( 'login_window' ) );
		if ( $alle === (int) apply_filters( 'fgs_login_konto_max', 30 ) ) {
			$text = sprintf( 'Konto wird von vielen IPs angegriffen (%d Fehlversuche im Zeitfenster)', $alle );
			Log::add( 'login_konto_bremse', $text, array( 'severity' => Log::WARNING, 'user_id' => 0, 'username' => $username ) );
			set_transient( 'fgs_konto_auffaellig', array( 'id' => 0, 'zeit' => time(), 'text' => $text ), DAY_IN_SECONDS );
		}
		$n     = Blocklist::increment( 'lfu:' . self::konto_key( $username ) . ':' . IP::get(), (int) Settings::get( 'login_window' ) );
		$delay = self::delay_seconds( $n );
		if ( $delay < 1 ) {
			return;
		}
		if ( 'protect' === Settings::get( 'waf_mode' ) ) {
			if ( 5 === $n ) {
				Log::add( 'login_konto_bremse', sprintf( '%d Fehlversuche auf ein Konto von derselben IP: Antworten werden verzögert', $n ), array( 'severity' => Log::WARNING, 'user_id' => 0, 'username' => $username ) );
			}
			if ( apply_filters( 'fgs_login_pause', true, $delay ) ) {
				sleep( $delay );
			}
		} elseif ( 5 === $n ) {
			Log::add( 'login_konto_bremse', sprintf( '%d Fehlversuche auf ein Konto von derselben IP: würde verzögern (Lernmodus)', $n ), array( 'severity' => Log::INFO, 'user_id' => 0, 'username' => $username ) );
		}
	}

	/**
	 * Passwort-vergessen-Grenze je IP (5/Stunde) und je Konto UND IP (3/Stunde): gedrosselt wird nur die anfragende IP, das Postfach des Kontos
	 * bekommt weiter Mails auf Anfragen anderer IPs. Im Lernmodus nur protokollieren.
	 *
	 * @param string $user_login Benutzername oder E-Mail.
	 * @return bool Darf die Mail gesendet werden?
	 */
	public function pw_reset_allowed( $user_login ) {
		$ip = IP::get();
		if ( IP::is_allowlisted( $ip ) ) {
			return true;
		}
		$a = Blocklist::increment( 'pw:ip:' . $ip, HOUR_IN_SECONDS );
		$b = Blocklist::increment( 'pw:konto:' . self::konto_key( $user_login ) . ':' . $ip, HOUR_IN_SECONDS );
		// Obergrenze je Konto über alle IPs: gezählt werden nur tatsächlich gesendete Mails, eine einzelne IP kann sie also nie allein aufbrauchen.
		// Darüber darf jede IP nur noch ihre erste Anfrage je Stunde für das Konto stellen (Restrisiko: siehe README).
		$kkey  = 'pw:kontoall:' . self::konto_key( $user_login );
		$max   = (int) apply_filters( 'fgs_pw_konto_max', 10 );
		$eigen = $b <= ( Blocklist::count( $kkey ) >= $max ? 1 : 3 );
		if ( $a <= 5 && $eigen ) {
			Blocklist::increment( $kkey, HOUR_IN_SECONDS );
			return true;
		}
		if ( 6 === $a || 4 === $b ) {
			Log::add( 'pw_limit', 6 === $a ? 'Passwort vergessen: Grenze je IP erreicht' : 'Passwort vergessen: Grenze je Konto und IP erreicht', array( 'severity' => Log::WARNING, 'user_id' => 0 ) );
		}
		return 'protect' !== Settings::get( 'waf_mode' );
	}

	/**
	 * Filter send_retrieve_password_email: bei Überschreitung wird die Mail stillschweigend nicht gesendet; WordPress antwortet gleich wie immer.
	 *
	 * @param bool   $send       Senden?
	 * @param string $user_login Benutzername.
	 * @return bool
	 */
	public function pw_filter( $send, $user_login = '' ) {
		return $send && $this->pw_reset_allowed( (string) $user_login );
	}

	/**
	 * IP für Logins sperren; wiederholte Sperren eskalieren zur Komplettsperre.
	 *
	 * @param string $username Benutzername.
	 * @param string $why      Grund.
	 */
	public function lock( $username, $why ) {
		$ip = IP::get();
		Blocklist::increment( $this->lock_key(), (int) Settings::get( 'login_lockout' ) );
		Blocklist::reset( 'lf:' . $ip );
		Log::add(
			'login_lockout',
			sprintf( 'Login für %s gesperrt: %s', $ip, $why ),
			array( 'severity' => Log::WARNING, 'user_id' => 0, 'username' => $username )
		);
		// Eskalation: 3 Sperren in 24 h → komplette Website-Sperre für 24 h.
		if ( Blocklist::increment( 'lockcount:' . $ip, DAY_IN_SECONDS ) >= 3 ) {
			Blocklist::add( $ip, 'bruteforce', DAY_IN_SECONDS, 'Wiederholte Brute-Force-Angriffe' );
		}
		do_action( 'fgs_login_locked', $ip, $username );
	}

	/**
	 * Letzte Instanz im authenticate-Filter.
	 *
	 * @param \WP_User|\WP_Error|null $user     Ergebnis.
	 * @param string                  $username Benutzer.
	 * @param string                  $password Passwort.
	 * @return \WP_User|\WP_Error|null
	 */
	public function authenticate( $user, $username, $password ) {
		if ( '' === (string) $username && '' === (string) $password ) {
			return $user; // Formularaufruf ohne Daten.
		}

		// Anmeldung, die eine fremde Seite im Browser des Besuchers auslöst: abweisen, nie zählen oder sperren (Review #222).
		if ( IP::fremd_ausgeloest() ) {
			Log::add( 'login_blocked_user', 'Anmeldeversuch von fremder Seite abgewiesen (fremd ausgelöst, nicht gezählt)', array( 'severity' => Log::WARNING, 'user_id' => 0, 'username' => $username ) );
			return new \WP_Error( 'fgs_fremd', $this->generic_message() );
		}

		if ( $this->is_locked() ) {
			$minutes = max( 1, (int) ceil( (int) Settings::get( 'login_lockout' ) / 60 ) );
			return new \WP_Error( 'fgs_locked', sprintf( '<strong>Fehler:</strong> Zu viele fehlgeschlagene Anmeldeversuche. Bitte versuchen Sie es in bis zu %d Minuten erneut.', $minutes ) );
		}

		// Bekannte Angriffs-Benutzernamen sofort sperren (nur wenn kein echtes Konto so heißt).
		$blocked = array_map( 'strtolower', Settings::lines( 'login_block_usernames' ) );
		if ( is_wp_error( $user ) && in_array( strtolower( (string) $username ), $blocked, true ) && ! username_exists( $username ) && ! IP::is_allowlisted() ) {
			Log::add( 'login_blocked_user', 'Gesperrter Benutzername: ' . $username, array( 'severity' => Log::WARNING, 'user_id' => 0, 'username' => $username ) );
			$this->lock( $username, 'gesperrter Benutzername' );
		}

		// Generische Fehlermeldung auch für WooCommerce (dort greift login_errors nicht).
		if ( is_wp_error( $user ) && Settings::get( 'login_generic_errors' ) ) {
			$codes = $user->get_error_codes();
			if ( array_intersect( $codes, array( 'invalid_username', 'incorrect_password', 'invalid_email' ) ) ) {
				return new \WP_Error( 'fgs_invalid_login', $this->generic_message() );
			}
		}

		return $user;
	}

	/**
	 * Generischer Fehlertext.
	 *
	 * @return string
	 */
	private function generic_message() {
		return sprintf(
			'<strong>Fehler:</strong> Benutzername/E-Mail oder Passwort ist falsch. <a href="%s">Passwort vergessen?</a>',
			esc_url( wp_lostpassword_url() )
		);
	}

	/**
	 * Fehlversuch.
	 *
	 * @param string         $username Benutzer.
	 * @param \WP_Error|null $error    Fehler.
	 */
	public function login_failed( $username, $error = null ) {
		if ( $error instanceof \WP_Error && in_array( $error->get_error_code(), array( 'fgs_locked', 'fgs_fremd' ), true ) ) {
			return;
		}
		// Passkey-Konto mit richtigem Passwort: eigenes Ereignis (steht schon im Protokoll), zählt aber weiter für die IP-Sperre.
		if ( $error instanceof \WP_Error && 'fgs_passkey_only' === $error->get_error_code() ) {
			Log::add( 'login_passkey_only', 'Passwort-Anmeldung bei Passkey-Konto abgewiesen', array( 'severity' => Log::INFO, 'user_id' => 0, 'username' => $username ) );
		} else {
			Log::add( 'login_failed', 'Fehlgeschlagene Anmeldung', array( 'severity' => Log::INFO, 'user_id' => 0, 'username' => $username ) );
		}
		$this->register_failure( $username );
	}

	/**
	 * Erfolg.
	 *
	 * @param string   $login Login.
	 * @param \WP_User $user  Benutzer.
	 */
	public function login_success( $login, $user ) {
		if ( Two_Factor::instance()->is_intercepting() ) {
			return; // Wird nach 2FA protokolliert.
		}
		Blocklist::reset( 'lf:' . IP::get() );
		Blocklist::reset( 'lfu:' . self::konto_key( $login ) . ':' . IP::get() );
		Log::add( 'login_success', 'Angemeldet', array( 'user_id' => $user->ID, 'username' => $login ) );
	}

	/**
	 * login_errors-Filter.
	 *
	 * @param string $html HTML.
	 * @return string
	 */
	public function generic_login_errors( $html ) {
		global $errors;
		if ( $errors instanceof \WP_Error && array_intersect( $errors->get_error_codes(), array( 'invalid_username', 'incorrect_password', 'invalid_email' ) ) ) {
			return $this->generic_message();
		}
		return $html;
	}

	/**
	 * X-Pingback-Header entfernen.
	 *
	 * @param array $headers Header.
	 * @return array
	 */
	public function remove_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/**
	 * Gefährliche XML-RPC-Methoden entfernen.
	 *
	 * @param array $methods Methoden.
	 * @return array
	 */
	public function strip_xmlrpc_methods( $methods ) {
		unset( $methods['system.multicall'], $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'], $methods['system.listMethods'] );
		return $methods;
	}

	/**
	 * ?author=N blockieren.
	 */
	public function block_author_scan() {
		if ( is_user_logged_in() || is_admin() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- nur Erkennung eines Scan-Musters, keine Zustandsänderung.
		if ( isset( $_REQUEST['author'] ) && preg_match( '/\d/', (string) wp_unslash( $_REQUEST['author'] ) ) ) {
			Log::add( 'user_enum_blocked', 'Autor-Scan (?author=) abgewiesen', array( 'severity' => Log::INFO, 'user_id' => 0 ) );
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	/**
	 * /wp/v2/users nur für berechtigte Benutzer.
	 *
	 * @param mixed            $result  Ergebnis.
	 * @param \WP_REST_Server  $server  Server.
	 * @param \WP_REST_Request $request Anfrage.
	 * @return mixed
	 */
	public function block_rest_users( $result, $server, $request ) {
		$route = $request->get_route();
		if ( preg_match( '#^/wp/v2/users(?:/|$)#', $route ) && ! current_user_can( 'list_users' ) ) {
			if ( preg_match( '#^/wp/v2/users/me#', $route ) && is_user_logged_in() ) {
				return $result;
			}
			Log::add( 'user_enum_blocked', 'REST-Benutzerliste abgewiesen', array( 'severity' => Log::INFO ) );
			return new \WP_Error( 'rest_forbidden', 'Nicht erlaubt.', array( 'status' => is_user_logged_in() ? 403 : 401 ) );
		}
		return $result;
	}

	/**
	 * Autorname aus oEmbed entfernen.
	 *
	 * @param array $data Daten.
	 * @return array
	 */
	public function strip_oembed_author( $data ) {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	/**
	 * Mindestlänge für privilegierte Konten (Profil).
	 *
	 * @param \WP_Error $errors Fehler.
	 * @param bool      $update Update.
	 * @param \stdClass $user   Benutzerdaten.
	 */
	public function password_policy_profile( $errors, $update, $user ) {
		if ( empty( $user->user_pass ) ) {
			return;
		}
		$roles = array();
		if ( ! empty( $user->role ) ) {
			$roles[] = $user->role;
		} elseif ( ! empty( $user->ID ) ) {
			$roles = (array) get_userdata( $user->ID )->roles;
		}
		$this->check_password( $errors, $user->user_pass, $roles );
	}

	/**
	 * Mindestlänge beim Zurücksetzen.
	 *
	 * @param \WP_Error         $errors Fehler.
	 * @param \WP_User|\WP_Error $user   Benutzer.
	 */
	public function password_policy_reset( $errors, $user ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Formular ist durch den Reset-Schlüssel von WordPress geschützt; Passwörter dürfen nicht verändert werden.
		$pass = isset( $_POST['pass1'] ) ? (string) wp_unslash( $_POST['pass1'] ) : '';
		if ( '' === $pass || ! $user instanceof \WP_User ) {
			return;
		}
		$this->check_password( $errors, $pass, (array) $user->roles );
	}

	/**
	 * Richtlinie anwenden.
	 *
	 * @param \WP_Error $errors Fehler.
	 * @param string    $pass   Passwort.
	 * @param array     $roles  Rollen.
	 */
	private function check_password( $errors, $pass, array $roles ) {
		$required = (array) Settings::get( 'tfa_required_roles', array() );
		if ( ! array_intersect( $roles, $required ) ) {
			return;
		}
		$min = (int) Settings::get( 'password_min_length' );
		if ( mb_strlen( $pass ) < $min ) {
			$errors->add( 'fgs_password_short', sprintf( '<strong>Fehler:</strong> Für diese Rolle muss das Passwort mindestens %d Zeichen lang sein.', $min ) );
			return;
		}
		$classes = (int) preg_match( '/[a-z]/', $pass ) + (int) preg_match( '/[A-Z]/', $pass ) + (int) preg_match( '/\d/', $pass ) + (int) preg_match( '/[^a-zA-Z\d]/', $pass );
		if ( $classes < 3 && mb_strlen( $pass ) < 20 ) {
			$errors->add( 'fgs_password_weak', '<strong>Fehler:</strong> Das Passwort muss mindestens drei der vier Zeichenarten enthalten (Klein-, Großbuchstaben, Ziffern, Sonderzeichen) oder mindestens 20 Zeichen lang sein.' );
		}
	}
}
