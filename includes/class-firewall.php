<?php
/**
 * Web Application Firewall: Sperrliste, Regel-Engine, Rate-Limit, 404-Flut.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Firewall.
 */
class Firewall {

	/**
	 * Instanz.
	 *
	 * @var Firewall|null
	 */
	private static $instance = null;

	/**
	 * Regeln bereits geprüft?
	 *
	 * @var bool
	 */
	private $inspected = false;

	/**
	 * Lange Werte werden vollständig in überlappenden Blöcken geprüft (keine Umgehung durch Polsterung).
	 */
	const CHUNK   = 65536;
	const OVERLAP = 4096;

	/**
	 * Maximale Body-Größe für die Prüfung von JSON/Rohdaten (8 MB).
	 */
	const MAX_BODY = 8388608;

	/**
	 * Wurden beim Zerlegen Grenzen erreicht?
	 *
	 * @var bool
	 */
	private $truncated = false;

	/**
	 * Singleton.
	 *
	 * @return Firewall
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Sehr früher Teil: Sperrliste. Läuft beim Laden des Plugins.
	 */
	public function early() {
		$block = null;
		$check = true; // fail-closed: bei Setup-Fehler läuft die Regelprüfung trotzdem; nur off/CLI/Allowlist schalten sie ab.
		// Fehler in der Infrastruktur (Sperrliste, Einstellungen) lassen die Seite weiterlaufen (fail-open), mit Vermerk und höchstens einer Mail je Tag.
		$this->guarded(
			function () use ( &$block, &$check ) {
				if ( 'off' === Settings::get( 'waf_mode' ) || $this->is_cli() ) {
					$check = false;
					return;
				}
				$ip = IP::get();
				if ( IP::is_allowlisted( $ip ) ) {
					$check = false;
					return;
				}
				$block = Blocklist::find( $ip );
			}
		);
		if ( $block ) {
			Blocklist::hit( (int) $block['id'] );
			$retry = (int) $block['expires'] > 0 ? max( 1, (int) $block['expires'] - time() ) : 0;
			$this->deny( 403, 'Ihre IP-Adresse ist vorübergehend gesperrt.', $retry, 'block:' . $block['reason'] );
		}
		if ( $check ) {
			// Regelprüfung so früh wie möglich, sobald Benutzer-Funktionen verfügbar sind.
			add_action( 'plugins_loaded', array( $this, 'inspect' ), -100000 );
		}
	}

	/**
	 * Führt Infrastruktur-Code aus; Fehler (Throwable) werden gefangen: false = Fehler, die Anfrage läuft ohne Prüfung weiter (fail-open).
	 * Gespeichert wird nur Zeit und Fehlertext ohne IP; Mail an den Admin höchstens einmal je Tag (ohne IP im Betreff).
	 *
	 * @param callable $fn Code.
	 * @return bool true = ohne Fehler.
	 */
	public function guarded( $fn ) {
		try {
			call_user_func( $fn );
			return true;
		} catch ( \Throwable $e ) {
			Selbstcheck::fehler_melden( get_class( $e ) . ' in ' . basename( $e->getFile() ) . ':' . $e->getLine() );
			return false;
		}
	}

	/**
	 * Regel-Engine mit Fehlerfang: ein Fehler in der Engine lässt die Anfrage NICHT durch (fail-closed, Treffer WAF-000).
	 *
	 * @param array $inputs Eingaben.
	 * @param array $ctx    Kontext.
	 * @return array|null Treffer.
	 */
	public function evaluate_guarded( array $inputs, array $ctx = array() ) {
		try {
			return $this->evaluate( $inputs, $ctx );
		} catch ( \Throwable $e ) {
			Selbstcheck::fehler_melden( 'Regel-Engine: ' . get_class( $e ) );
			return array( 'id' => 'WAF-000', 'group' => 'engine', 'desc' => 'Regelprüfung fehlgeschlagen', 'target' => '', 'param' => '', 'match' => '' );
		}
	}

	/**
	 * Hooks für späte Prüfungen.
	 */
	public function register() {
		if ( 'off' === Settings::get( 'waf_mode' ) || ( defined( 'FGS_DISABLE_FIREWALL' ) && FGS_DISABLE_FIREWALL ) ) {
			return;
		}
		// Falls early() nicht lief (z. B. Firewall per Konstante deaktiviert) passiert hier nichts.
		add_action( 'template_redirect', array( $this, 'track_404' ), 1 );
	}

	/**
	 * Regel-Engine und Rate-Limit.
	 */
	public function inspect() {
		if ( $this->inspected ) {
			return;
		}
		$this->inspected = true;

		$st = array( 'stop' => false, 'rate' => false, 'ctx' => array(), 'ip' => '', 'user' => 0 );
		$t0 = microtime( true );
		// Pfad-Ausnahmen, Rate-Limit und Ausnahmen sind Infrastruktur: Fehler dort lassen die Anfrage weiterlaufen (die Regel-Engine unten bleibt fail-closed).
		$ok = $this->guarded(
			function () use ( &$st ) {
				$st['ip'] = IP::get();
				if ( IP::is_allowlisted( $st['ip'] ) || $this->is_cli() ) {
					$st['stop'] = true;
					return;
				}
				$st['user'] = $this->cookie_user_id();
				if ( $this->path_allowed() ) {
					$st['stop'] = true; // Pfad-Ausnahmen zählen auch nicht gegen das Rate-Limit (Zahlungs-Webhooks).
					return;
				}
				// Rate-Limit für anonyme Besucher (nach der Pfad-Ausnahme).
				$rq = $this->query_strings();
				$rr = $this->rest_route_param();
				if ( null !== $rr ) {
					$rq['rest_route'] = $rr; // auch aus POST: rest_route gewinnt vor dem Pfad.
				}
				if ( ! $st['user'] && null !== $this->rate_decision( $st['ip'], $this->request_path(), $rq, isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) $_SERVER['HTTP_USER_AGENT'] : '' ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
					$st['rate'] = true;
					return;
				}
				// Angemeldete Redakteure: nur die XSS-Gruppe auf Redaktionspfaden lockern; SQLi/LFI/RCE/Dateien/Pfade gelten für alle, auch Admins.
				$skip = self::staff_skip_groups( $this->raw_request_path(), $st['user'], $this->rest_route_param() ); // phpcs:ignore WordPress.Security
				$ctx  = self::exceptions( Settings::lines( 'waf_allow_paths' ), $this->request_path(), $this->query_strings(), $this->raw_request_path(), $this->rest_route_param() );
				$ctx['skip_groups'] = array_values( array_unique( array_merge( $skip, $ctx['skip_groups'] ) ) );
				$st['ctx']          = $ctx;
			}
		);
		if ( $st['stop'] ) {
			return;
		}
		if ( ! $ok ) {
			// Setup-Fehler: Regel-Engine trotzdem mit Standard-Kontext (Gast, keine Befreiung) – kein Umgehen der Prüfung.
			$st = array( 'stop' => false, 'rate' => false, 'ctx' => array(), 'ip' => '' !== $st['ip'] ? $st['ip'] : '0.0.0.0', 'user' => 0 );
		}
		if ( $st['rate'] ) {
			$this->deny( 429, 'Zu viele Anfragen. Bitte warten Sie einen Moment.', 60, 'rate_limit' );
		}

		$hit = $this->evaluate_guarded( $this->collect_inputs(), $st['ctx'] );
		// Laufzeit gelegentlich messen (Stichprobe 1:50) für die Gesundheitskarte.
		Selbstcheck::messwert( ( microtime( true ) - $t0 ) * 1000, 0 === mt_rand( 0, 49 ) );
		if ( null === $hit ) {
			return;
		}

		$this->handle_hit( $hit, $st['ip'], $st['user'] );
	}

	/**
	 * Blockierte Anfrage protokollieren: je IP und Regel einzeln höchstens einmal je Minute, weitere Treffer zählen im Eintrag mit.
	 *
	 * @param array  $hit   Treffer.
	 * @param string $ip    IP.
	 * @param array  $data  Protokolldaten.
	 * @param bool   $fremd Von fremder Seite ausgelöst.
	 * @param int    $user_id Konto (0 = Gast).
	 */
	private function log_block( array $hit, $ip, array $data, $fremd, $user_id = 0 ) {
		$wer  = $user_id ? 'user:' . (int) $user_id : $ip;
		$text = $user_id ? sprintf( 'Konto %d löst Regel %s aus: %s', $user_id, $hit['id'], $hit['desc'] ) : sprintf( 'Regel %s: %s', $hit['id'], $hit['desc'] ) . ( $fremd ? ' (fremd ausgelöst)' : '' );
		$n    = Blocklist::increment( 'wb:' . $wer . ':' . $hit['id'], 60 );
		$tkey = 'fgs_wb_' . substr( hash( 'sha256', $wer . '|' . $hit['id'] ), 0, 16 );
		if ( 1 === $n ) {
			$id = Log::add( 'waf_block', $text, array( 'severity' => Log::WARNING, 'user_id' => (int) $user_id, 'data' => $data ) );
			set_transient( $tkey, (int) $id, 120 );
		} elseif ( in_array( $n, array( 10, 100, 1000, 10000 ), true ) ) {
			$id = (int) get_transient( $tkey );
			if ( $id > 0 ) {
				Log::bump( $id, $text . sprintf( ' (%d-mal in einer Minute)', $n ) );
			}
		}
	}

	/**
	 * Ausnahmen für diese Anfrage: Zeilen REGEL@/pfad/, REGEL@/pfad/?name=wert und REGEL@parametername (Einstellung „Ausgenommene Pfade“)
	 * sowie die abschaltbaren Shop-Vorlagen (nur XSS-Gruppe).
	 *
	 * @param string[] $lines Zeilen.
	 * @param string   $path  Normalisierter Pfad der Anfrage.
	 * @param array    $query Query-Parameter der Anfrage.
	 * @param string   $raw_path   Unveränderter Pfad der Anfrage (Standard: $path).
	 * @param string   $rest_route Wert von rest_route aus GET/POST.
	 * @return array skip_groups, skip_rules, skip_params.
	 */
	public static function exceptions( array $lines, $path, array $query = array(), $raw_path = null, $rest_route = null ) {
		$out  = array( 'skip_groups' => array(), 'skip_rules' => array(), 'skip_params' => array() );
		$path = self::normalize_path( (string) $path );
		$pfad = self::effective_path( $path, $rest_route ); // null = rest_route ungültig: keine Pfad-Ausnahme.
		foreach ( $lines as $line ) {
			if ( ! preg_match( '/^([A-Z]+-\d{3})@(.+)$/', trim( (string) $line ), $m ) ) {
				continue;
			}
			$spec = $m[2];
			if ( '/' !== $spec[0] ) {
				if ( preg_match( '/^[A-Za-z0-9_\-\[\]]+$/', $spec ) ) {
					$out['skip_params'][ $m[1] ][] = $spec;
				}
				continue;
			}
			$cond = '';
			if ( false !== strpos( $spec, '?' ) ) {
				list( $spec, $cond ) = explode( '?', $spec, 2 );
			}
			// Der ganze Shop nur mit Query-Bedingung; ohne sie darf „/“ nie eine Regel ausnehmen.
			if ( null === $pfad || ( '/' === $spec ? ( '' === $cond || '/' !== $pfad ) : ! self::path_prefix_match( $pfad, $spec ) ) ) {
				continue;
			}
			if ( '' !== $cond ) {
				parse_str( $cond, $want );
				foreach ( $want as $name => $value ) {
					if ( ! isset( $query[ $name ] ) || ! is_string( $query[ $name ] ) || (string) $value !== $query[ $name ] ) {
						continue 2;
					}
				}
			}
			$out['skip_rules'][ $m[1] ] = true;
		}
		if ( Settings::get( 'waf_vorlagen' ) && self::vorlage_gilt( null === $raw_path ? $path : (string) $raw_path, $path, $query, $rest_route ) ) {
			$out['skip_groups'][] = 'xss';
		}
		return $out;
	}

	/**
	 * Pfad, der für Pfad-Ausnahmen zählt: WordPress wertet rest_route (GET/POST, bei beliebigem Pfad) vor dem Pfad aus, dann gilt die Route
	 * (als /wp-json/<Route>); ist sie leer oder enthält Tricks, gibt es keine Pfad-Ausnahme (null).
	 *
	 * @param string      $path       Normalisierter Pfad.
	 * @param string|null $rest_route rest_route (null = nicht vorhanden).
	 * @return string|null
	 */
	public static function effective_path( $path, $rest_route ) {
		if ( null === $rest_route ) {
			return $path;
		}
		$route = (string) $rest_route;
		if ( '' === $route || '/' !== $route[0] || self::raw_bad( $route ) ) {
			return null;
		}
		return self::normalize_path( '/wp-json' . $route );
	}

	/**
	 * Gilt eine Shop-Vorlage (nur XSS) für diese Anfrage? Roh-Pfade mit Tricks nie; mit rest_route nur, wenn die Route selbst Store-API/royals ist
	 * (WordPress wertet rest_route vor dem Pfad aus, ein erlaubter Pfad darf eine fremde Route nicht mitbefreien).
	 *
	 * @param string $raw_path   Unveränderter Pfad.
	 * @param string $path       Normalisierter Pfad.
	 * @param array  $query      Query-Parameter.
	 * @param string|null $rest_route rest_route aus GET/POST (null = nicht vorhanden; leer/ungültig = keine Befreiung).
	 * @return bool
	 */
	private static function vorlage_gilt( $raw_path, $path, array $query, $rest_route ) {
		if ( self::raw_bad( $raw_path ) ) {
			return false;
		}
		$path = self::normalize_path( $path );
		if ( null !== $rest_route ) {
			$rest_route = (string) $rest_route;
			$base = rtrim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
			return ! self::raw_bad( $rest_route ) && ( $base . '/index.php' === $raw_path || $base . '/' === $raw_path || 0 === strpos( $raw_path, $base . '/wp-json/' ) )
				&& ( 0 === strpos( $rest_route, '/wc/store/' ) || 0 === strpos( $rest_route, '/royals/v1/' ) || self::is_payment_route( $rest_route ) );
		}
		foreach ( array( '/wp-json/wc/store/', '/wc-ajax/', '/wp-json/royals/v1/' ) as $prefix ) {
			if ( self::path_prefix_match( $path, $prefix ) ) {
				return true;
			}
		}
		return self::is_payment_hook( $path, $query );
	}

	/**
	 * Liegt der Pfad unter dem Präfix (an Pfadgrenzen)?
	 *
	 * @param string $path   Normalisierter Pfad.
	 * @param string $prefix Präfix.
	 * @return bool
	 */
	private static function path_prefix_match( $path, $prefix ) {
		$prefix = self::normalize_path( $prefix );
		if ( '/' === $prefix || '' === $prefix ) {
			return false;
		}
		return $path === rtrim( $prefix, '/' ) || 0 === strpos( $path, rtrim( $prefix, '/' ) . '/' );
	}

	/**
	 * Gehört der Parameter zu einer Ausnahme (Name gleich oder letzter Teil von body[a][name])?
	 *
	 * @param string   $target Eingabe-Gruppe (query, body, cookie …).
	 * @param string   $param Parameter-Schlüssel der Eingabe.
	 * @param string[] $names Ausgenommene Namen.
	 * @return bool
	 */
	private static function param_excepted( $target, $param, array $names ) {
		if ( ! in_array( $target, array( 'query', 'body' ), true ) ) {
			return false; // Cookies, UA und Pfad nie per Parametername ausnehmen.
		}
		foreach ( $names as $n ) {
			// Nur oberste Ebene: name oder query[name]/body[name], nicht x[name].
			if ( $param === $n || $param === $target . '[' . $n . ']' ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Query-Parameter der Anfrage (nur Texte).
	 *
	 * @return array
	 */
	private function query_strings() {
		return array_filter( (array) $_GET, 'is_string' ); // phpcs:ignore WordPress.Security.NonceVerification
	}

	/**
	 * Gruppe der Anfrage für das Rate-Limit: login, ajax, rest oder general.
	 *
	 * @param string $path  Pfad.
	 * @param array  $query Query-Parameter.
	 * @return string
	 */
	public static function rate_class( $path, array $query = array() ) {
		$path = self::normalize_path( (string) $path );
		if ( preg_match( '#/wp-login\.php(?:/|$)#', $path ) ) {
			return 'login';
		}
		if ( isset( $query['wc-ajax'] ) || preg_match( '#(?:^|/)wc-ajax(?:/|$)|/admin-ajax\.php(?:/|$)#', $path ) ) {
			return 'ajax';
		}
		if ( false !== strpos( $path . '/', '/wp-json/' ) || isset( $query['rest_route'] ) ) {
			return 'rest';
		}
		return 'general';
	}

	/**
	 * Rate-Limit je Gruppe zählen und entscheiden.
	 *
	 * Zahlungs-Webhooks und echte Suchmaschinen werden nie begrenzt. Nur im Schutzmodus wirkt es: 'throttle' (429) oder 'block' (IP sperren).
	 *
	 * @param string $ip    IP.
	 * @param string $path  Pfad.
	 * @param array  $query Query-Parameter.
	 * @param string $ua    User-Agent.
	 * @return string|null null, 'throttle' oder 'block'.
	 */
	public function rate_decision( $ip, $path, array $query, $ua ) {
		if ( ! Settings::get( 'rate_limit_enabled' ) ) {
			return null;
		}
		$path = self::normalize_path( (string) $path );
		if ( self::is_payment_hook( $path, $query ) ) {
			return null;
		}
		$class  = self::rate_class( $path, $query );
		$option = array( 'general' => 'rate_limit_rpm', 'login' => 'rate_limit_login_rpm', 'ajax' => 'rate_limit_ajax_rpm', 'rest' => 'rate_limit_rest_rpm' );
		$limit  = (int) Settings::get( $option[ $class ] );
		$count  = Blocklist::increment( 'general' === $class ? 'rl:' . $ip : 'rl:' . $class . ':' . $ip, 60 ); // zählt auch fremd ausgelöste Anfragen: die Drossel sperrt ohne Aktion "sperren" keine IP.
		if ( $count <= $limit || self::is_search_engine( $ip, (string) $ua ) ) {
			return null;
		}
		if ( $count === $limit + 1 ) {
			Log::add( 'rate_limit', sprintf( '%d Anfragen/Minute überschritten (%s)', $limit, $class ), array( 'severity' => Log::WARNING, 'user_id' => 0 ) );
		}
		if ( 'protect' !== Settings::get( 'waf_mode' ) ) {
			return null;
		}
		// Aktion „sperren“ nie wegen fremd ausgelöster Anfragen (Sec-Fetch-Site cross-site/same-site): dort nur drosseln.
		if ( 'block' === Settings::get( 'rate_limit_action' ) && ! IP::seite_fremd() ) {
			if ( $count === $limit + 1 ) {
				Blocklist::add( $ip, 'ratelimit', (int) Settings::get( 'block_duration' ), 'Rate-Limit (' . $class . ')' );
			}
			return 'block';
		}
		return 'throttle';
	}

	/**
	 * Echte Suchmaschine? User-Agent muss passen UND Rückwärts- plus Vorwärtsauflösung (Domain des Betreibers). Ergebnis 24 h gespeichert.
	 * Wird nur nach Überschreiten des Limits gefragt. Hinweis: gethostbyaddr hat kein eigenes Zeitlimit (Resolver des Servers); Fehler = keine Suchmaschine.
	 *
	 * @param string $ip IP.
	 * @param string $ua User-Agent.
	 * @return bool
	 */
	public static function is_search_engine( $ip, $ua ) {
		if ( ! preg_match( '/googlebot|bingbot|duckduckbot|applebot|yandexbot|baiduspider|slurp/i', $ua ) ) {
			return false;
		}
		$tkey   = 'fgs_se_' . substr( hash( 'sha256', $ip ), 0, 16 );
		$cached = get_transient( $tkey );
		if ( false !== $cached ) {
			return 'ja' === $cached;
		}
		// Höchstens 30 Auflösungen je Minute (sonst binden gefälschte Bot-UAs den Server mit DNS-Abfragen): darüber gilt der Besucher als Nicht-Bot.
		$zk = (int) get_transient( 'fgs_rdns_n' );
		if ( $zk >= (int) apply_filters( 'fgs_rdns_pro_minute', 30 ) ) {
			return false;
		}
		set_transient( 'fgs_rdns_n', $zk + 1, 60 );
		$host = apply_filters( 'fgs_rdns_lookup', null, $ip );
		if ( null === $host ) {
			$host = function_exists( 'gethostbyaddr' ) ? (string) @gethostbyaddr( $ip ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		$host = strtolower( (string) $host );
		$ok   = false;
		if ( '' !== $host && $host !== $ip && preg_match( '/\.(?:googlebot\.com|google\.com|search\.msn\.com|duckduckgo\.com|applebot\.apple\.com|yandex\.(?:ru|net|com)|crawl\.baidu\.(?:com|jp)|crawl\.yahoo\.net)$/', $host ) ) {
			$ips = apply_filters( 'fgs_dns_forward', null, $host );
			if ( null === $ips ) {
				$ips = function_exists( 'gethostbynamel' ) ? (array) @gethostbynamel( $host ) : array(); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			}
			$ok = in_array( $ip, (array) $ips, true );
		}
		set_transient( $tkey, $ok ? 'ja' : 'nein', DAY_IN_SECONDS );
		return $ok;
	}

	/**
	 * Mitarbeiter-Konto (Befreiung und Zählung)? unfiltered_html, manage_options oder manage_woocommerce (Filter fgs_waf_bypass_capability).
	 * Bewusst ohne edit_posts: Autoren und Mitarbeiter ohne diese Rechte bleiben unter voller Prüfung.
	 *
	 * @param int $user_id Geprüfte Benutzer-ID.
	 * @return bool
	 */
	public static function is_staff( $user_id ) {
		if ( ! $user_id ) {
			return false;
		}
		foreach ( (array) apply_filters( 'fgs_waf_bypass_capability', array( 'unfiltered_html', 'manage_options', 'manage_woocommerce' ) ) as $cap ) {
			if ( user_can( $user_id, $cap ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Enthält ein Roh-Pfad/eine Route Tricks (%, \\, //, .., ;, Steuerzeichen)? Dann gibt es nie eine Befreiung.
	 *
	 * @param string $v Roher Pfad oder Route.
	 * @return bool
	 */
	public static function raw_bad( $v ) {
		return (bool) preg_match( '/%|\\\\|\/\/|\.\.|;|[\x00-\x20]/', (string) $v );
	}

	/**
	 * REST-Route eines Zahlungs-Webhooks (Filter fgs_payment_rest_routes; Standard: woocommerce-paypal-payments)?
	 *
	 * @param string $route Route, z. B. /paypal/v1/incoming.
	 * @return bool
	 */
	public static function is_payment_route( $route ) {
		$route = rtrim( strtolower( (string) $route ), '/' );
		return '' !== $route && ! self::raw_bad( $route ) && in_array( $route, array_map( 'strtolower', (array) apply_filters( 'fgs_payment_rest_routes', array( '/paypal/v1/incoming' ) ) ), true );
	}

	/**
	 * Zahlungs-Webhook-Adresse (/wc-api/<Gateway>/ oder / mit ?wc-api=<Gateway>)? Nur bekannte Gateways (Filter fgs_wc_api_gateways); bei beiden Angaben müssen alle stimmen.
	 *
	 * @param string $path  Normalisierter Pfad.
	 * @param array  $query Query-Parameter.
	 * @return bool
	 */
	public static function is_payment_hook( $path, array $query ) {
		$methode = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) : 'GET'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		// rest_route gewinnt vor dem Pfad: dann zählt nur die Route (kein Webhook-Pfad mit fremder Route).
		if ( isset( $query['rest_route'] ) ) {
			return is_string( $query['rest_route'] ) && 'POST' === $methode && self::is_payment_route( $query['rest_route'] );
		}
		if ( self::path_prefix_match( $path, '/wp-json/' ) && self::is_payment_route( substr( $path, 8 ) ) ) {
			return 'POST' === $methode;
		}
		if ( ! in_array( $methode, array( 'GET', 'POST' ), true ) ) {
			return false;
		}
		$gateways = array_map( 'strtolower', (array) apply_filters( 'fgs_wc_api_gateways', array( 'wc_gateway_paypal' ) ) );
		$werte    = array();
		if ( isset( $query['wc-api'] ) ) {
			$werte[] = is_string( $query['wc-api'] ) ? strtolower( $query['wc-api'] ) : '';
		}
		if ( self::path_prefix_match( $path, '/wc-api/' ) ) {
			$werte[] = strtolower( (string) strtok( substr( $path, strlen( '/wc-api/' ) ), '/' ) ); // Segment nach /wc-api/.
		} elseif ( '/' !== $path || ! $werte ) {
			return false;
		}
		foreach ( $werte as $w ) {
			if ( '' === $w || ! in_array( $w, $gateways, true ) ) {
				return false; // Jeder vorhandene Wert muss ein bekanntes Gateway sein.
			}
		}
		return (bool) $werte;
	}

	/**
	 * Gruppen, die für das angemeldete Konto auf diesem Pfad nicht geprüft werden.
	 *
	 * Nur für eine geprüfte Sitzung (cookie_user_id) eines Mitarbeiters, nur XSS, nur Redaktionspfade. Der Pfad muss
	 * unverändert (roh) und exakt stimmen: kein %-Kodieren, kein //, kein .., keine Zusätze hinter der Datei.
	 *
	 * @param string $raw_path   Pfad der Anfrage ohne Query, unverändert.
	 * @param int    $user_id    Geprüfte Benutzer-ID, 0 = Gast.
	 * @param string|null $rest_route Wert von ?rest_route= (null = nicht vorhanden; leer/ungültig = keine Befreiung).
	 * @return string[]
	 */
	public static function staff_skip_groups( $raw_path, $user_id, $rest_route = null ) {
		if ( ! $user_id || ! Settings::get( 'waf_admin_bypass' ) || IP::seite_fremd() || ! self::is_staff( $user_id ) ) {
			return array();
		}
		$raw_path = (string) $raw_path;
		if ( self::raw_bad( $raw_path ) ) {
			return array();
		}
		$base   = rtrim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
		$prefix = function_exists( 'rest_get_url_prefix' ) ? rest_get_url_prefix() : 'wp-json';
		$rest   = $base . '/' . $prefix . '/wp/v2';
		if ( null !== $rest_route ) {
			$route = (string) $rest_route;
			// Wie WordPress: rest_route gewinnt vor dem Pfad. Befreit wird nur, wenn die Route selbst /wp/v2/ ist und der Pfad ein REST-Einstieg ist.
			$entry = $base . '/index.php' === $raw_path || $base . '/' === $raw_path || $raw_path === $rest || 0 === strpos( $raw_path, $rest . '/' );
			return ( $entry && ! self::raw_bad( $route ) && 0 === strpos( $route, '/wp/v2/' ) ) ? array( 'xss' ) : array();
		}
		if ( $raw_path === $rest || 0 === strpos( $raw_path, $rest . '/' ) ) {
			return array( 'xss' );
		}
		foreach ( array( 'post.php', 'post-new.php', 'admin-ajax.php' ) as $file ) {
			if ( $raw_path === $base . '/wp-admin/' . $file ) {
				return array( 'xss' );
			}
		}
		return array();
	}

	/**
	 * Treffer behandeln (blockieren oder im Lernmodus protokollieren).
	 *
	 * @param array  $hit     Treffer.
	 * @param string $ip      IP.
	 * @param int    $user_id Geprüfte Benutzer-ID, 0 = Gast.
	 */
	private function handle_hit( array $hit, $ip, $user_id = 0 ) {
		if ( 'block' === $this->hit_outcome( $hit, $ip, $user_id ) ) {
			do_action( 'fgs_waf_blocked', $hit, $ip );
			$this->deny( 403, 'Die Anfrage wurde von der Firewall blockiert.', 0, $hit['id'] );
		}
	}

	/**
	 * Protokollieren und zählen; liefert, was mit der Anfrage geschehen soll.
	 *
	 * Angemeldete Konten zählen nie gegen die IP; fremde Treffer (cross-site/same-site) sperren nie und beenden nie Sitzungen (nur Zähler wafx:, Meldung).
	 * Nicht fremde Treffer eines Nicht-Mitarbeiter-Kontos: Zähler je Konto, bei der Schwelle Sitzungen beenden. Gäste: Zähler je IP, Sperre bei der Schwelle.
	 *
	 * @param array  $hit     Treffer.
	 * @param string $ip      IP.
	 * @param int    $user_id Geprüfte Benutzer-ID, 0 = Gast.
	 * @return string 'learn' oder 'block'.
	 */
	public function hit_outcome( array $hit, $ip, $user_id = 0 ) {
		$user_id = (int) $user_id;
		$data    = array(
			'rule'   => $hit['id'],
			'target' => $hit['target'],
			'param'  => Datenschutz::safe_text( $hit['param'], 60 ),
			'match'  => Datenschutz::safe_text( $hit['match'], 60 ),
			'method' => isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '',
			'ua'     => isset( $_SERVER['HTTP_USER_AGENT'] ) ? mb_substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 200 ) : '',
		);

		if ( 'learning' === Settings::get( 'waf_mode' ) ) {
			// Pro IP+Regel höchstens einmal je 10 Minuten protokollieren.
			if ( 1 === Blocklist::increment( 'learn:' . $ip . ':' . $hit['id'], 600 ) ) {
				Log::add( 'waf_learn', sprintf( 'Regel %s (%s) würde blockieren', $hit['id'], $hit['desc'] ), array( 'severity' => Log::INFO, 'user_id' => $user_id, 'data' => $data ) );
			}
			return 'learn';
		}

		// Regeln (Entscheidung 14.12.): Jeder Treffer = 403 + Protokoll. „Fremd“ = Sec-Fetch-Site cross-site oder same-site, für alle Ziele.
		// Fremde Treffer sperren nie eine IP und beenden nie Sitzungen (der Header ist fälschbar, aber eine Fremdseite kann Opfer sonst
		// per Bild-Tag/Formular aussperren): sie zählen auf 'wafx:' und melden bei der Schwelle nur (Protokoll + Hinweis).
		// Bekanntes Restrisiko: Browser ohne Sec-Fetch-Site (Safari vor 16.4) gelten als nicht fremd.
		$fremd  = IP::seite_fremd();
		$window = (int) Settings::get( 'waf_autoblock_window' );
		$limit  = (int) Settings::get( 'waf_autoblock_hits' );
		$this->log_block( $hit, $ip, $data, $fremd, $user_id );

		if ( $user_id ) {
			// Angemeldete Konten speisen nie die IP-Sperre. Mitarbeiter: nur blocken und protokollieren.
			if ( self::is_staff( $user_id ) || ! Settings::get( 'waf_autoblock' ) ) {
				return 'block';
			}
			if ( $fremd ) {
				if ( Blocklist::increment( 'wafx:user:' . $user_id, $window ) === $limit ) {
					$this->melden( 'Konto ' . $user_id . ': viele Treffer von fremden Seiten', $user_id );
				}
			} elseif ( Blocklist::increment( 'waf:user:' . $user_id, $window ) === $limit ) {
				// Nicht fremd: das Konto selbst löst die Regeln aus (gestohlene Sitzung?): Sitzungen beenden.
				if ( class_exists( '\\WP_Session_Tokens' ) ) {
					\WP_Session_Tokens::get_instance( $user_id )->destroy_all();
				}
				$this->melden( sprintf( 'Konto %d löst wiederholt Firewall-Regeln aus: Sitzungen beendet', $user_id ), $user_id );
			}
			return 'block';
		}

		if ( Settings::get( 'waf_autoblock' ) ) {
			if ( $fremd ) {
				if ( Blocklist::increment( 'wafx:' . $ip, $window ) === $limit ) {
					$this->melden( 'Viele Treffer von fremden Seiten (Sec-Fetch-Site), keine Sperre', 0 );
				}
			} else {
				// Scanner-Sofortsperre nur über den User-Agent (nicht von Fremdseiten auslösbar); Scanner-Treffer auf anderen Zielen zählen normal.
				$threshold = ( 'scanner' === $hit['group'] && 'ua' === $hit['target'] ) ? 1 : $limit;
				if ( Blocklist::increment( 'waf:' . $ip, $window ) >= $threshold ) {
					Blocklist::add( $ip, 'waf', (int) Settings::get( 'block_duration' ), 'Automatisch: wiederholte Firewall-Treffer' );
				}
			}
		}
		return 'block';
	}

	/**
	 * Schwelle erreicht: ein Protokolleintrag (Warnung) und ein Hinweis für die Administration, sonst nichts.
	 *
	 * @param string $text    Text.
	 * @param int    $user_id Konto (0 = keins).
	 */
	private function melden( $text, $user_id ) {
		Log::add( 'konto_auffaellig', $text, array( 'severity' => Log::WARNING, 'user_id' => (int) $user_id ) );
		set_transient( 'fgs_konto_auffaellig', array( 'id' => (int) $user_id, 'zeit' => time(), 'text' => $text ), DAY_IN_SECONDS );
		do_action( 'fgs_waf_account_flagged', (int) $user_id, $text );
	}

	/**
	 * 404-Flut erkennen (Scanner, die Pfade durchprobieren).
	 */
	public function track_404() {
		if ( ( defined( 'FGS_DISABLE_FIREWALL' ) && FGS_DISABLE_FIREWALL ) || ! is_404() || ! Settings::get( 'notfound_limit_enabled' ) || is_user_logged_in() || IP::fremd_ausgeloest() ) {
			return;
		}
		$ip = IP::get();
		if ( IP::is_allowlisted( $ip ) ) {
			return;
		}
		$path = (string) wp_parse_url( isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '', PHP_URL_PATH ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		if ( preg_match( '/\.(?:jpe?g|png|gif|webp|avif|svg|ico|css|js|map|woff2?|ttf|eot|mp4|webm)$/i', $path ) ) {
			return; // Fehlende Assets zählen nicht.
		}
		$limit = (int) Settings::get( 'notfound_limit' );
		$count = Blocklist::increment( 'nf:' . $ip, 60 );
		if ( $count > $limit && 'protect' === Settings::get( 'waf_mode' ) ) {
			Log::add( 'notfound_flood', sprintf( 'Mehr als %d 404-Fehler pro Minute', $limit ), array( 'severity' => Log::WARNING, 'user_id' => 0 ) );
			Blocklist::add( $ip, 'notfound', (int) Settings::get( 'block_duration' ), '404-Flut' );
			Blocklist::reset( 'nf:' . $ip );
			$this->deny( 403, 'Ihre IP-Adresse wurde vorübergehend gesperrt.', (int) Settings::get( 'block_duration' ), 'notfound' );
		}
	}

	/**
	 * Regelsatz. Jede Regel: id, group, targets, pattern, desc.
	 *
	 * Muster sind bewusst eng gefasst, um Fehlalarme in normalen Formularen
	 * (Kommentare, Bestellnotizen, Suche) zu vermeiden.
	 *
	 * @return array
	 */
	public static function rules() {
		$rules = array(
			// SQL-Injection.
			array( 'SQLI-001', 'sqli', array( 'query', 'body', 'cookie' ), '/\bunion(?:\s|\/\*.*?\*\/|\+)+(?:all(?:\s|\/\*.*?\*\/|\+)+|distinct(?:\s|\/\*.*?\*\/)+)?select\b/i', 'UNION SELECT' ),
			array( 'SQLI-002', 'sqli', array( 'query', 'body', 'cookie' ), '/[\'"`)]\s*\)*\s*(?:\bor\b|\band\b|\bxor\b|\|\||&&)\s*\(*\s*(?:\d+|[\'"][^\'"]{0,30}[\'"]|[a-z_]+\s*\(.{0,60}?\)+)\s*(?:=|<>|!=|<=?|>=?|\blike\b)\s*[\'"(]?\s*\w|[\'"]\s*(?:or|and)\s+(?:true|false|not\s+\d)\b/i', 'Boolesche Injektion (OR/AND)' ),
			array( 'SQLI-003', 'sqli', array( 'query', 'body', 'cookie' ), '/\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\s+[\'"]/i', 'Zeitbasierte Injektion' ),
			array( 'SQLI-004', 'sqli', array( 'query', 'body', 'cookie' ), '/\binformation_schema\b|\bmysql\.user\b|\bsys\.(?:user|schema)|@@(?:version|datadir|hostname)\b/i', 'Zugriff auf Systemtabellen' ),
			array( 'SQLI-005', 'sqli', array( 'query', 'body', 'cookie' ), '/\b(?:load_file|extractvalue|updatexml|exp\s*\(\s*~|name_const|geometrycollection)\s*\(|\binto\s+(?:out|dump)file\b/i', 'SQL-Funktionen zur Datenausleitung' ),
			array( 'SQLI-006', 'sqli', array( 'query', 'body', 'cookie' ), '/;\s*(?:drop|truncate|alter|create)\s+(?:table|database|user)\b|;\s*(?:delete\s+from|insert\s+into|update\s+\w+\s+set)\b/i', 'Gestapelte SQL-Anweisung' ),
			array( 'SQLI-007', 'sqli', array( 'query', 'cookie' ), '/\border\s+by\s+\d+\s*(?:--|#|\/\*)|\/\*!\d{0,5}|[\'"]\s*(?:--\s|#|\/\*)\s*$/i', 'SQL-Kommentar-Terminierung' ),
			// Subselect nur mit echtem SQL-Merkmal (WHERE x=, LIMIT n, *, Funktionsaufruf, a_b, @@, 0x, /*) oder
			// direktem Vergleich danach: „(select size from the list)“ ist normales Englisch (Issue #5).
			// CONCAT nur mit Komma-Argumenten, GROUP_CONCAT immer.
			array( 'SQLI-008', 'sqli', array( 'query', 'body', 'cookie' ), '/\(\s*select\b(?=[\s\S]{0,300}?\bfrom\b)(?:[^()]|\([^()]{0,100}\)){0,300}?(?:\bwhere\b[\s(]*[\w.`\'"]+[\s)\'"]*(?:[=<>!]|\b(?:r?like|regexp|is|between)\b|\bin\s*\()|\blimit\s+\d|\/\*|@@|\b0x[0-9a-f]|\*|[a-z]\((?![a-z]\))|\b[a-z]\w*_\w|`)|\(\s*select\s+[\w.`]+\s+from\s+[\w.`]+\s*\)\s*(?:[=<>!]|\blike\b)|\bgroup_concat\s*\(|\bconcat(?:_ws)?\s*\((?:[^(),]++|\([^()]*+\))*+,|\bchar\s*\(\s*\d+\s*(?:,\s*\d+\s*){2,}\)/i', 'Verschachteltes SELECT / CONCAT' ),

			// Cross-Site-Scripting.
			array( 'XSS-001', 'xss', array( 'query', 'body', 'path' ), '/<\s*\/?\s*script\b/i', 'Script-Tag' ),
			array( 'XSS-002', 'xss', array( 'query', 'body', 'path' ), '/[\s\/"\']on[a-z]{3,}\s*=/i', 'Event-Handler in HTML-Tag', 'event_handler_in_tag' ),
			// javascript: ohne Leerzeichen immer; mit Leerzeichen nur, wenn Code folgt (Aufruf, =, [, ?., Operator,
			// void/new/throw …) – nicht „javascript: kurs Trikot“ (Issue #5).
			array( 'XSS-003', 'xss', array( 'query', 'body' ), '/(?:java|vb)script\s*:(?!\s)|(?:java|vb)script\s*:\s+(?:[^\w\s]|[\w$]+\s*[(\[.=`?]|(?:void|throw|new|typeof|delete|await|import|eval)\b)|data\s*:\s*text\/html/i', 'JavaScript-/Data-URI' ),
			array( 'XSS-004', 'xss', array( 'query', 'body', 'path' ), '/<\s*(?:iframe|frame|object|embed|applet|base|meta|svg|math|form|isindex|template)\b/i', 'Gefährliches HTML-Element' ),
			array( 'XSS-005', 'xss', array( 'query', 'body' ), '/\b(?:alert|prompt|confirm)\s*\(\s*(?:\d|[\'"`]|document|window)|\bdocument\s*\.\s*(?:cookie|domain|write)\b|\bwindow\s*\.\s*location\s*=|\bfromcharcode\s*\(/i', 'JavaScript-Payload' ),
			array( 'XSS-006', 'xss', array( 'query' ), '/[\'"]\s*on[a-z]{3,}\s*=|[\'"]\s*(?:style|srcdoc|formaction)\s*=/i', 'Attribut-Ausbruch' ),

			// Local/Remote File Inclusion, Path Traversal.
			array( 'LFI-001', 'lfi', array( 'query', 'body', 'cookie', 'path', 'files' ), '/(?:\.\.[\/\\\\]){2,}|(?:^|[\/\\\\=])\.\.[\/\\\\](?:etc|proc|var|usr|windows|boot|wp-config|wp-admin|wp-includes)\b/i', 'Verzeichnis-Traversal' ),
			array( 'LFI-002', 'lfi', array( 'query', 'body', 'cookie' ), '/\/etc\/(?:passwd|shadow|group|hosts|issue)\b|\/proc\/self\/(?:environ|cmdline|fd)|\b(?:boot|win)\.ini\b|c:\\\\windows\\\\/i', 'Zugriff auf Systemdateien' ),
			array( 'LFI-003', 'lfi', array( 'query', 'body', 'cookie' ), '/\b(?:php|phar|zip|expect|glob|input|data|file|zlib|compress\.zlib|ogg|rar|ssh2)\s*:\/\//i', 'Gefährlicher Stream-Wrapper' ),
			array( 'LFI-004', 'lfi', array( 'query', 'cookie' ), '/\bwp-config\.php\b|\.htaccess\b|\.htpasswd\b/i', 'Zugriff auf Konfigurationsdateien' ),
			array( 'LFI-005', 'lfi', array( 'query', 'body', 'cookie', 'path' ), '/\x00/', 'Null-Byte' ),
			array( 'RFI-001', 'lfi', array( 'query' ), '/^(?:https?|ftp):\/\/[^?#\s]+\?+$/i', 'Remote File Inclusion' ),

			// Remote Code Execution / Injection.
			array( 'RCE-001', 'rce', array( 'query', 'body', 'cookie' ), '/<\?(?:php\b|=)|\b(?:eval|assert|passthru|shell_exec|popen|proc_open|pcntl_exec|base64_decode|gzinflate|gzuncompress|str_rot13|create_function|call_user_func(?:_array)?|preg_replace|system|exec|phpinfo)\s*\(\s*(?:\$|[\'"]|base64|gz|str_rot|\$_|\)|chr\()/i', 'PHP-Code-Injektion' ),
			array( 'RCE-002', 'rce', array( 'query', 'body', 'cookie' ), '/(?:;|\|\|?|&&|`|\$\()\s*(?:wget|curl|nc|ncat|netcat|bash|sh|zsh|python[23]?|perl|ruby|php|chmod|chown|rm|cat|ls|uname|whoami|id)\b(?:\s+(?:-|\/|https?:|\$|[\'"`.~])|\s*(?:[;|&`)]|$))/i', 'Shell-Befehlsinjektion' ),
			array( 'RCE-003', 'rce', array( 'query', 'body', 'cookie', 'ua' ), '/\$\{\s*(?:jndi|env|sys|lower|upper|::-)[:\s]/i', 'Log4Shell/JNDI-Lookup' ),
			array( 'RCE-004', 'rce', array( 'query', 'body', 'cookie' ), '/\bO:\d+:"[a-z_\\\\][\w\\\\]*":\d+:\{|\bC:\d+:"[a-z_\\\\]/i', 'PHP-Objekt-Deserialisierung' ),
			array( 'FILE-001', 'rce', array( 'files' ), '/\.(?:php[0-9]?|phtml|pht|phar|phps|cgi|pl|py|sh|shtml|asp|aspx|jsp)(?:\.|$)|^\.ht|^\.user\.ini$/i', 'Upload einer ausführbaren Datei' ),
			array( 'BODY-001', 'sensitive', array( 'body' ), '/^FGS_OVERSIZE_BODY$/', 'Anfrage-Body zu groß für vollständige Prüfung' ),
			array( 'RCE-005', 'rce', array( 'ua' ), '/\(\)\s*\{\s*:;\s*\};|<\?php|\b(?:eval|base64_decode)\s*\(/i', 'Shellshock/Code im User-Agent' ),

			// Scanner und Angriffswerkzeuge.
			array( 'SCAN-001', 'scanner', array( 'ua' ), '/\b(?:sqlmap|nikto|wpscan|acunetix|nessus|openvas|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|w3af|havij|jorgee|fimap|commix|xsstrike|arachni|skipfish|whatweb|morfeus|zmeu|paros|webinspect|appscan|netsparker|metasploit|hydra|brutus)\b/i', 'Bekanntes Angriffswerkzeug' ),

			// Sensible Pfade (wenn die Anfrage bis WordPress durchgereicht wird).
			array( 'PATH-001', 'sensitive', array( 'path' ), '/\/\.(?:env|git|svn|hg|bzr|DS_Store|aws|ssh|docker|vscode|idea)(?:\/|$|\.)|\/\.ht(?:access|passwd)$/i', 'Versteckte Konfigurationsdateien' ),
			array( 'PATH-002', 'sensitive', array( 'path' ), '/wp-config\.(?:php)?[._~-]?(?:bak|old|orig|save|swp|swo|txt|dist|backup|copy|zip|tar|gz|\d+)$|\/(?:backup|dump|db|database|site|www)[^\/]*\.(?:sql|sql\.gz|tar\.gz|tgz|zip|7z|bak)$/i', 'Backup-/Konfigurationsdatei' ),
			array( 'PATH-003', 'sensitive', array( 'path' ), '/\/(?:phpmyadmin|pma|myadmin|adminer|mysqladmin|sqlmanager|cgi-bin|vendor\/phpunit|phpunit|\.well-known\/[^\/]*\.php|xmlrpc\.php\.|wp-content\/debug\.log|server-status|elmah\.axd|actuator)(?:\/|$)/i', 'Scanner-Pfad' ),
			array( 'PATH-004', 'sensitive', array( 'path' ), '/\/wp-content\/(?:uploads|cache|upgrade)\/.*\.(?:php\d?|phtml|phar|pht|shtml|cgi|pl|py|sh)$/i', 'Skriptausführung im Upload-Verzeichnis' ),
			array( 'PATH-005', 'sensitive', array( 'path' ), '/\.(?:aspx?|jsp|jspa|do|action|cfm|ashx)$/i', 'Fremde Server-Technologie (Scanner)' ),
		);

		$out = array();
		foreach ( $rules as $r ) {
			$out[] = array(
				'id'      => $r[0],
				'group'   => $r[1],
				'targets' => $r[2],
				'pattern' => $r[3],
				'desc'    => $r[4],
				'scanner' => isset( $r[5] ) ? $r[5] : null,
			);
		}
		return apply_filters( 'fgs_waf_rules', $out );
	}

	/**
	 * Linearer Scanner: Event-Handler-Attribut (on…=) innerhalb eines HTML-Tags.
	 *
	 * Zerlegt Tags wie ein Browser (Attributwerte in Anführungszeichen dürfen „>“ und „<“
	 * enthalten, „/“ trennt Attribute). Jedes Zeichen wird höchstens einmal betrachtet –
	 * keine Längenbegrenzung, kein Backtracking (ReDoS-fest).
	 *
	 * @param string $value Normalisierter Wert.
	 * @return string|null Treffer oder null.
	 */
	public static function event_handler_in_tag( $value ) {
		if ( false === stripos( $value, 'on' ) || false === strpos( $value, '<' ) ) {
			return null;
		}
		$n   = strlen( $value );
		$pos = 0;
		while ( $pos < $n ) {
			$lt = strpos( $value, '<', $pos );
			if ( false === $lt || $lt + 1 >= $n ) {
				return null;
			}
			$i = $lt + 1;
			if ( ! ctype_alpha( $value[ $i ] ) ) {
				$pos = $i;
				continue;
			}
			// Tag-Name.
			$i += strcspn( $value, " \t\n\r\f/>", $i );
			// Attribute bis zum schließenden „>“ außerhalb von Anführungszeichen.
			while ( $i < $n ) {
				$i += strspn( $value, " \t\n\r\f/", $i );
				if ( $i >= $n || '>' === $value[ $i ] ) {
					break;
				}
				$name_len = strcspn( $value, " \t\n\r\f/>=", $i );
				$name     = substr( $value, $i, $name_len );
				$i       += max( 1, $name_len );
				$j        = $i + strspn( $value, " \t\n\r\f", $i );
				$has_eq   = $j < $n && '=' === $value[ $j ];
				if ( $has_eq && preg_match( '/^on[a-z]{3,}$/i', $name ) ) {
					return substr( $value, $lt, min( 60, $j - $lt + 1 ) );
				}
				if ( ! $has_eq ) {
					continue;
				}
				$i = $j + 1 + strspn( $value, " \t\n\r\f", $j + 1 );
				if ( $i < $n && ( '"' === $value[ $i ] || "'" === $value[ $i ] ) ) {
					$close = strpos( $value, $value[ $i ], $i + 1 );
					$i     = false === $close ? $n : $close + 1;
				} else {
					$i += strcspn( $value, " \t\n\r\f>", $i );
				}
			}
			$pos = $i + 1;
		}
		return null;
	}

	/**
	 * Prüft gesammelte Eingaben gegen die aktiven Regeln.
	 *
	 * @param array $inputs target => [ param => value ].
	 * @param array $ctx    Optional: skip_groups (Gruppen), skip_rules (Regel-ID => true), skip_params (Regel-ID => Parameternamen); entfallen für diese Anfrage.
	 * @return array|null Treffer.
	 */
	public function evaluate( array $inputs, array $ctx = array() ) {
		$disabled = array_map( 'strtoupper', Settings::lines( 'waf_disabled_rules' ) );
		$skip     = isset( $ctx['skip_groups'] ) ? (array) $ctx['skip_groups'] : array();
		$skip_r   = isset( $ctx['skip_rules'] ) ? (array) $ctx['skip_rules'] : array();
		$skip_p   = isset( $ctx['skip_params'] ) ? (array) $ctx['skip_params'] : array();
		$groups   = array(
			'sqli'      => Settings::get( 'waf_sqli' ),
			'xss'       => Settings::get( 'waf_xss' ),
			'lfi'       => Settings::get( 'waf_lfi' ),
			'rce'       => Settings::get( 'waf_rce' ),
			'scanner'   => Settings::get( 'waf_scanner' ),
			'sensitive' => Settings::get( 'waf_sensitive' ),
		);

		foreach ( self::rules() as $rule ) {
			if ( empty( $groups[ $rule['group'] ] ) || in_array( $rule['group'], $skip, true ) || isset( $skip_r[ $rule['id'] ] ) || in_array( $rule['id'], $disabled, true ) ) {
				continue;
			}
			foreach ( $rule['targets'] as $target ) {
				if ( empty( $inputs[ $target ] ) ) {
					continue;
				}
				foreach ( $inputs[ $target ] as $param => $value ) {
					if ( '' === $value || ( isset( $skip_p[ $rule['id'] ] ) && self::param_excepted( $target, (string) $param, (array) $skip_p[ $rule['id'] ] ) ) ) {
						continue;
					}
					// Regeln mit eigenem, linearem Scanner prüfen den ganzen Wert am Stück
					// (Muster über Blockgrenzen hinweg, z. B. Event-Handler hinter langem Attribut).
					if ( ! empty( $rule['scanner'] ) ) {
						$found = self::{$rule['scanner']}( $value );
						if ( null !== $found ) {
							return array(
								'id'     => $rule['id'],
								'group'  => $rule['group'],
								'desc'   => $rule['desc'],
								'target' => $target,
								'param'  => (string) $param,
								'match'  => $found,
							);
						}
						continue;
					}
					$len = strlen( $value );
					for ( $off = 0; $off < $len; $off += self::CHUNK ) {
						$part   = $len > self::CHUNK ? substr( $value, $off, self::CHUNK + self::OVERLAP ) : $value;
						$result = preg_match( $rule['pattern'], $part, $m );
						if ( false === $result ) {
							// Regex-Engine-Fehler (z. B. Backtracking-Limit): nicht durchlassen.
							return array(
								'id'     => 'WAF-000',
								'group'  => 'engine',
								'desc'   => 'Eingabe nicht prüfbar (' . $rule['id'] . ')',
								'target' => $target,
								'param'  => (string) $param,
								'match'  => '',
							);
						}
						if ( $result ) {
							return array(
								'id'     => $rule['id'],
								'group'  => $rule['group'],
								'desc'   => $rule['desc'],
								'target' => $target,
								'param'  => (string) $param,
								'match'  => $m[0],
							);
						}
					}
				}
			}
		}
		return null;
	}

	/**
	 * Sammelt und normalisiert die Request-Daten.
	 *
	 * @return array
	 */
	public function collect_inputs() {
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '';
		$path = (string) strtok( $uri, '?' );

		$this->truncated = false;
		$inputs          = array(
			'path'   => array( 'path' => self::normalize( $path ) ),
			'query'  => array(),
			'body'   => array(),
			'cookie' => array(),
			'files'  => array(),
			'ua'     => array( 'ua' => isset( $_SERVER['HTTP_USER_AGENT'] ) ? self::normalize( (string) $_SERVER['HTTP_USER_AGENT'] ) : '' ),
		);

		$this->flatten( $_GET, 'query', $inputs['query'] );
		// Roh-Querystring zusätzlich prüfen (fängt doppelt kodierte Payloads und Parameter-Namen).
		if ( ! empty( $_SERVER['QUERY_STRING'] ) ) {
			$inputs['query']['QUERY_STRING'] = self::normalize( urldecode( (string) $_SERVER['QUERY_STRING'] ) );
		}

		$this->flatten( $_POST, 'body', $inputs['body'] );

		// Bodies, die PHP nicht in $_POST zerlegt (JSON für REST/Store-API, XML, Text).
		$ctype = isset( $_SERVER['CONTENT_TYPE'] ) ? strtolower( (string) $_SERVER['CONTENT_TYPE'] ) : '';
		$len   = isset( $_SERVER['CONTENT_LENGTH'] ) ? (int) $_SERVER['CONTENT_LENGTH'] : 0;
		$form  = false !== strpos( $ctype, 'multipart/form-data' ) || false !== strpos( $ctype, 'application/x-www-form-urlencoded' );
		if ( empty( $_POST ) && ! $form ) {
			// Unabhängig von Content-Length lesen (Chunked-Transfer meldet keine Länge);
			// höchstens MAX_BODY + 1 Byte, Grenze anhand der tatsächlich gelesenen Daten.
			$raw = '';
			if ( $len > self::MAX_BODY ) {
				$inputs['body']['body#oversize'] = 'FGS_OVERSIZE_BODY'; // Body gar nicht erst lesen (kein 8-MB-String).
			} else {
				$stream = fopen( 'php://input', 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
				if ( $stream ) {
					$raw = (string) stream_get_contents( $stream, self::MAX_BODY + 1 );
					fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
				}
			}
			if ( '' === $raw ) {
				$raw = null;
			} elseif ( strlen( $raw ) > self::MAX_BODY ) {
				$inputs['body']['body#oversize'] = 'FGS_OVERSIZE_BODY';
				$raw                             = null;
			}
			if ( null !== $raw ) {
				$json = false !== strpos( $ctype, 'json' ) ? json_decode( $raw, true, 512 ) : null;
				if ( is_array( $json ) ) {
					$this->flatten( $json, 'body', $inputs['body'] );
				}
				if ( ! is_array( $json ) || $this->truncated ) {
					$inputs['body']['body#raw'] = self::normalize( $raw );
				}
			}
		}

		// Dateinamen von Uploads.
		foreach ( $_FILES as $field => $file ) {
			if ( isset( $file['name'] ) ) {
				$names = is_array( $file['name'] ) ? $file['name'] : array( $file['name'] );
				array_walk_recursive(
					$names,
					static function ( $name ) use ( &$inputs, $field ) {
						if ( is_string( $name ) && '' !== $name ) {
							$inputs['files'][ $field . '#' . count( $inputs['files'] ) ] = self::normalize( $name );
						}
					}
				);
			}
		}

		// Grenzen beim Zerlegen erreicht → Rohdaten zusätzlich vollständig prüfen.
		if ( $this->truncated && ! empty( $_SERVER['QUERY_STRING'] ) ) {
			$inputs['query']['QUERY_STRING#full'] = self::normalize( urldecode( (string) $_SERVER['QUERY_STRING'] ) );
		}

		foreach ( $_COOKIE as $name => $value ) {
			// WordPress-/WooCommerce-eigene Cookies sind signiert bzw. unkritisch.
			if ( preg_match( '/^(?:wordpress_|wp-settings|wp_woocommerce_session_|woocommerce_|wp_lang|comment_author|fgs_)/', (string) $name ) ) {
				continue;
			}
			if ( is_scalar( $value ) ) {
				$inputs['cookie'][ (string) $name ] = self::normalize( (string) $value );
			}
		}
		// phpcs:enable

		return $inputs;
	}

	/**
	 * Mehrdimensionale Arrays flach machen (Schlüssel werden mitgeprüft).
	 *
	 * @param mixed  $data   Daten.
	 * @param string $prefix Präfix.
	 * @param array  $out    Ziel.
	 * @param int    $depth  Tiefe.
	 *
	 * @phpstan-impure Setzt $this->truncated, wenn Grenzen erreicht werden.
	 */
	private function flatten( $data, $prefix, array &$out, $depth = 0 ) {
		if ( $depth > 64 || count( $out ) > 5000 ) {
			// Grenze erreicht: Rest nicht verwerfen, sondern gesammelt im Überlauf-Feld prüfen.
			$this->truncated = true;
			$rest            = is_array( $data ) ? (string) wp_json_encode( $data ) : (string) $data;
			$current         = isset( $out['#overflow'] ) ? $out['#overflow'] : '';
			if ( strlen( $current ) < self::MAX_BODY ) {
				$out['#overflow'] = $current . ' ' . self::normalize( $rest );
			}
			return;
		}
		foreach ( (array) $data as $key => $value ) {
			// Passwortfelder nie prüfen (beliebige Sonderzeichen sind dort legitim).
			if ( is_string( $key ) && preg_match( '/^(?:pwd|pass\d*|.*password.*)$/i', $key ) ) {
				continue;
			}
			$name = $prefix . '[' . $key . ']';
			if ( is_array( $value ) ) {
				$this->flatten( $value, $name, $out, $depth + 1 );
			} elseif ( is_scalar( $value ) ) {
				$out[ $name ] = self::normalize( (string) $value );
			}
			if ( ! is_int( $key ) && '' !== $key ) {
				$out[ $name . '#key' ] = self::normalize( (string) $key );
			}
		}
	}

	/**
	 * Normalisierung gegen Umgehung (Mehrfach-Kodierung, Entities, Kommentare).
	 *
	 * @param string $value Wert.
	 * @return string
	 */
	public static function normalize( $value ) {
		$value = (string) $value;
		// Bis zu dreifaches URL-Decoding.
		for ( $i = 0; $i < 3; $i++ ) {
			$decoded = rawurldecode( $value );
			if ( $decoded === $value ) {
				break;
			}
			$value = $decoded;
		}
		if ( false !== strpos( $value, '&' ) ) {
			$value = html_entity_decode( $value, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		}
		// Unicode-Escapes (\u003c) auflösen.
		if ( false !== stripos( $value, '\\u' ) ) {
			$value = preg_replace_callback(
				'/\\\\u([0-9a-f]{4})/i',
				static function ( $m ) {
					return mb_convert_encoding( pack( 'H*', $m[1] ), 'UTF-8', 'UCS-2BE' );
				},
				$value
			);
		}
		// SQL-Inline-Kommentare zwischen Schlüsselwörtern entfernen: UN/**/ION → UNION.
		if ( false !== strpos( $value, '/*' ) ) {
			$value = preg_replace( '/\/\*(?!!).*?\*\//s', ' ', $value );
		}
		// Whitespace-Läufe zusammenfassen (verhindert Umgehung und Backtracking-Last).
		$collapsed = preg_replace( '/\s+/u', ' ', (string) $value );
		if ( null === $collapsed ) {
			$collapsed = preg_replace( '/\s+/', ' ', (string) $value ); // Ungültiges UTF-8.
		}
		return (string) $collapsed;
	}

	/**
	 * Wert von rest_route aus GET oder POST: null, wenn der Parameter fehlt; sonst ein Text (leer oder ungültig = '').
	 *
	 * @return string|null
	 */
	private function rest_route_param() {
		foreach ( array( $_GET, $_POST ) as $src ) { // phpcs:ignore WordPress.Security.NonceVerification
			if ( isset( $src['rest_route'] ) ) {
				return is_string( $src['rest_route'] ) ? (string) wp_unslash( $src['rest_route'] ) : '';
			}
		}
		return null;
	}

	/**
	 * Roher Pfad der Anfrage (ohne Query).
	 *
	 * @return string
	 */
	private function raw_request_path() {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		return (string) strtok( $uri, '?' );
	}

	/**
	 * Normalisierter Pfad der aktuellen Anfrage.
	 *
	 * @return string
	 */
	private function request_path() {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		return self::normalize_path( (string) strtok( $uri, '?' ) );
	}

	/**
	 * Pfad-Ausnahmen (z. B. Zahlungsanbieter-Webhooks).
	 *
	 * @return bool
	 */
	private function path_allowed() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$path = self::effective_path( $this->request_path(), $this->rest_route_param() ); // bei rest_route zählt die Route, nicht der Pfad
		if ( null === $path ) {
			return (bool) apply_filters( 'fgs_waf_skip_request', false, $uri );
		}
		foreach ( Settings::lines( 'waf_allow_paths' ) as $prefix ) {
			if ( preg_match( '/^[A-Z]+-\d{3}@/', $prefix ) ) {
				continue; // REGEL@…-Zeilen nehmen nur diese eine Regel aus (exceptions()).
			}
			$prefix = self::normalize_path( $prefix );
			if ( '/' === $prefix || '' === $prefix ) {
				continue; // Alles ausnehmen ist nicht erlaubt.
			}
			$boundary = '/' === substr( $prefix, -1 ) ? $prefix : $prefix . '/';
			if ( $path === rtrim( $prefix, '/' ) || 0 === strpos( $path, $boundary ) ) {
				return true;
			}
		}
		return (bool) apply_filters( 'fgs_waf_skip_request', false, $uri );
	}

	/**
	 * Pfad normalisieren: dekodieren, doppelte Slashes und ./.. auflösen (RFC 3986, 5.2.4).
	 *
	 * @param string $path Pfad.
	 * @return string
	 */
	public static function normalize_path( $path ) {
		for ( $i = 0; $i < 3; $i++ ) {
			$decoded = rawurldecode( $path );
			if ( $decoded === $path ) {
				break;
			}
			$path = $decoded;
		}
		$path = str_replace( '\\', '/', $path );
		$out  = array();
		foreach ( explode( '/', $path ) as $seg ) {
			if ( '' === $seg || '.' === $seg ) {
				continue;
			}
			if ( '..' === $seg ) {
				array_pop( $out );
				continue;
			}
			$out[] = $seg;
		}
		$norm = '/' . implode( '/', $out );
		return ( '/' !== $norm && '/' === substr( $path, -1 ) ) ? $norm . '/' : $norm;
	}

	/**
	 * Benutzer-ID aus Login-Cookie, ohne den aktuellen Benutzer global zu setzen.
	 *
	 * @return int
	 */
	private function cookie_user_id() {
		if ( ! function_exists( 'wp_validate_auth_cookie' ) || ! defined( 'LOGGED_IN_COOKIE' ) ) {
			return 0;
		}
		if ( empty( $_COOKIE[ LOGGED_IN_COOKIE ] ) || ! is_string( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return 0; // Arrays o. Ä. gelten als nicht angemeldet.
		}
		$id = wp_validate_auth_cookie( '', 'logged_in' );
		return $id ? (int) $id : 0;
	}

	/**
	 * CLI/Cron ausnehmen.
	 *
	 * @return bool
	 */
	protected function is_cli() {
		return 'cli' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * Anfrage abweisen.
	 *
	 * @param int    $status HTTP-Status.
	 * @param string $text   Meldung.
	 * @param int    $retry  Retry-After in Sekunden.
	 * @param string $ref    Referenz für Support.
	 */
	public function deny( $status, $text, $retry = 0, $ref = '' ) {
		while ( ob_get_level() > 0 ) {
			ob_end_clean();
		}
		if ( ! headers_sent() ) {
			status_header( $status );
			nocache_headers();
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'X-Robots-Tag: noindex, nofollow' );
			if ( $retry > 0 ) {
				header( 'Retry-After: ' . (int) $retry );
			}
		}
		$code  = strtoupper( substr( hash( 'sha256', $ref . '|' . IP::get() . '|' . gmdate( 'YmdH' ) ), 0, 10 ) );
		$title = 429 === $status ? 'Zu viele Anfragen' : 'Zugriff verweigert';
		$host  = isset( $_SERVER['HTTP_HOST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '';
		printf(
			'<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>%1$s</title><style>body{font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f5f7;color:#1d2327;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}main{background:#fff;max-width:480px;margin:24px;padding:32px;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08)}h1{font-size:22px;margin:0 0 12px}code{background:#f0f0f1;padding:2px 6px;border-radius:4px}small{color:#646970}</style></head><body><main><h1>%1$s</h1><p>%2$s</p><p><small>Wenn Sie glauben, dass dies ein Fehler ist, wenden Sie sich an den Betreiber von %3$s und nennen Sie diesen Code: <code>%4$s</code></small></p></main></body></html>',
			esc_html( $title ),
			esc_html( $text ),
			esc_html( $host ),
			esc_html( $code )
		);
		exit;
	}
}
