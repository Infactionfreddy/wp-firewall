<?php
/**
 * Administrationsoberfläche.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Admin.
 */
class Admin {

	const SLUG = 'fg-shield';
	const CAP  = 'manage_options';
	/** Frühstart-Loader: aktueller und alter Dateiname (bis 1.0.2). */
	const LOADER     = 'wp-firewall-loader.php';
	const LOADER_ALT = 'fg-shield-loader.php';

	/**
	 * Instanz.
	 *
	 * @var Admin|null
	 */
	private static $instance = null;

	/**
	 * Singleton.
	 *
	 * @return Admin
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
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_action( 'admin_notices', array( $this, 'global_notices' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( FGS_FILE ), array( $this, 'action_links' ) );

		foreach ( array( 'save', 'block_add', 'block_remove', 'allow_self', 'htaccess', 'mu', 'export', 'import', 'log_export', 'log_clear', 'test_mail', 'update_check', 'geoip', 'login_unlock', 'scharfcheck', 'lern_ausnahme' ) as $a ) {
			add_action( 'admin_post_fgs_' . $a, array( $this, 'handle_' . $a ) );
		}
	}

	/**
	 * Menü.
	 */
	public function menu() {
		$issues = Settings::get( 'htaccess_monitor' ) ? Htaccess::open_issues() : 0;
		$badge  = $issues ? ' <span class="awaiting-mod">' . (int) $issues . '</span>' : '';
		$parent = wp_sicherheit_menue();
		// Position 1 (hinter dem ausgeblendeten Platzhalter): „Firewall & Anmeldung“ steht vor „Sicherheitslücken“.
		add_submenu_page( $parent, 'Firewall & Anmeldung', 'Firewall & Anmeldung', self::CAP, self::SLUG, array( $this, 'page' ), 1 );
		// Plakette mit Zähler am Hauptpunkt „Sicherheit“.
		if ( $issues ) {
			global $menu;
			foreach ( (array) $menu as $k => $item ) {
				if ( isset( $item[2] ) && $parent === $item[2] && false === strpos( $item[0], 'fgs-badge-top' ) ) {
					$menu[ $k ][0] .= str_replace( 'awaiting-mod', 'awaiting-mod fgs-badge-top', $badge ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
				}
			}
		}
	}

	/**
	 * Assets.
	 *
	 * @param string $hook Hook.
	 */
	public function assets( $hook ) {
		if ( false === strpos( (string) $hook, '_page_' . self::SLUG ) ) { // z. B. sicherheit_page_fg-shield
			return;
		}
		wp_enqueue_style( 'fgs-admin', FGS_URL . 'assets/css/admin.css', array(), FGS_VERSION );
		wp_enqueue_style( 'wp-plg', FGS_URL . 'assets/wp-plg.css', array(), FGS_VERSION );
		if ( isset( $_GET['tab'] ) && 'statistik' === sanitize_key( wp_unslash( $_GET['tab'] ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			wp_enqueue_style( 'fgs-optik', FGS_URL . 'assets/css/optik.css', array(), FGS_VERSION );
			wp_enqueue_script( 'fgs-statistik', FGS_URL . 'assets/js/statistik.js', array(), FGS_VERSION, true );
			wp_localize_script(
				'fgs-statistik',
				'fgsStat',
				array(
					'url'        => rest_url( Stats::ROUTE_NS . '/statistik' ),
					'nonce'      => wp_create_nonce( 'wp_rest' ),
					'locale'     => str_replace( '_', '-', get_user_locale() ),
					'wochentage' => array( 'Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa', 'So' ),
				)
			);
		}
		if ( isset( $_GET['tab'] ) && 'lernmodus' === sanitize_key( wp_unslash( $_GET['tab'] ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			wp_enqueue_style( 'fgs-optik', FGS_URL . 'assets/css/optik.css', array(), FGS_VERSION );
			wp_enqueue_script( 'fgs-lernmodus', FGS_URL . 'assets/js/lernmodus.js', array(), FGS_VERSION, true );
		}
		if ( isset( $_GET['tab'] ) && 'live' === sanitize_key( wp_unslash( $_GET['tab'] ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			wp_enqueue_style( 'fgs-optik', FGS_URL . 'assets/css/optik.css', array(), FGS_VERSION );
			wp_enqueue_script( 'fgs-live', FGS_URL . 'assets/js/live.js', array(), FGS_VERSION, true );
			wp_localize_script(
				'fgs-live',
				'fgsLive',
				array(
					'url'    => rest_url( Stats::ROUTE_NS . '/live' ),
					'nonce'  => wp_create_nonce( 'wp_rest' ),
					'locale' => str_replace( '_', '-', get_user_locale() ),
				)
			);
		}
	}

	/**
	 * Einheitlicher Fuß (Name, Version, Update-URI aus dem Plugin-Kopf).
	 */
	private function fuss() {
		$k = get_file_data( FGS_DIR . 'wp-firewall.php', array( 'n' => 'Plugin Name', 'v' => 'Version', 'u' => 'Update URI' ) );
		printf( '<p class="wp-plg-fuss">%s %s · infactionfreddy · <a href="%s" target="_blank" rel="noopener">GitHub</a></p>', esc_html( $k['n'] ), esc_html( $k['v'] ), esc_url( $k['u'] ) );
	}

	/**
	 * Plugin-Links.
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( $this->url() ) . '">Einstellungen</a>' );
		return $links;
	}

	/**
	 * URL.
	 *
	 * @param string $tab  Tab.
	 * @param array  $args Weitere Parameter.
	 * @return string
	 */
	public function url( $tab = '', array $args = array() ) {
		$args = array_merge( array( 'page' => self::SLUG ), $tab ? array( 'tab' => $tab ) : array(), $args );
		return add_query_arg( $args, admin_url( 'admin.php' ) );
	}

	/**
	 * Tabs.
	 *
	 * @return array
	 */
	private function tabs() {
		return array(
			'dashboard' => 'Übersicht',
			'statistik' => 'Statistik',
			'live'      => 'Live',
			'lernmodus' => 'Lernmodus',
			'schutz'    => 'Anmeldeschutz',
			'herkunft'  => 'Herkunft',
			'firewall'  => 'Firewall',
			'login'     => 'Anmeldung & 2FA',
			'htaccess'  => '.htaccess',
			'hardening' => 'Härtung',
			'blocks'    => 'Sperrliste',
			'log'       => 'Protokoll',
			'tools'     => 'Werkzeuge',
		);
	}

	/**
	 * Hinweis für nächsten Seitenaufruf.
	 *
	 * @param string $text Text.
	 * @param string $type success|error|warning|info.
	 */
	private function flash( $text, $type = 'success' ) {
		set_transient( 'fgs_flash_' . get_current_user_id(), array( $text, $type ), 60 );
	}

	/**
	 * Globale Warnungen auf allen Admin-Seiten (nur für Admins).
	 */
	public function global_notices() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		// Nur auf Dashboard, Plugin-Seiten und den Sicherheitsseiten – nicht auf jeder Admin-Seite.
		$schirm = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		$sid    = $schirm ? $schirm->id : '';
		if ( 'dashboard' !== $sid && 'plugins' !== $sid && false === strpos( $sid, 'fg-shield' ) && false === strpos( $sid, 'wp-sicherheit' ) ) {
			return;
		}
		$konto = get_transient( 'fgs_konto_auffaellig' );
		if ( is_array( $konto ) ) {
			printf( '<div class="notice notice-warning"><p><strong>WP Firewall:</strong> %1$s. <a href="%2$s">Protokoll prüfen</a></p></div>', esc_html( isset( $konto['text'] ) ? (string) $konto['text'] : 'Ein Konto löst wiederholt Firewall-Regeln aus' ), esc_url( $this->url( 'log', array( 'event' => 'konto_auffaellig' ) ) ) );
		}
		$proxy = IP::unconfigured_proxy_header();
		if ( $proxy && ! get_user_meta( get_current_user_id(), 'fgs_dismiss_proxy', true ) ) {
			printf(
				'<div class="notice notice-warning"><p><strong>WP Firewall:</strong> Ein Reverse-Proxy/CDN wurde erkannt (Header <code>%1$s</code>), ist aber nicht konfiguriert. Alle Besucher könnten dieselbe IP haben – Sperren würden dann alle treffen. <a href="%2$s">Jetzt einstellen</a></p></div>',
				esc_html( $proxy ),
				esc_url( $this->url( 'firewall' ) . '#ip' )
			);
		}
		if ( Settings::get( 'htaccess_monitor' ) ) {
			$status = get_option( Htaccess::OPT_STATUS, array() );
			foreach ( isset( $status['files'] ) ? $status['files'] : array() as $f ) {
				if ( in_array( $f['state'], array( 'new', 'missing', 'changed' ), true ) ) {
					printf(
						'<div class="notice notice-error"><p><strong>WP Firewall:</strong> Die .htaccess-Datei (%1$s) wurde %2$s. <a href="%3$s">Prüfen, freigeben oder wiederherstellen</a></p></div>',
						esc_html( $f['label'] ),
						esc_html( Htaccess::state_label( $f['state'] ) ),
						esc_url( $this->url( 'htaccess' ) )
					);
					break;
				}
			}
		}
	}

	/* =====================================================================
	 * Seiten
	 * =================================================================== */

	/**
	 * Hauptseite.
	 */
	public function page() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( 'Keine Berechtigung.' );
		}
		$tabs = $this->tabs();
		$tab  = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'dashboard'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! isset( $tabs[ $tab ] ) ) {
			$tab = 'dashboard';
		}
		$modus  = Settings::get( 'waf_mode' );
		$status = array(
			'protect'  => array( 'is-ok', 'Schützt' ),
			'learning' => array( 'is-warn', 'Lernmodus' ),
		)[ $modus ] ?? array( 'is-aus', 'Aus' );
		echo '<div class="wrap fgs-wrap wp-plg"><h1>Firewall &amp; Anmeldung <span class="wp-plg-status ' . esc_attr( $status[0] ) . '">' . esc_html( $status[1] ) . '</span></h1>';

		$flash = get_transient( 'fgs_flash_' . get_current_user_id() );
		if ( $flash ) {
			delete_transient( 'fgs_flash_' . get_current_user_id() );
			printf( '<div class="notice notice-%s is-dismissible" role="status"><p>%s</p></div>', esc_attr( $flash[1] ), wp_kses_post( $flash[0] ) );
		}

		echo '<nav class="nav-tab-wrapper">';
		foreach ( $tabs as $key => $label ) {
			$badge = '';
			if ( 'htaccess' === $key && Settings::get( 'htaccess_monitor' ) && Htaccess::open_issues() ) {
				$badge = ' <span class="fgs-dot"></span>';
			}
			printf( '<a href="%s" class="nav-tab %s">%s%s</a>', esc_url( $this->url( $key ) ), $tab === $key ? 'nav-tab-active' : '', esc_html( $label ), $badge ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		}
		echo '</nav><div class="fgs-tab">';
		switch ( $tab ) {
			case 'firewall':
				$this->tab_firewall();
				break;
			case 'login':
				$this->tab_login();
				break;
			case 'htaccess':
				$this->tab_htaccess();
				break;
			case 'hardening':
				$this->tab_hardening();
				break;
			case 'blocks':
				$this->tab_blocks();
				break;
			case 'log':
				$this->tab_log();
				break;
			case 'statistik':
				$this->tab_statistik();
				break;
			case 'live':
				$this->tab_live();
				break;
			case 'lernmodus':
				$t = isset( $_GET['tage'] ) ? absint( $_GET['tage'] ) : 7; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				Lernauswertung::render( $t, $this->url( 'lernmodus' ) );
				break;
			case 'herkunft':
				wp_enqueue_style( 'fgs-optik', FGS_URL . 'assets/css/optik.css', array(), FGS_VERSION );
				$z = isset( $_GET['z'] ) ? absint( $_GET['z'] ) : 168; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				Herkunft::render( in_array( $z, Anmeldeschutz::ZEITRAEUME, true ) ? $z : 168, $this->url( 'herkunft' ) );
				break;
			case 'schutz':
				wp_enqueue_style( 'fgs-optik', FGS_URL . 'assets/css/optik.css', array(), FGS_VERSION );
				$z = isset( $_GET['z'] ) ? absint( $_GET['z'] ) : 168; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				Anmeldeschutz::render( in_array( $z, Anmeldeschutz::ZEITRAEUME, true ) ? $z : 168, $this->tfa_coverage(), $this->url( 'schutz' ) );
				break;
			case 'tools':
				$this->tab_tools();
				break;
			default:
				$this->tab_dashboard();
		}
		echo '</div>';
		$this->fuss();
		echo '</div>';
	}

	/**
	 * Übersicht.
	 */
	private function tab_dashboard() {
		$day    = Log::counts_since( time() - DAY_IN_SECONDS );
		$week   = Log::counts_since( time() - 7 * DAY_IN_SECONDS );
		$blocks = Blocklist::active();
		$mode   = Settings::get( 'waf_mode' );
		$modes  = array( 'protect' => 'Schutz aktiv', 'learning' => 'Lernmodus', 'off' => 'Aus' );

		$checks = $this->health_checks();
		$bad    = count( array_filter( $checks, static function ( $c ) { return 'ok' !== $c[0]; } ) );

		echo '<div class="fgs-cards">';
		$this->card( 'Firewall', $modes[ $mode ], 'protect' === $mode ? 'ok' : ( 'learning' === $mode ? 'warn' : 'bad' ), $this->url( 'firewall' ) );
		$this->card( 'Blockierte Angriffe (24 h)', number_format_i18n( ( $day['waf_block'] ?? 0 ) + ( $day['rate_limit'] ?? 0 ) + ( $day['notfound_flood'] ?? 0 ) ), 'info', $this->url( 'log', array( 'event' => 'waf_block' ) ) );
		$this->card( 'Fehlgeschlagene Logins (24 h)', number_format_i18n( $day['login_failed'] ?? 0 ), ( $day['login_failed'] ?? 0 ) > 50 ? 'warn' : 'info', $this->url( 'log', array( 'event' => 'login_failed' ) ) );
		$this->card( 'Gesperrte IPs', number_format_i18n( count( $blocks ) ), 'info', $this->url( 'blocks' ) );
		$cov = $this->tfa_coverage();
		$this->card( '2FA-Pflichtkonten eingerichtet', $cov[0] . ' / ' . $cov[1], $cov[0] === $cov[1] ? 'ok' : 'bad', admin_url( 'users.php' ) );
		$this->card( 'Sicherheits-Checks', $bad ? $bad . ' Hinweis(e)' : 'Alles in Ordnung', $bad ? 'warn' : 'ok', '#fgs-health' );
		echo '</div>';

		echo '<div class="fgs-grid"><div class="fgs-panel" id="fgs-health"><h2>Sicherheits-Checks</h2><ul class="fgs-checks">';
		foreach ( $checks as $c ) {
			printf( '<li class="fgs-check-%1$s"><span class="fgs-ico"></span>%2$s</li>', esc_attr( $c[0] ), wp_kses_post( $c[1] ) );
		}
		echo '</ul></div>';

		echo '<div class="fgs-panel"><h2>Letzte 7 Tage</h2><table class="widefat striped"><tbody>';
		foreach ( array( 'waf_block', 'login_failed', 'login_lockout', 'tfa_success', 'tfa_failed', 'passkey_login', 'ip_blocked', 'htaccess_changed' ) as $ev ) {
			printf( '<tr><td>%s</td><td class="num">%s</td></tr>', esc_html( Log::labels()[ $ev ] ), esc_html( number_format_i18n( $week[ $ev ] ?? 0 ) ) );
		}
		echo '</tbody></table>';

		$top = Log::top_ips( time() - 7 * DAY_IN_SECONDS, 8 );
		if ( $top ) {
			echo '<h2>Auffälligste IPs (7 Tage)</h2><table class="widefat striped"><thead><tr><th>IP</th><th class="num">Ereignisse</th><th></th></tr></thead><tbody>';
			foreach ( $top as $row ) {
				$blocked = Blocklist::find( $row['ip'] );
				if ( Blocklist::is_protected( $row['ip'] ) ) {
					continue;
				}
				printf(
					'<tr><td><a href="%1$s"><code>%2$s</code></a></td><td class="num">%3$d</td><td>%4$s</td></tr>',
					esc_url( $this->url( 'log', array( 'ip' => $row['ip'] ) ) ),
					esc_html( $row['ip'] ),
					(int) $row['c'],
					$blocked ? '<span class="fgs-badge fgs-badge-bad">gesperrt</span>' : $this->inline_block_form( $row['ip'] ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				);
			}
			echo '</tbody></table>';
		}
		echo '</div></div>';

		$recent = Log::query( array( 'severity' => Log::WARNING, 'per_page' => 12 ) );
		echo '<div class="fgs-panel"><h2>Letzte Warnungen</h2>';
		$this->log_table( $recent['rows'] );
		echo '<p><a class="button" href="' . esc_url( $this->url( 'log' ) ) . '">Gesamtes Protokoll</a></p></div>';
	}

	/**
	 * Live-Verkehr: Gerüst, die Zeilen holt live.js aus der REST-Route.
	 */
	private function tab_live() {
		echo '<div class="fgso" id="fgso-live"><div class="fgso-kopf"><span class="fgso-live" id="fgsl-status">live, aktualisiert alle 5 Sekunden (nur bei sichtbarem Reiter)</span><span class="screen-reader-text" id="fgsl-ansage" role="status" aria-live="polite"></span><span class="fgso-zeitraum" role="group" aria-label="Filter"><button type="button" aria-pressed="true" data-f="alle">Alle</button><button type="button" aria-pressed="false" data-f="angriffe">Angriffe</button><button type="button" aria-pressed="false" data-f="anmeldungen">Anmeldungen</button><button type="button" aria-pressed="false" data-f="ausland">Ausland</button></span></div>';
		echo '<div class="fgso-fehler" id="fgsl-fehler" role="alert" hidden></div><div class="fgso-karte"><div class="fgso-tw"><table class="fgso-t fgsl-t" aria-describedby="fgsl-status"><caption class="screen-reader-text">Live-Ereignisse der letzten Minuten</caption><thead><tr><th>Zeit</th><th>Ereignis</th><th>Benutzerart</th><th>Land</th><th>IP</th><th>Konto</th><th>Ziel</th></tr></thead><tbody id="fgsl-body"></tbody></table></div><p class="fgso-leer" id="fgsl-leer" hidden>Noch keine Ereignisse.</p><p class="fgso-sub"><button type="button" class="button" id="fgsl-pause">Pausieren</button> Die letzten 100 Ereignisse aus dem Protokoll. Normale Seitenaufrufe stehen nicht darin. „Whois“ öffnet eine externe Auskunftsseite.</p></div></div>';
	}
	/**
	 * Statistik: Gerüst, die Zahlen und Grafiken holt statistik.js aus der REST-Route.
	 */
	private function tab_statistik() {
		$cov = $this->tfa_coverage();
		$k   = static function ( $key, $label, $class ) {
			printf( '<div class="fgso-kachel %1$s"><b data-k="%2$s">–</b><span>%3$s</span></div>', esc_attr( $class ), esc_attr( $key ), esc_html( $label ) );
		};
		echo '<div class="fgso" id="fgso"><div class="fgso-fehler" id="fgso-fehler" role="alert" hidden></div>';
		echo '<div class="fgso-kopf"><span class="fgso-live">live, aktualisiert alle 30 Sekunden (nur bei sichtbarem Reiter)</span><span class="fgso-zeitraum" role="group" aria-label="Zeitraum"><button type="button" aria-pressed="true" data-z="24">24 Std.</button><button type="button" aria-pressed="false" data-z="168">7 Tage</button><button type="button" aria-pressed="false" data-z="720">30 Tage</button></span></div>';
		echo '<div class="fgso-kacheln">';
		$k( 'angriffe', 'Angriffe erkannt', 'rot' );
		$k( 'wuerde_blocken', 'würde im Schutzmodus blocken', 'warn' );
		$k( 'login_ok', 'Anmeldungen', 'ok' );
		$k( 'login_falsch', 'falsche Anmeldungen', '' );
		printf( '<div class="fgso-kachel %1$s"><b>%2$s</b><span>Pflichtkonten mit 2FA</span></div>', $cov[0] === $cov[1] ? 'ok' : 'rot', esc_html( $cov[0] . ' / ' . $cov[1] ) );
		echo '</div>';
		$karte = static function ( $titel, $id, $tabelle = false, $alt = '' ) {
			printf( '<div class="fgso-karte"><div class="fgso-kh"><h2>%1$s</h2>%2$s</div><div id="%3$s" data-alt="%4$s"></div></div>', esc_html( $titel ), $tabelle ? '<button type="button" class="fgso-lk" data-for="' . esc_attr( $id ) . '">Tabelle</button>' : '', esc_attr( $id ), esc_attr( $alt ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		};
		$karte( 'Erkannte Ereignisse nach Art', 'fgso-c1', true, 'Ereignisse nach Art im Zeitverlauf' );
		echo '<div class="fgso-zwei">';
		$karte( 'Anmeldungen', 'fgso-c2', true, 'Anmeldungen nach Ergebnis' );
		$karte( 'Ereignisse nach Benutzerart', 'fgso-art' );
		$karte( 'Häufigste Angriffsmuster', 'fgso-muster' );
		$karte( 'Auffällige IPs (gekürzt)', 'fgso-ips' );
		$karte( 'Wann wird angegriffen? (30 Tage)', 'fgso-hm' );
		$karte( 'Was wird angegriffen?', 'fgso-ziele' );
		$karte( 'Anteil nach Art', 'fgso-ev' );
		$karte( 'Aktive Sperren', 'fgso-sperren' );
		echo '</div><p class="description">Ausgewertet wird das Protokoll der Firewall (Sperren, Lernmodus-Treffer, Anmeldungen, Rate-Limit, 404-Flut). Normale Seitenaufrufe werden nicht mitgezählt. IPs sind gekürzt; vollständige stehen im Protokoll.</p></div>';
	}

	/**
	 * Kachel.
	 *
	 * @param string $label Titel.
	 * @param string $value Wert.
	 * @param string $state ok|warn|bad|info.
	 * @param string $link  Link.
	 */
	private function card( $label, $value, $state, $link ) {
		printf( '<a class="fgs-card fgs-card-%1$s" href="%2$s"><span class="fgs-card-label">%3$s</span><span class="fgs-card-value">%4$s</span></a>', esc_attr( $state ), esc_url( $link ), esc_html( $label ), esc_html( $value ) );
	}

	/**
	 * 2FA-Abdeckung der Pflichtrollen.
	 *
	 * @return int[] [eingerichtet, gesamt]
	 */
	private function tfa_coverage() {
		$roles = (array) Settings::get( 'tfa_required_roles', array() );
		if ( ! $roles ) {
			return array( 0, 0 );
		}
		$users = get_users( array( 'role__in' => $roles, 'fields' => 'ID', 'number' => 500 ) );
		$ok    = 0;
		foreach ( $users as $uid ) {
			if ( Two_Factor::user_has_2fa( (int) $uid ) ) {
				$ok++;
			}
		}
		return array( $ok, count( $users ) );
	}

	/**
	 * Sicherheits-Checks.
	 *
	 * @return array [state, html]
	 */
	private function health_checks() {
		$c = array();
		$c[] = is_ssl() ? array( 'ok', 'HTTPS ist aktiv.' ) : array( 'bad', 'Die Website wird nicht über HTTPS aufgerufen. Passkeys und sichere Cookies benötigen HTTPS.' );
		$c[] = 'protect' === Settings::get( 'waf_mode' ) ? array( 'ok', 'Firewall im Schutzmodus.' ) : array( 'warn', 'Firewall ist nicht im Schutzmodus.' );
		$mu = defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/' . self::LOADER );
		$c[] = $mu ? array( 'ok', 'Frühstart-Loader aktiv (Firewall läuft vor allen Plugins).' ) : array( 'warn', 'Frühstart-Loader nicht installiert – <a href="' . esc_url( $this->url( 'tools' ) ) . '">unter Werkzeuge installieren</a>.' );
		$proxy = IP::unconfigured_proxy_header();
		$c[] = $proxy ? array( 'bad', 'Proxy/CDN erkannt (' . esc_html( $proxy ) . '), IP-Quelle nicht konfiguriert. Erkannte IP: <code>' . esc_html( IP::get() ) . '</code>' ) : array( 'ok', 'IP-Erkennung: <code>' . esc_html( IP::get() ) . '</code> (Ihre aktuelle IP).' );
		$alt = array_merge( IP::list_errors( (string) Settings::get( 'ip_allowlist', '' ), true ), IP::list_errors( (string) Settings::get( 'trusted_proxies', '' ), false ) );
		if ( $alt ) {
			$c[] = array( 'bad', 'Allowlist/Proxy-Liste enthält ungültige oder zu breite Einträge (<code>' . esc_html( implode( '; ', $alt ) ) . '</code>). Beim nächsten Speichern werden sie abgelehnt; Einträge mit /0 wirken nicht.' );
		}
		$c[] = 'disable' === Settings::get( 'xmlrpc_mode' ) ? array( 'ok', 'XML-RPC deaktiviert.' ) : array( 'warn', 'XML-RPC ist erreichbar.' );
		$c[] = ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY && defined( 'WP_DEBUG' ) && WP_DEBUG ) ? array( 'bad', 'WP_DEBUG_DISPLAY ist aktiv – Fehlermeldungen sind öffentlich sichtbar.' ) : array( 'ok', 'Fehlerausgabe ist nicht öffentlich.' );
		$c[] = ( Settings::get( 'disable_file_editor' ) || ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ) ? array( 'ok', 'Datei-Editor im Backend gesperrt.' ) : array( 'warn', 'Theme-/Plugin-Editor ist aktiv.' );
		$cfg = file_exists( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : dirname( ABSPATH ) . '/wp-config.php';
		if ( file_exists( $cfg ) ) {
			$perm = fileperms( $cfg ) & 0777;
			$c[]  = ( $perm & 0007 ) ? array( 'bad', sprintf( 'wp-config.php ist für alle lesbar/schreibbar (%o). Empfohlen: 600 oder 640.', $perm ) ) : array( 'ok', sprintf( 'wp-config.php-Rechte: %o.', $perm ) );
		}
		$c[] = get_option( 'users_can_register' ) && 'administrator' === get_option( 'default_role' ) ? array( 'bad', 'Neue Registrierungen erhalten Administratorrechte!' ) : array( 'ok', 'Standardrolle für Registrierungen ist unkritisch.' );
		if ( Settings::get( 'htaccess_monitor' ) ) {
			$n   = Htaccess::open_issues();
			$c[] = $n ? array( 'bad', $n . ' offene .htaccess-Abweichung(en). <a href="' . esc_url( $this->url( 'htaccess' ) ) . '">Prüfen</a>' ) : array( 'ok', '.htaccess-Dateien unverändert.' );
		}
		$admins = get_users( array( 'role' => 'administrator', 'fields' => array( 'user_login' ) ) );
		foreach ( $admins as $a ) {
			if ( in_array( strtolower( $a->user_login ), array( 'admin', 'administrator', 'root' ), true ) ) {
				$c[] = array( 'warn', 'Ein Administrator heißt „' . esc_html( $a->user_login ) . '“ – leicht zu erraten.' );
			}
		}
		global $wp_version;
		$updates = get_site_transient( 'update_plugins' );
		$pending = is_object( $updates ) && ! empty( $updates->response ) ? count( $updates->response ) : 0;
		$c[] = $pending ? array( 'warn', $pending . ' Plugin-Update(s) ausstehend. <a href="' . esc_url( admin_url( 'update-core.php' ) ) . '">Aktualisieren</a>' ) : array( 'ok', 'Alle Plugins aktuell (WordPress ' . esc_html( $wp_version ) . ').' );
		foreach ( Selbstcheck::gesundheit( Selbstcheck::gesundheit_umgebung() ) as $row ) {
			if ( 0 !== strpos( $row[1], 'Frühstart-Loader' ) ) { // Der Loader wird oben schon geprüft.
				$c[] = $row;
			}
		}
		return $c;
	}

	/**
	 * Mini-Formular „sperren“.
	 *
	 * @param string $ip IP.
	 * @return string
	 */
	private function inline_block_form( $ip ) {
		return '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="fgs-inline">'
			. wp_nonce_field( 'fgs_block_add', '_wpnonce', true, false )
			. '<input type="hidden" name="action" value="fgs_block_add"><input type="hidden" name="ip" value="' . esc_attr( $ip ) . '"><input type="hidden" name="duration" value="' . (int) DAY_IN_SECONDS . '">'
			. '<button class="button button-small">24 h sperren</button></form>';
	}

	/* ---------------------------------------------------------------------
	 * Einstellungs-Tabs
	 * ------------------------------------------------------------------- */

	/**
	 * Felddefinitionen je Tab.
	 *
	 * @param string $tab Tab.
	 * @return array
	 */
	private function fields( $tab ) {
		$roles = array();
		foreach ( wp_roles()->get_names() as $key => $name ) {
			$roles[ $key ] = translate_user_role( $name );
		}
		$f = array(
			'firewall'  => array(
				array( 'section', 'Betriebsart' ),
				array( 'waf_mode', 'select', 'Firewall-Modus', 'Lernmodus protokolliert nur – ideal für die ersten Tage, um Fehlalarme zu finden.', array( 'protect' => 'Schutz (blockieren)', 'learning' => 'Lernmodus (nur protokollieren)', 'off' => 'Aus' ) ),
				array( 'klassen_mode', 'select', 'Regeln je Benutzerart', 'Steuert den Zugriff von Kunden auf den WordPress-Backend und REST-Schreibanfragen.', array( 'protect' => 'Schutz (blockieren)', 'learning' => 'Lernmodus (nur protokollieren)', 'off' => 'Aus' ) ),
				array( 'section', 'Regelgruppen' ),
				array( 'waf_sqli', 'checkbox', 'SQL-Injection' ),
				array( 'waf_xss', 'checkbox', 'Cross-Site-Scripting (XSS)' ),
				array( 'waf_lfi', 'checkbox', 'Datei-Einbindung / Verzeichnis-Traversal' ),
				array( 'waf_rce', 'checkbox', 'Code- und Befehlsinjektion, Log4Shell, Deserialisierung' ),
				array( 'waf_scanner', 'checkbox', 'Angriffswerkzeuge (sqlmap, WPScan, Nikto …) – sofortige Sperre' ),
				array( 'waf_sensitive', 'checkbox', 'Zugriffe auf sensible Pfade (.env, .git, Backups, PHP in Uploads)' ),
				array( 'waf_admin_bypass', 'checkbox', 'Redakteure: HTML beim Bearbeiten erlauben', 'Lockert nur die XSS-Regeln beim Bearbeiten von Beiträgen. SQL-, Datei- und Code-Regeln gelten für alle.' ),
				array( 'waf_disabled_rules', 'textarea', 'Deaktivierte Regeln', 'Regel-IDs aus dem Protokoll, eine pro Zeile (z. B. XSS-004).' ),
				array( 'waf_allow_paths', 'textarea', 'Ausgenommene Pfade', 'Eine pro Zeile. <code>/pfad/</code> nimmt den Pfad von allen Regeln aus; besser nur eine Regel: <code>XSS-004@/pfad/</code>, <code>XSS-004@feldname</code> oder <code>XSS-003@/?wc-api=paypal</code>.' ),
				array( 'waf_vorlagen', 'checkbox', 'Shop-Vorlagen anwenden (Standard: aus)', 'Erlaubt HTML nur in Store-API, wc-ajax, PayPal-Webhook (?wc-api=WC_Gateway_Paypal) und royals/v1; nur die XSS-Regeln, SQL-, Datei- und Code-Regeln gelten weiter. Erst im Lernmodus prüfen, ob sie nötig sind.' ),
				array( 'section', 'Automatische Sperren & Limits' ),
				array( 'waf_autoblock', 'checkbox', 'IP nach wiederholten Firewall-Treffern sperren' ),
				array( 'waf_autoblock_hits', 'number', 'Treffer bis zur Sperre' ),
				array( 'waf_autoblock_window', 'number', 'Zeitfenster (Sekunden)' ),
				array( 'block_duration', 'number', 'Sperrdauer (Sekunden)', '3600 = 1 Stunde, 86400 = 1 Tag.' ),
				array( 'notfound_limit_enabled', 'checkbox', '404-Flut-Schutz (Scanner, die Pfade durchprobieren)' ),
				array( 'notfound_limit', 'number', 'Max. 404-Fehler pro Minute' ),
				array( 'rate_limit_enabled', 'checkbox', 'Allgemeines Rate-Limit für nicht angemeldete Besucher' ),
				array( 'rate_limit_rpm', 'number', 'Max. Anfragen pro Minute und IP (Seiten)', 'Achtung bei Seiten mit vielen AJAX-Aufrufen; 240 ist ein sicherer Startwert.' ),
				array( 'rate_limit_login_rpm', 'number', 'Max. pro Minute: wp-login.php' ),
				array( 'rate_limit_ajax_rpm', 'number', 'Max. pro Minute: wc-ajax und admin-ajax' ),
				array( 'rate_limit_rest_rpm', 'number', 'Max. pro Minute: REST-API' ),
				array( 'rate_limit_action', 'select', 'Bei Überschreitung', 'Drosseln antwortet nur 429 mit Wartezeit. Zahlungs-Webhooks und echte Suchmaschinen werden nie begrenzt. Wirkt nur im Schutzmodus.', array( 'throttle' => 'Drosseln (429)', 'block' => 'IP sperren' ) ),
				array( 'section', 'IP-Erkennung & Allowlist', 'ip' ),
				array( 'ip_source', 'select', 'IP-Quelle', 'Nur ändern, wenn die Website hinter einem Proxy/CDN (z. B. Cloudflare) läuft. Ihre aktuell erkannte IP: <code>' . esc_html( IP::get() ) . '</code>', array( 'remote_addr' => 'Direkt (REMOTE_ADDR) – Standard', 'x_forwarded_for' => 'X-Forwarded-For (Reverse-Proxy)', 'cf_connecting_ip' => 'CF-Connecting-IP (Cloudflare)', 'x_real_ip' => 'X-Real-IP (nginx-Proxy)' ) ),
				array( 'trusted_proxies', 'textarea', 'Vertrauenswürdige Proxys', 'IPs/CIDR-Bereiche des Proxys/CDN, eine pro Zeile. Header werden NUR von diesen Adressen akzeptiert.' ),
				array( 'ip_allowlist', 'textarea', 'Allowlist (niemals sperren)', 'IPs oder CIDR, eine pro Zeile, z. B. Büro-IP oder Monitoring. Kommentare mit #.' ),
			),
			'login'     => array(
				array( 'section', 'Brute-Force-Schutz' ),
				array( 'login_max_failures', 'number', 'Fehlversuche bis zur Sperre' ),
				array( 'login_window', 'number', 'Zeitfenster (Sekunden)' ),
				array( 'login_lockout', 'number', 'Login-Sperre (Sekunden)', 'Nach 3 Sperren in 24 h wird die IP für 24 h vollständig gesperrt.' ),
				array( 'login_block_usernames', 'textarea', 'Sofort-Sperre bei diesen Benutzernamen', 'Nur wenn kein echtes Konto so heißt.' ),
				array( 'login_generic_errors', 'checkbox', 'Einheitliche Fehlermeldung (verrät nicht, ob ein Konto existiert)' ),
				array( 'block_user_enum', 'checkbox', 'Benutzer-Enumeration verhindern (?author=, REST /users, oEmbed, Sitemap)' ),
				array( 'xmlrpc_mode', 'select', 'XML-RPC', 'Jetpack und die alte WordPress-App benötigen XML-RPC.', array( 'disable' => 'Komplett deaktivieren (empfohlen)', 'no_multicall' => 'Nur gefährliche Methoden sperren', 'allow' => 'Erlauben' ) ),
				array( 'disable_app_passwords', 'checkbox', 'Anwendungspasswörter deaktivieren', 'Nur aktivieren, wenn keine externen Dienste (z. B. Warenwirtschaft) per REST-API zugreifen.' ),
				array( 'password_min_length', 'number', 'Mindestlänge Passwort (2FA-Pflichtrollen)', '0 = aus.' ),
				array( 'section', 'Zwei-Faktor-Anmeldung' ),
				array( 'tfa_enabled', 'checkbox', 'Zwei-Faktor-Anmeldung aktivieren' ),
				array( 'tfa_required_roles', 'roles', 'Pflicht für Rollen', 'Diese Benutzer müssen 2FA einrichten (3 Tage Schonfrist, danach nur noch Profilseite).', $roles ),
				array( 'tfa_allow_passkey', 'checkbox', 'Passkeys erlauben (empfohlen)' ),
				array( 'tfa_allow_totp', 'checkbox', 'Authenticator-App (TOTP) erlauben' ),
				array( 'tfa_allow_email', 'checkbox', 'Code per E-Mail erlauben' ),
				array( 'tfa_remember_days', 'number', '„Diesem Gerät vertrauen“ (Tage)', '0 = immer 2FA abfragen (empfohlen für Admins).' ),
				array( 'section', 'Passkeys' ),
				array( 'passkey_passwordless', 'checkbox', 'Passwortlose Anmeldung mit Passkey (wp-login.php & WooCommerce „Mein Konto“)' ),
				array( 'passkey_user_verification', 'select', 'Benutzerverifizierung', 'Erforderlich = Face ID/Touch ID/PIN muss bestätigt werden.', array( 'required' => 'Erforderlich (empfohlen)', 'preferred' => 'Bevorzugt' ) ),
			),
			'hardening' => array(
				array( 'section', 'HTTP & WordPress' ),
				array( 'headers_enabled', 'checkbox', 'Sicherheits-Header senden (X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy)' ),
				array( 'hsts_enabled', 'checkbox', 'HSTS aktivieren', 'Nur aktivieren, wenn die Domain und alle Subdomains dauerhaft per HTTPS erreichbar sind.' ),
				array( 'hide_wp_version', 'checkbox', 'WordPress-Version verbergen' ),
				array( 'disable_file_editor', 'checkbox', 'Theme-/Plugin-Editor im Backend sperren' ),
				array( 'section', '.htaccess-Kontrolle' ),
				array( 'htaccess_monitor', 'checkbox', '.htaccess-Dateien stündlich auf Änderungen und Schadcode prüfen' ),
				array( 'htaccess_email', 'checkbox', 'Bei Änderungen E-Mail an die Administrator-Adresse senden' ),
				array( 'htaccess_hardening', 'checkbox', 'Härtungsblock in die Haupt-.htaccess schreiben', 'Sperrt wp-config.php, Backups, versteckte Dateien, Verzeichnislisting (und XML-RPC, falls deaktiviert). Wird nach dem Schreiben automatisch getestet und bei Serverfehler zurückgerollt.' ),
				array( 'protect_uploads_php', 'checkbox', 'PHP-Ausführung im Upload-Verzeichnis verbieten', 'Schreibt eine .htaccess nach wp-content/uploads/. Unter nginx muss dies in der Server-Konfiguration erfolgen.' ),
			),
			'tools'     => array(
				array( 'section', 'Protokoll & Deinstallation' ),
				array( 'log_retention_days', 'number', 'Protokoll aufbewahren (Tage)' ),
				array( 'log_ip_shorten_days', 'number', 'IPs im Protokoll nach (Tagen) kürzen, 0 = nie (Datenschutz: 7 empfohlen; aktive Sperren behalten die volle IP)' ),
				array( 'delete_data_on_uninstall', 'checkbox', 'Beim Löschen des Plugins alle Daten entfernen (inkl. 2FA-Einstellungen und Passkeys der Benutzer)' ),
			),
		);
		return isset( $f[ $tab ] ) ? $f[ $tab ] : array();
	}

	/**
	 * Formular rendern.
	 *
	 * @param string $tab Tab.
	 */
	private function settings_form( $tab ) {
		$s = Settings::all();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="fgs-form">';
		wp_nonce_field( 'fgs_save' );
		echo '<input type="hidden" name="action" value="fgs_save"><input type="hidden" name="tab" value="' . esc_attr( $tab ) . '">';
		$open = false;
		foreach ( $this->fields( $tab ) as $field ) {
			if ( 'section' === $field[0] ) {
				if ( $open ) {
					echo '</tbody></table>';
				}
				printf( '<h2 %s>%s</h2><table class="form-table" role="presentation"><tbody>', isset( $field[2] ) ? 'id="' . esc_attr( $field[2] ) . '"' : '', esc_html( $field[1] ) );
				$open = true;
				continue;
			}
			list( $key, $type, $label ) = $field;
			$desc  = isset( $field[3] ) ? $field[3] : '';
			$opts  = isset( $field[4] ) ? $field[4] : array();
			$value = $s[ $key ];
			$name  = 'fgs[' . $key . ']';
			echo '<tr><th scope="row"><label for="fgs-' . esc_attr( $key ) . '">' . esc_html( $label ) . '</label></th><td>';
			switch ( $type ) {
				case 'checkbox':
					printf( '<label><input type="checkbox" id="fgs-%1$s" name="%2$s" value="1" %3$s> aktiv</label>', esc_attr( $key ), esc_attr( $name ), checked( (int) $value, 1, false ) );
					break;
				case 'number':
					printf( '<input type="number" id="fgs-%1$s" name="%2$s" value="%3$d" class="small-text" min="0">', esc_attr( $key ), esc_attr( $name ), (int) $value );
					break;
				case 'textarea':
					printf( '<textarea id="fgs-%1$s" name="%2$s" rows="4" class="large-text code">%3$s</textarea>', esc_attr( $key ), esc_attr( $name ), esc_textarea( $value ) );
					break;
				case 'select':
					printf( '<select id="fgs-%1$s" name="%2$s">', esc_attr( $key ), esc_attr( $name ) );
					foreach ( $opts as $ov => $ol ) {
						printf( '<option value="%s" %s>%s</option>', esc_attr( $ov ), selected( $value, $ov, false ), esc_html( $ol ) );
					}
					echo '</select>';
					break;
				case 'roles':
					echo '<fieldset class="fgs-roles">';
					foreach ( $opts as $rk => $rl ) {
						printf( '<label><input type="checkbox" name="%1$s[]" value="%2$s" %3$s> %4$s</label>', esc_attr( $name ), esc_attr( $rk ), checked( in_array( $rk, (array) $value, true ), true, false ), esc_html( $rl ) );
					}
					echo '</fieldset>';
					break;
			}
			if ( $desc ) {
				echo '<p class="description">' . wp_kses_post( $desc ) . '</p>';
			}
			echo '</td></tr>';
		}
		if ( $open ) {
			echo '</tbody></table>';
		}
		submit_button( 'Einstellungen speichern' );
		echo '</form>';
	}

	/**
	 * Firewall.
	 */
	private function tab_firewall() {
		echo '<p class="fgs-intro">Die Firewall prüft jede Anfrage auf Angriffsmuster, bevor WordPress und WooCommerce sie verarbeiten. Treffer erscheinen im <a href="' . esc_url( $this->url( 'log' ) ) . '">Protokoll</a> mit Regel-ID.</p>';
		$this->settings_form( 'firewall' );
		echo '<div class="fgs-panel"><h2>Aktive Regeln</h2><table class="widefat striped fgs-rules"><thead><tr><th>ID</th><th>Gruppe</th><th>Beschreibung</th><th>Prüft</th></tr></thead><tbody>';
		foreach ( Firewall::rules() as $r ) {
			printf( '<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>', esc_html( $r['id'] ), esc_html( $r['group'] ), esc_html( $r['desc'] ), esc_html( implode( ', ', $r['targets'] ) ) );
		}
		echo '</tbody></table></div>';
	}

	/**
	 * Login & 2FA.
	 */
	private function tab_login() {
		echo '<p class="fgs-intro">Die Zwei-Faktor-Abfrage greift bei wp-login.php und allen Formularen, die WordPress-Logins nutzen (z. B. WooCommerce „Mein Konto“ und Kasse). Jeder Benutzer richtet seine Methoden unter <a href="' . esc_url( admin_url( 'profile.php#fgs-security' ) ) . '">Profil → Sicherheit</a> ein.</p>';
		$this->settings_form( 'login' );

		$roles = (array) Settings::get( 'tfa_required_roles', array() );
		if ( $roles ) {
			$users = get_users( array( 'role__in' => $roles, 'number' => 200 ) );
			echo '<div class="fgs-panel"><h2>Status der Pflichtkonten</h2><table class="widefat striped"><thead><tr><th>Benutzer</th><th>Rolle</th><th>Passkeys</th><th>App</th><th>E-Mail</th><th>Backup-Codes</th></tr></thead><tbody>';
			foreach ( $users as $u ) {
				printf(
					'<tr><td><a href="%1$s">%2$s</a></td><td>%3$s</td><td>%4$d</td><td>%5$s</td><td>%6$s</td><td>%7$d</td></tr>',
					esc_url( get_edit_user_link( $u->ID ) . '#fgs-security' ),
					esc_html( $u->user_login ),
					esc_html( implode( ', ', $u->roles ) ),
					(int) Passkeys::count_for_user( $u->ID ),
					Two_Factor::has_totp( $u->ID ) ? '✓' : '–',
					Two_Factor::has_email( $u->ID ) ? '✓' : '–',
					(int) Two_Factor::backup_count( $u->ID )
				);
			}
			echo '</tbody></table></div>';
		}
	}

	/**
	 * Härtung.
	 */
	private function tab_hardening() {
		$this->settings_form( 'hardening' );
	}

	/**
	 * .htaccess-Kontrolle.
	 */
	private function tab_htaccess() {
		if ( ! Htaccess::server_supports_htaccess() ) {
			echo '<div class="notice notice-warning inline"><p>Der Webserver scheint kein Apache/LiteSpeed zu sein (z. B. nginx). .htaccess-Dateien werden dann nicht ausgewertet; die Überwachung erkennt aber trotzdem Manipulationen.</p></div>';
		}
		$status = Htaccess::check( false );
		$post   = esc_url( admin_url( 'admin-post.php' ) );
		$nonce  = wp_nonce_field( 'fgs_htaccess', '_wpnonce', true, false );

		echo '<p class="fgs-intro">WP Firewall speichert einen freigegebenen Referenzstand jeder .htaccess-Datei, prüft stündlich auf Abweichungen und typische Schadcode-Muster (Spam-Weiterleitungen, eingeschleuste PHP-Dateien) und kann den freigegebenen Stand mit einem Klick wiederherstellen. Jede Änderung wird per Loopback-Test geprüft und bei Serverfehlern automatisch zurückgenommen.</p>';
		printf(
			'<form method="post" action="%1$s" class="fgs-inline">%2$s<input type="hidden" name="action" value="fgs_htaccess"><input type="hidden" name="do" value="check"><button class="button">Jetzt prüfen</button></form> <span class="description">Letzte Prüfung: %3$s</span>',
			$post, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			$nonce, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			esc_html( wp_date( 'd.m.Y H:i:s', (int) $status['checked'] ) )
		);

		$state_class = array( 'ok' => 'ok', 'absent' => 'info', 'new' => 'bad', 'missing' => 'bad', 'changed' => 'bad' );
		foreach ( $status['files'] as $key => $f ) {
			$base = Htaccess::baseline( $key );
			echo '<div class="fgs-panel fgs-ht">';
			printf(
				'<h2>%1$s <span class="fgs-badge fgs-badge-%2$s">%3$s</span></h2><p><code>%4$s</code></p>',
				esc_html( $f['label'] ),
				esc_attr( $state_class[ $f['state'] ] ),
				esc_html( ucfirst( Htaccess::state_label( $f['state'] ) ) ),
				esc_html( $f['path'] )
			);
			if ( 'absent' !== $f['state'] && 'missing' !== $f['state'] ) {
				printf(
					'<p class="description">Größe %1$s · geändert %2$s · Rechte %3$s%4$s</p>',
					esc_html( size_format( $f['size'] ) ),
					esc_html( wp_date( 'd.m.Y H:i', (int) $f['mtime'] ) ),
					esc_html( $f['perms'] ),
					$f['perm_ok'] ? '' : ' <span class="fgs-badge fgs-badge-bad">für alle beschreibbar – auf 644 setzen</span>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				);
			}
			if ( $base && ! empty( $base['time'] ) ) {
				$by = $base['user_id'] ? get_userdata( $base['user_id'] ) : null;
				printf( '<p class="description">Referenz: %1$s (%2$s%3$s)</p>', esc_html( wp_date( 'd.m.Y H:i', (int) $base['time'] ) ), esc_html( $base['note'] ), $by ? ', ' . esc_html( $by->user_login ) : '' );
			}

			if ( $f['findings'] ) {
				echo '<ul class="fgs-findings">';
				foreach ( $f['findings'] as $fd ) {
					printf( '<li class="fgs-sev-%1$d"><strong>Zeile %2$d:</strong> %3$s<br><code>%4$s</code></li>', (int) $fd['severity'], (int) $fd['line'], esc_html( $fd['desc'] ), esc_html( $fd['text'] ) );
				}
				echo '</ul>';
			}

			if ( in_array( $f['state'], array( 'changed', 'new', 'missing' ), true ) && $base ) {
				$current = Htaccess::snapshot( $f['path'] );
				$diff    = wp_text_diff(
					(string) $base['content'],
					(string) $current['content'],
					array(
						'title_left'  => 'Freigegeben',
						'title_right' => 'Aktuell',
					)
				);
				echo '<div class="fgs-diff">' . ( $diff ? $diff : '<p><em>Keine inhaltlichen Unterschiede (nur Zeilenenden/Leerzeichen).</em></p>' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				echo '<script>(function(){var d=document.currentScript.previousElementSibling,c=d&&d.querySelector(".diff-addedline,.diff-deletedline");if(c){d.scrollTop=Math.max(0,c.offsetTop-80);}})();</script>';
				echo '<p>';
				printf(
					'<form method="post" action="%1$s" class="fgs-inline">%2$s<input type="hidden" name="action" value="fgs_htaccess"><input type="hidden" name="do" value="accept"><input type="hidden" name="file" value="%3$s"><button class="button button-primary">Änderung freigeben</button></form> ',
					$post, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
					$nonce, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
					esc_attr( $key )
				);
				printf(
					'<form method="post" action="%1$s" class="fgs-inline" onsubmit="return confirm(\'Freigegebenen Stand wiederherstellen? Der aktuelle Inhalt wird im Verlauf gesichert.\');">%2$s<input type="hidden" name="action" value="fgs_htaccess"><input type="hidden" name="do" value="restore"><input type="hidden" name="file" value="%3$s"><button class="button">%4$s</button></form>',
					$post, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
					$nonce, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
					esc_attr( $key ),
					$base['exists'] ? 'Freigegebenen Stand wiederherstellen' : 'Datei entfernen (war vorher nicht vorhanden)'
				);
				echo '</p>';
			} elseif ( 'ok' === $f['state'] ) {
				$current = Htaccess::snapshot( $f['path'] );
				echo '<details><summary>Inhalt anzeigen</summary><pre class="fgs-pre">' . esc_html( $current['content'] ) . '</pre></details>';
			}
			echo '</div>';
		}

		$history = (array) get_option( Htaccess::OPT_HISTORY, array() );
		if ( $history ) {
			echo '<div class="fgs-panel"><h2>Verlauf (frühere Stände)</h2><table class="widefat striped"><thead><tr><th>Datei</th><th>Zeitpunkt</th><th>Anlass</th><th>Inhalt</th></tr></thead><tbody>';
			$files = Htaccess::files();
			foreach ( $history as $key => $entries ) {
				foreach ( (array) $entries as $e ) {
					printf(
						'<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td><td><details><summary>%4$s</summary><pre class="fgs-pre">%5$s</pre></details></td></tr>',
						esc_html( isset( $files[ $key ] ) ? $files[ $key ]['label'] : $key ),
						esc_html( wp_date( 'd.m.Y H:i', (int) $e['time'] ) ),
						esc_html( $e['note'] ),
						$e['exists'] ? esc_html( size_format( strlen( $e['content'] ) ) ) : 'nicht vorhanden',
						esc_html( $e['content'] )
					);
				}
			}
			echo '</tbody></table></div>';
		}
	}

	/**
	 * Sperrliste.
	 */
	private function tab_blocks() {
		$post = esc_url( admin_url( 'admin-post.php' ) );
		$ip   = IP::get();
		echo '<div class="fgs-grid"><div class="fgs-panel"><h2>IP oder Bereich sperren</h2>';
		echo '<form method="post" action="' . $post . '">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		wp_nonce_field( 'fgs_block_add' );
		echo '<input type="hidden" name="action" value="fgs_block_add"><p><input type="text" name="ip" class="regular-text code" placeholder="203.0.113.10 oder 203.0.113.0/24" aria-label="IP-Adresse oder Netz" required></p>';
		echo '<p><select name="duration" aria-label="Sperrdauer"><option value="3600">1 Stunde</option><option value="86400">1 Tag</option><option value="604800">7 Tage</option><option value="2592000">30 Tage</option><option value="0">Dauerhaft</option></select> ';
		echo '<input type="text" name="note" class="regular-text" placeholder="Notiz (optional)" aria-label="Notiz (optional)"></p>';
		submit_button( 'Sperren', 'primary', 'submit', false );
		echo '</form></div>';

		echo '<div class="fgs-panel"><h2>Ihre IP</h2><p><code>' . esc_html( $ip ) . '</code> ' . ( IP::is_allowlisted( $ip ) ? '<span class="fgs-badge fgs-badge-ok">auf der Allowlist</span>' : '' ) . '</p>';
		if ( ! IP::is_allowlisted( $ip ) ) {
			echo '<form method="post" action="' . $post . '">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			wp_nonce_field( 'fgs_allow_self' );
			echo '<input type="hidden" name="action" value="fgs_allow_self"><button class="button">Meine IP zur Allowlist hinzufügen</button></form>';
			echo '<p class="description">Nur bei fester IP sinnvoll (z. B. Büro). Bei wechselnden Mobil-IPs nicht verwenden.</p>';
		}
		echo '</div></div>';

		$this->login_locks_panel( $post );

		$rows = Blocklist::active();
		echo '<div class="fgs-panel"><h2>Aktive Sperren (' . count( $rows ) . ')</h2>';
		if ( ! $rows ) {
			echo '<p>Keine aktiven Sperren.</p></div>';
			return;
		}
		$reasons = array( 'manual' => 'Manuell', 'waf' => 'Firewall', 'notfound' => '404-Flut', 'bruteforce' => 'Brute-Force' );
		echo '<table class="widefat striped"><thead><tr><th>IP / Bereich</th><th>Grund</th><th>Notiz</th><th>Seit</th><th>Bis</th><th class="num">Abgewiesen</th><th></th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			printf(
				'<tr><td><a href="%1$s"><code>%2$s</code></a></td><td>%3$s</td><td>%4$s</td><td>%5$s</td><td>%6$s</td><td class="num">%7$d</td><td><form method="post" action="%8$s" class="fgs-inline">%9$s<input type="hidden" name="action" value="fgs_block_remove"><input type="hidden" name="id" value="%10$d"><button class="button button-small">Entsperren</button></form></td></tr>',
				esc_url( $this->url( 'log', array( 'ip' => $r['ip'] ) ) ),
				esc_html( $r['ip'] ),
				esc_html( isset( $reasons[ $r['reason'] ] ) ? $reasons[ $r['reason'] ] : $r['reason'] ),
				esc_html( $r['note'] ),
				esc_html( wp_date( 'd.m.Y H:i', (int) $r['created'] ) ),
				(int) $r['expires'] ? esc_html( wp_date( 'd.m.Y H:i', (int) $r['expires'] ) ) : 'dauerhaft',
				(int) $r['hits'],
				$post, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				wp_nonce_field( 'fgs_block_remove', '_wpnonce', true, false ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				(int) $r['id']
			);
		}
		echo '</tbody></table></div>';
	}

	/**
	 * Protokoll.
	 */
	private function tab_log() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$args = array(
			'event'    => isset( $_GET['event'] ) ? sanitize_key( wp_unslash( $_GET['event'] ) ) : '',
			'ip'       => isset( $_GET['ip'] ) ? sanitize_text_field( wp_unslash( $_GET['ip'] ) ) : '',
			'search'   => isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '',
			'severity' => isset( $_GET['severity'] ) ? (int) $_GET['severity'] : 0,
			'page'     => isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1,
			'per_page' => 50,
		);
		// phpcs:enable
		$result = Log::query( $args );

		echo '<form method="get" class="fgs-filter"><input type="hidden" name="page" value="' . esc_attr( self::SLUG ) . '"><input type="hidden" name="tab" value="log">';
		echo '<select name="event" aria-label="Ereignis"><option value="">Alle Ereignisse</option>';
		foreach ( Log::labels() as $k => $l ) {
			printf( '<option value="%s" %s>%s</option>', esc_attr( $k ), selected( $args['event'], $k, false ), esc_html( $l ) );
		}
		echo '</select> <select name="severity" aria-label="Stufe">';
		foreach ( array( 0 => 'Alle Stufen', 2 => 'Ab Warnung', 3 => 'Nur kritisch' ) as $level => $level_label ) {
			printf( '<option value="%d"%s>%s</option>', (int) $level, $level === (int) $args['severity'] ? ' selected' : '', esc_html( $level_label ) );
		}
		echo '</select> ';
		printf( '<input type="text" name="ip" value="%s" placeholder="IP" aria-label="IP-Adresse" class="fgs-ip-input"> <input type="search" name="s" value="%s" placeholder="Suche (Benutzer, Text, URL)" aria-label="Suche im Protokoll"> ', esc_attr( $args['ip'] ), esc_attr( $args['search'] ) );
		echo '<button class="button">Filtern</button> <a class="button" href="' . esc_url( $this->url( 'log' ) ) . '">Zurücksetzen</a></form>';

		$this->log_table( $result['rows'] );

		$pages = (int) ceil( $result['total'] / $args['per_page'] );
		if ( $pages > 1 ) {
			$links = paginate_links(
				array(
					'base'    => $this->url( 'log', array_filter( array( 'event' => $args['event'], 'ip' => $args['ip'], 's' => $args['search'], 'severity' => (int) $args['severity'] ) ) ) . '&paged=%#%',
					'format'  => '',
					'current' => absint( $args['page'] ),
					'total'   => $pages,
				)
			);
			// nosemgrep: php.lang.security.injection.echoed-request.echoed-request -- paginate_links() escaped URLs selbst, wp_kses_post() bereinigt zusätzlich.
			echo '<div class="tablenav"><div class="tablenav-pages">' . wp_kses_post( (string) $links ) . '</div></div>';
		}

		$post = esc_url( admin_url( 'admin-post.php' ) );
		echo '<p>';
		printf( '<form method="post" action="%1$s" class="fgs-inline">%2$s<input type="hidden" name="action" value="fgs_log_export"><button class="button">Als CSV exportieren (%3$s Einträge)</button></form> ', $post, wp_nonce_field( 'fgs_log_export', '_wpnonce', true, false ), esc_html( number_format_i18n( $result['total'] ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		printf( '<form method="post" action="%1$s" class="fgs-inline" onsubmit="return confirm(\'Gesamtes Protokoll löschen?\');">%2$s<input type="hidden" name="action" value="fgs_log_clear"><button class="button button-link-delete">Protokoll leeren</button></form>', $post, wp_nonce_field( 'fgs_log_clear', '_wpnonce', true, false ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo '</p>';
	}

	/**
	 * Protokoll-Tabelle.
	 *
	 * @param array $rows Zeilen.
	 */
	private function log_table( array $rows ) {
		if ( ! $rows ) {
			echo '<p>Keine Einträge.</p>';
			return;
		}
		$labels = Log::labels();
		$sev    = array( 1 => 'info', 2 => 'warn', 3 => 'bad' );
		echo '<table class="widefat striped fgs-log"><thead><tr><th>Zeit</th><th>Ereignis</th><th>IP</th><th>Benutzer</th><th>Art</th><th>Details</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			$user = '';
			if ( $r['user_id'] ) {
				$u    = get_userdata( (int) $r['user_id'] );
				$user = $u ? $u->user_login : '#' . $r['user_id'];
			} elseif ( $r['username'] ) {
				$user = $r['username'];
			}
			$data = $r['data'] ? json_decode( $r['data'], true ) : null;
			$more = '';
			if ( is_array( $data ) ) {
				$more = '<details><summary>Daten</summary><pre class="fgs-pre">' . esc_html( wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) ) . '</pre></details>';
			}
			printf(
				'<tr class="fgs-sev-row-%1$s"><td class="fgs-nowrap">%2$s</td><td><span class="fgs-badge fgs-badge-%1$s">%3$s</span></td><td><a href="%4$s"><code>%5$s</code></a></td><td>%6$s</td><td>%10$s</td><td>%7$s<br><small class="fgs-uri">%8$s</small>%9$s</td></tr>',
				esc_attr( $sev[ (int) $r['severity'] ] ?? 'info' ),
				esc_html( wp_date( 'd.m.Y H:i:s', (int) $r['created'] ) ),
				esc_html( isset( $labels[ $r['event'] ] ) ? $labels[ $r['event'] ] : $r['event'] ),
				esc_url( $this->url( 'log', array( 'ip' => $r['ip'] ) ) ),
				esc_html( $r['ip'] ),
				esc_html( $user ),
				esc_html( $r['message'] ),
				esc_html( $r['uri'] ),
				$more, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				esc_html( array( 'gast' => 'Gast', 'kunde' => 'Kunde', 'admin' => 'Admin', 'angemeldet' => 'angemeldet' )[ $r['klasse'] ?? '' ] ?? '' )
			);
		}
		echo '</tbody></table>';
	}

	/**
	 * Werkzeuge.
	 */
	private function tab_tools() {
		$post = esc_url( admin_url( 'admin-post.php' ) );
		$mu   = defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/' . self::LOADER );
		$alt  = defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/' . self::LOADER_ALT );

		echo '<div class="fgs-grid"><div class="fgs-panel"><h2>Frühstart-Loader</h2><p>Lädt die Firewall als Must-Use-Plugin vor allen anderen Plugins. Empfohlen, damit auch verwundbare Plugins geschützt sind, bevor sie Anfragen verarbeiten.</p>';
		printf(
			'<form method="post" action="%1$s">%2$s<input type="hidden" name="action" value="fgs_mu"><input type="hidden" name="do" value="%3$s"><button class="button %4$s">%5$s</button></form>',
			$post, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			wp_nonce_field( 'fgs_mu', '_wpnonce', true, false ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			$mu ? 'remove' : 'install',
			$mu ? '' : 'button-primary',
			$mu ? 'Loader entfernen' : 'Loader installieren'
		);
		echo '<p class="description">Status: ' . ( $mu ? '<span class="fgs-badge fgs-badge-ok">installiert</span>' : 'nicht installiert' ) . '</p>';
		if ( $alt ) {
			echo '<p class="description">Alter Loader <code>' . esc_html( self::LOADER_ALT ) . '</code> gefunden (alt). Er wird beim Umstieg entfernt; „Loader installieren“ ersetzt ihn durch den neuen.</p>';
		}
		echo '</div>';

		echo '<div class="fgs-panel"><h2>Notfall-Zugang</h2><p>Falls Sie sich aussperren, eine dieser Zeilen in <code>wp-config.php</code> einfügen:</p><pre class="fgs-pre">define( \'FGS_DISABLE_2FA\', true );       // 2FA aussetzen
define( \'FGS_DISABLE_FIREWALL\', true );  // Firewall aussetzen
define( \'FGS_DISABLE\', true );           // Plugin komplett aussetzen</pre><p class="description">Alternativ den Plugin-Ordner per FTP umbenennen. Danach Ursache beheben und Zeile wieder entfernen.</p></div></div>';

		echo '<div class="fgs-panel"><h2>Vor dem Scharfschalten prüfen</h2><p>Prüft, ob Sie sich beim Wechsel in den Schutzmodus aussperren könnten.</p>';
		printf( '<form method="post" action="%1$s">%2$s<input type="hidden" name="action" value="fgs_scharfcheck"><button class="button">Jetzt prüfen</button></form>', $post, wp_nonce_field( 'fgs_scharfcheck', '_wpnonce', true, false ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		$check = get_transient( 'fgs_scharfcheck_' . get_current_user_id() );
		if ( is_array( $check ) ) {
			echo '<ul class="fgs-checks" role="status">';
			foreach ( $check as $c ) {
				printf( '<li class="fgs-check-%1$s"><span class="fgs-ico"></span>%2$s</li>', esc_attr( $c[0] ), esc_html( $c[1] ) );
			}
			echo '</ul>';
		}
		echo '</div>';

		echo '<div class="fgs-grid"><div class="fgs-panel"><h2>Einstellungen exportieren / importieren</h2>';
		printf( '<form method="post" action="%1$s" class="fgs-inline">%2$s<input type="hidden" name="action" value="fgs_export"><button class="button">Export (JSON)</button></form>', $post, wp_nonce_field( 'fgs_export', '_wpnonce', true, false ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		printf( '<form method="post" action="%1$s" enctype="multipart/form-data">%2$s<input type="hidden" name="action" value="fgs_import"><p><input type="file" name="file" accept="application/json,.json" aria-label="Einstellungsdatei (JSON)" required> <button class="button">Importieren</button></p></form>', $post, wp_nonce_field( 'fgs_import', '_wpnonce', true, false ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo '<p class="description">Ideal, um dieselbe Konfiguration auf weitere WordPress-Instanzen zu übertragen. Benutzerdaten (2FA, Passkeys) werden nicht exportiert.</p></div>';

		echo '<div class="fgs-panel"><h2>E-Mail-Versand testen</h2><p>E-Mail-Codes und Warnungen benötigen funktionierenden Mailversand (SMTP empfohlen).</p>';
		printf( '<form method="post" action="%1$s">%2$s<input type="hidden" name="action" value="fgs_test_mail"><button class="button">Testmail an %3$s senden</button></form></div></div>', $post, wp_nonce_field( 'fgs_test_mail', '_wpnonce', true, false ), esc_html( wp_get_current_user()->user_email ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped

		$release = Updater::instance()->latest();
		echo '<div class="fgs-panel"><h2>Updates</h2>';
		printf(
			'<p>Installiert: <strong>%1$s</strong> · Neueste Version auf GitHub: <strong>%2$s</strong> %3$s</p>',
			esc_html( FGS_VERSION ),
			$release ? esc_html( $release['version'] ) : '–',
			$release && version_compare( $release['version'], FGS_VERSION, '>' ) ? '<a class="button button-primary" href="' . esc_url( admin_url( 'plugins.php' ) ) . '">Jetzt aktualisieren</a>' : ( $release ? '<span class="fgs-badge fgs-badge-ok">aktuell</span>' : '' ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		);
		echo '<p class="description">Updates kommen aus <a href="https://github.com/' . esc_attr( Updater::REPO ) . '/releases" target="_blank" rel="noopener">GitHub Releases</a> und werden vor der Installation per Ed25519-Signatur geprüft. Manipulierte oder unsignierte Pakete werden abgelehnt. Automatische Updates lassen sich in der Plugin-Liste aktivieren.</p>';
		$last = get_option( 'fgs_update_last' );
		if ( is_array( $last ) ) {
			printf( '<p class="description">Zuletzt geprüft: Version <strong>%1$s</strong>, Schlüssel-Kennung <code>%2$s</code>, Ergebnis: %3$s (%4$s)</p>', esc_html( (string) $last['version'] ), esc_html( '' !== (string) $last['schluessel'] ? (string) $last['schluessel'] : '–' ), esc_html( (string) $last['ergebnis'] ), esc_html( wp_date( 'd.m.Y H:i', (int) $last['zeit'] ) ) );
		}
		if ( is_array( $last ) && ! empty( $last['hinweis'] ) ) {
			echo '<p class="description" role="status"><strong>' . esc_html( (string) $last['hinweis'] ) . '</strong></p>';
		}
		printf( '<form method="post" action="%1$s">%2$s<input type="hidden" name="action" value="fgs_update_check"><button class="button">Jetzt nach Updates suchen</button></form></div>', $post, wp_nonce_field( 'fgs_update_check', '_wpnonce', true, false ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped

		$this->settings_form( 'tools' );
	}

	/**
	 * „Vor dem Scharfschalten prüfen“ ausführen; Ergebnis kurz bereithalten.
	 */
	public function handle_scharfcheck() {
		$this->require_cap();
		check_admin_referer( 'fgs_scharfcheck' );
		set_transient( 'fgs_scharfcheck_' . get_current_user_id(), Selbstcheck::lauf( Selbstcheck::umgebung() ), 10 * MINUTE_IN_SECONDS );
		$this->back( 'tools' );
	}

	/**
	 * Ausnahme aus der Lernmodus-Auswertung übernehmen (Recht, Nonce, Prüfung der Zeile).
	 */
	public function handle_lern_ausnahme() {
		$this->require_cap();
		check_admin_referer( 'fgs_lern_ausnahme' );
		$zeile = isset( $_POST['zeile'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['zeile'] ) ) ) : '';
		$r     = Lernauswertung::uebernehmen( $zeile );
		$this->flash( esc_html( $r[0] ), $r[1] );
		$this->back( 'lernmodus' );
	}

	/**
	 * Update-Prüfung erzwingen.
	 */
	public function handle_update_check() {
		$this->require_cap();
		check_admin_referer( 'fgs_update_check' );
		Updater::instance()->flush_cache();
		$release = Updater::instance()->latest( true );
		delete_site_transient( 'update_plugins' );
		wp_update_plugins();
		$this->flash( $release ? sprintf( 'Neueste Version: %s.', esc_html( $release['version'] ) ) : 'Kein signiertes Release gefunden oder GitHub nicht erreichbar.', $release ? 'success' : 'warning' );
		$this->back( 'tools' );
	}

	/* =====================================================================
	 * Aktionen
	 * =================================================================== */

	/**
	 * Nur Rechteprüfung (Nonce folgt direkt im Handler per check_admin_referer()).
	 */
	private function require_cap() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( 'Keine Berechtigung.', 403 );
		}
	}

	/**
	 * Zurück.
	 *
	 * @param string $tab Tab.
	 */
	private function back( $tab ) {
		wp_safe_redirect( $this->url( $tab ) );
		exit;
	}

	/**
	 * Einstellungen speichern.
	 */
	public function handle_save() {
		$this->require_cap();
		check_admin_referer( 'fgs_save' );
		$tab    = isset( $_POST['tab'] ) ? sanitize_key( wp_unslash( $_POST['tab'] ) ) : '';
		$input  = isset( $_POST['fgs'] ) && is_array( $_POST['fgs'] ) ? wp_unslash( $_POST['fgs'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$values = array();
		foreach ( $this->fields( $tab ) as $f ) {
			if ( 'section' === $f[0] ) {
				continue;
			}
			$key = $f[0];
			if ( 'checkbox' === $f[1] ) {
				$values[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
			} elseif ( 'roles' === $f[1] ) {
				$values[ $key ] = isset( $input[ $key ] ) ? (array) $input[ $key ] : array();
			} else {
				$values[ $key ] = isset( $input[ $key ] ) ? $input[ $key ] : '';
			}
		}

		// Schutz vor Selbstaussperrung und vor offener Allowlist: ungültige oder zu breite Einträge werden abgelehnt, nichts wird gespeichert.
		$invalid = array();
		if ( isset( $values['trusted_proxies'] ) ) {
			$invalid = array_merge( $invalid, array_map( static function ( $e ) { return 'Proxy ' . $e; }, IP::list_errors( (string) $values['trusted_proxies'], false ) ) );
		}
		if ( isset( $values['ip_allowlist'] ) ) {
			$invalid = array_merge( $invalid, array_map( static function ( $e ) { return 'Allowlist ' . $e; }, IP::list_errors( (string) $values['ip_allowlist'], true ) ) );
		}
		if ( $invalid ) {
			$this->flash( 'Nicht gespeichert. Ungültige IP-Einträge: ' . esc_html( implode( '; ', $invalid ) ), 'error' );
			$this->back( $tab );
		}

		$before = Settings::all();
		Settings::update( $values );
		$msg = 'Einstellungen gespeichert.';

		if ( 'hardening' === $tab ) {
			$changed = false;
			foreach ( array( 'htaccess_hardening', 'protect_uploads_php' ) as $k ) {
				$changed = $changed || (int) $before[ $k ] !== (int) Settings::get( $k );
			}
			if ( $changed || Settings::get( 'htaccess_hardening' ) ) {
				$map    = array( 'root' => 'htaccess_hardening', 'uploads' => 'protect_uploads_php' );
				$errors = array();
				foreach ( Htaccess::apply_hardening() as $file => $result ) {
					if ( is_wp_error( $result ) ) {
						// Nur die betroffene Option zurücksetzen, damit Anzeige und Datei übereinstimmen.
						Settings::update( array( $map[ $file ] => $before[ $map[ $file ] ] ) );
						$errors[] = $result->get_error_message();
					}
				}
				if ( $errors ) {
					$this->flash( 'Einstellungen gespeichert, aber .htaccess: ' . esc_html( implode( ' ', $errors ) ), 'error' );
					$this->back( $tab );
				}
				$msg .= ' .htaccess aktualisiert und erfolgreich getestet.';
			}
		}
		if ( 'login' === $tab && $before['xmlrpc_mode'] !== Settings::get( 'xmlrpc_mode' ) && Settings::get( 'htaccess_hardening' ) ) {
			Htaccess::apply_hardening(); // XML-RPC-Sperre im .htaccess-Block nachziehen.
		}

		$this->flash( $msg );
		$this->back( $tab );
	}

	/**
	 * IP sperren.
	 */
	public function handle_block_add() {
		$this->require_cap();
		check_admin_referer( 'fgs_block_add' );
		$ip       = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		$duration = isset( $_POST['duration'] ) ? (int) $_POST['duration'] : 0;
		$note     = isset( $_POST['note'] ) ? sanitize_text_field( wp_unslash( $_POST['note'] ) ) : '';
		if ( Blocklist::is_protected( $ip ) ) {
			$this->flash( 'Loopback- und Server-IPs können nicht gesperrt werden (sonst würde die Website sich selbst aussperren).', 'error' );
		} elseif ( IP::in_range( IP::get(), $ip ) ) {
			$this->flash( 'Diese Sperre würde Sie selbst aussperren (Ihre IP: ' . esc_html( IP::get() ) . ').', 'error' );
		} elseif ( Blocklist::add( $ip, 'manual', $duration, $note ) ) {
			$this->flash( esc_html( $ip ) . ' gesperrt.' );
		} else {
			$this->flash( 'Ungültige IP/CIDR oder IP steht auf der Allowlist.', 'error' );
		}
		$this->back( 'blocks' );
	}

	/**
	 * Länder-Erkennung ein-/ausschalten oder Datenbank laden.
	 */
	public function handle_geoip() {
		$this->require_cap();
		check_admin_referer( 'fgs_geoip' );
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		if ( 'off' === $do ) {
			Settings::update( array( 'geoip_enabled' => 0 ) );
			$this->flash( 'Länder-Erkennung ausgeschaltet.' );
		} elseif ( in_array( $do, array( 'on', 'update' ), true ) ) {
			$r = Geoip::update();
			if ( $r[0] && 'on' === $do ) {
				Settings::update( array( 'geoip_enabled' => 1 ) );
			}
			$this->flash( $r[1], $r[0] ? 'success' : 'error' );
		}
		$this->back( 'herkunft' );
	}

	/**
	 * Panel: aktuell für Anmeldungen gesperrte IPs (Zähler, nicht in der Sperrliste).
	 *
	 * @param string $post admin-post-URL.
	 */
	private function login_locks_panel( $post ) {
		$seit = time() - (int) Settings::get( 'login_lockout' );
		$ips  = array();
		foreach ( Log::query( array( 'event' => 'login_lockout', 'per_page' => 50 ) )['rows'] ?? array() as $r ) {
			if ( '' !== $r['ip'] && (int) $r['created'] >= $seit && Blocklist::count( 'lock:' . $r['ip'] ) > 0 ) {
				$ips[ $r['ip'] ] = (int) $r['created'];
			}
		}
		echo '<div class="fgs-panel"><h2>Gesperrte Anmeldungen (' . count( $ips ) . ')</h2>';
		if ( ! $ips ) {
			echo '<p>Keine IP ist gerade für Anmeldungen gesperrt.</p></div>';
			return;
		}
		echo '<table class="widefat striped"><thead><tr><th>IP</th><th>Gesperrt seit</th><th></th></tr></thead><tbody>';
		foreach ( $ips as $ip => $t ) {
			printf(
				'<tr><td><code>%1$s</code></td><td>%2$s</td><td><form method="post" action="%3$s" class="fgs-inline">%4$s<input type="hidden" name="action" value="fgs_login_unlock"><input type="hidden" name="ip" value="%1$s"><button class="button button-small">Aufheben</button></form></td></tr>',
				esc_attr( $ip ),
				esc_html( wp_date( 'd.m.Y H:i', $t ) ),
				$post, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				wp_nonce_field( 'fgs_login_unlock', '_wpnonce', true, false ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			);
		}
		echo '</tbody></table></div>';
	}

	/**
	 * Anmeldesperre einer IP aufheben (Zähler zurücksetzen, auch eine daraus folgende Komplettsperre).
	 */
	public function handle_login_unlock() {
		$this->require_cap();
		check_admin_referer( 'fgs_login_unlock' );
		$ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		if ( false !== filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			Blocklist::reset( 'lock:' . $ip );
			Blocklist::reset( 'lf:' . $ip );
			Blocklist::reset( 'lockcount:' . $ip );
			Blocklist::remove_ip( $ip );
			Log::add( 'login_unlock', sprintf( 'Anmeldesperre für %s aufgehoben von %s', $ip, wp_get_current_user()->user_login ), array( 'severity' => Log::INFO ) );
			$this->flash( 'Anmeldesperre aufgehoben.' );
		}
		$this->back( 'blocks' );
	}

	/**
	 * Entsperren.
	 */
	public function handle_block_remove() {
		$this->require_cap();
		check_admin_referer( 'fgs_block_remove' );
		Blocklist::remove( isset( $_POST['id'] ) ? (int) $_POST['id'] : 0 );
		$this->flash( 'Sperre aufgehoben.' );
		$this->back( 'blocks' );
	}

	/**
	 * Eigene IP erlauben.
	 */
	public function handle_allow_self() {
		$this->require_cap();
		check_admin_referer( 'fgs_allow_self' );
		$problem = IP::self_allow_problem();
		if ( '' !== $problem ) {
			$this->flash( esc_html( $problem ), 'error' );
			$this->back( 'blocks' );
		}
		$list   = Settings::lines( 'ip_allowlist' );
		$list[] = IP::get() . ' # ' . wp_get_current_user()->user_login . ' ' . wp_date( 'd.m.Y' );
		Settings::update( array( 'ip_allowlist' => implode( "\n", array_unique( $list ) ) ) );
		Blocklist::remove_ip( IP::get() );
		$this->flash( 'IP zur Allowlist hinzugefügt.' );
		$this->back( 'blocks' );
	}

	/**
	 * .htaccess-Aktionen.
	 */
	public function handle_htaccess() {
		$this->require_cap();
		check_admin_referer( 'fgs_htaccess' );
		$do   = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		$file = isset( $_POST['file'] ) ? sanitize_key( wp_unslash( $_POST['file'] ) ) : '';
		switch ( $do ) {
			case 'accept':
				Htaccess::accept( $file );
				$this->flash( 'Aktueller Stand wurde als Referenz freigegeben.' );
				break;
			case 'restore':
				$r = Htaccess::restore( $file );
				$this->flash( is_wp_error( $r ) ? esc_html( $r->get_error_message() ) : 'Freigegebener Stand wiederhergestellt und erfolgreich getestet.', is_wp_error( $r ) ? 'error' : 'success' );
				break;
			default:
				Htaccess::check( true );
				$this->flash( 'Prüfung abgeschlossen.' );
		}
		$this->back( 'htaccess' );
	}

	/**
	 * MU-Loader.
	 */
	public function handle_mu() {
		$this->require_cap();
		check_admin_referer( 'fgs_mu' );
		$do     = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		$target = WPMU_PLUGIN_DIR . '/' . self::LOADER;
		$alt    = WPMU_PLUGIN_DIR . '/' . self::LOADER_ALT;
		if ( 'install' === $do ) {
			if ( ! is_dir( WPMU_PLUGIN_DIR ) ) {
				wp_mkdir_p( WPMU_PLUGIN_DIR );
			}
			$src  = (string) file_get_contents( FGS_DIR . 'mu-loader/' . self::LOADER ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			$src  = str_replace( '__FGS_PLUGIN_BASENAME__', plugin_basename( FGS_FILE ), $src );
			$ok   = $src && false !== file_put_contents( $target, $src ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			if ( $ok && file_exists( $alt ) ) {
				wp_delete_file( $alt ); // erst nach dem erfolgreichen Schreiben des neuen Loaders
			}
			$this->flash( $ok ? 'Frühstart-Loader installiert.' : 'Konnte nicht in ' . esc_html( WPMU_PLUGIN_DIR ) . ' schreiben.', $ok ? 'success' : 'error' );
		} else {
			wp_delete_file( $target );
			wp_delete_file( $alt );
			$this->flash( 'Frühstart-Loader entfernt.' );
		}
		$this->back( 'tools' );
	}

	/**
	 * Export.
	 */
	public function handle_export() {
		$this->require_cap();
		check_admin_referer( 'fgs_export' );
		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="wp-firewall-' . sanitize_file_name( wp_parse_url( home_url(), PHP_URL_HOST ) ) . '-' . gmdate( 'Ymd' ) . '.json"' );
		echo wp_json_encode( array( 'plugin' => 'fg-shield', 'version' => FGS_VERSION, 'settings' => Settings::all() ), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES );
		exit;
	}

	/**
	 * Import.
	 */
	public function handle_import() {
		$this->require_cap();
		check_admin_referer( 'fgs_import' );
		$tmp  = isset( $_FILES['file']['tmp_name'] ) ? (string) $_FILES['file']['tmp_name'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		$json = ( $tmp && is_uploaded_file( $tmp ) && filesize( $tmp ) < 262144 ) ? json_decode( (string) file_get_contents( $tmp ), true ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( ! is_array( $json ) || ( $json['plugin'] ?? '' ) !== 'fg-shield' || ! is_array( $json['settings'] ?? null ) ) {
			$this->flash( 'Ungültige Datei.', 'error' );
			$this->back( 'tools' );
		}
		$settings = $json['settings'];
		// Instanz-spezifische Werte nicht übernehmen.
		unset( $settings['ip_allowlist'], $settings['trusted_proxies'], $settings['ip_source'], $settings['htaccess_hardening'], $settings['protect_uploads_php'] );
		Settings::update( $settings );
		$this->flash( 'Einstellungen importiert. IP-/Proxy-Einstellungen und .htaccess-Härtung wurden bewusst nicht übernommen – bitte pro Instanz prüfen.' );
		$this->back( 'tools' );
	}

	/**
	 * Protokoll als CSV.
	 */
	public function handle_log_export() {
		$this->require_cap();
		check_admin_referer( 'fgs_log_export' );
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="wp-firewall-log-' . gmdate( 'Ymd-His' ) . '.csv"' );
		$out = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
		fputcsv( $out, array( 'Zeit', 'Ereignis', 'Stufe', 'IP', 'Benutzer-ID', 'Benutzername', 'Meldung', 'URL', 'Daten' ), ';' );
		for ( $page = 1; $page <= 200; $page++ ) {
			$res = Log::query( array( 'page' => $page, 'per_page' => 500 ) );
			foreach ( $res['rows'] as $r ) {
				$row = array( wp_date( 'Y-m-d H:i:s', (int) $r['created'] ), $r['event'], $r['severity'], $r['ip'], $r['user_id'], $r['username'], $r['message'], $r['uri'], $r['data'] );
				// CSV-Injection verhindern.
				$row = array_map(
					static function ( $v ) {
						$v = (string) $v;
						return preg_match( '/^[=+\-@\t\r]/', $v ) ? "'" . $v : $v;
					},
					$row
				);
				fputcsv( $out, $row, ';' );
			}
			if ( count( $res['rows'] ) < 500 ) {
				break;
			}
		}
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		exit;
	}

	/**
	 * Protokoll leeren.
	 */
	public function handle_log_clear() {
		$this->require_cap();
		check_admin_referer( 'fgs_log_clear' );
		global $wpdb;
		$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}fgs_log" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		Log::add( 'settings_changed', 'Protokoll geleert', array( 'severity' => Log::WARNING ) );
		$this->flash( 'Protokoll geleert.' );
		$this->back( 'log' );
	}

	/**
	 * Testmail.
	 */
	public function handle_test_mail() {
		$this->require_cap();
		check_admin_referer( 'fgs_test_mail' );
		$ok = wp_mail( wp_get_current_user()->user_email, '[WP Firewall] Testmail', "Der E-Mail-Versand funktioniert.\n\n" . home_url() );
		$this->flash( $ok ? 'Testmail gesendet – bitte Posteingang (und Spam) prüfen.' : 'wp_mail() meldet einen Fehler. Bitte SMTP konfigurieren.', $ok ? 'success' : 'error' );
		$this->back( 'tools' );
	}
}
