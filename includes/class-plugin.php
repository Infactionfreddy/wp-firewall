<?php
/**
 * Zentrale Verdrahtung.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Plugin.
 */
final class Plugin {

	/**
	 * Instanz.
	 *
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * Gestartet?
	 *
	 * @var bool
	 */
	private $booted = false;

	/**
	 * Singleton.
	 *
	 * @return Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Start.
	 */
	public function boot() {
		if ( $this->booted ) {
			return;
		}
		$this->booted = true;

		// Notfall-Schalter in wp-config.php: define( 'FGS_DISABLE', true ).
		if ( defined( 'FGS_DISABLE' ) && FGS_DISABLE ) {
			return;
		}

		// 1) Firewall sofort: Sperrliste + WAF-Regeln (vor allen anderen Plugins, wenn über MU-Loader geladen).
		if ( ! ( defined( 'FGS_DISABLE_FIREWALL' ) && FGS_DISABLE_FIREWALL ) && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			Firewall::instance()->early();
		}

		add_action( 'plugins_loaded', array( Installer::class, 'maybe_upgrade' ), 1 );
		add_action( 'plugins_loaded', array( $this, 'load_components' ), 5 );
		add_action( 'fgs_daily_maintenance', array( $this, 'daily' ) );
		add_action( 'fgs_hourly_maintenance', array( Blocklist::class, 'cleanup' ) );
		add_action( 'fgs_hourly_maintenance', array( $this, 'hourly_htaccess' ) );
		add_action( 'fgs_hourly_maintenance', array( Log::class, 'enforce_cap' ) );
	}

	/**
	 * Komponenten laden.
	 */
	public function load_components() {
		Firewall::instance()->register();
		Klassenregeln::instance()->register();
		Login_Guard::instance()->register();
		if ( ! ( defined( 'FGS_DISABLE_2FA' ) && FGS_DISABLE_2FA ) ) {
			Two_Factor::instance()->register();
			Passkeys::instance()->register();
		}
		Hardening::instance()->register();
		Audit::instance()->register();
		Profile::instance()->register();
		Updater::instance()->register();
		Stats::instance()->register();
		Live::instance()->register();

		add_filter( 'wp_privacy_personal_data_exporters', array( Log::class, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( Log::class, 'register_eraser' ) );

		if ( is_admin() ) {
			add_action( 'admin_init', array( Log::class, 'maybe_prune' ) );
			Admin::instance()->register();
			Widget::register();
		}
	}

	/**
	 * Stündliche .htaccess-Prüfung.
	 */
	public function hourly_htaccess() {
		if ( Settings::get( 'htaccess_monitor' ) ) {
			Htaccess::check( true );
		}
	}

	/**
	 * Tägliche Wartung.
	 */
	public function daily() {
		Log::prune();
		Blocklist::cleanup();
		Two_Factor::cleanup_expired_meta();
		Geoip::maintain(); // zuletzt: ein Fehler hier darf die übrige Wartung nicht verhindern.
	}
}
