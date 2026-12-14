<?php
/**
 * Einstellungen (eine autoload-Option als Array).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Settings.
 */
class Settings {

	const OPTION = 'fgs_settings';

	/**
	 * Cache.
	 *
	 * @var array|null
	 */
	private static $cache = null;

	/**
	 * Standardwerte – sicher, aber ohne harte Brüche für WooCommerce.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			// Firewall.
			'waf_mode'                 => 'protect', // off | learning | protect.
			'klassen_mode'             => 'learning', // off | learning | protect.
			'waf_sqli'                 => 1,
			'waf_xss'                  => 1,
			'waf_lfi'                  => 1,
			'waf_rce'                  => 1,
			'waf_scanner'              => 1,
			'waf_sensitive'            => 1,
			'waf_admin_bypass'         => 1,
			'waf_disabled_rules'       => '',
			'waf_allow_paths'          => '',
			'waf_vorlagen'             => 0, // Shop-Vorlagen (Store-API, wc-ajax, Zahlungs-Webhooks, royals/v1): nur XSS gelockert.
			'waf_autoblock'            => 1,
			'waf_autoblock_hits'       => 5,
			'waf_autoblock_window'     => 600,
			'block_duration'           => 3600,
			'rate_limit_enabled'       => 0,
			'rate_limit_rpm'           => 240,
			'rate_limit_login_rpm'     => 20,
			'rate_limit_ajax_rpm'      => 120,
			'rate_limit_rest_rpm'      => 120,
			'rate_limit_action'        => 'throttle', // throttle (429 mit Retry-After) | block (IP sperren).
			'notfound_limit_enabled'   => 1,
			'notfound_limit'           => 40,
			'ip_allowlist'             => '',
			'ip_source'                => 'remote_addr', // remote_addr | x_forwarded_for | cf_connecting_ip | x_real_ip.
			'trusted_proxies'          => '',
			// Login.
			'login_max_failures'       => 5,
			'login_window'             => 900,
			'login_lockout'            => 1800,
			'login_block_usernames'    => "admin\nadministrator\nroot\ntest\nuser\nwp",
			'login_generic_errors'     => 1,
			'block_user_enum'          => 1,
			'xmlrpc_mode'              => 'disable', // allow | no_multicall | disable.
			'disable_app_passwords'    => 0,
			'password_min_length'      => 12,
			// 2FA.
			'tfa_enabled'              => 1,
			'tfa_allow_totp'           => 1,
			'tfa_allow_email'          => 1,
			'tfa_allow_passkey'        => 1,
			'tfa_required_roles'       => array( 'administrator', 'shop_manager', 'editor' ),
			'tfa_remember_days'        => 0,
			'passkey_passwordless'     => 1,
			'passkey_user_verification' => 'required', // required | preferred.
			// Härtung.
			'headers_enabled'          => 1,
			'hsts_enabled'             => 0,
			'hide_wp_version'          => 1,
			'disable_file_editor'      => 1,
			'protect_uploads_php'      => 0,
			// .htaccess-Kontrolle.
			'htaccess_monitor'         => 1,
			'htaccess_email'           => 1,
			'htaccess_hardening'       => 0,
			// Protokoll.
			'log_retention_days'       => 30,
			'geoip_enabled'            => 0, // Länder-Erkennung (lokale Datenbank, monatlich geladen).
			'log_ip_shorten_days'      => 7, // 0 = IPs im Protokoll nie kürzen.
			'delete_data_on_uninstall' => 0,
		);
	}

	/**
	 * Alle Einstellungen.
	 *
	 * @return array
	 */
	public static function all() {
		if ( null === self::$cache ) {
			$stored      = get_option( self::OPTION, array() );
			self::$cache = wp_parse_args( is_array( $stored ) ? $stored : array(), self::defaults() );
		}
		return self::$cache;
	}

	/**
	 * Einzelwert.
	 *
	 * @param string $key     Schlüssel.
	 * @param mixed  $default Fallback.
	 * @return mixed
	 */
	public static function get( $key, $default = null ) {
		$all = self::all();
		return array_key_exists( $key, $all ) ? $all[ $key ] : $default;
	}

	/**
	 * Speichern (bereinigt).
	 *
	 * @param array $values Neue Werte (Teilmenge).
	 */
	public static function update( array $values ) {
		$merged = array_merge( self::all(), $values );
		$clean  = self::sanitize( $merged );
		update_option( self::OPTION, $clean, true );
		self::$cache = null;
	}

	/**
	 * Cache leeren.
	 */
	public static function flush() {
		self::$cache = null;
	}

	/**
	 * Zeilenliste in Array.
	 *
	 * @param string $key Schlüssel.
	 * @return string[]
	 */
	public static function lines( $key ) {
		return self::split_lines( (string) self::get( $key, '' ) );
	}

	/**
	 * Text in Zeilen (Kommas und Zeilenumbrüche trennen, # beginnt einen Kommentar).
	 *
	 * @param string $raw Text.
	 * @return string[]
	 */
	public static function split_lines( $raw ) {
		$raw = (string) $raw;
		$out = array();
		foreach ( preg_split( '/[\r\n,]+/', $raw ) as $line ) {
			$line = trim( preg_replace( '/#.*$/', '', $line ) );
			if ( '' !== $line ) {
				$out[] = $line;
			}
		}
		return $out;
	}

	/**
	 * Bereinigt alle Werte typsicher anhand der Defaults.
	 *
	 * @param array $in Eingabe.
	 * @return array
	 */
	public static function sanitize( array $in ) {
		$defaults = self::defaults();
		$out      = array();

		$enums = array(
			'waf_mode'                  => array( 'off', 'learning', 'protect' ),
			'klassen_mode'              => array( 'off', 'learning', 'protect' ),
			'rate_limit_action'         => array( 'throttle', 'block' ),
			'ip_source'                 => array( 'remote_addr', 'x_forwarded_for', 'cf_connecting_ip', 'x_real_ip' ),
			'xmlrpc_mode'               => array( 'allow', 'no_multicall', 'disable' ),
			'passkey_user_verification' => array( 'required', 'preferred' ),
		);
		$ranges = array(
			'waf_autoblock_hits'   => array( 1, 1000 ),
			'waf_autoblock_window' => array( 60, 86400 ),
			'block_duration'       => array( 60, 30 * DAY_IN_SECONDS ),
			'rate_limit_rpm'       => array( 30, 10000 ),
			'rate_limit_login_rpm' => array( 5, 1000 ),
			'rate_limit_ajax_rpm'  => array( 30, 10000 ),
			'rate_limit_rest_rpm'  => array( 30, 10000 ),
			'notfound_limit'       => array( 5, 1000 ),
			'login_max_failures'   => array( 2, 100 ),
			'login_window'         => array( 60, DAY_IN_SECONDS ),
			'login_lockout'        => array( 60, 30 * DAY_IN_SECONDS ),
			'password_min_length'  => array( 0, 64 ),
			'tfa_remember_days'    => array( 0, 90 ),
			'log_retention_days'   => array( 1, 3650 ),
			'log_ip_shorten_days'  => array( 0, 3650 ),
		);
		$textareas = array( 'waf_disabled_rules', 'waf_allow_paths', 'ip_allowlist', 'trusted_proxies', 'login_block_usernames' );

		foreach ( $defaults as $key => $default ) {
			$value = array_key_exists( $key, $in ) ? $in[ $key ] : $default;

			if ( isset( $enums[ $key ] ) ) {
				$out[ $key ] = in_array( $value, $enums[ $key ], true ) ? $value : $default;
			} elseif ( isset( $ranges[ $key ] ) ) {
				$out[ $key ] = max( $ranges[ $key ][0], min( $ranges[ $key ][1], (int) $value ) );
			} elseif ( in_array( $key, $textareas, true ) ) {
				$out[ $key ] = sanitize_textarea_field( (string) $value );
			} elseif ( 'tfa_required_roles' === $key ) {
				$roles       = is_array( $value ) ? $value : array();
				$out[ $key ] = array_values( array_filter( array_map( 'sanitize_key', $roles ) ) );
			} elseif ( is_int( $default ) ) {
				$out[ $key ] = empty( $value ) ? 0 : 1;
			} else {
				$out[ $key ] = sanitize_text_field( (string) $value );
			}
		}

		return $out;
	}
}
