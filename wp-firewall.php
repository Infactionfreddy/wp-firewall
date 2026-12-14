<?php
/**
 * Plugin Name:       WP Firewall & Anmeldeschutz
 * Plugin URI:        https://github.com/Infactionfreddy/wp-firewall
 * Description:       Web Application Firewall, Brute-Force-Schutz, Zwei-Faktor-Anmeldung (TOTP, E-Mail-OTP, Backup-Codes), Passkeys (WebAuthn), Audit-Log und Härtung für WordPress und WooCommerce.
 * Version:           1.5.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            infactionfreddy
 * Author URI:        https://github.com/Infactionfreddy
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       wp-firewall
 * Domain Path:       /languages
 * Update URI:        https://github.com/Infactionfreddy/wp-firewall
 *
 * Bis 1.0.2 „FG Shield“ (Ordner fg-shield). Interne Namen (FGS_*, fgs_settings, Tabellen, Klassen, Textdomain) bleiben gleich.
 *
 * @package FGShield
 */

defined( 'ABSPATH' ) || exit;

define( 'WP_FIREWALL_DATEI', __FILE__ );
require_once __DIR__ . '/includes/uebernahme.php';
require_once __DIR__ . '/includes/umstieg.php';
require_once __DIR__ . '/includes/sicherheit-menue.php';

if ( defined( 'FGS_VERSION' ) ) {
	// Alte Kopie „fg-shield“ (anderer Ordner) schon geladen: nichts laden, beim Aktivieren bzw. im Admin umsteigen.
	if ( __DIR__ . '/' !== FGS_DIR ) {
		// Kein Aktivierungs-Hook: dort stünde das neue Plugin noch nicht in active_plugins, die Firewall wäre bis zum Ende der Aktivierung aus.
		// Umstieg beim nächsten Admin-Aufruf (gleich nach der Aktivierung), dann ist Schritt 2 ein einziger Tausch.
		// admin_init läuft auch für Besucher (admin-ajax.php): nur Administratoren stoßen den Umstieg an.
		add_action(
			'admin_init',
			static function () {
				if ( current_user_can( 'delete_plugins' ) ) {
					wp_firewall_umstieg();
				}
			}
		);
	}
	// Sonst bereits geladen (z. B. über den MU-Loader).
	return;
}

define( 'FGS_VERSION', '1.5.0' );
add_action( 'admin_init', 'wp_firewall_aufraeumen' );
define( 'FGS_DB_VERSION', '3' );
// Beim Laden über den MU-Loader den nicht aufgelösten Pfad nutzen (korrekte Hooks/URLs auch bei Symlinks).
define( 'FGS_FILE', defined( 'FGS_LOADER_FILE' ) ? FGS_LOADER_FILE : __FILE__ );
define( 'FGS_DIR', __DIR__ . '/' );
define( 'FGS_URL', plugin_dir_url( FGS_FILE ) );

if ( version_compare( PHP_VERSION, '7.4', '<' ) || ! function_exists( 'openssl_verify' ) ) {
	add_action(
		'admin_notices',
		static function () {
			echo '<div class="notice notice-error"><p>WP Firewall benötigt PHP 7.4+ mit OpenSSL-Erweiterung und ist deaktiviert.</p></div>';
		}
	);
	return;
}

spl_autoload_register(
	static function ( $class ) {
		$prefix = 'FGShield\\';
		if ( 0 !== strpos( $class, $prefix ) ) {
			return;
		}
		$name = strtolower( str_replace( '_', '-', substr( $class, strlen( $prefix ) ) ) );
		$file = FGS_DIR . 'includes/class-' . $name . '.php';
		if ( is_readable( $file ) ) {
			require_once $file;
		}
	}
);

register_activation_hook( FGS_FILE, array( 'FGShield\\Installer', 'activate' ) );
register_deactivation_hook( FGS_FILE, array( 'FGShield\\Installer', 'deactivate' ) );

// Die Firewall läuft so früh wie möglich – noch bevor andere Plugins ihre Hooks registrieren.
FGShield\Plugin::instance()->boot();
