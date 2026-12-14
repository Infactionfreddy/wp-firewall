<?php
/**
 * Update-Service über GitHub Releases mit Ed25519-signierten Paketen.
 *
 * Ablauf:
 * - Plugin-Header „Update URI: https://github.com/…“ → WordPress fragt über den Filter
 *   update_plugins_github.com nach Updates (nicht bei wordpress.org, kein Slug-Kapern möglich).
 * - Neueste Version kommt aus der GitHub-API (gecacht, 6 h).
 * - Vor der Installation wird das ZIP heruntergeladen und gegen die Ed25519-Signatur
 *   (Release-Asset *.zip.sig) mit den im Plugin hinterlegten öffentlichen Schlüsseln geprüft.
 *   Unsignierte oder manipulierte Pakete werden verworfen.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Updater.
 */
class Updater {

	const REPO      = 'Infactionfreddy/wp-firewall';
	const CACHE_KEY = 'fgs_update_release';
	const CACHE_TTL = 6 * HOUR_IN_SECONDS;

	/**
	 * Vertrauenswürdige öffentliche Signaturschlüssel (Base64, Ed25519).
	 * Mehrere Einträge erlauben eine Schlüsselrotation.
	 */
	const PUBLIC_KEYS = array(
		'kPsxPb0WprzrEBF+HUHWbGMVyAK8XoKn0GcNocLoAVk=',
	);

	const MAX_MANIFEST = 4096;
	const MAX_SIG      = 200;
	const MAX_PACKAGE  = 20971520;

	/**
	 * Manifest Pflicht? Übergang: Releases bis 1.4.0 haben keine Manifestdatei. Mit dem Release, das die Manifestdatei erstmals mitliefert,
	 * kann dies auf true gesetzt werden (oder per Filter fgs_update_manifest_required), danach wird ein Paket ohne Manifest abgelehnt.
	 */
	const MANIFEST_PFLICHT = false;

	/**
	 * Instanz.
	 *
	 * @var Updater|null
	 */
	private static $instance = null;

	/**
	 * Singleton.
	 *
	 * @return Updater
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * User-Agent der GitHub-Abfrage (ohne Adresse des Shops).
	 *
	 * @return string
	 */
	public static function user_agent() {
		return 'WP-Firewall/' . FGS_VERSION;
	}

	/**
	 * Hooks.
	 */
	public function register() {
		if ( defined( 'FGS_DISABLE_UPDATES' ) && FGS_DISABLE_UPDATES ) {
			return;
		}
		add_filter( 'update_plugins_github.com', array( $this, 'check_update' ), 10, 4 );
		add_filter( 'plugins_api', array( $this, 'plugin_info' ), 20, 3 );
		add_filter( 'upgrader_pre_download', array( $this, 'verified_download' ), 10, 4 );
		add_action( 'upgrader_process_complete', array( $this, 'flush_cache' ), 10, 0 );
	}

	/**
	 * Plugin-Basisname.
	 *
	 * @return string
	 */
	private function basename() {
		return plugin_basename( FGS_FILE );
	}

	/**
	 * Neuestes Release (gecacht).
	 *
	 * @param bool $force Cache ignorieren.
	 * @return array|null version, zip, sig, url, body, published, requires_php, requires, tested
	 */
	public function latest( $force = false ) {
		$cached = get_site_transient( self::CACHE_KEY );
		if ( ! $force && is_array( $cached ) ) {
			return empty( $cached['version'] ) ? null : $cached;
		}

		$response = wp_remote_get(
			'https://api.github.com/repos/' . self::REPO . '/releases/latest',
			array(
				'timeout' => 10,
				'headers' => array(
					'Accept'               => 'application/vnd.github+json',
					'X-GitHub-Api-Version' => '2022-11-28',
					'User-Agent'           => self::user_agent(),
				),
			)
		);

		$release = null;
		if ( ! is_wp_error( $response ) && 200 === (int) wp_remote_retrieve_response_code( $response ) ) {
			$release = $this->parse_release( json_decode( wp_remote_retrieve_body( $response ), true ) );
		}

		// Auch Fehlschläge kurz cachen (Rate-Limit der GitHub-API schonen).
		set_site_transient( self::CACHE_KEY, $release ? $release : array( 'version' => '' ), $release ? self::CACHE_TTL : HOUR_IN_SECONDS );
		return $release;
	}

	/**
	 * GitHub-Release auswerten.
	 *
	 * @param mixed $json API-Antwort.
	 * @return array|null
	 */
	public function parse_release( $json ) {
		if ( ! is_array( $json ) || ! empty( $json['draft'] ) || ! empty( $json['prerelease'] ) || empty( $json['tag_name'] ) ) {
			return null;
		}
		$version = ltrim( (string) $json['tag_name'], 'vV' );
		if ( ! preg_match( '/^\d+\.\d+\.\d+$/', $version ) ) {
			return null;
		}
		$zip = '';
		$sig = '';
		foreach ( isset( $json['assets'] ) ? (array) $json['assets'] : array() as $asset ) {
			$name = isset( $asset['name'] ) ? (string) $asset['name'] : '';
			$url  = isset( $asset['browser_download_url'] ) ? (string) $asset['browser_download_url'] : '';
			if ( ! self::is_own_download( $url ) ) {
				continue; // Nur Assets genau dieses Repos.
			}
			if ( 'wp-firewall-' . $version . '.zip' === $name ) {
				$zip = $url;
			} elseif ( 'wp-firewall-' . $version . '.zip.sig' === $name ) {
				$sig = $url;
			}
		}
		if ( '' === $zip || '' === $sig ) {
			return null; // Ohne Signatur kein Update.
		}

		$body = isset( $json['body'] ) ? (string) $json['body'] : '';
		$meta = array(
			'requires_php' => '7.4',
			'requires'     => '6.2',
			'tested'       => '',
		);
		foreach ( array( 'requires_php' => 'Requires PHP', 'requires' => 'Requires at least', 'tested' => 'Tested up to' ) as $key => $label ) {
			if ( preg_match( '/^' . preg_quote( $label, '/' ) . ':\s*([0-9.]+)/mi', $body, $m ) ) {
				$meta[ $key ] = $m[1];
			}
		}

		return array_merge(
			$meta,
			array(
				'version'   => $version,
				'zip'       => $zip,
				'sig'       => $sig,
				'url'       => isset( $json['html_url'] ) ? esc_url_raw( $json['html_url'] ) : 'https://github.com/' . self::REPO,
				'body'      => $body,
				'published' => isset( $json['published_at'] ) ? (string) $json['published_at'] : '',
			)
		);
	}

	/**
	 * Filter update_plugins_github.com.
	 *
	 * @param array|false $update      Bisheriges Ergebnis.
	 * @param array       $plugin_data Header-Daten.
	 * @param string      $plugin_file Plugin-Datei.
	 * @param array       $locales     Sprachen.
	 * @return array|false
	 */
	public function check_update( $update, $plugin_data, $plugin_file, $locales ) {
		if ( $plugin_file !== $this->basename() ) {
			return $update;
		}
		$release = $this->latest();
		if ( ! $release ) {
			return $update;
		}
		return array(
			'id'           => 'https://github.com/' . self::REPO,
			'slug'         => dirname( $this->basename() ),
			'version'      => $release['version'],
			'url'          => $release['url'],
			'package'      => $release['zip'],
			'requires'     => $release['requires'],
			'tested'       => $release['tested'],
			'requires_php' => $release['requires_php'],
			'icons'        => array(),
		);
	}

	/**
	 * „Details ansehen“-Dialog.
	 *
	 * @param mixed  $result Ergebnis.
	 * @param string $action Aktion.
	 * @param object $args   Argumente.
	 * @return mixed
	 */
	public function plugin_info( $result, $action, $args ) {
		if ( 'plugin_information' !== $action || empty( $args->slug ) || dirname( $this->basename() ) !== $args->slug ) {
			return $result;
		}
		$release = $this->latest();
		if ( ! $release ) {
			return $result;
		}
		return (object) array(
			'name'          => 'WP Firewall & Anmeldeschutz',
			'slug'          => $args->slug,
			'version'       => $release['version'],
			'author'        => 'infactionfreddy',
			'homepage'      => 'https://github.com/' . self::REPO,
			'requires'      => $release['requires'],
			'tested'        => $release['tested'],
			'requires_php'  => $release['requires_php'],
			'last_updated'  => $release['published'],
			'download_link' => $release['zip'],
			'sections'      => array(
				'description' => '<p>Firewall, Brute-Force-Schutz, Zwei-Faktor-Anmeldung, Passkeys, .htaccess-Kontrolle und Audit-Log.</p><p>Pakete werden vor der Installation per Ed25519-Signatur geprüft.</p>',
				'changelog'   => $this->markdown( $release['body'] ),
			),
		);
	}

	/**
	 * Sehr einfache Markdown-Darstellung der Release-Notes (sicher escaped).
	 *
	 * @param string $md Markdown.
	 * @return string
	 */
	private function markdown( $md ) {
		$out  = '';
		$list = false;
		foreach ( preg_split( '/\R/', (string) $md ) as $line ) {
			$line = rtrim( $line );
			if ( preg_match( '/^\s*[-*]\s+(.*)$/', $line, $m ) ) {
				if ( ! $list ) {
					$out .= '<ul>';
					$list = true;
				}
				$out .= '<li>' . esc_html( $m[1] ) . '</li>';
				continue;
			}
			if ( $list ) {
				$out .= '</ul>';
				$list = false;
			}
			if ( preg_match( '/^#{1,6}\s+(.*)$/', $line, $m ) ) {
				$out .= '<h4>' . esc_html( $m[1] ) . '</h4>';
			} elseif ( '' !== trim( $line ) ) {
				$out .= '<p>' . esc_html( $line ) . '</p>';
			}
		}
		return $list ? $out . '</ul>' : $out;
	}

	/**
	 * Paket selbst herunterladen und Signatur prüfen, bevor WordPress es entpackt.
	 *
	 * @param bool|string|\WP_Error $reply      Bisheriges Ergebnis.
	 * @param string                $package    Paket-URL.
	 * @param \WP_Upgrader          $upgrader   Upgrader.
	 * @param array                 $hook_extra Zusatzdaten.
	 * @return bool|string|\WP_Error
	 */
	public function verified_download( $reply, $package, $upgrader = null, $hook_extra = array() ) {
		if ( false !== $reply ) {
			return $reply;
		}
		$is_ours = ( isset( $hook_extra['plugin'] ) && $hook_extra['plugin'] === $this->basename() )
			|| self::is_own_download( (string) $package );
		if ( ! $is_ours ) {
			return $reply;
		}
		if ( ! self::is_own_download( (string) $package ) ) {
			return new \WP_Error( 'fgs_update_source', 'WP Firewall: Update-Quelle nicht vertrauenswürdig – abgebrochen.' );
		}

		if ( ! function_exists( 'download_url' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( $upgrader instanceof \WP_Upgrader ) {
			$upgrader->skin->feedback( 'WP Firewall: Paket wird heruntergeladen und Signatur geprüft …' );
		}

		$file = download_url( $package, 300 );
		if ( is_wp_error( $file ) ) {
			return $file;
		}

		// Tag-Version und Dateiversion der Adresse müssen übereinstimmen (…/download/v1.5.0/wp-firewall-1.5.0.zip).
		$tag = '';
		if ( preg_match( '#/releases/download/v?(\d+\.\d+\.\d+)/wp-firewall-(\d+\.\d+\.\d+)\.zip$#i', (string) $package, $pm ) && $pm[1] === $pm[2] ) {
			$tag = $pm[1];
		}

		$sig_response = wp_remote_get( $package . '.sig', array( 'timeout' => 30, 'limit_response_size' => self::MAX_SIG + 1, 'headers' => array( 'User-Agent' => self::user_agent() ) ) );
		$signature    = is_wp_error( $sig_response ) ? '' : trim( (string) wp_remote_retrieve_body( $sig_response ) );
		$key          = ( '' !== $tag && filesize( $file ) <= self::MAX_PACKAGE ) ? self::verify_file_key( $file, $signature ) : '';
		$fehler       = '' === $key ? 'Paketsignatur ungültig oder fehlt' : '';

		// Manifest: 404 = Release ohne Manifest (Übergang); jede andere Störung bricht ab (fail-closed).
		$manifest = null;
		$msig     = '';
		if ( '' === $fehler ) {
			$murl = preg_replace( '/\.zip$/', '.json', (string) $package );
			$mres = wp_remote_get( $murl, array( 'timeout' => 30, 'limit_response_size' => self::MAX_MANIFEST + 1, 'headers' => array( 'User-Agent' => self::user_agent() ) ) );
			$code = is_wp_error( $mres ) ? 0 : (int) wp_remote_retrieve_response_code( $mres );
			if ( 200 === $code ) {
				$manifest = (string) wp_remote_retrieve_body( $mres );
				$sres     = wp_remote_get( $murl . '.sig', array( 'timeout' => 30, 'limit_response_size' => self::MAX_SIG + 1, 'headers' => array( 'User-Agent' => self::user_agent() ) ) );
				$msig     = is_wp_error( $sres ) ? '' : trim( (string) wp_remote_retrieve_body( $sres ) );
			} elseif ( 404 !== $code ) {
				$fehler = 'Manifest nicht abrufbar (Status ' . $code . ')';
			}
		}
		if ( '' === $fehler ) {
			$check = array();
			try {
				$check  = self::pruefe_paket( $file, $tag, FGS_VERSION, $manifest, $msig );
				$fehler = $check['ok'] ? '' : $check['grund'];
			} catch ( \Throwable $e ) {
				$fehler = 'Prüfung fehlgeschlagen'; // Update abgelehnt, Plugin läuft weiter.
			}
		}

		update_option(
			'fgs_update_last',
			array(
				'version'    => '' !== $tag ? $tag : basename( (string) $package ),
				'schluessel' => $key,
				'manifest'   => null !== $manifest,
				'hinweis'    => isset( $check['hinweis'] ) ? $check['hinweis'] : '',
				'ergebnis'   => '' === $fehler ? ( null === $manifest ? 'ok, ohne Manifest (Übergang)' : 'ok' ) : 'abgelehnt: ' . $fehler,
				'zeit'       => time(),
			),
			false
		);

		if ( '' !== $fehler ) {
			wp_delete_file( $file );
			Log::add( 'update_rejected', 'Update-Paket abgelehnt: ' . $fehler, array( 'severity' => Log::CRITICAL, 'data' => array( 'package' => $package ) ) );
			return new \WP_Error( 'fgs_update_signature', 'WP Firewall: Das Update-Paket wurde aus Sicherheitsgründen abgelehnt (' . $fehler . ').' );
		}

		Log::add( 'update_verified', 'Signiertes Update-Paket verifiziert', array( 'data' => array( 'package' => basename( $package ), 'schluessel' => $key, 'manifest' => null !== $manifest ) ) );
		return $file;
	}

	/**
	 * Prüft ein heruntergeladenes Paket: Version nur vorwärts, Manifest (signiert, Hash, Version, Dateiname), Plugin-Kopf im ZIP.
	 * Die Paket-Signatur selbst wird vorher mit verify_file_key() geprüft.
	 *
	 * @param string      $zip          Pfad zur ZIP-Datei.
	 * @param string      $tag          Version laut Release-Tag/Adresse.
	 * @param string      $installed    Installierte Version.
	 * @param string|null $manifest     Inhalt der Manifestdatei (null = keine vorhanden).
	 * @param string      $manifest_sig Base64-Signatur des Manifests.
	 * @return array ok, grund, schluessel (Kennung des Signaturschlüssels), manifest (bool).
	 */
	public static function pruefe_paket( $zip, $tag, $installed, $manifest = null, $manifest_sig = '' ) {
		$res = array( 'ok' => false, 'grund' => '', 'hinweis' => '', 'schluessel' => '', 'manifest' => null !== $manifest );
		if ( ! preg_match( '/^\d+\.\d+\.\d+$/', (string) $tag ) ) {
			$res['grund'] = 'Version im Tag ungültig';
			return $res;
		}
		if ( ! version_compare( $tag, $installed, '>' ) ) {
			$res['grund'] = 'Rückfall: ' . $tag . ' ist nicht neuer als die installierte Version ' . $installed;
			return $res;
		}
		if ( null !== $manifest ) {
			if ( strlen( $manifest ) > self::MAX_MANIFEST ) {
				$res['grund'] = 'Manifest zu groß';
				return $res;
			}
			$res['schluessel'] = self::verify_bytes( $manifest, $manifest_sig );
			$m                 = json_decode( $manifest, true );
			if ( '' === $res['schluessel'] ) {
				$res['grund'] = 'Manifest-Signatur ungültig';
			} elseif ( ! is_array( $m ) || ! isset( $m['version'], $m['file'], $m['sha256'] ) || ! is_string( $m['version'] ) || ! is_string( $m['file'] ) || ! is_string( $m['sha256'] ) ) {
				$res['grund'] = 'Manifest unvollständig';
			} elseif ( $m['version'] !== $tag ) {
				$res['grund'] = 'Manifest-Version ' . $m['version'] . ' passt nicht zum Tag ' . $tag;
			} elseif ( 'wp-firewall-' . $tag . '.zip' !== $m['file'] ) {
				$res['grund'] = 'Dateiname im Manifest passt nicht';
			} elseif ( ! hash_equals( strtolower( $m['sha256'] ), (string) hash_file( 'sha256', $zip ) ) ) {
				$res['grund'] = 'Hash des Pakets passt nicht zum Manifest';
			} elseif ( version_compare( $tag, (string) get_option( 'fgs_version_max', '0.0.0' ), '<' ) ) {
				// Höchste je gesehene signierte Version: ein echtes, aber älteres signiertes Paket (Replay) wird auch dann abgelehnt, wenn die installierte Version zurückgesetzt wurde.
				$res['grund'] = 'Rückfall: Version ' . get_option( 'fgs_version_max' ) . ' wurde schon gesehen, ' . $tag . ' ist älter';
			} elseif ( isset( $m['min_installed'] ) && is_string( $m['min_installed'] ) && version_compare( $installed, $m['min_installed'], '<' ) ) {
				$res['grund'] = 'Erst auf ' . $m['min_installed'] . ' aktualisieren';
			}
			if ( '' !== $res['grund'] ) {
				return $res;
			}
			// Signiertes Ausgabedatum (Unix-Zeit oder ISO): zu alt = nur Hinweis, nie ablehnen (sonst legt ein stehender Kanal Updates lahm).
			$rel  = isset( $m['released'] ) ? ( is_numeric( $m['released'] ) ? (int) $m['released'] : (int) strtotime( (string) $m['released'] ) ) : 0;
			$tage = (int) apply_filters( 'fgs_update_max_alter_tage', 180 );
			if ( $rel > 0 && time() - $rel > $tage * DAY_IN_SECONDS ) {
				$res['hinweis'] = 'Update-Kanal veraltet: das signierte Manifest ist älter als ' . $tage . ' Tage.';
			}
		} elseif ( get_option( 'fgs_manifest_gesehen' ) ) {
			// Einmal gesehen = ab dann Pflicht (der Filter kann das nicht lockern): sonst könnte das Löschen der Datei auf "ohne Manifest" zurückstufen.
			$res['grund'] = 'Manifestdatei fehlt, obwohl frühere Releases eines hatten (mögliche Manipulation)';
			return $res;
		} elseif ( apply_filters( 'fgs_update_manifest_required', self::MANIFEST_PFLICHT ) ) {
			$res['grund'] = 'Manifestdatei fehlt';
			return $res;
		}
		// Kopfversion im ZIP muss lesbar sein und zum Tag passen (kein Fail-open).
		$kopf = self::zip_version( $zip );
		if ( $kopf !== $tag ) {
			$res['grund'] = 'Plugin-Version im Paket (' . ( '' === $kopf ? 'unbekannt' : $kopf ) . ') passt nicht zum Tag ' . $tag;
			return $res;
		}
		if ( null !== $manifest ) {
			update_option( 'fgs_manifest_gesehen', 1, true );
			if ( version_compare( $tag, (string) get_option( 'fgs_version_max', '0.0.0' ), '>' ) ) {
				update_option( 'fgs_version_max', $tag, true );
			}
		}
		$res['ok'] = true;
		return $res;
	}

	/**
	 * Version aus dem Plugin-Kopf im ZIP. ZipArchive, sonst PclZip (bringt WordPress mit). '' = nicht lesbar (Aufrufer lehnt dann ab).
	 *
	 * @param string $zip     Pfad.
	 * @param string $backend 'zip', 'pcl' oder '' (automatisch).
	 * @return string
	 */
	public static function zip_version( $zip, $backend = '' ) {
		$head = '';
		if ( 'pcl' !== $backend && class_exists( '\ZipArchive' ) ) {
			$z = new \ZipArchive();
			if ( true === $z->open( $zip ) ) {
				$head = (string) $z->getFromName( 'wp-firewall/wp-firewall.php', 4096 );
				$z->close();
			}
		} elseif ( 'zip' !== $backend ) {
			if ( ! class_exists( '\PclZip' ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/class-pclzip.php' ) ) {
				require_once ABSPATH . 'wp-admin/includes/class-pclzip.php';
			}
			if ( class_exists( '\PclZip' ) ) {
				$pcl = new \PclZip( $zip );
				$res = call_user_func_array( array( $pcl, 'extract' ), array( PCLZIP_OPT_BY_NAME, 'wp-firewall/wp-firewall.php', PCLZIP_OPT_EXTRACT_AS_STRING ) ); // PclZip nimmt variable Argumente
				if ( is_array( $res ) && isset( $res[0]['content'] ) ) {
					$head = substr( (string) $res[0]['content'], 0, 4096 );
				}
			}
		}
		return preg_match( '/^[ \t\/*#@]*Version:\s*(\d+\.\d+\.\d+)\s*$/m', $head, $m ) ? $m[1] : '';
	}

	/**
	 * Stammt die URL aus den Releases dieses Repos? (GitHub-Namen sind nicht case-sensitiv.)
	 *
	 * @param string $url URL.
	 * @return bool
	 */
	public static function is_own_download( $url ) {
		$prefix = 'https://github.com/' . self::REPO . '/releases/download/';
		return 0 === strncasecmp( (string) $url, $prefix, strlen( $prefix ) ) && false === strpos( substr( (string) $url, strlen( $prefix ) ), '..' );
	}

	/**
	 * Ed25519-Signatur einer Datei prüfen.
	 *
	 * @param string $file      Pfad.
	 * @param string $signature Base64-Signatur.
	 * @return bool
	 */
	public static function verify_file( $file, $signature ) {
		return '' !== self::verify_file_key( $file, $signature );
	}

	/**
	 * Wie verify_file(), liefert die Kennung des passenden Schlüssels ('' = ungültig).
	 *
	 * @param string $file      Pfad.
	 * @param string $signature Base64-Signatur.
	 * @return string
	 */
	public static function verify_file_key( $file, $signature ) {
		if ( ! is_readable( $file ) || filesize( $file ) > self::MAX_PACKAGE ) {
			return '';
		}
		return self::verify_bytes( (string) file_get_contents( $file ), $signature ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
	}

	/**
	 * Ed25519-Signatur von Daten gegen alle vertrauten Schlüssel prüfen (mehrere Schlüssel erlauben die Rotation).
	 *
	 * @param string $data      Daten.
	 * @param string $signature Base64-Signatur (höchstens 200 Zeichen).
	 * @return string Kennung (letzte 8 Zeichen des SHA-256 des öffentlichen Schlüssels) oder ''.
	 */
	public static function verify_bytes( $data, $signature ) {
		if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) || strlen( (string) $signature ) > self::MAX_SIG ) {
			return '';
		}
		$sig = base64_decode( trim( (string) $signature ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( false === $sig || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $sig ) ) {
			return '';
		}
		foreach ( apply_filters( 'fgs_update_public_keys', self::PUBLIC_KEYS ) as $key ) {
			$pub = base64_decode( (string) $key, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
			if ( false !== $pub && SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES === strlen( $pub ) && sodium_crypto_sign_verify_detached( $sig, (string) $data, $pub ) ) {
				return substr( hash( 'sha256', $pub ), -8 );
			}
		}
		return '';
	}

	/**
	 * Cache leeren (nach Updates oder manuell).
	 */
	public function flush_cache() {
		delete_site_transient( self::CACHE_KEY );
	}
}
