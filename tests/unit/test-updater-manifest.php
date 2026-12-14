<?php
// Ergänzung 6: signiertes Manifest, Rückfall-Sperre, Schlüsselliste, Größenlimits, User-Agent.
require __DIR__ . '/bootstrap.php';
define( 'HOUR_IN_SECONDS_X', 1 );
use FGShield\Updater;

$alt = sodium_crypto_sign_keypair();
$neu = sodium_crypto_sign_keypair();
$fre = sodium_crypto_sign_keypair(); // Fremder
function pub( $kp ) { return base64_encode( sodium_crypto_sign_publickey( $kp ) ); }
function sig( $kp, $data ) { return base64_encode( sodium_crypto_sign_detached( $data, sodium_crypto_sign_secretkey( $kp ) ) ); }
function keys( array $k ) { $GLOBALS['__filters']['fgs_update_public_keys'] = array( function () use ( $k ) { return $k; } ); }
function zip_bauen( $version, $extra = '' ) {
	$f = tempnam( sys_get_temp_dir(), 'fgz' );
	$z = new ZipArchive();
	$z->open( $f, ZipArchive::OVERWRITE );
	$z->addFromString( 'wp-firewall/wp-firewall.php', "<?php\n/**\n * Plugin Name: WP Firewall\n * Version:           $version\n */\n$extra" );
	$z->close();
	return $f;
}
function manifest( $version, $zip, array $over = array() ) {
	return json_encode( array_merge( array( 'version' => $version, 'file' => "wp-firewall-$version.zip", 'sha256' => hash_file( 'sha256', $zip ), 'min_installed' => '1.0.0' ), $over ) );
}
function pruefe( $zip, $tag, $inst, $m = null, $ms = '' ) { return Updater::pruefe_paket( $zip, $tag, $inst, $m, $ms ); }

keys( array( pub( $alt ) ) );
$zip = zip_bauen( '1.5.0' );
$m   = manifest( '1.5.0', $zip );
$ms  = sig( $alt, $m );

echo "Gültiges Paket:\n";
$r = pruefe( $zip, '1.5.0', '1.4.0', $m, $ms );
check( $r['ok'] && true === $r['manifest'] && 8 === strlen( $r['schluessel'] ), 'Manifest + ZIP + höhere Version: akzeptiert, Schlüssel-Kennung (8 Zeichen)' );

echo "Angriffe:\n";
$bad = tempnam( sys_get_temp_dir(), 'fgb' ); copy( $zip, $bad ); file_put_contents( $bad, 'x', FILE_APPEND );
check( ! pruefe( $bad, '1.5.0', '1.4.0', $m, $ms )['ok'], 'manipuliertes ZIP: Hash stimmt nicht' );
$mh = manifest( '1.5.0', $zip, array( 'sha256' => str_repeat( 'a', 64 ) ) );
check( ! pruefe( $zip, '1.5.0', '1.4.0', $mh, sig( $alt, $mh ) )['ok'], 'signiert, aber falscher Hash: abgelehnt' );
$zalt = zip_bauen( '1.2.0' ); $malt = manifest( '1.2.0', $zalt );
check( ! pruefe( $zalt, '1.9.0', '1.4.0', $malt, sig( $alt, $malt ) )['ok'], 'altes (verwundbares) Paket unter neuem Tag 1.9.0: abgelehnt (Manifest-Version ≠ Tag)' );
check( ! pruefe( $zalt, '1.2.0', '1.4.0', $malt, sig( $alt, $malt ) )['ok'], 'echter Rückfall (1.2.0 < installiert 1.4.0): abgelehnt' );
$zgl = zip_bauen( '1.4.0' ); $mgl = manifest( '1.4.0', $zgl );
check( ! pruefe( $zgl, '1.4.0', '1.4.0', $mgl, sig( $alt, $mgl ) )['ok'], 'gleiche Version: abgelehnt' );
$zk = zip_bauen( '1.2.0' ); // ZIP-Kopf alt, Manifest und Tag neu
$mk = manifest( '1.9.0', $zk );
check( ! pruefe( $zk, '1.9.0', '1.4.0', $mk, sig( $alt, $mk ) )['ok'], 'Plugin-Kopfversion im ZIP ≠ Tag: abgelehnt' );
check( ! pruefe( $zip, '1.5.0', '1.4.0', $m, sig( $fre, $m ) )['ok'], 'Manifest von fremdem Schlüssel signiert: abgelehnt' );
check( ! pruefe( $zip, '1.5.0', '1.4.0', $m . ' ', $ms )['ok'], 'verändertes Manifest: Signatur passt nicht' );
check( ! pruefe( $zip, '1.5.0', '1.4.0', $m, '' )['ok'], 'Manifest ohne Signatur: abgelehnt' );
check( ! pruefe( $zip, '1.5.0', '1.4.0', manifest( '1.5.0', $zip, array( 'file' => 'wp-firewall-1.4.0.zip' ) ), '' )['ok'], 'falscher Dateiname: abgelehnt' );
$mn = manifest( '1.5.0', $zip, array( 'min_installed' => '1.4.5' ) );
check( ! pruefe( $zip, '1.5.0', '1.4.0', $mn, sig( $alt, $mn ) )['ok'], 'min_installed höher als installiert: abgelehnt' );
check( ! pruefe( $zip, '1.5.0-beta', '1.4.0', $m, $ms )['ok'], 'ungültiges Tag-Schema: abgelehnt' );
$gross = json_encode( array( 'version' => '1.5.0', 'x' => str_repeat( 'a', 5000 ) ) );
check( ! pruefe( $zip, '1.5.0', '1.4.0', $gross, sig( $alt, $gross ) )['ok'], 'Manifest über 4 KB: abgelehnt' );
check( '' === Updater::verify_bytes( 'x', str_repeat( 'A', 300 ) ), 'Signatur über 200 Zeichen: abgelehnt' );

echo "Fehlende Manifestdatei (Übergang):\n";
check( ! empty( $GLOBALS['__options']['fgs_manifest_gesehen'] ), 'gültig signiertes Manifest geprüft: Option fgs_manifest_gesehen gesetzt' );
unset( $GLOBALS['__options']['fgs_manifest_gesehen'] );
$r = pruefe( $zip, '1.5.0', '1.4.0' );
check( $r['ok'] && false === $r['manifest'], 'Übergang: ohne Manifest akzeptiert, aber als "ohne Manifest" ausgewiesen' );
check( ! pruefe( $zalt, '1.2.0', '1.4.0' )['ok'], 'ohne Manifest: Rückfall trotzdem abgelehnt' );
check( ! pruefe( $zk, '1.9.0', '1.4.0' )['ok'], 'ohne Manifest: ZIP-Kopf ≠ Tag abgelehnt' );
add_filter( 'fgs_update_manifest_required', function () { return true; } );
check( ! pruefe( $zip, '1.5.0', '1.4.0' )['ok'], 'Manifest Pflicht: fehlende Datei abgelehnt' );
$GLOBALS['__filters']['fgs_update_manifest_required'] = array();

echo "Manifest nach erstem Mal Pflicht:\n";
check( pruefe( $zip, '1.5.0', '1.4.0' )['ok'], 'vorher: ohne Manifest noch Übergang' );
pruefe( $zip, '1.5.0', '1.4.0', $m, $ms );
add_filter( 'fgs_update_manifest_required', function () { return false; } );
$r = pruefe( $zip, '1.5.0', '1.4.0' );
check( ! $r['ok'] && false !== strpos( $r['grund'], 'Manifest' ), 'nach gesehenem Manifest: fehlende Datei abgelehnt, Filter lockert nicht (' . $r['grund'] . ')' );
$GLOBALS['__filters']['fgs_update_manifest_required'] = array();
unset( $GLOBALS['__options']['fgs_manifest_gesehen'] );

echo "ZIP-Kopf nicht lesbar:\n";
$muell = tempnam( sys_get_temp_dir(), 'fgm' ); file_put_contents( $muell, 'kein zip' );
$mm = manifest( '1.5.0', $muell );
check( ! pruefe( $muell, '1.5.0', '1.4.0', $mm, sig( $alt, $mm ) )['ok'], 'Manifest passt, aber ZIP-Kopf nicht lesbar: abgelehnt (kein Fail-open)' );
check( ! pruefe( $muell, '1.5.0', '1.4.0' )['ok'], 'ohne Manifest und ZIP nicht lesbar: abgelehnt' );
check( '1.5.0' === Updater::zip_version( $zip, 'zip' ), 'ZIP-Kopf per ZipArchive gelesen' );
if ( class_exists( 'PclZip' ) ) {
	check( '1.5.0' === Updater::zip_version( $zip, 'pcl' ), 'ZIP-Kopf per PclZip gelesen' );
} else {
	echo "  (PclZip hier nicht verfügbar: Fallback nur im WordPress-Betrieb prüfbar)\n";
}
check( '' === Updater::zip_version( $muell, 'pcl' ), 'PclZip nicht verfügbar/Datei kaputt: leer = abgelehnt' );

echo "Zweiter Schlüssel:\n";
keys( array( pub( $alt ) ) );
check( ! pruefe( $zip, '1.5.0', '1.4.0', $m, sig( $neu, $m ) )['ok'], 'neuer Schlüssel ist noch nicht eingetragen: abgelehnt' );
keys( array( pub( $alt ), pub( $neu ) ) );
$ra = pruefe( $zip, '1.5.0', '1.4.0', $m, sig( $alt, $m ) );
$rn = pruefe( $zip, '1.5.0', '1.4.0', $m, sig( $neu, $m ) );
check( $ra['ok'] && $rn['ok'] && $ra['schluessel'] !== $rn['schluessel'], 'alter Schlüssel bleibt gültig, zweiter Schlüssel akzeptiert, Kennungen verschieden' );
check( ! pruefe( $zip, '1.5.0', '1.4.0', $m, sig( $fre, $m ) )['ok'], 'dritter Schlüssel abgelehnt' );

echo "Paket-Signatur und Größe:\n";
$bytes = file_get_contents( $zip );
check( '' !== Updater::verify_file_key( $zip, sig( $alt, $bytes ) ), 'ZIP-Signatur akzeptiert' );
check( '' === Updater::verify_file_key( $zip, sig( $fre, $bytes ) ), 'ZIP-Signatur fremd: abgelehnt' );

echo "User-Agent:\n";
$ua = Updater::user_agent();
check( 0 === strpos( $ua, 'WP-Firewall/' ) && false === strpos( $ua, 'http' ) && false === strpos( $ua, ';' ) && false === strpos( $ua, 'shop.example' ), 'User-Agent ohne Adresse' );
foreach ( array( $zip, $bad, $zalt, $zgl, $zk ) as $f ) { @unlink( $f ); }
done();
