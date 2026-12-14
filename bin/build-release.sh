#!/usr/bin/env bash
# Baut dist/wp-firewall-<version>.zip (ohne Tests/CI) und signiert es mit FGS_SIGNING_KEY (Base64, Ed25519).
set -euo pipefail
V="${1:?Version angeben, z. B. 1.0.0}"
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist
# Ausschlüsse hier statt per export-ignore in .gitattributes: GitHubs Tarball (den u. a. OpenSSF
# Scorecard liest) beachtet export-ignore und verlöre sonst .github/ und SECURITY.md.
git archive --format=zip --prefix=wp-firewall/ -o "dist/wp-firewall-$V.zip" HEAD -- . \
	':!.github' ':!tests' ':!bin' ':!.gitattributes' ':!.gitignore' ':!.semgrepignore' \
	':!composer.json' ':!composer.lock' ':!phpcs.xml.dist' ':!phpstan.neon.dist' \
	':!CHANGELOG.md' ':!SECURITY.md' ':!README.md' ':!AUDIT.md'
php -r '
$raw = preg_replace( "/\\s+/", "", (string) getenv( "FGS_SIGNING_KEY" ) ); // Zeilenumbrüche/Leerzeichen aus dem Kopieren entfernen.
$key = base64_decode( $raw, true );
// Neben dem vollen 64-Byte-Schlüssel auch den 32-Byte-Seed akzeptieren (Standardform eines
// Ed25519-Privatschlüssels; auch in den ersten 44 Base64-Zeichen des vollen Schlüssels enthalten).
// Ein falscher Schlüssel fällt unten bei der Gegenprobe mit dem eingebauten öffentlichen Schlüssel auf.
if ( false !== $key && strlen( $key ) >= SODIUM_CRYPTO_SIGN_SEEDBYTES && strlen( $key ) < SODIUM_CRYPTO_SIGN_SECRETKEYBYTES ) {
	$key = sodium_crypto_sign_secretkey( sodium_crypto_sign_seed_keypair( substr( $key, 0, SODIUM_CRYPTO_SIGN_SEEDBYTES ) ) );
	fwrite( STDERR, "Hinweis: Schlüssel aus 32-Byte-Seed abgeleitet\n" );
}
if ( false === $key || SODIUM_CRYPTO_SIGN_SECRETKEYBYTES !== strlen( $key ) ) {
	fwrite( STDERR, sprintf( "Ungültiger Signaturschlüssel: %d Zeichen, Base64 %s, dekodiert %d Bytes (erwartet 88 Zeichen / 64 Bytes)\n", strlen( $raw ), false === $key ? "ungültig" : "gültig", false === $key ? 0 : strlen( $key ) ) );
	exit( 1 );
}
$zip = $argv[1];
$sig = sodium_crypto_sign_detached( file_get_contents( $zip ), $key );
file_put_contents( $zip . ".sig", base64_encode( $sig ) );
// Signiertes Manifest (Version, Dateiname, SHA-256, min_installed, released): das Plugin prüft es vor dem Entpacken (Rückfall-/Austausch-Schutz).
$man = json_encode( array( "version" => $argv[2], "file" => basename( $zip ), "sha256" => hash_file( "sha256", $zip ), "min_installed" => "1.0.0", "released" => time() ), JSON_UNESCAPED_SLASHES );
$mfile = dirname( $zip ) . "/wp-firewall-" . $argv[2] . ".json";
file_put_contents( $mfile, $man );
file_put_contents( $mfile . ".sig", base64_encode( sodium_crypto_sign_detached( $man, $key ) ) );
// Gegenprobe mit dem im Plugin hinterlegten öffentlichen Schlüssel.
preg_match_all( "/\x27([A-Za-z0-9+\/]{43}=)\x27/", file_get_contents( "includes/class-updater.php" ), $m );
foreach ( $m[1] as $pub ) { if ( sodium_crypto_sign_verify_detached( $sig, file_get_contents( $zip ), base64_decode( $pub ) ) ) { echo "Signatur passt zu eingebautem Schlüssel\n"; exit( 0 ); } }
fwrite( STDERR, "Signaturschlüssel passt nicht zum öffentlichen Schlüssel im Plugin\n" ); exit( 1 );
' "dist/wp-firewall-$V.zip" "$V"
(cd dist && sha256sum "wp-firewall-$V.zip" > "wp-firewall-$V.zip.sha256")
ls -l dist
