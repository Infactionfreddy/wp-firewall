=== WP Firewall & Anmeldeschutz ===
Contributors: infactionfreddy
Tags: security, firewall, two-factor, passkeys, webauthn
Requires at least: 6.2
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 1.5.0
License: GPLv2 or later

Firewall, Brute-Force-Schutz, Zwei-Faktor-Anmeldung (TOTP, E-Mail, Backup-Codes), Passkeys, .htaccess-Kontrolle und Audit-Log für WordPress und WooCommerce. Ohne externe Dienste, ohne Abhängigkeiten.

== Funktionen ==

* Web Application Firewall: 31 Regeln gegen SQL-Injection, XSS, Datei-Einbindung, Code-/Befehlsinjektion, Log4Shell, PHP-Deserialisierung, Angriffswerkzeuge und Zugriffe auf sensible Pfade. Mehrfach-Kodierung wird normalisiert. Lernmodus für die Einführungsphase.
* Sperrliste für IPs und CIDR-Bereiche (IPv4/IPv6), Auto-Block bei wiederholten Treffern, 404-Flut-Schutz, optionales Rate-Limit.
* Proxy-/CDN-sichere IP-Erkennung (Header werden nur von eingetragenen Proxys akzeptiert). Loopback- und Server-IPs werden nie gesperrt.
* Brute-Force-Schutz mit Eskalation, Sofortsperre bei typischen Angreifer-Benutzernamen, einheitliche Fehlermeldungen, Schutz vor Benutzer-Enumeration, XML-RPC-Steuerung.
* Zwei-Faktor-Anmeldung auf wp-login.php und in allen Formularen, die wp_signon() nutzen (z. B. WooCommerce „Mein Konto“ und Kasse):
  Passkeys (Face ID, Touch ID, Windows Hello, Android, Sicherheitsschlüssel), Authenticator-App (TOTP, RFC 6238), Code per E-Mail, 10 Backup-Codes.
* Passwortlose Anmeldung per Passkey (WebAuthn, ES256/EdDSA/RS256, Klon-Erkennung).
* Pflicht-2FA für ausgewählte Rollen mit 3 Tagen Schonfrist.
* .htaccess-Kontrolle: Referenzstand, stündliche Prüfung, Erkennung von Schadmustern (Spam-Weiterleitungen, auto_prepend_file, Handler-Manipulation), Diff-Ansicht, Freigabe, Wiederherstellung mit Verlauf. Jede Änderung wird per Loopback-Test geprüft und bei HTTP 5xx automatisch zurückgerollt.
* Härtung: Sicherheits-Header, Versionsverschleierung, Datei-Editor-Sperre, verwalteter .htaccess-Härtungsblock, PHP-Sperre im Upload-Verzeichnis.
* Audit-Log mit Filter und CSV-Export, Dashboard mit Sicherheits-Checks.
* Frühstart-Loader (MU-Plugin): Sperrliste greift vor allen anderen Plugins.
* Export/Import der Einstellungen für mehrere WordPress-Instanzen.
* Update-Service über GitHub Releases: Pakete werden vor der Installation per Ed25519-Signatur geprüft, manipulierte oder unsignierte Pakete abgelehnt.

== Umstieg von FG Shield ==

Ordner wp-firewall neben fg-shield hochladen und aktivieren: erst der neue Frühstart-Loader, dann Abmeldung und Löschen der alten Kopie (ohne uninstall.php). Einstellungen und Daten bleiben, die Firewall ist nie aus.

== Installation ==

1. ZIP unter Plugins → Installieren → Plugin hochladen installieren und aktivieren.
2. Sicherheit → Firewall & Anmeldung → Übersicht: Sicherheits-Checks durchgehen.
3. Läuft die Seite hinter einem Proxy/CDN (z. B. Cloudflare), unter Firewall → IP-Erkennung die IP-Quelle und die Proxy-Adressen eintragen. WP Firewall warnt automatisch, wenn ein Proxy erkannt wird.
4. Profil → Sicherheit: Passkey hinzufügen und/oder Authenticator-App einrichten, Backup-Codes sicher ablegen.
5. Werkzeuge → Frühstart-Loader installieren.
6. Empfohlen für die ersten Tage: Firewall im Lernmodus betreiben, Protokoll prüfen, dann auf „Schutz“ stellen.

== Notfall ==

In wp-config.php:
define( 'FGS_DISABLE_2FA', true );       // 2FA aussetzen
define( 'FGS_DISABLE_FIREWALL', true );  // Firewall aussetzen
define( 'FGS_DISABLE', true );           // Plugin komplett aussetzen
Alternativ den Plugin-Ordner per FTP umbenennen (und ggf. wp-content/mu-plugins/wp-firewall-loader.php löschen).

Wichtig: Die TOTP-Secrets werden mit einem aus den WordPress-Salts abgeleiteten Schlüssel verschlüsselt. Werden die Salts in wp-config.php geändert, müssen Authenticator-Apps neu eingerichtet werden (Passkeys und Backup-Codes funktionieren weiter). Optional kann ein eigener Schlüssel gesetzt werden: define( 'FGS_ENCRYPTION_KEY', '...' );

== Hinweise ==

* Passkeys benötigen HTTPS und funktionieren nur auf der Domain, auf der sie registriert wurden.
* Unter nginx werden .htaccess-Dateien nicht ausgewertet; die Überwachung meldet Manipulationen trotzdem. PHP in Uploads muss dort in der Server-Konfiguration gesperrt werden.
* Jetpack und die alte WordPress-App benötigen XML-RPC.
* Die Firewall ist eine Anwendungs-Firewall in WordPress. Sie ersetzt keine Updates, Backups und keinen Malware-Scanner.

== Filter für Entwickler ==

fgs_waf_rules, fgs_waf_skip_request, fgs_waf_bypass_capability, fgs_ip_allowlisted, fgs_2fa_required, fgs_security_headers, fgs_webauthn_rp_id, fgs_webauthn_origins, fgs_totp_issuer, fgs_htaccess_files, fgs_htaccess_root_rules, fgs_htaccess_uploads_rules, fgs_alert_email, fgs_enqueue_front_passkeys, fgs_protect_loopback

== Changelog ==

= 1.5.0 =
* Neuer Reiter „Lernmodus“: „Was würde im Schutzmodus blockiert?“ (7 und 30 Tage): betroffene Anfragen, Top-Regeln, Top-Pfade (ohne Parameterwerte), Aufteilung nach Benutzerart, betroffene Konten; Leerzustand, Tabellenansicht, 390 px.
* „Ausnahme vorschlagen“: zeigt die fertige Zeile REGEL@/pfad/ bzw. REGEL@feldname zum Kopieren; „Übernehmen“ (Recht + Nonce + Prüfung) hängt genau diese Zeile an „Ausgenommene Pfade“ an.
* Scharf-Check: Zeile zu Konten mit Backend-Recht ohne freie Rechte, die von K1/K2 betroffen wären (nur Zahl und Rollen).
* Werkzeuge: Überlauf bei 390 px behoben.

= 1.4.0 =
* Oberfläche: Tooltips per Tastatur, Live-Tabelle mit Ansage für Screenreader, Touch-Ziele 44 px, Handy-Ansicht ab 480 px.
* Fehlerverhalten: Infrastrukturfehler lassen die Seite weiterlaufen (Vermerk + höchstens eine Mail/Tag), Engine-Fehler blockieren; Gesundheitskarte und Widget-Warnung; schlankere Zähler (Objekt-Cache) und Bereichssperren.
* Mitarbeiter (Redaktion, Shop-Manager) werden nie über die IP ausgesperrt; nur die XSS-Regeln sind auf Redaktionspfaden gelockert, SQL-/Code-Regeln gelten auch für Admins.
* Allowlist/Proxy-Liste: ungültige und zu breite Einträge (z. B. 0.0.0.0/0) werden abgelehnt; „Meine IP“ nur mit eingestellter IP-Quelle; Knopf „Vor dem Scharfschalten prüfen“.
* Protokoll datensparsam: Pfad ohne Parameterwerte, kurze Textauszüge, Benutzernamen nach 7 Tagen gekürzt, Log-Flut gedrosselt, Aufräumen ohne WP-Cron, WP-Datenschutz-Exporter/-Eraser.
* Ausnahmen je Regel (REGEL@/pfad/, REGEL@feld, REGEL@/?name=wert) und abschaltbare Shop-Vorlagen.
* Rate-Limit je Gruppe (Seiten, Login, Ajax, REST) nach der Pfad-Ausnahme, drosseln oder sperren; verzögerte Antworten bei wiederholten Fehlanmeldungen derselben IP auf ein Konto; Passwort-vergessen-Grenze je IP.
* Updates: signiertes Manifest (Version, Hash), Rückfall-Sperre, Größenlimits, User-Agent ohne Shop-Adresse, Anzeige der letzten Prüfung.

= 1.3.0 =
* Regeln je Benutzerart: Backend- und REST-Schreibzugriffe von Kunden zunächst im Lernmodus protokollieren, optional blockieren.
* Ausgewählte Admin-Aktionen werden im Audit-Protokoll vermerkt.

= 1.0.2 =
* Firewall: Fehlalarme bei normalem Text (z. B. "(select size from the list)", "javascript: kurs") behoben.
* Profil: Passwortbestätigung schlug bei Passwörtern mit ' " \ fehl.

= 1.0.1 =
* Sicherheitsupdate (Details: CHANGELOG.md).

= 1.0.0 =
* Erste Version.
