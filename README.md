# WP Firewall & Anmeldeschutz – Firewall, 2FA & Passkeys für WordPress

(bis 1.0.2 „FG Shield“)

[![CI](https://github.com/Infactionfreddy/wp-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/Infactionfreddy/wp-firewall/actions/workflows/ci.yml)
[![Security](https://github.com/Infactionfreddy/wp-firewall/actions/workflows/security.yml/badge.svg)](https://github.com/Infactionfreddy/wp-firewall/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Infactionfreddy/wp-firewall/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Infactionfreddy/wp-firewall)

Sicherheits-Plugin für WordPress und WooCommerce – ohne externe Dienste und ohne Laufzeit-Abhängigkeiten.

| Bereich | Funktionen |
|---|---|
| **Firewall** | 31 Regeln gegen SQL-Injection, XSS, Datei-Einbindung, Code-/Befehlsinjektion, Log4Shell, Deserialisierung, Angriffswerkzeuge und sensible Pfade · Lernmodus · Auto-Block · 404-Flut-Schutz · Rate-Limit · Sperrliste mit IPv4/IPv6-CIDR |
| **Login** | Brute-Force-Schutz mit Eskalation · einheitliche Fehlermeldungen · Schutz vor Benutzer-Enumeration · XML-RPC-Steuerung · Passwortrichtlinie |
| **2FA** | Passkeys · Authenticator-App (TOTP) · Code per E-Mail · Backup-Codes · gilt auch für den WooCommerce-Login · Pflicht je Rolle |
| **Passkeys** | Passwortlose Anmeldung (WebAuthn, ES256/EdDSA/RS256), Klon-Erkennung, phishing-resistent |
| **.htaccess** | Integritätsüberwachung · Schadmuster-Erkennung · Diff · Freigeben/Wiederherstellen mit automatischem Rollback · Härtungsblock |
| **Betrieb** | Audit-Log · Dashboard · Frühstart-Loader (MU) · Export/Import · signierte Updates über GitHub Releases |

## Installation

1. Neueste `wp-firewall-x.y.z.zip` unter [Releases](https://github.com/Infactionfreddy/wp-firewall/releases) herunterladen.
2. In WordPress: *Plugins → Installieren → Plugin hochladen* → aktivieren.
3. *Sicherheit → Firewall & Anmeldung → Übersicht*: Sicherheits-Checks durchgehen; hinter Cloudflare/Proxy die IP-Erkennung einstellen.
4. *Profil → Sicherheit*: Passkey hinzufügen und/oder Authenticator-App einrichten, Backup-Codes sichern.

**Umstieg von FG Shield:** Ordner `wp-firewall` neben `fg-shield` hochladen und aktivieren. Das Plugin installiert zuerst den neuen Frühstart-Loader, meldet dann die alte Kopie ab und löscht den alten Loader und Ordner (ohne `uninstall.php`). Einstellungen, Protokoll, 2FA-Daten und Passkeys bleiben unverändert; die Firewall ist dabei nie aus. Die alte Adresse `admin.php?page=fg-shield` funktioniert weiter.

Weitere Updates kommen automatisch über WordPress. Jedes Paket wird vor der Installation per Ed25519-Signatur geprüft.

## Notfall

```php
// wp-config.php
define( 'FGS_DISABLE_2FA', true );       // 2FA aussetzen
define( 'FGS_DISABLE_FIREWALL', true );  // Firewall aussetzen
define( 'FGS_DISABLE', true );           // Plugin komplett aussetzen
```

## Entwicklung & Prüfungen

| Workflow | Inhalt |
|---|---|
| `ci.yml` | PHP 7.4–8.4 Syntax + Unit-Tests (RFC-6238-Vektoren, WebAuthn-Simulation, Firewall-Angriffs-/Fehlalarm-Korpus, Signaturprüfung) · QR-Dekodierung · PHPCS-Security · PHPStan · E2E gegen WordPress + Apache + MariaDB + Chrome mit virtuellem Passkey |
| `security.yml` | Semgrep (OWASP, PHP, JS, Secrets) · CodeQL · gitleaks · projektspezifische Sicherheitsregeln · `composer audit` · Dependency Review · OpenSSF Scorecard · wöchentlich |
| `release.yml` | Tag `vX.Y.Z` → Tests → ZIP → Ed25519-Signatur → Build-Provenance → GitHub Release |

```bash
composer install
composer run security   # Projektregeln
composer run test       # Unit-Tests
composer run phpstan
```

## Lizenz

GPL-2.0-or-later · © infactionfreddy

## Hinweis: Sperren und Sec-Fetch-Site

Treffer von fremden Seiten (Sec-Fetch-Site cross-site/same-site) sperren nie eine IP und beenden nie Sitzungen; sie werden nur gezählt (`wafx:`) und gemeldet. Bekanntes Restrisiko: Browser ohne diese Kopfzeile (Safari vor 16.4) gelten als nicht fremd.

## Restrisiko: „Passwort vergessen“

Je Konto gilt zusätzlich eine Grenze über alle IPs (Standard 10 pro Stunde, Filter `fgs_pw_konto_max`). Darüber darf jede IP nur noch ihre erste Anfrage je Stunde für das Konto stellen. Ein Fremder mit vielen IPs kann diese 10 aufbrauchen; der Besitzer bekommt dann trotzdem eine Mail, solange seine IP noch keine Anfrage für das Konto gestellt hat. Die Antwort ist immer dieselbe (kein Konten-Orakel).
