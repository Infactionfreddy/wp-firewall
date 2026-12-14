# Changelog

Alle relevanten Änderungen an WP Firewall & Anmeldeschutz (bis 1.0.2 „FG Shield“). Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionierung nach [SemVer](https://semver.org/lang/de/).

## [1.5.0] – 2026-12-14

### Neu
- Reiter „Lernmodus“ (Auswertung aus dem Protokoll, nur Lesen): Anfragen, die im Schutzmodus blockiert würden, für 7 und 30 Tage; Top-Regeln, Top-Pfade (ohne Parameterwerte), Aufteilung nach Benutzerart, Zahl betroffener Konten; Leerzustand, Tabellenansicht, aria-Beschriftungen, Touch 44 px
- „Ausnahme vorschlagen“: fertige Zeile `REGEL@/pfad/` bzw. `REGEL@feldname` zum Kopieren; „Übernehmen“ nur mit Recht `manage_options`, Nonce und Prüfung der Zeile (bekannte WAF-Regel, konkreter Pfad oder einfacher Feldname, keine pauschale Ausnahme); Benutzerart-Regeln K1/K2 haben keine Pfad-Ausnahme
- Scharf-Check: Zeile zu Konten mit Backend-Recht (z. B. nur `edit_shop_orders`) ohne die freien Rechte der Kunden-Regeln K1/K2 (nur Zahl und Rollen, höchstens 500 Konten geprüft)

### Behoben
- Reiter „Werkzeuge“ lief bei 390 px etwa 6 px über (lange Knopftexte, Datei-Feld)

## [1.4.0] – 2026-12-14

### Neu
- Härtung nach unabhängiger Prüfung: Pfad-Ausnahmen gelten bei gesetzter `rest_route` nur für die Route selbst; PayPal-Webhook `/paypal/v1/incoming` (nur XSS-Vorlage, nie Rate-Limit); `wc-api` nur GET/POST; Updater merkt die höchste gesehene signierte Version und prüft das signierte Ausgabedatum (nur Hinweis); Protokoll-Eraser maskiert Meldung, Adresse und Zusatzdaten und arbeitet seitenweise; Parameter-Ausnahmen nur oberste Ebene (nie Cookies); rDNS-Abfragen auf 30/Minute begrenzt; Fehlervermerk gedrosselt; Mitarbeiter-Befreiung nie bei fremd ausgelösten Anfragen; `FGS_DISABLE_FIREWALL` schaltet auch 404-Zähler ab.
- Oberfläche: Diagramm-Tooltips auch per Tastatur (Fokus), Tippen und Escape mit Textlabel für Screenreader; Live-Tabelle sagt neue Ereignisse per aria-live an; Fehler role=alert, Rückmeldungen role=status; Touch-Ziele 44 px und zusätzlicher Haltepunkt 480 px.
- Fehlerverhalten und Gesundheit: Fehler in Sperrliste, Rate-Limit und Ausnahmen lassen die Seite weiterlaufen (fail-open, mit Vermerk und höchstens einer Mail je Tag ohne IP); ein Fehler in der Regel-Engine blockiert die Anfrage (fail-closed, Regel WAF-000); Updater ohne Sodium lehnt ab. Gesundheitskarte (Tabellen, Loader, Wartungslauf, Cron, Zähler-Größe, Objekt-Cache, Laufzeit je Anfrage per Stichprobe) und Warnung im Dashboard-Widget bei nicht erreichbarer Sperrliste.
- Leistung: Übergroße Bodies werden markiert statt als 8-MB-String angelegt; flüchtige Mengenzähler laufen bei persistentem Objekt-Cache ohne Datenbank; Bereichssperren stehen in einer Option statt im flüchtigen Cache.
- Mitarbeiter nie aussperren: Treffer angemeldeter Konten zählen nicht gegen die IP, sondern stehen als „Konto X löst Regel Y aus“ im Protokoll. Die Befreiung `waf_admin_bypass` lockert nur noch die XSS-Gruppe auf Redaktionspfaden (REST `wp/v2`, `post.php`, `admin-ajax.php`); SQLi, LFI, RCE, Dateien und Pfade gelten auch für Administratoren. Berechtigt sind nur Konten mit `unfiltered_html`, `manage_options` oder `manage_woocommerce` (Filter `fgs_waf_bypass_capability`), nicht mehr alle mit `edit_posts`; Pfade werden exakt und unverändert verglichen. Angemeldete Konten wirken nie auf IP-Zähler oder IP-Sperre; Nicht-Mitarbeiter-Konten werden nur bei Anfragen von der eigenen Seite (Sec-Fetch-Site same-origin/none) je Konto gezählt und bei der Schwelle nur gemeldet (Protokoll, Hinweis). `rest_route` aus GET/POST wird wie in WordPress ausgewertet.
- Allowlist und Proxy-Liste werden beim Speichern geprüft: ungültige Zeilen, `0.0.0.0/0`, `::/0` und zu breite Bereiche (IPv4 größer als /16, IPv6 größer als /32) werden abgelehnt; `/0` wirkt auch als Altwert nie. „Meine IP zur Allowlist“ verweigert sich hinter nicht eingestelltem Proxy/CDN. Neuer Knopf „Vor dem Scharfschalten prüfen“ (Reiter Werkzeuge).
- Protokoll datensparsam: nur Pfad und Parameternamen ohne Werte (Zurücksetz-Schlüssel nie), Textauszüge höchstens 60 Zeichen ohne E-Mail-Adressen, Benutzernamen nach 7 Tagen gekürzt, `waf_block` je IP und Regel höchstens einmal je Minute mit Zähler („100-mal“), Aufräumen auch ohne WP-Cron (bei Adminaufruf nach 36 h), WordPress-Exporter/-Eraser. Treffer von fremden Seiten (Sec-Fetch-Site cross-site/same-site, alle Ziele) werden blockiert und protokolliert, sperren aber nie eine IP und beenden nie Sitzungen: Zähler `wafx:`, bei der Schwelle genau eine Warnung plus Hinweis. Nicht fremde Gäste: Zähler je IP, Sperre bei der Schwelle; Scanner-Sofortsperre nur über den User-Agent. Angemeldete Konten speisen nie die IP-Sperre; Nicht-Mitarbeiter-Konten werden je Konto gezählt (nicht fremd: Schwelle beendet ihre Sitzungen). Bekanntes Restrisiko: Browser ohne Sec-Fetch-Site (Safari vor 16.4) gelten als nicht fremd.
- Ausnahmen je Regel: in „Ausgenommene Pfade“ `REGEL@/pfad/`, `REGEL@feldname` und `REGEL@/?name=wert` (statt alle Regeln für den Pfad). Wählbare Shop-Vorlagen (Standard aus; Store-API, `wc-ajax`, PayPal-Webhook `?wc-api=WC_Gateway_Paypal` (Filter `fgs_wc_api_gateways`), `royals/v1`) lockern nur XSS, nie bei Pfad-Tricks oder fremdem `rest_route`. Alte Zeilen `/pfad/` gelten unverändert.
- Rate-Limit nach der Pfad-Ausnahme; getrennte Grenzen für Seiten, `wp-login.php`, `wc-ajax`/`admin-ajax` und REST; Aktion „drosseln (429)“ oder „IP sperren“ (nur Schutzmodus). Zahlungs-Webhooks und echte Suchmaschinen (Rückwärts- plus Vorwärtsauflösung, 24 h gemerkt) werden nie begrenzt. Anmeldung: ab dem 5. Fehlversuch auf dasselbe Konto von derselben IP wird die Antwort auf weitere Fehlversuche um 1 bis höchstens 5 s verzögert (Zähler je Konto und IP; Fremde können ein Konto nicht verlangsamen, ein richtiges Passwort wird nie abgelehnt; im Lernmodus nur Protokoll); kontoweiter Zähler über alle IPs (ab 30 nur Warnung und Hinweis); „Passwort vergessen“ je IP 5, je Konto und IP 3 und je Konto über alle IPs 10 pro Stunde (darüber nur die erste Anfrage je IP), Antwort bleibt gleich. Aktion „IP sperren“ des Rate-Limits nie durch fremd ausgelöste Anfragen (dort nur drosseln).
- Update-Kette: signiertes Manifest `wp-firewall-X.Y.Z.json` (Version, Dateiname, SHA-256, `min_installed`) wird vor dem Entpacken geprüft; Rückfall-Sperre (keine ältere oder gleiche Version), Plugin-Kopf im ZIP muss zum Tag passen, Größenlimits für Paket, Signatur und Manifest, User-Agent ohne Shop-Adresse, Anzeige der letzten Prüfung (Version, Schlüssel-Kennung, Ergebnis) im Reiter Werkzeuge. Übergang: Releases ohne Manifest werden noch akzeptiert (nur Rückfall- und Kopfprüfung), `MANIFEST_PFLICHT` macht es später zur Pflicht. `bin/build-release.sh` erzeugt und signiert das Manifest.

## [1.3.0] – 2026-12-10

### Neu
- Regeln je Benutzerart für Kunden: Backend-Aufrufe und REST-Schreibanfragen zunächst im Lernmodus protokollieren, optional blockieren; WooCommerce Store API bleibt erreichbar.
- Ausgewählte Admin-Aktionen werden ohne sensible Daten im Protokoll erfasst.
- Filter `fgs_klassen_rest_frei` (zusätzliche REST-Pfade ausnehmen) und `fgs_klassen_frei_caps` (eigene Rollen ausnehmen). Protokolleinträge je Benutzer und Regel höchstens einmal pro Minute; im Schutzmodus eigenes Ereignis „Benutzerart-Regel blockiert“.

## [1.2.1] – 2026-12-10

### Neu
- Sperrliste: Panel „Gesperrte Anmeldungen“ mit Knopf „Aufheben“ (setzt Fehlversuchs-, Sperr- und Eskalationszähler der IP zurück und löscht eine daraus folgende Komplettsperre).

### Behoben
- Protokoll: Die Spalte „Art“ zeigte den Daten-Block statt der Benutzerart.

## [1.2.0] – 2026-12-10

### Neu
- Reiter Statistik, Live, Anmeldeschutz und Herkunft; Dashboard-Widget „Firewall: Lage“; Spalte „Benutzerart“ im Protokoll.
- „Nur mit Passkey anmelden“ (pro Konto, ab 2 Passkeys und erfolgreicher Test-Anmeldung; Notausgang `FGS_DISABLE_PASSKEY_ONLY`).
- Länder-Erkennung lokal (DB-IP Lite, monatlich geladen, Standard aus); eigener MMDB-Leser, nur Ländercode im Protokoll (DB-Version 3).
- Datenschutz: Protokoll-Standard 30 Tage (vorher 90; alter Standard wird einmalig umgestellt), IPs nach 7 Tagen gekürzt; Textbausteine in DATENSCHUTZ.md.

## [1.1.0] – 2026-12-08

### Geändert
- Umbenannt in „WP Firewall & Anmeldeschutz“ (Ordner `wp-firewall`, Datei `wp-firewall.php`), Autor infactionfreddy, Repo `Infactionfreddy/wp-firewall`, Pakete `wp-firewall-x.y.z.zip`. Interne Namen (FGS_*, `fgs_settings`, Tabellen, Klassen, Textdomain `fg-shield`) bleiben.
- Menü: „Firewall & Anmeldung“ unter dem gemeinsamen Hauptpunkt „Sicherheit“ (zusammen mit WP CVE-Check). Die Adresse `admin.php?page=fg-shield` bleibt gültig.
- Frühstart-Loader heißt jetzt `wp-firewall-loader.php`; der alte `fg-shield-loader.php` wird als „alt“ angezeigt und beim Installieren ersetzt.

### Neu
- Lückenloser Umstieg von FG Shield: neuer Loader zuerst, dann alte Kopie abmelden, alten Loader und Ordner löschen (ohne `uninstall.php`, Einstellungen bleiben). Bricht der erste Schritt ab, bleibt FG Shield aktiv und der Admin sieht einen Hinweis.

## [1.0.2] – 2026-12-01

### Behoben
- Firewall: Fehlalarme bei normalem Text in Suche, Bestellnotizen und Formularen (#5).
  - SQLI-008 meldet ein geklammertes `SELECT … FROM` nur noch mit echtem SQL-Merkmal (`WHERE x=`, `LIMIT n`, `*`, Funktionsaufruf, `tabelle_name`, `@@`, `0x…`) oder direktem Vergleich danach; „Hoodie (select size from the list)“ wird nicht mehr blockiert. `CONCAT(` nur noch mit Komma-Argumenten, `GROUP_CONCAT(` weiterhin immer.
  - XSS-003 meldet `javascript:`/`vbscript:` nur noch, wenn Code folgt; „javascript: kurs Trikot“ wird nicht mehr blockiert.
  - Fehlalarm- und Angriffskorpus der Unit-Tests um diese Fälle erweitert, inklusive Umgehungsversuchen gegen die engeren Regeln.
- Profil → Sicherheit: „Bitte geben Sie oben Ihr korrektes aktuelles Passwort ein“ trotz richtigem Passwort, wenn das Passwort `'`, `"` oder `\` enthält. WordPress hasht Passwörter mit den automatisch eingefügten Backslashes; die Bestätigung prüft jetzt beide Formen.

## [1.0.1] – 2026-12-01

Sicherheitsupdate nach Vergleich mit bekannten Lücken vergleichbarer Plugins (Details: AUDIT.md).

### Sicherheit
- Kontoweites Limit für Fehlversuche beim zweiten Faktor (IP-unabhängig) mit Sperre der Code-Methoden und E-Mail-Warnung an den Inhaber.
- Atomare Einmal-Verwendung von TOTP-Zeitschritten, Backup-Codes, E-Mail-Codes und WebAuthn-Challenges (Race Conditions).
- Firewall prüft lange, tief verschachtelte und große Eingaben vollständig; Regex-Fehler blockieren statt durchzulassen; ReDoS-feste Muster.
- Ausnahme-Pfade der Firewall werden normalisiert (kein Umgehen per `..` oder URL-Kodierung).
- Neue Regel gegen Uploads ausführbarer Dateien; übergroße Bodies (> 8 MB) werden blockiert.
- E-Mail-2FA wird erst nach Bestätigung eines zugeschickten Codes aktiv.
- Vertrauenswürdige Geräte werden bei Passwortänderung widerrufen.
- Fallback: Sind Sitzungs-Token beim Abfangen nicht ermittelbar, werden alle Sitzungen des Kontos beendet.
- Obergrenze für die Protokolltabelle.

## [1.0.0] – 2026-12-01

### Neu
- Web Application Firewall mit 31 Regeln (SQLi, XSS, LFI/RFI, RCE, Log4Shell, Deserialisierung, Scanner, sensible Pfade), Lernmodus, Auto-Block, 404-Flut-Schutz, Rate-Limit.
- Proxy-/CDN-sichere IP-Erkennung; Loopback- und Server-IPs werden nie gesperrt.
- Brute-Force-Schutz mit Eskalation, Schutz vor Benutzer-Enumeration, XML-RPC-Steuerung.
- Zwei-Faktor-Anmeldung (Passkey, TOTP, E-Mail-Code, Backup-Codes) für wp-login.php und WooCommerce; Pflicht je Rolle mit Schonfrist.
- Passwortlose Anmeldung per Passkey (WebAuthn: ES256, EdDSA, RS256).
- .htaccess-Kontrolle: Referenzstand, Schadmuster-Erkennung, Diff, Freigabe, Wiederherstellung mit Loopback-Rollback, verwalteter Härtungsblock.
- Audit-Log mit CSV-Export, Dashboard mit Sicherheits-Checks, Frühstart-Loader, Export/Import.
- Update-Service über GitHub Releases mit Ed25519-Signaturprüfung.
