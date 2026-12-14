# WP Firewall – Datenschutz (Textbausteine)

Stand: Dezember 2026. **Entwurf, kein Rechtsrat.** Vor Veröffentlichung von Datenschutzbeauftragten oder Kanzlei prüfen lassen. Eckdaten stimmen mit den Standardwerten des Plugins überein; wer sie ändert, muss den Text anpassen.

## Was das Plugin verarbeitet

| Daten | Zweck | Dauer (Standard) |
|---|---|---|
| IP-Adresse, Zeitpunkt, aufgerufener Pfad (nur die Namen der Anfrage-Parameter, nie deren Werte; Zurücksetz-Schlüssel und Tokens gar nicht), Art des Ereignisses, Benutzerart (Gast/Kunde/Admin) – **nur bei Sicherheitsereignissen** (blockierte Anfragen, falsche Anmeldungen, Sperren, 404-Flut, Rate-Limit), nicht bei normalen Seitenaufrufen | Abwehr von Angriffen, Nachvollziehen von Vorfällen | volle IP 7 Tage, danach gekürzt (z. B. `203.0.113.x`), Zeile wird nach 30 Tagen gelöscht |
| Eingegebener Benutzername bei fehlgeschlagener Anmeldung (kann eine E-Mail-Adresse sein) | Erkennen von Angriffen auf Konten | wie oben, 30 Tage; nach 7 Tagen gekürzt (z. B. „m***@…“) |
| Aktive Sperren (IP, Grund, Ablauf) | Angreifer fernhalten | bis zum Ablauf der Sperre, danach 1 Tag |
| Stündliche Zähler je Ereignisart | Statistik im Admin | ohne IP, nicht personenbezogen |
| Passkeys / Authenticator-Daten der Konten (öffentlicher Schlüssel, Gerätename) | Zwei-Faktor-Anmeldung | bis zum Entfernen durch das Konto |
| Land zur IP (aus lokaler Datenbank, nur Ländercode) | Auswertung „Herkunft“ | wie das Protokoll |
| Lernmodus-Treffer (Regel, Pfad ohne Parameterwerte, Benutzerart, Zahl; keine IPs oder Namen) | Auswertung „Lernmodus“ | wie das Protokoll |

Die IP-Adressen werden nicht an Dritte übermittelt. Die Länder-Zuordnung geschieht mit einer lokal auf dem Server liegenden Datei (monatlich vom Anbieter geladen); dabei wird keine Besucher-IP weitergegeben.

## Vorschlag für die Datenschutzerklärung

> **Sicherheitsprotokoll (Firewall)**
> Zum Schutz dieser Website vor Angriffen setzen wir die Firewall „WP Firewall“ ein. Bei sicherheitsrelevanten Ereignissen (z. B. blockierte Anfragen, fehlgeschlagene Anmeldeversuche, Überschreiten von Anfragegrenzen) speichern wir Ihre IP-Adresse, den Zeitpunkt, den aufgerufenen Pfad und die Art des Ereignisses. Bei fehlgeschlagenen Anmeldungen speichern wir außerdem den eingegebenen Benutzernamen. Normale Seitenaufrufe werden dabei nicht protokolliert.
> Rechtsgrundlage ist unser berechtigtes Interesse an der Sicherheit und Verfügbarkeit unserer Website (Art. 6 Abs. 1 lit. f DSGVO, Erwägungsgrund 49). Die vollständige IP-Adresse speichern wir höchstens 7 Tage, danach wird sie gekürzt; die Einträge werden nach 30 Tagen gelöscht. Bei einem konkreten Angriff können einzelne Einträge länger aufbewahrt werden, solange es zur Aufklärung erforderlich ist. Sperren von IP-Adressen gelten nur für ihre jeweilige Dauer.
> Eine Weitergabe an Dritte findet nicht statt. Zur Zuordnung eines Landes nutzen wir eine auf unserem Server gespeicherte Datenbank (IP Geolocation by DB-IP); Ihre IP-Adresse wird dafür nicht an DB-IP übermittelt.
> Sie können der Verarbeitung aus Gründen widersprechen, die sich aus Ihrer besonderen Situation ergeben (Art. 21 DSGVO).

## Vorschlag für das Verarbeitungsverzeichnis

- **Bezeichnung:** Sicherheitsprotokoll der Website-Firewall
- **Zweck:** IT-Sicherheit, Abwehr und Nachvollziehen von Angriffen
- **Betroffene:** Besucher und Kunden der Website, Benutzer mit Konto
- **Daten:** IP-Adresse (nach 7 Tagen gekürzt), Zeitstempel, Pfad (ohne Parameterwerte), Ereignisart, Benutzerart, bei Fehlanmeldungen der eingegebene Benutzername (nach 7 Tagen gekürzt)
- **Rechtsgrundlage:** Art. 6 Abs. 1 lit. f DSGVO
- **Empfänger:** keine (Hosting-Anbieter als Auftragsverarbeiter, Auftragsverarbeitungsvertrag vorhanden prüfen)
- **Löschfrist:** 30 Tage (Einstellung „Protokoll aufbewahren“), Kürzung von IP und Benutzername nach 7 Tagen; Textauszüge aus Anfragen höchstens 60 Zeichen und ohne E-Mail-Adressen. Auskunft und Löschung laufen über die WordPress-Werkzeuge „Personenbezogene Daten exportieren/löschen“
- **Drittland:** keines
- **Technische Maßnahmen:** Zugriff nur für Administratoren, IP-Kürzung, automatische Löschung

## Hinweis zur Interessenabwägung

Kurz zu dokumentieren: Zweck (Schutz vor Angriffen, Schutz von Kundendaten und Bestellungen), Erforderlichkeit (nur Sicherheitsereignisse, keine Seitenaufrufe), Abwägung (kurze Dauer, IP-Kürzung, kein Weitergeben, Administratorenzugriff). Wordfence und andere Sicherheits-Plugins stützen sich auf dieselbe Rechtsgrundlage.

## Einstellungen im Plugin

*Sicherheit → Firewall → Einstellungen → Protokoll & Deinstallation:* „Protokoll aufbewahren (Tage)“ und „IPs im Protokoll nach … Tagen kürzen“.


## Hinweis zur Sperr-Logik (technisch)

Anfragen, die ein Browser laut Kopfzeile `Sec-Fetch-Site` von einer anderen Seite auslöst (cross-site/same-site), werden zwar abgewiesen und protokolliert, führen aber nie zu einer IP-Sperre oder einem Sitzungsende. Bekanntes Restrisiko: Browser ohne diese Kopfzeile (z. B. Safari vor 16.4) gelten als nicht fremd; eine Fremdseite könnte dort Besucher per Bild-Tag auslösen. Dem steht die geringe Schwelle der Sperrdauer (Standard 1 Stunde) gegenüber.
