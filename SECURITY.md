# Sicherheitsrichtlinie

## Unterstützte Versionen

Sicherheitsupdates gibt es für die jeweils neueste Version. Installationen aktualisieren sich über den eingebauten, signaturgeprüften Update-Service.

## Sicherheitslücke melden

Bitte **keine öffentlichen Issues** für Sicherheitslücken anlegen.

Melde Funde vertraulich über **GitHub → Security → „Report a vulnerability“** (Private Vulnerability Reporting): <https://github.com/Infactionfreddy/wp-firewall/security/advisories/new> Hilfreich sind:

- betroffene Version und Konfiguration
- Schritte zur Reproduktion bzw. Proof of Concept
- Einschätzung der Auswirkung

Du erhältst innerhalb von 7 Tagen eine erste Rückmeldung. Nach dem Fix wird ein Security Advisory veröffentlicht; auf Wunsch mit Nennung.

## Lieferkette

- Release-Pakete werden in GitHub Actions gebaut, mit **Ed25519** signiert (`*.zip.sig`) und mit **Sigstore-Build-Provenance** versehen.
- Das Plugin installiert nur Pakete, deren Signatur zu einem im Plugin hinterlegten öffentlichen Schlüssel passt.
- Jedes Release enthält ein signiertes Manifest `wp-firewall-X.Y.Z.json` (Version, Dateiname, SHA-256 der ZIP, `min_installed`). Vor dem Entpacken prüft das Plugin: Manifest-Signatur, Version im Manifest = Tag = Plugin-Kopf im ZIP, Hash gleich, Version höher als die installierte (kein Rückfall, auch nicht auf gleiche Version). Releases bis 1.4.0 haben kein Manifest: Übergang, `Updater::MANIFEST_PFLICHT` (oder Filter `fgs_update_manifest_required`) macht es mit dem nächsten Release zur Pflicht.
- **Schlüsselwechsel:** (1) neuen Schlüssel erzeugen, den öffentlichen Teil zusätzlich in `Updater::PUBLIC_KEYS` eintragen und mit dem *alten* Schlüssel signiert veröffentlichen (alter Schlüssel bleibt gültig). (2) Erst wenn alle Installationen dieses Release haben, mit dem neuen Schlüssel signieren (`FGS_SIGNING_KEY` austauschen). (3) Im übernächsten Release den alten öffentlichen Schlüssel entfernen. Nie ohne Ersatzschlüssel im alten Paket wechseln. Die Kennung (letzte 8 Zeichen des SHA-256 des öffentlichen Schlüssels) steht im Reiter Werkzeuge.
- Alle GitHub Actions sind auf Commit-SHAs gepinnt; Dependabot hält sie aktuell.
- Automatische Prüfungen: Semgrep, CodeQL, gitleaks, PHPCS-Security, PHPStan, projektspezifische Sicherheitsregeln, OpenSSF Scorecard, wöchentlicher Scan.
