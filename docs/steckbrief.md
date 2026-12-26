# ScoutKeep – Steckbrief

> Status: Entwurf, 19.12.2026
> Ablage: `docs/steckbrief.md` im Repo

## Idee in einem Satz

ScoutKeep ist ein selbst gehostetes Dashboard, das die Dienste im Server-Netz selbst findet, als Kacheln anbietet und zeigt, ob sie erreichbar sind. Kacheln müssen nicht mehr von Hand gepflegt werden.

## Abgrenzung

- **Kein IPAM und kein Netzwerk-Inventar.** ScoutKeep scannt nur die Bereiche, in denen Dienste laufen sollen (z. B. das Server-Netz). Die vollständige Inventarisierung aller Subnetze bleibt Aufgabe anderer Tools.
- **Kein Reverse-Proxy- oder Zertifikats-Management.** Das übernimmt ProxyKeep. ScoutKeep kann dessen Daten optional lesen, schreibt aber nichts.
- **Kein Monitoring mit Alarmierung (v1).** ScoutKeep zeigt online oder offline an, verschickt aber keine Benachrichtigungen. Das kommt später oder über andere Tools.
- **Läuft eigenständig.** Es gibt keine Pflicht-Abhängigkeit zu HomeKeep, ProxyKeep oder anderen Keep-Projekten.

## Rahmen

| Punkt | Entscheidung |
|---|---|
| Name | ScoutKeep |
| Stack | Python |
| Betrieb | Docker als Hauptweg (Compose-Datei im Repo), offizielle LXC-Installation als zweiter Weg |
| Datenbank | SQLite als Standard, MySQL optional |
| Sprache | Oberfläche und README Englisch + Deutsch |
| Lizenz | GPL-3.0-or-later |
| Repo | privat zum Start, Veröffentlichung später möglich |
| Daten im Repo | keine echten IP-Adressen, Hostnamen oder privaten Angaben – nur Beispielwerte |

## Funktionen v1

### 1. Scanbereiche
- Ein oder mehrere Bereiche konfigurierbar: CIDR (`192.168.1.0/24`) oder Spanne (`192.168.1.10-192.168.1.99`)
- Ausschlussliste für einzelne IPs (Gateway, Switches, Drucker …)
- Port-Liste mit sinnvollen Standards, erweiterbar (z. B. 80, 443, 3000, 5000, 8000, 8006, 8080, 8123, 8443, 9000)

### 2. Erkennung
- Erreichbarkeit per **TCP-Connect** statt ICMP-Ping: Das braucht kein root und kein `NET_RAW` und funktioniert auch bei Hosts, die Ping blocken
- Bei offenen Web-Ports werden HTTP(S)-Titel, Favicon und Server-Header gelesen
- Selbstsignierte Zertifikate beim Scan akzeptieren (nur lesend)
- **Fingerabdrücke** für bekannte Dienste über typische Pfade, Titel oder Header, z. B. Proxmox, Home Assistant, AdGuard Home, Immich, Nginx Proxy Manager, Vaultwarden, Paperless, Wiki.js
- Fingerabdrücke als eigene Dateien (YAML/JSON), damit sie leicht ergänzt werden können, auch per Pull Request
- Nicht erkannte Dienste erscheinen als „Webdienst auf IP:Port“ mit Titel und Favicon

### 3. Vorschläge statt Automatik
- Neu gefundene Dienste landen in der Liste **„Neu entdeckt“**
- Aktionen: übernehmen, ignorieren (dauerhaft), später
- Beim Übernehmen lassen sich Name, Kategorie, Icon und URL anpassen
- Manuelles Anlegen von Kacheln bleibt möglich (für Dienste außerhalb des Scanbereichs oder extern)

### 4. Dashboard
- Kacheln nach Kategorien gruppiert, Reihenfolge per Drag & Drop
- Tab-Leiste: „Alle“ und je Kategorie ein Tab, ohne eigene Pflege
- Online-Status pro Kachel; verschwundene Dienste werden grau mit „zuletzt gesehen“
- Schnellsuche mit **Strg+K** über alle Kacheln
- Hell- und Dunkelmodus
- Zwei Designs, je Browser umschaltbar: „Warm“ (Standard) und „Leitstand“ (dunkel, mit Radar)
- Netzkarte als eigene Ansicht in jedem Design: alle Adressen eines /24 als Raster, nicht gescannte klar als solche erkennbar

### 5. Scan-Steuerung
- Button „Jetzt scannen“
- Eingebauter Intervall-Scan (konfigurierbar, z. B. stündlich)
- Ein schneller Status-Check der bekannten Dienste läuft häufiger als der volle Bereichsscan
- Scan-Verlauf: wann, wie lange, wie viele Funde

### 6. Zugriffsschutz
- Lokaler Admin-Login für Einstellungen und das Übernehmen von Vorschlägen
- Dashboard-Ansicht optional ohne Login (konfigurierbar), da ScoutKeep intern läuft

### 7. Einstellungsseite
- Zahnrad in der Kopfzeile; ohne Login nur die Wahl des Designs (je Browser)
- Admin-Passwort ändern
- Backup als eine Datei herunterladen und in eine neue Installation einspielen, unabhängig von der Datenbank; ohne Passwort und ohne die Werte aus der Konfigurationsdatei

## Optionale Anbindungen (nach v1)

- **ProxyKeep:** Über dessen Lese-API ordnet ScoutKeep einer IP:Port automatisch die schöne URL (`dienst.example.com`) zu → **ProxyKeep braucht dafür eine Lese-API, im ProxyKeep-Steckbrief vormerken**
- **Wiki.js:** Link zur Doku-Seite pro Dienst, optional automatisch per Suche
- **Keep-Status:** Andere Keep-Projekte bieten einen einheitlichen `/status`-Endpunkt an (Version, letzter Lauf, Fehler), den ScoutKeep anzeigt
- **CronKeep:** Scans können extern über eine API ausgelöst werden
- **Patch-Übersicht:** Betriebssystem-Version und offene Updates pro Host (eigene Ausbaustufe, braucht Agent oder SSH)
- **Benachrichtigungen,** wenn ein übernommener Dienst verschwindet

## Technische Leitplanken

### Eine Codebasis für Docker und LXC
- Die App ist ein normales Python-Paket ohne Docker-spezifische Logik
- Konfiguration über Umgebungsvariablen, alternativ eine Config-Datei
- Feste Pfade in beiden Varianten:
  - Programm: `/opt/scoutkeep`
  - Daten (Datenbank, Icons, Fingerabdruck-Cache): `/var/lib/scoutkeep`
  - Konfiguration (LXC): `/etc/scoutkeep/config.env`
- Docker: `/var/lib/scoutkeep` als Volume

### LXC-Installation
- `install.sh`: legt den Systembenutzer `scoutkeep`, das venv und eine systemd-Unit an
- `update.sh`: holt die neue Version, aktualisiert die Abhängigkeiten und startet den Dienst neu
- Läuft unter eigenem Benutzer, nicht als root
- Später optional: Skript im Stil der Proxmox Community Scripts, das den LXC gleich mit anlegt

### Docker-Betrieb
- Der Container braucht eine Route in die Scanbereiche
- Die README beschreibt die Varianten: Standard-Bridge (Scan über den Docker-Host), eigenes Netz mit fester IP (macvlan/ipvlan), `network_mode: host`

### Scanner
- Asynchron (asyncio) mit begrenzter Parallelität und Timeouts pro Verbindung, damit ein /24 in Sekunden statt Minuten durch ist
- Rate-Limit konfigurierbar, damit IDS/IPS oder CrowdSec nicht anschlagen
- Der Scan läuft in einem eigenen Worker, die Oberfläche bleibt bedienbar

## Offene Fragen

- Web-Framework: FastAPI + kleines Frontend oder ein serverseitiges Framework (Flask/Jinja)? Ausrichtung an AmberKeep/SilverKeep prüfen
- Icons: eigene Sammlung, Favicon vom Dienst oder ein freies Icon-Set (z. B. Dashboard Icons von homarr-labs) – Lizenz prüfen
- Mehrere Benutzer mit eigenen Ansichten schon in v1 oder später?
- Import aus Heimdall oder Homepage für den Umstieg?

## Erste Schritte

1. Repo anlegen, Grundgerüst mit Docker Compose und `install.sh`
2. Scanner als eigenständiges Modul (Bereich rein → Funde raus), per CLI testbar
3. Erste Fingerabdrücke für 5–10 bekannte Dienste
4. Oberfläche: Liste „Neu entdeckt“ und Dashboard
5. Intervall-Scan und Status-Check
