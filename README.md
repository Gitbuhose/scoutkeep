# ScoutKeep

*[Deutsch weiter unten](#deutsch)*

ScoutKeep is a self-hosted dashboard that finds the services in your server network by itself,
offers them as tiles and shows whether they are reachable. No more maintaining tiles by hand.

> **Status:** first usable version (0.1). It scans, suggests, shows the dashboard and checks the
> tiles. Not yet: the ProxyKeep and Wiki.js links. The plan is in [`docs/steckbrief.md`](docs/steckbrief.md) (German).

## What it does

- **Scan ranges:** CIDR, spans and single addresses, with exclusions and a port list
  (default: the usual ports of the known services, 80, 81, 443, 1880, 2283, 3000, 3001, 5000, 5001,
  7575, 8000, 8006, 8007, 8080, 8096, 8123, 8443, 9000, 9001, 9090, 9443, 32400).
- **Discovery:** TCP connect (no root, no `NET_RAW`, works with hosts that block ping), then the
  HTTP(S) start page: title, Server header, favicon. Self-signed certificates are accepted (only
  reading). Redirects are followed on the same host only.
- **Fingerprints** for about 30 known services (Proxmox, Home Assistant, AdGuard Home, Immich,
  Jellyfin, Vaultwarden, Paperless-ngx, Wiki.js, Grafana, Portainer, ...), one YAML file each in
  [`src/scoutkeep/fingerprints`](src/scoutkeep/fingerprints); own ones in
  `/var/lib/scoutkeep/fingerprints`. Unknown services show up as "Web service on IP:port".
  Probes (extra requests such as `/api/health`) only go to new (or "later") services that nothing
  else recognised, one at a time per host (2 s apart, after four 10 s apart), and again only after
  7 days or when the page changed.
- **Suggestions instead of automatism:** new finds land under *Newly discovered*: accept (name,
  category, address, icon), later, or never again. Tiles can be added by hand, too. Open suggestions
  at addresses that are no longer scanned go away with the next scan, those that have not answered for
  7 days, too. If the service comes back, it is suggested again.
- **Dashboard:** tiles by category, with a tab per category, drag and drop, online status per tile,
  gone services turn grey with "asleep for 3 days", an optional subdomain per tile (a click opens it
  instead of the IP address; the status check stays with the IP address), Ctrl+K search, light and
  dark (follows the system), English and German.
- **Two looks**, chosen per browser under *Settings* (the gear in the header, also without login):
  *Warm* (default) and *Control room*
  (German *Leitstand*), always dark, with a radar, a list with response times and new finds to accept
  or ignore right on the dashboard. The address `/?theme=leitstand` chooses
  it too; `SCOUTKEEP_THEME` sets the default.
- **Network map** (for the admin, in both looks): every address of a /24 as a square, with a card per
  address and its services. A square tells "nothing found" from "skipped" and "not scanned (yet)", so an
  address that was never tried does not look free.
- **Scans:** "Look now" button, interval scan (default hourly), a quicker status check of the tiles
  (default every minute), scan history, rate limit and parallelism, so an IDS/IPS stays quiet.
- **Admin login** for settings and suggestions; the dashboard can be public (default) or not. The
  password is changed under *Settings*; that logs out all other browsers.
- **Backup** as one file under *Settings*, for example to move to a new installation, see [below](#backup).

## First steps

1. Open the UI (port 8080) and set the admin password, right after the start: until then anybody who
   reaches the port can set it.
2. Under *Scans*, add the server network (for example `192.0.2.0/24`) and the addresses to skip.
3. Press *Look now*: ScoutKeep never starts the first scan by itself, the later ones follow the interval.
   Found services show up under *Newly discovered*.

Forgot the password? `scoutkeep-admin set-password` (Docker:
`docker compose exec scoutkeep scoutkeep-admin set-password`, LXC:
`runuser -u scoutkeep -- /opt/scoutkeep/.venv/bin/scoutkeep-admin set-password`).

## Backup

*Settings* → *Download backup* gives one JSON file with the tiles, categories, found services (also the
hidden ones), scan settings and own fingerprints. To bring it into a new installation: set the admin
password there, choose the file under *Settings* and load it. It replaces the tiles, services and scan
settings that are there (and own fingerprints with the same file name) and starts a scan, unless the
interval scan is off; a damaged file or one of a newer version is refused before anything changes. The
file does not depend on the database (SQLite or MySQL), and later versions read it.

Not in the file: the admin password, the scan history, and what is set outside the UI (`.env` or
`config.env`); keep a copy of that yourself. The file holds addresses of your network, so do not publish it.

## Scanner on its own

The scanner also runs on its own, without database or UI:

```sh
scoutkeep-scan 192.0.2.0/24 --exclude 192.0.2.1 --ports 80,443,8000-8100
scoutkeep-scan 192.0.2.10-192.0.2.20 --json
```

## How it is built

- Python 3.11+, FastAPI + Jinja2 + htmx, no Node and no build step
- Two processes from one package: `scoutkeep-web` (UI, migrates the database on start) and
  `scoutkeep-worker` (scans and status checks); they only talk through the database
- SQLite by default (WAL mode), MySQL optional; schema migrations with Alembic
- Settings come from environment variables, see [`deploy/config/config.env.example`](deploy/config/config.env.example)
- Fixed paths in both ways of running: program `/opt/scoutkeep`, data `/var/lib/scoutkeep`

## Install with Docker (main way)

One folder with one file, no clone: Docker fetches the source by itself and builds the image (the host
needs `git`).

```sh
mkdir -p scoutkeep/data && cd scoutkeep
sudo chown 10001:10001 data      # the user inside the container
curl -fsSLO https://raw.githubusercontent.com/Gitbuhose/scoutkeep/main/docker-compose.yml
docker compose up -d
```

The UI is on port 8080, everything ScoutKeep stores is in `data`. The time zone, the port and an own
address in the server network are set in [`docker-compose.yml`](docker-compose.yml) itself, its
comments show how. To update:

```sh
docker compose build --pull && docker compose up -d
```

While the repository is private, `curl` does not reach the file (copy it by hand), and the build needs a
token that may read the repository: see the lines with `GIT_AUTH_TOKEN` in the file.

## Install with Docker from a clone

For changes of your own, or with UI and worker in separate containers:

```sh
git clone https://github.com/Gitbuhose/scoutkeep.git
cd scoutkeep/deploy/docker
docker compose up -d --build
```

The service with the UI is called `web` here instead of `scoutkeep`. Data lives in the volume
`scoutkeep-data`. Own values go to
`deploy/docker/.env` (template: [`env.example`](deploy/docker/env.example)): `SK_DATA=./data` keeps
the data in the folder `deploy/docker/data` instead (for a backup that saves folders; create it first
with `mkdir data && sudo chown 10001:10001 data`), `SK_HTTP_PORT` changes the port, `SK_TIMEZONE` the
time zone of the UI and `SK_THEME` its default look.

The worker needs a route into the networks it scans. Three ways:

1. **Default bridge** (nothing to set): the container scans through the Docker host. Works if the
   host can reach the networks; the services see the host's IP.
2. **Own address in an existing Docker network** (macvlan/ipvlan): needed when the services to find
   are containers with their own addresses on the same Docker host, because macvlan keeps the host
   away from its own containers. In `.env`: `COMPOSE_FILE=compose.yaml:compose.lan.yaml`,
   `SK_NETWORK=<network>`, `SK_WORKER_IP=<free address>`, see
   [`compose.lan.yaml`](deploy/docker/compose.lan.yaml). Services published on the host's own
   address are then out of reach; add them as tiles by hand.
3. **`network_mode: host`** (in [`compose.yaml`](deploy/docker/compose.yaml)): simplest, the worker
   uses the host's network directly.

Variant of 2 with **one address for everything** (for example the address of the dashboard ScoutKeep
replaces): UI and worker run in one container (`scoutkeep-both`, still two processes), the UI on port
80 of that address. In `.env`: `COMPOSE_FILE=compose.yaml:compose.one-address.yaml`,
`SK_NETWORK=<network>`, `SK_IP=<address>`, see
[`compose.one-address.yaml`](deploy/docker/compose.one-address.yaml). Switch with
`docker compose down && docker compose up -d`.

## Install in an LXC container or VM (Debian/Ubuntu)

```sh
apt install -y git python3 python3-venv
git clone https://github.com/Gitbuhose/scoutkeep.git /opt/scoutkeep
/opt/scoutkeep/deploy/lxc/install.sh
```

`install.sh` creates the system user `scoutkeep`, a venv in `/opt/scoutkeep/.venv`, the settings
file `/etc/scoutkeep/config.env` and the systemd units `scoutkeep-web` and `scoutkeep-worker`, and
starts both. Run it as root; the services themselves do not run as root. To update:

```sh
/opt/scoutkeep/deploy/lxc/update.sh
```

## Settings

Environment variables (Docker: `environment:` in the compose file, LXC: `/etc/scoutkeep/config.env`),
all optional, see [`config.env.example`](deploy/config/config.env.example):

| Variable | Default | |
|---|---|---|
| `SCOUTKEEP_DATA_DIR` | `/var/lib/scoutkeep` | database, icon cache, own fingerprints |
| `SCOUTKEEP_DATABASE_URL` | SQLite in the data dir | `mysql+pymysql://user:password@host/scoutkeep` |
| `SCOUTKEEP_WEB_PORT` | `8080` | |
| `SCOUTKEEP_TRUSTED_PROXIES` | `127.0.0.1` | reverse proxy whose `X-Forwarded-*` headers count |
| `SCOUTKEEP_SCAN_INTERVAL` | `3600` | full scan, seconds (0 = only by hand) |
| `SCOUTKEEP_STATUS_INTERVAL` | `60` | status check of the tiles, seconds |
| `SCOUTKEEP_PUBLIC_DASHBOARD` | `true` | dashboard without login |
| `SCOUTKEEP_THEME` | `warm` | default look: `warm` or `leitstand` |
| `SCOUTKEEP_TIMEZONE` | system | e.g. `Europe/Berlin` (the Docker image runs in UTC) |
| `SCOUTKEEP_ICON_URL` | jsDelivr | where library icons come from; empty = none |

Scan ranges, exclusions, ports, parallelism and rate limit are set in the UI under *Scans*.

- MySQL/MariaDB: ScoutKeep keeps its tables in `utf8mb4` whatever the character set of the database,
  because page titles can hold any character.
- Behind a reverse proxy: pass the `Host` header through or set `X-Forwarded-Host`; forms from
  another origin are refused. If the proxy runs on another host or in another container, set
  `SCOUTKEEP_TRUSTED_PROXIES` to its address. Otherwise all browsers look like one client to the brake on
  wrong passwords (after 5 in a row up to 60 s wait), and the login cookie is not marked `Secure`.

Library icons come from [homarr-labs/dashboard-icons](https://github.com/homarr-labs/dashboard-icons)
(Apache-2.0). The web process fetches an icon the first time it is shown and keeps it in
`/var/lib/scoutkeep/icons`; without internet access the tile shows the favicon or letters.

## Development

The Docker image and `install.sh` install the versions pinned in `uv.lock` (`deploy/constraints.py`
hands them to pip), so a newer dependency only arrives with a new `uv.lock`.

```sh
uv sync
SCOUTKEEP_DATA_DIR=./data uv run scoutkeep-web      # http://localhost:8080
SCOUTKEEP_DATA_DIR=./data uv run scoutkeep-worker
uv run pytest && uv run ruff check . && uv run ruff format --check .
# the same tests against MySQL/MariaDB (the database is emptied before every test):
SCOUTKEEP_TEST_DATABASE_URL=mysql+pymysql://user:password@localhost/scoutkeep_test uv run --extra mysql pytest
```

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). Included under `src/scoutkeep/web/static/vendor`, each with
its license file: htmx (BSD-0), SortableJS (MIT), the fonts Nunito, Space Grotesk and
JetBrains Mono (SIL Open Font License 1.1).

---

## Deutsch

ScoutKeep ist ein selbst gehostetes Dashboard, das die Dienste im Server-Netz selbst findet, als
Kacheln anbietet und zeigt, ob sie erreichbar sind. Kacheln müssen nicht mehr von Hand gepflegt werden.

> **Stand:** erste brauchbare Version (0.1). Sie scannt, schlägt vor, zeigt das Dashboard und prüft
> die Kacheln. Noch nicht dabei: die Anbindung an ProxyKeep und Wiki.js. Der Plan steht im [Steckbrief](docs/steckbrief.md).

### Was es kann

- **Scanbereiche:** CIDR, Spannen und einzelne Adressen, mit Ausschlussliste und Port-Liste.
- **Erkennung:** TCP-Connect (kein root, kein `NET_RAW`, klappt auch bei Hosts ohne Ping), danach
  die Startseite per HTTP(S): Titel, Server-Header, Favicon. Selbstsignierte Zertifikate werden
  akzeptiert (nur lesend).
- **Fingerabdrücke** für rund 30 bekannte Dienste, je eine YAML-Datei in
  [`src/scoutkeep/fingerprints`](src/scoutkeep/fingerprints); eigene in
  `/var/lib/scoutkeep/fingerprints`. Unbekannte erscheinen als „Webdienst auf IP:Port“.
  Sonden (zusätzliche Anfragen wie `/api/health`) gehen nur an neue (oder „später“) Dienste, die
  sonst nichts erkannt hat, eine nach der anderen je Host (2 s Abstand, ab der fünften 10 s), und
  erst nach 7 Tagen oder geänderter Seite erneut.
- **Vorschläge statt Automatik:** Neues landet unter *Neu entdeckt*: übernehmen (Name, Kategorie,
  Adresse, Icon), später oder nie wieder. Kacheln lassen sich auch von Hand anlegen. Offene
  Vorschläge an Adressen, die nicht mehr durchsucht werden, verschwinden mit dem nächsten Scan, ebenso
  solche, die 7 Tage nicht geantwortet haben. Kommt der Dienst wieder, wird er neu vorgeschlagen.
- **Dashboard:** Kacheln nach Kategorien, mit einem Tab je Kategorie, Drag & Drop, Online-Status je
  Kachel, verschwundene Dienste grau mit „schläft seit 3 Tagen“, je Kachel optional eine Subdomain
  (ein Klick öffnet sie statt der IP-Adresse, der Status-Check bleibt bei der IP-Adresse), Suche mit
  Strg+K, hell und dunkel, Deutsch und Englisch.
- **Zwei Designs**, je Browser wählbar unter *Einstellungen* (Zahnrad in der Kopfzeile, auch ohne Login):
  *Warm* (Standard) und *Leitstand*,
  immer dunkel, mit Radar, einer Liste mit Antwortzeiten und neuen Funden zum Übernehmen oder
  Ignorieren direkt auf dem Dashboard. Auch die Adresse `/?theme=leitstand`
  wählt ihn, den Standard setzt `SCOUTKEEP_THEME`.
- **Netzkarte** (für den Admin, in beiden Designs): jede Adresse eines /24 als Feld, dazu eine Karte je
  Adresse mit ihren Diensten. Ein Feld unterscheidet „nichts gefunden“ von „ausgelassen“ und „(noch)
  nicht gescannt“, damit eine nie geprüfte Adresse nicht frei aussieht.
- **Scans:** Knopf „Jetzt nachsehen“, Intervall-Scan (stündlich), schneller Status-Check der
  Kacheln (jede Minute), Verlauf, Rate-Limit und Parallelität.
- **Admin-Login** für Einstellungen und Vorschläge; das Dashboard ist wahlweise ohne Login lesbar. Das
  Passwort lässt sich unter *Einstellungen* ändern; alle anderen Browser sind danach abgemeldet.
- **Backup** als eine Datei unter *Einstellungen*, etwa für den Umzug in eine neue Installation.

### Erste Schritte

1. Oberfläche öffnen (Port 8080) und das Admin-Passwort festlegen, am besten gleich nach dem Start: Bis
   dahin kann es jeder setzen, der den Port erreicht.
2. Unter *Scans* das Server-Netz eintragen (z. B. `192.0.2.0/24`) und Adressen, die ausgelassen
   werden sollen.
3. *Jetzt nachsehen* drücken: Den ersten Scan startet ScoutKeep nie von selbst, die späteren folgen dem
   Intervall. Gefundene Dienste erscheinen unter *Neu entdeckt*.

Passwort vergessen: `scoutkeep-admin set-password` (Docker:
`docker compose exec scoutkeep scoutkeep-admin set-password`). Der Scanner läuft auch allein auf der
Kommandozeile: `scoutkeep-scan 192.0.2.0/24 --json`. Die Einstellungen stehen oben unter
*Settings*.

### Backup

*Einstellungen* → *Backup herunterladen* liefert eine JSON-Datei mit Kacheln, Kategorien, gefundenen (auch
ausgeblendeten) Diensten, Scan-Einstellungen und eigenen Fingerabdrücken. In einer neuen Installation
zuerst das Admin-Passwort festlegen, dann die Datei unter *Einstellungen* auswählen und einspielen. Das
ersetzt die Kacheln, Dienste und Scan-Einstellungen, die dort sind (und eigene Fingerabdrücke mit
demselben Dateinamen), und startet einen Scan, wenn der Intervall-Scan nicht abgeschaltet ist. Eine
beschädigte Datei oder eine aus einer neueren Version wird abgelehnt, bevor sich etwas ändert.

Nicht in der Datei: das Admin-Passwort, der Scan-Verlauf und alles, was außerhalb der Oberfläche
eingestellt ist (`.env` oder `config.env`); davon selbst eine Kopie aufheben. Die Datei enthält Adressen
aus deinem Netz, also nicht veröffentlichen.

### Mit Docker installieren (Hauptweg)

Ein Ordner mit einer Datei, ohne Klon: Docker holt den Quelltext selbst und baut das Image (auf dem Host
muss `git` installiert sein).

```sh
mkdir -p scoutkeep/data && cd scoutkeep
sudo chown 10001:10001 data      # der Benutzer im Container
curl -fsSLO https://raw.githubusercontent.com/Gitbuhose/scoutkeep/main/docker-compose.yml
docker compose up -d
```

Die Oberfläche läuft auf Port 8080, alles, was ScoutKeep speichert, liegt in `data`. Zeitzone, Port und
eine eigene Adresse im Server-Netz stehen in der [`docker-compose.yml`](docker-compose.yml) selbst, die
Kommentare darin zeigen, wie. Aktualisieren:

```sh
docker compose build --pull && docker compose up -d
```

Solange das Repo privat ist, kommt `curl` nicht an die Datei (von Hand kopieren), und der Bau braucht ein
Token, das das Repo lesen darf: siehe die Zeilen mit `GIT_AUTH_TOKEN` in der Datei.

### Mit Docker aus einem Klon

Für eigene Änderungen oder mit Oberfläche und Worker in getrennten Containern:

```sh
git clone https://github.com/Gitbuhose/scoutkeep.git
cd scoutkeep/deploy/docker
docker compose up -d --build
```

Der Dienst mit der Oberfläche heißt hier `web` statt `scoutkeep`. Die Daten liegen im Volume
`scoutkeep-data`. Eigene Werte kommen
nach `deploy/docker/.env` (Vorlage [`env.example`](deploy/docker/env.example)): Mit `SK_DATA=./data`
liegen die Daten stattdessen im Ordner `deploy/docker/data` (für ein Backup, das Ordner sichert;
vorher `mkdir data && sudo chown 10001:10001 data`), `SK_HTTP_PORT` ändert den Port,
`SK_TIMEZONE` die Zeitzone der Oberfläche und `SK_THEME` ihr Standard-Design.

Der Worker braucht eine Route in die Scanbereiche: Standard-Bridge (Scan über den Docker-Host),
`network_mode: host` oder eine eigene Adresse in einem vorhandenen Docker-Netz (macvlan/ipvlan) über
[`compose.lan.yaml`](deploy/docker/compose.lan.yaml). Letzteres braucht es, wenn die gesuchten Dienste
Container mit eigenen Adressen auf demselben Docker-Host sind: macvlan lässt den Host nicht an seine
eigenen Container. In `.env`: `COMPOSE_FILE=compose.yaml:compose.lan.yaml`, `SK_NETWORK=<Netz>`,
`SK_WORKER_IP=<freie Adresse>`. Dienste auf der Adresse des Hosts selbst erreicht der Worker dann
nicht; die als Kachel von Hand anlegen.

Sollen Oberfläche und Worker zusammen **eine** Adresse bekommen (etwa die des Dashboards, das
ScoutKeep ersetzt), laufen beide in einem Container (`scoutkeep-both`, weiterhin zwei Prozesse), die
Oberfläche auf Port 80: `COMPOSE_FILE=compose.yaml:compose.one-address.yaml`, `SK_NETWORK=<Netz>`,
`SK_IP=<Adresse>`, siehe [`compose.one-address.yaml`](deploy/docker/compose.one-address.yaml).
Umstellen mit `docker compose down && docker compose up -d`.

### Im LXC-Container oder in einer VM installieren (Debian/Ubuntu)

```sh
apt install -y git python3 python3-venv
git clone https://github.com/Gitbuhose/scoutkeep.git /opt/scoutkeep
/opt/scoutkeep/deploy/lxc/install.sh
```

`install.sh` legt den Systembenutzer `scoutkeep`, das venv, die Einstellungen in
`/etc/scoutkeep/config.env` und die systemd-Units `scoutkeep-web` und `scoutkeep-worker` an und
startet beide. Aktualisieren mit `/opt/scoutkeep/deploy/lxc/update.sh`.
