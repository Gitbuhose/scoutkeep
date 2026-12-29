<h1 align="center">
  <img src="src/scoutkeep/web/static/logo.svg" width="96" height="96" alt=""><br>
  ScoutKeep
</h1>

<p align="center">
  A self-hosted dashboard that finds the services in your server network by itself,<br>
  offers them as tiles and shows whether they are reachable. No more maintaining tiles by hand.
</p>

<p align="center">
  <a href="#install-with-docker">Install</a> ·
  <a href="#first-steps">First steps</a> ·
  <a href="#behind-a-reverse-proxy">Reverse proxy</a> ·
  <a href="#settings">Settings</a> ·
  <a href="#deutsch">Deutsch</a>
</p>

<p align="center">
  <img src="docs/images/dashboard-warm.png" width="49%" alt="The dashboard in the Warm look: tiles by category, a search field and a note about two new services">
  <img src="docs/images/dashboard-leitstand.png" width="49%" alt="The same dashboard in the Control room look: a radar, new finds and a list with response times">
</p>

<p align="center"><sub>The two looks, <em>Warm</em> and <em>Control room</em>, with example data.</sub></p>

> **Status:** first usable version (0.1). It scans, suggests, shows the dashboard and checks the
> tiles. Planned: addresses from ProxyKeep (a reverse proxy manager) and links to Wiki.js pages. The
> plan is in [`docs/steckbrief.md`](docs/steckbrief.md) (German).

## What it does

- **Finds services:** scans the address ranges you enter for open ports and reads title, Server header
  and favicon of what answers. Needs no root and works with hosts that block ping.
- **Recognises about 30 known ones** (Proxmox, Home Assistant, AdGuard Home, Immich, Jellyfin,
  Vaultwarden, Paperless-ngx, Wiki.js, Grafana, Portainer, ...); you can add your own.
- **Suggests instead of deciding:** new finds land under *Newly discovered*: accept (name, category,
  address, icon), later, or never again. Tiles can be added by hand, too.
- **Dashboard:** tiles by category, with a tab per category, drag and drop, Ctrl+K search and an online
  status per tile; gone services turn grey with "asleep for 3 days". A tile can have a subdomain, which a
  click opens instead of the IP address (the status check stays with the IP address).
- **Two looks**, chosen per browser under *Settings* (the gear in the header, also without login): *Warm*
  (default, light or dark like the system) and *Control room* (German *Leitstand*), always dark, with a
  radar, response times and new finds to accept or ignore right on the dashboard.
- **Network map** (for the admin): every address of a /24 as a square, with a card per address and its
  services. A square tells "nothing found" from "skipped" and "not scanned (yet)", so an address that was
  never tried does not look free.
- **Scans** by button and by interval (default hourly), a quicker status check of the tiles (default
  every minute), scan history, rate limit and parallelism, so an IDS/IPS stays quiet.
- **Admin login** for settings and suggestions; the dashboard can be public (default) or not. A new
  password, set under *Settings*, logs out all other browsers.
- **Backup** as one file, for example to move to a new installation, see [below](#backup).
- **English and German**, switched in the header.

## Install with Docker

One folder with one file, no clone:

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
docker compose pull && docker compose up -d
```

The image `ghcr.io/gitbuhose/scoutkeep` (amd64) is built from `main`. To go back to an older state, put its
tag `sha-<first 7 characters of the commit>` in place of `latest`; after a database migration that also needs
the data from before.

## First steps

1. Open the UI (port 8080) and set the admin password, right after the start: until then anybody who
   reaches the port can set it.
2. Under *Scans*, add the server network (for example `192.0.2.0/24`) and the addresses to skip.
3. Press *Look now*: ScoutKeep never starts the first scan by itself, the later ones follow the interval.
   Found services show up under *Newly discovered*.

Forgot the password? Set a new one on the server:

- Docker: `docker compose exec scoutkeep scoutkeep-admin set-password`
- Docker from a clone: `docker compose exec web scoutkeep-admin set-password`
- LXC: `runuser -u scoutkeep -- /opt/scoutkeep/.venv/bin/scoutkeep-admin set-password`

## Other ways to install

### Docker from a clone

For changes of your own, or with UI and worker in separate containers:

```sh
git clone https://github.com/Gitbuhose/scoutkeep.git
cd scoutkeep/deploy/docker
docker compose up -d --build
```

The service with the UI is called `web` here instead of `scoutkeep`. Data lives in the volume
`scoutkeep-data`. Own values go to `deploy/docker/.env`
(template: [`env.example`](deploy/docker/env.example)): `SK_DATA=./data` keeps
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

### LXC container or VM

Debian 12 or Ubuntu 24.04 and newer. An unprivileged Proxmox LXC needs the feature `nesting=1`.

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

## Behind a reverse proxy

To open ScoutKeep as `https://scout.example.com` through Nginx Proxy Manager, nginx, Caddy or Traefik, it
needs two settings. In `docker-compose.yml`, under `environment:` (LXC: as `NAME=value` in
`/etc/scoutkeep/config.env`):

```yaml
    environment:
      SCOUTKEEP_ALLOWED_HOSTS: scout.example.com   # the name in the browser, without https://
      SCOUTKEEP_TRUSTED_PROXIES: 192.0.2.5         # the address of the proxy
```

Then `docker compose up -d` (LXC: `systemctl restart scoutkeep-web`).

In the proxy, the target is `http` (not `https`), the address of ScoutKeep and its port: `8080`, or `80` if
ScoutKeep has an own address with `SCOUTKEEP_WEB_PORT: 80`. The proxy has to pass on the `Host` header and
set `X-Forwarded-For` and `X-Forwarded-Proto`. Nginx Proxy Manager does all that by itself; there, enter
the target under *Forward Hostname / IP* and *Forward Port*.

If it does not work:

| What you see | Cause |
|---|---|
| "ScoutKeep does not answer under the name ..." | that name is missing in `SCOUTKEEP_ALLOWED_HOSTS`, or the container was not started again after the change |
| 502 or 504 | the proxy does not reach ScoutKeep: wrong address or port as the target, or `https` instead of `http` |
| "cross-site request refused" when logging in or saving | the name or port that arrives at ScoutKeep is not the one in the browser: pass the `Host` header on; with another port than 443 also send it, in nginx `proxy_set_header Host $http_host;` |
| 403 with a page of the proxy | an access list in the proxy does not let your device through |
| The browser does not find the name | the DNS entry that points the name to the proxy is missing |
| After wrong passwords, everybody has to wait | `SCOUTKEEP_TRUSTED_PROXIES` is missing or wrong, so all browsers count as one. `docker compose logs` shows at the start of each request the address it came from; if that is the proxy, enter exactly this address |

## Settings

Environment variables (Docker: `environment:` in the compose file, LXC: `/etc/scoutkeep/config.env`),
all optional. These are the usual ones, the rest is in
[`config.env.example`](deploy/config/config.env.example):

| Variable | Default | |
|---|---|---|
| `SCOUTKEEP_DATA_DIR` | `/var/lib/scoutkeep` | database, icon cache, own fingerprints |
| `SCOUTKEEP_DATABASE_URL` | SQLite in the data dir | `mysql+pymysql://user:password@host/scoutkeep` |
| `SCOUTKEEP_WEB_PORT` | `8080` | |
| `SCOUTKEEP_TRUSTED_PROXIES` | `127.0.0.1` | reverse proxy whose `X-Forwarded-*` headers count |
| `SCOUTKEEP_ALLOWED_HOSTS` | empty | host names the UI is opened under, e.g. `scout.example.com`; see below |
| `SCOUTKEEP_FRAME_ANCESTORS` | empty | pages that may show ScoutKeep in a frame, e.g. `https://home.example.com` |
| `SCOUTKEEP_SCAN_INTERVAL` | `3600` | full scan, seconds (0 = only by hand) |
| `SCOUTKEEP_STATUS_INTERVAL` | `60` | status check of the tiles, seconds |
| `SCOUTKEEP_PUBLIC_DASHBOARD` | `true` | dashboard without login |
| `SCOUTKEEP_THEME` | `warm` | default look: `warm` or `leitstand`; `/?theme=leitstand` chooses it for one browser |
| `SCOUTKEEP_TIMEZONE` | system | e.g. `Europe/Berlin` (the Docker image runs in UTC) |
| `SCOUTKEEP_ICON_URL` | jsDelivr | where library icons come from; empty = none |

Scan ranges, exclusions, ports, parallelism and rate limit are set in the UI under *Scans*.

- MySQL/MariaDB: ScoutKeep keeps its tables in `utf8mb4` whatever the character set of the database,
  because page titles can hold any character.
- `SCOUTKEEP_TRUSTED_PROXIES`: see [Behind a reverse proxy](#behind-a-reverse-proxy). Needed if the proxy
  runs on another host or in another container. Otherwise all browsers look like one client to the brake
  on wrong passwords (after 5 in a row up to 60 s wait), and the login cookie is not marked `Secure`.
  Forms from another origin are refused; a proxy that changes the `Host` header has to set
  `X-Forwarded-Host`.
- Host names: ScoutKeep answers under its IP address and under names that exist only in your network
  (one word like `scoutkeep`, or ending in `.local`, `.lan`, `.internal`, `.home.arpa`). Under any other
  name, for example behind a reverse proxy, it answers only if the name is listed:
  `SCOUTKEEP_ALLOWED_HOSTS=scout.example.com` (several separated by commas; `.example.com` means every
  name under it; `*` turns the check off). Without that the browser gets a short text that names the
  setting, and the log names the refused name once. This keeps a web page from elsewhere from reading
  your dashboard through a name of its own that points to ScoutKeep.
- Frames: no other page may show ScoutKeep inside a frame, unless it is named:
  `SCOUTKEEP_FRAME_ANCESTORS=https://home.example.com` (for example a panel in a home automation UI;
  several separated by commas). Name only pages you trust: in a frame of a page under the same domain
  or the same IP address the admin stays logged in; in a frame of another site browsers do not send
  the login cookie, and the dashboard appears as without login.
- Requests are limited to 1 MiB (a backup file of the admin: 64 MiB), and at most 200 browser tabs can
  follow the live updates at once, 50 from one address. If a reverse proxy in front has its own limit
  for uploads, a large backup file has to fit there too. The container can be given a memory limit as
  well, see the comment in `docker-compose.yml`.
- Logging out ends that login on the server too; a new password ends all logins.

Library icons come from [homarr-labs/dashboard-icons](https://github.com/homarr-labs/dashboard-icons)
(Apache-2.0). The web process fetches an icon the first time it is shown and keeps it in
`/var/lib/scoutkeep/icons`; without internet access the tile shows the favicon or letters.

## Backup

*Settings* → *Download backup* gives one JSON file with the tiles, categories, found services (also the
hidden ones), scan settings and own fingerprints. To bring it into a new installation: set the admin
password there, choose the file under *Settings* and load it. It replaces the tiles, services and scan
settings that are there (and own fingerprints with the same file name) and starts a scan, unless the
interval scan is off; a damaged file or one of a newer version is refused before anything changes. The
file does not depend on the database (SQLite or MySQL), and later versions read it.

Before a backup replaces anything, ScoutKeep keeps what was there as a backup file of the same kind in
the folder `backups` of the data directory (`before-restore-<date>-<time>.json`, the last five). If the
wrong file was loaded, load that one to get everything back.

Not in the file: the admin password, the scan history, and what is set outside the UI (`.env` or
`config.env`); keep a copy of that yourself. The file holds addresses of your network, so do not publish it.

## How it finds services

- **Ranges:** CIDR, spans and single addresses, with exclusions and a port list (default: the usual ports
  of the known services, 80, 81, 443, 1880, 2283, 3000, 3001, 5000, 5001, 7575, 8000, 8006, 8007, 8080,
  8096, 8123, 8443, 9000, 9001, 9090, 9443, 32400).
- **Requests:** a TCP connect (no root, no `NET_RAW`), then the HTTP(S) start page and its favicon.
  Self-signed certificates are accepted (only reading). Redirects are followed on the same host only.
- **Fingerprints:** one YAML file per known service in
  [`src/scoutkeep/fingerprints`](src/scoutkeep/fingerprints), your own ones in
  `/var/lib/scoutkeep/fingerprints`; the [format](src/scoutkeep/fingerprints/README.md) is short. Unknown
  services show up as "Web service on IP:port".
- **Probes** (extra requests such as `/api/health`) only go to new (or "later") services that nothing
  else recognised, one at a time per host (2 s apart, after four 10 s apart), and again only after
  7 days or when the page changed.
- **Open suggestions** at addresses that are no longer scanned go away with the next scan, those that
  have not answered for 7 days, too. If the service comes back, it is suggested again.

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
Bilder der beiden Designs stehen ganz oben.

> **Stand:** erste brauchbare Version (0.1). Sie scannt, schlägt vor, zeigt das Dashboard und prüft
> die Kacheln. Geplant: Adressen aus ProxyKeep (Verwaltung für einen Reverse Proxy) und Links zu
> Wiki.js-Seiten. Der Plan steht im [Steckbrief](docs/steckbrief.md).

### Was es kann

- **Findet Dienste:** durchsucht die eingetragenen Adressbereiche nach offenen Ports und liest Titel,
  Server-Header und Favicon. Braucht kein root und klappt auch bei Hosts, die Ping blocken.
- **Erkennt rund 30 bekannte Dienste** (Proxmox, Home Assistant, AdGuard Home, Immich, Jellyfin,
  Vaultwarden, Paperless-ngx, Wiki.js, Grafana, Portainer, ...); eigene lassen sich ergänzen.
- **Schlägt vor, statt selbst zu entscheiden:** Neues landet unter *Neu entdeckt*: übernehmen (Name,
  Kategorie, Adresse, Icon), später oder nie wieder. Kacheln lassen sich auch von Hand anlegen.
- **Dashboard:** Kacheln nach Kategorien, mit einem Tab je Kategorie, Drag & Drop, Suche mit Strg+K und
  Online-Status je Kachel; verschwundene Dienste werden grau mit „schläft seit 3 Tagen“. Eine Kachel kann
  eine Subdomain haben, die ein Klick statt der IP-Adresse öffnet (der Status-Check bleibt bei der
  IP-Adresse).
- **Zwei Designs**, je Browser wählbar unter *Einstellungen* (Zahnrad in der Kopfzeile, auch ohne Login):
  *Warm* (Standard, hell oder dunkel wie das System) und *Leitstand*, immer dunkel, mit Radar,
  Antwortzeiten und neuen Funden zum Übernehmen oder Ignorieren direkt auf dem Dashboard.
- **Netzkarte** (für den Admin): jede Adresse eines /24 als Feld, dazu eine Karte je Adresse mit ihren
  Diensten. Ein Feld unterscheidet „nichts gefunden“ von „ausgelassen“ und „(noch) nicht gescannt“, damit
  eine nie geprüfte Adresse nicht frei aussieht.
- **Scans** per Knopf und nach Intervall (Standard stündlich), schneller Status-Check der Kacheln
  (Standard jede Minute), Verlauf, Rate-Limit und Parallelität, damit ein IDS/IPS ruhig bleibt.
- **Admin-Login** für Einstellungen und Vorschläge; das Dashboard ist wahlweise ohne Login lesbar
  (Standard). Ein neues Passwort, gesetzt unter *Einstellungen*, meldet alle anderen Browser ab.
- **Backup** als eine Datei, etwa für den Umzug in eine neue Installation, siehe [unten](#backup-1).
- **Deutsch und Englisch**, umschaltbar in der Kopfzeile.

### Mit Docker installieren

Ein Ordner mit einer Datei, ohne Klon:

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
docker compose pull && docker compose up -d
```

Das Image `ghcr.io/gitbuhose/scoutkeep` (amd64) wird aus `main` gebaut. Zurück auf einen älteren Stand:
statt `latest` dessen Tag `sha-<erste 7 Zeichen des Commits>` eintragen; nach einer Datenbank-Migration
braucht es dazu auch die Daten von vorher.

### Erste Schritte

1. Oberfläche öffnen (Port 8080) und das Admin-Passwort festlegen, am besten gleich nach dem Start: Bis
   dahin kann es jeder setzen, der den Port erreicht.
2. Unter *Scans* das Server-Netz eintragen (z. B. `192.0.2.0/24`) und Adressen, die ausgelassen
   werden sollen.
3. *Jetzt nachsehen* drücken: Den ersten Scan startet ScoutKeep nie von selbst, die späteren folgen dem
   Intervall. Gefundene Dienste erscheinen unter *Neu entdeckt*.

Passwort vergessen? Auf dem Server ein neues setzen:

- Docker: `docker compose exec scoutkeep scoutkeep-admin set-password`
- Docker aus einem Klon: `docker compose exec web scoutkeep-admin set-password`
- LXC: `runuser -u scoutkeep -- /opt/scoutkeep/.venv/bin/scoutkeep-admin set-password`

### Andere Wege zur Installation

#### Docker aus einem Klon

Für eigene Änderungen oder mit Oberfläche und Worker in getrennten Containern:

```sh
git clone https://github.com/Gitbuhose/scoutkeep.git
cd scoutkeep/deploy/docker
docker compose up -d --build
```

Der Dienst mit der Oberfläche heißt hier `web` statt `scoutkeep`. Die Daten liegen im Volume
`scoutkeep-data`. Eigene Werte kommen nach `deploy/docker/.env`
(Vorlage [`env.example`](deploy/docker/env.example)): Mit `SK_DATA=./data`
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

#### LXC-Container oder VM

Debian 12 oder Ubuntu 24.04 und neuer. Ein unprivilegierter Proxmox-LXC braucht die Option `nesting=1`.

```sh
apt install -y git python3 python3-venv
git clone https://github.com/Gitbuhose/scoutkeep.git /opt/scoutkeep
/opt/scoutkeep/deploy/lxc/install.sh
```

`install.sh` legt den Systembenutzer `scoutkeep`, das venv, die Einstellungen in
`/etc/scoutkeep/config.env` und die systemd-Units `scoutkeep-web` und `scoutkeep-worker` an und
startet beide. Aktualisieren mit `/opt/scoutkeep/deploy/lxc/update.sh`.

### Hinter einem Reverse Proxy

Damit ScoutKeep über Nginx Proxy Manager, nginx, Caddy oder Traefik als `https://scout.example.com`
aufgeht, braucht es zwei Einstellungen. In der `docker-compose.yml` unter `environment:` (LXC: als
`NAME=Wert` in `/etc/scoutkeep/config.env`):

```yaml
    environment:
      SCOUTKEEP_ALLOWED_HOSTS: scout.example.com   # der Name im Browser, ohne https://
      SCOUTKEEP_TRUSTED_PROXIES: 192.0.2.5         # die Adresse des Proxys
```

Danach `docker compose up -d` (LXC: `systemctl restart scoutkeep-web`).

Im Proxy ist das Ziel `http` (nicht `https`), die Adresse von ScoutKeep und sein Port: `8080`, oder `80`,
wenn ScoutKeep mit `SCOUTKEEP_WEB_PORT: 80` eine eigene Adresse hat. Der Proxy muss den `Host`-Header
durchreichen und `X-Forwarded-For` und `X-Forwarded-Proto` setzen. Nginx Proxy Manager macht das von
selbst; dort kommt das Ziel in *Forward Hostname / IP* und *Forward Port*.

Wenn es nicht klappt:

| Was du siehst | Ursache |
|---|---|
| „ScoutKeep antwortet nicht unter dem Namen ...“ | Der Name fehlt in `SCOUTKEEP_ALLOWED_HOSTS`, oder der Container wurde nach der Änderung nicht neu gestartet |
| 502 oder 504 | Der Proxy erreicht ScoutKeep nicht: falsche Adresse oder falscher Port als Ziel, oder `https` statt `http` |
| „cross-site request refused“ beim Anmelden oder Speichern | Bei ScoutKeep kommt ein anderer Name oder Port an, als im Browser steht: den `Host`-Header durchreichen; bei einem anderen Port als 443 auch diesen, in nginx mit `proxy_set_header Host $http_host;` |
| 403 mit einer Seite des Proxys | Eine Zugriffsliste im Proxy lässt dein Gerät nicht durch |
| Der Browser findet den Namen nicht | Es fehlt der DNS-Eintrag, der den Namen auf den Proxy zeigen lässt |
| Nach falschen Passwörtern müssen alle warten | `SCOUTKEEP_TRUSTED_PROXIES` fehlt oder ist falsch, alle Browser zählen dann als einer. `docker compose logs` zeigt am Anfang jeder Anfrage die Adresse, von der sie kam; ist das die des Proxys, genau diese eintragen |

### Einstellungen

Umgebungsvariablen (Docker: `environment:` in der Compose-Datei, LXC: `/etc/scoutkeep/config.env`), alle
optional. Die Tabelle steht oben unter [Settings](#settings), alle Werte mit Erklärung in
[`config.env.example`](deploy/config/config.env.example) (beides Englisch). Scanbereiche, Ausschlüsse, Ports,
Parallelität und Rate-Limit werden in der Oberfläche unter *Scans* eingestellt.

`SCOUTKEEP_TRUSTED_PROXIES`: siehe [Hinter einem Reverse Proxy](#hinter-einem-reverse-proxy). Nötig, wenn
der Proxy auf einem anderen Host oder in einem anderen Container läuft. Sonst zählen bei der Bremse gegen
falsche Passwörter (nach 5 in Folge bis zu 60 s Wartezeit) alle Browser als einer, und das Anmelde-Cookie
ist nicht als `Secure` markiert. Formulare von einer fremden Herkunft werden abgelehnt; ein Proxy, der den
`Host`-Header ändert, muss `X-Forwarded-Host` setzen.

Hostnamen: ScoutKeep antwortet unter seiner IP-Adresse und unter Namen, die es nur im eigenen Netz gibt
(ein Wort wie `scoutkeep` oder mit der Endung `.local`, `.lan`, `.internal`, `.home.arpa`). Unter jedem
anderen Namen, etwa hinter einem Reverse Proxy, nur, wenn der Name eingetragen ist:
`SCOUTKEEP_ALLOWED_HOSTS=scout.example.com` (mehrere mit Komma getrennt; `.example.com` steht für alle
Namen darunter; `*` schaltet die Prüfung ab). Sonst zeigt der Browser einen kurzen Text, der die
Einstellung nennt, und im Log steht der abgelehnte Name einmal. So kann keine fremde Webseite das
Dashboard über einen eigenen Namen lesen, der auf ScoutKeep zeigt.

Frames: Keine andere Seite darf ScoutKeep in einem Frame zeigen, außer sie ist eingetragen:
`SCOUTKEEP_FRAME_ANCESTORS=https://home.example.com` (zum Beispiel ein Panel in einer
Hausautomations-Oberfläche; mehrere mit Komma getrennt). Nur Seiten eintragen, denen du vertraust: In
einem Frame einer Seite unter derselben Domain oder derselben IP-Adresse bleibt der Admin angemeldet; in
einem Frame einer fremden Seite schicken Browser das Anmelde-Cookie nicht mit, dort erscheint das
Dashboard wie ohne Anmeldung.

Anfragen sind auf 1 MiB begrenzt (eine Backup-Datei des Admins: 64 MiB), und höchstens 200 Browser-Tabs
können den Live-Aktualisierungen gleichzeitig folgen, 50 von einer Adresse. Hat ein Reverse Proxy davor
eine eigene Grenze für Uploads, muss eine große Backup-Datei auch dort durchpassen. Der Container kann
zusätzlich eine Speichergrenze bekommen, siehe Kommentar in `docker-compose.yml`. Abmelden beendet die
Anmeldung auch auf dem Server, ein neues Passwort beendet alle Anmeldungen.

### Backup

*Einstellungen* → *Backup herunterladen* liefert eine JSON-Datei mit Kacheln, Kategorien, gefundenen (auch
ausgeblendeten) Diensten, Scan-Einstellungen und eigenen Fingerabdrücken. In einer neuen Installation
zuerst das Admin-Passwort festlegen, dann die Datei unter *Einstellungen* auswählen und einspielen. Das
ersetzt die Kacheln, Dienste und Scan-Einstellungen, die dort sind (und eigene Fingerabdrücke mit
demselben Dateinamen), und startet einen Scan, wenn der Intervall-Scan nicht abgeschaltet ist. Eine
beschädigte Datei oder eine aus einer neueren Version wird abgelehnt, bevor sich etwas ändert.

Bevor ein Backup etwas ersetzt, hebt ScoutKeep den bisherigen Stand als Backup-Datei derselben Art im
Ordner `backups` des Datenverzeichnisses auf (`before-restore-<Datum>-<Zeit>.json`, die letzten fünf).
War es die falsche Datei, bringt das Einspielen dieser Datei alles zurück.

Nicht in der Datei: das Admin-Passwort, der Scan-Verlauf und alles, was außerhalb der Oberfläche
eingestellt ist (`.env` oder `config.env`); davon selbst eine Kopie aufheben. Die Datei enthält Adressen
aus deinem Netz, also nicht veröffentlichen.

### Wie es Dienste findet

- **Bereiche:** CIDR, Spannen und einzelne Adressen, mit Ausschlussliste und Port-Liste (Standard: die
  üblichen Ports der bekannten Dienste).
- **Anfragen:** ein TCP-Connect (kein root, kein `NET_RAW`), danach die Startseite per HTTP(S) und ihr
  Favicon. Selbstsignierte Zertifikate werden akzeptiert (nur lesend). Weiterleitungen folgt ScoutKeep nur
  auf demselben Host.
- **Fingerabdrücke:** je bekanntem Dienst eine YAML-Datei in
  [`src/scoutkeep/fingerprints`](src/scoutkeep/fingerprints), eigene in
  `/var/lib/scoutkeep/fingerprints`; das [Format](src/scoutkeep/fingerprints/README.md) ist kurz (Englisch).
  Unbekannte Dienste erscheinen als „Webdienst auf IP:Port“.
- **Sonden** (zusätzliche Anfragen wie `/api/health`) gehen nur an neue (oder „später“) Dienste, die
  sonst nichts erkannt hat, eine nach der anderen je Host (2 s Abstand, ab der fünften 10 s), und erst
  nach 7 Tagen oder geänderter Seite erneut.
- **Offene Vorschläge** an Adressen, die nicht mehr durchsucht werden, verschwinden mit dem nächsten Scan,
  ebenso solche, die 7 Tage nicht geantwortet haben. Kommt der Dienst wieder, wird er neu vorgeschlagen.

Der Scanner läuft auch allein auf der Kommandozeile, ohne Datenbank und Oberfläche:
`scoutkeep-scan 192.0.2.0/24 --json`.
