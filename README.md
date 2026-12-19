# ScoutKeep

*[Deutsch weiter unten](#deutsch)*

ScoutKeep is a self-hosted dashboard that finds the services in your server network by itself,
offers them as tiles and shows whether they are reachable. No more maintaining tiles by hand.

> **Status:** early development. This version is the skeleton: web UI, worker process,
> database and both ways of installing. The scanner follows next. The plan is in
> [`docs/steckbrief.md`](docs/steckbrief.md) (German).

## How it is built

- Python 3.11+, FastAPI + Jinja2 + htmx, no Node and no build step
- Two processes from one package: `scoutkeep-web` (UI, migrates the database on start) and
  `scoutkeep-worker` (scans and status checks); they only talk through the database
- SQLite by default (WAL mode), MySQL optional; schema migrations with Alembic
- Settings come from environment variables, see [`deploy/config/config.env.example`](deploy/config/config.env.example)
- Fixed paths in both ways of running: program `/opt/scoutkeep`, data `/var/lib/scoutkeep`

## Install with Docker (main way)

```sh
git clone https://github.com/Gitbuhose/scoutkeep.git
cd scoutkeep/deploy/docker
docker compose up -d --build
```

The UI is on port 8080. Data lives in the volume `scoutkeep-data`.

The worker needs a route into the networks it scans. Three ways, see the comments in
[`compose.yaml`](deploy/docker/compose.yaml):

1. **Default bridge:** the container scans through the Docker host. Works if the host can reach the
   networks; the services see the host's IP.
2. **macvlan/ipvlan with a fixed IP:** the container gets its own address in the server network.
3. **`network_mode: host`:** simplest, the worker uses the host's network directly.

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

## Development

```sh
uv sync
SCOUTKEEP_DATA_DIR=./data uv run scoutkeep-web      # http://localhost:8080
SCOUTKEEP_DATA_DIR=./data uv run scoutkeep-worker
uv run pytest && uv run ruff check . && uv run ruff format --check .
```

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). htmx (BSD-0) is included under `src/scoutkeep/web/static/vendor`.

---

## Deutsch

ScoutKeep ist ein selbst gehostetes Dashboard, das die Dienste im Server-Netz selbst findet, als
Kacheln anbietet und zeigt, ob sie erreichbar sind. Kacheln müssen nicht mehr von Hand gepflegt werden.

> **Stand:** frühe Entwicklung. Diese Version ist das Grundgerüst: Oberfläche, Worker-Prozess,
> Datenbank und beide Installationswege. Als Nächstes kommt der Scanner. Der Plan steht im
> [Steckbrief](docs/steckbrief.md).

### Mit Docker installieren (Hauptweg)

```sh
git clone https://github.com/Gitbuhose/scoutkeep.git
cd scoutkeep/deploy/docker
docker compose up -d --build
```

Die Oberfläche läuft auf Port 8080, die Daten liegen im Volume `scoutkeep-data`. Der Worker braucht
eine Route in die Scanbereiche: Standard-Bridge (Scan über den Docker-Host), macvlan/ipvlan mit
fester IP oder `network_mode: host`. Die Varianten stehen als Kommentar in
[`compose.yaml`](deploy/docker/compose.yaml).

### Im LXC-Container oder in einer VM installieren (Debian/Ubuntu)

```sh
apt install -y git python3 python3-venv
git clone https://github.com/Gitbuhose/scoutkeep.git /opt/scoutkeep
/opt/scoutkeep/deploy/lxc/install.sh
```

`install.sh` legt den Systembenutzer `scoutkeep`, das venv, die Einstellungen in
`/etc/scoutkeep/config.env` und die systemd-Units `scoutkeep-web` und `scoutkeep-worker` an und
startet beide. Aktualisieren mit `/opt/scoutkeep/deploy/lxc/update.sh`.
