from __future__ import annotations

import pytest

from scoutkeep.scanner import fingerprints as fpmod

SHIPPED = fpmod.load(fpmod.SHIPPED)


def test_every_shipped_file_loads():
    files = sorted(fpmod.SHIPPED.glob("*.yaml"))
    assert len(SHIPPED) == len(files) >= 20
    assert {fp.id for fp in SHIPPED} == {f.stem for f in files}  # file name = id
    for fp in SHIPPED:
        assert fp.name and fp.icon and fp.category


# What the start page of a service shows: (title, headers, body) -> fingerprint id.
PAGES = [
    ("pve.example.com - Proxmox Virtual Environment", {}, "", "proxmox-ve"),
    ("Home Assistant", {}, "", "home-assistant"),
    ("AdGuard Home", {}, "", "adguard-home"),
    ("Grafana", {}, "", "grafana"),
    ("MinIO Console", {}, "", "minio"),
    (None, {"server": "MinIO"}, "", "minio"),
    ("Vaultwarden Web", {}, "", "vaultwarden"),
    ("Paperless-ngx sign in", {}, "", "paperless-ngx"),
    ("Wiki", {}, '<meta name="generator" content="Wiki.js">', "wikijs"),
    ("Jellyfin", {}, "", "jellyfin"),
    ("Uptime Kuma", {}, "", "uptime-kuma"),
    ("Nginx Proxy Manager", {}, "", "nginx-proxy-manager"),
    ("Index of /", {}, "", None),
    # the name inside a title: after a separator it is the service, in a sentence only a mention
    ("Sign In - Gitea: Git with a cup of tea", {}, "", "gitea"),
    ("Login – Nextcloud", {}, "", "nextcloud"),
    ("nas - Synology DiskStation", {}, "", "synology-dsm"),
    ("ns1 - Pi-hole", {}, "", "pi-hole"),
    ("pbs - Proxmox Backup Server", {}, "", "proxmox-backup-server"),
    ("UniFi Network", {}, "", "unifi-network"),
    ("How to install Gitea", {}, "", None),
    ("Moving from Synology to Unraid", {}, "", None),
    ("My notes about Nextcloud and Pi-hole", {}, "", None),
    # body rules, with markup from the services' own page templates
    (
        "Code",
        {},
        '<footer class="page-footer" role="group">\n\t<div class="left-links">\n'
        '\t\t\t<a target="_blank" href="https://about.gitea.com">Powered by Gitea</a>',
        "gitea",
    ),
    ("Code", {}, '<script type="application/json" id="global-window-config">{}</script>', "gitea"),
    (
        "Code",
        {},
        '<footer class="page-footer">\n<div class="left-links">\n'
        '<a target="_blank" href="https://forgejo.org">Powered by Forgejo</a>',
        "forgejo",
    ),
    (
        "Tower/Login",
        {},
        '<link type="text/css" rel="stylesheet" href="/webGui/styles/default-cases.css?v=1">',
        "unraid",
    ),
    ("Docs", {}, '<meta name="author" content="The Paperless-ngx Team">', "paperless-ngx"),
    ("Docs", {}, "<body><pngx-root>", "paperless-ngx"),
    ("Dashboards", {}, "<script nonce=x>\n      window.grafanaBootData = {", "grafana"),
    ("Start | Notes", {}, "<link rel='icon' href='/_assets/favicons/favicon-32x32.png'>", "wikijs"),
    (
        None,
        {},
        '<script type="text/javascript" src="/pve2/js/pvemanagerlib.js?ver=8.1.4"></script>',
        "proxmox-ve",
    ),
    (None, {}, '<link href="../cockpit/static/login.css" rel="stylesheet">', "cockpit"),
]


@pytest.mark.parametrize(("title", "headers", "body", "expected"), PAGES)
def test_passive_matches(title, headers, body, expected):
    hit = fpmod.match_passive(SHIPPED, title, headers, body)
    assert (hit[0].id if hit else None) == expected


def test_title_wins_over_body_of_a_dashboard_that_lists_other_services():
    body = "<a>Grafana</a> <a>AdGuard Home</a> <span>Wiki.js</span> paperless-ngx"
    fp, reason = fpmod.match_passive(SHIPPED, "Heimdall", {}, body)
    assert (fp.id, reason) == ("heimdall", "title")


def test_a_page_that_only_mentions_services_is_none_of_them():
    body = (
        "<h1>Homelab documentation</h1><p>Our servers: Unraid as NAS, Gitea for code, Forgejo as a"
        " mirror, Wiki.js (wikijs) for notes, paperless-ngx for letters, AdGuard Home for DNS, the"
        " grafana-app and window.grafanaBootData, pve-manager and PVE.UIOptions on the hosts, files under"
        " cockpit/static/ and /webGui/.</p>"
    )
    assert fpmod.match_passive(SHIPPED, "Homelab documentation", {}, body) is None


def test_usual_ports_of_the_shipped_services_are_scanned_by_default():
    from scoutkeep.settings import DEFAULT_PORTS

    for fp in SHIPPED:
        assert fp.ports, fp.id
        assert set(fp.ports) <= set(DEFAULT_PORTS), (fp.id, sorted(set(fp.ports) - set(DEFAULT_PORTS)))
    # Nginx Proxy Manager, Node-RED, Immich, Uptime Kuma, Homarr, PBS, Cockpit, Plex
    assert {81, 1880, 2283, 3001, 7575, 8007, 9090, 32400} <= set(DEFAULT_PORTS)


def test_ports_are_checked():
    fp = fpmod.parse({"id": "x", "name": "X", "ports": [8080, "81"], "match": [{"title": "X"}]})
    assert fp.ports == [8080, 81]
    for bad in ([0], ["http"], 80, [70000]):
        with pytest.raises(ValueError, match="ports"):
            fpmod.parse({"id": "x", "name": "X", "ports": bad, "match": [{"title": "X"}]})


def test_rule_needs_all_keys_of_one_entry():
    fp = fpmod.parse({"id": "x", "name": "X", "match": [{"title": "^App$", "server": "nginx"}]})
    assert fpmod.match_passive([fp], "App", {"server": "nginx/1.26"}, "")
    assert fpmod.match_passive([fp], "App", {"server": "caddy"}, "") is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"id": "Bad Id", "name": "x", "match": [{"title": "a"}]}, "id"),
        ({"id": "x", "match": [{"title": "a"}]}, "name"),
        ({"id": "x", "name": "x"}, "neither"),
        ({"id": "x", "name": "x", "match": [{"titel": "a"}]}, "unknown keys"),
        ({"id": "x", "name": "x", "match": [{"title": "("}]}, "missing \\)"),
        ({"id": "x", "name": "x", "probe": [{"body": "a"}]}, "path"),
        ({"id": "x", "name": "x", "probe": [{"path": "api", "body": "a"}]}, "path"),
        ({"id": "x", "name": "x", "probe": [{"path": "//other.example.com/api", "body": "a"}]}, "one /"),
        ({"id": "x", "name": "x", "probe": [{"path": "/api\n/health", "body": "a"}]}, "control characters"),
        ({"id": "x", "name": "x", "probe": [{"path": "/api health", "body": "a"}]}, "spaces"),
        ({"id": "x", "name": "x", "match": [{}]}, "empty"),
    ],
)
def test_parse_errors(data, message):
    with pytest.raises(Exception, match=message):
        fpmod.parse(data)


def test_own_files_override_and_broken_files_are_skipped(tmp_path, caplog):
    (tmp_path / "grafana.yaml").write_text("id: grafana\nname: My Grafana\nmatch:\n  - title: Graf\n")
    (tmp_path / "broken.yaml").write_text("id: [\n")
    (tmp_path / "new.yml").write_text("id: myapp\nname: My App\nmatch:\n  - body: my-app-root\n")
    fps = fpmod.by_id(fpmod.load(fpmod.SHIPPED, tmp_path, tmp_path / "missing"))
    assert fps["grafana"].name == "My Grafana"
    assert fps["myapp"].name == "My App"
    assert "broken.yaml skipped" in caplog.text
