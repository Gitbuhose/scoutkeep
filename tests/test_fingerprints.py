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
    ("Login", {}, "<title>AdGuard Home</title>", "adguard-home"),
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
]


@pytest.mark.parametrize(("title", "headers", "body", "expected"), PAGES)
def test_passive_matches(title, headers, body, expected):
    hit = fpmod.match_passive(SHIPPED, title, headers, body)
    assert (hit[0].id if hit else None) == expected


def test_title_wins_over_body_of_a_dashboard_that_lists_other_services():
    body = "<a>Grafana</a> <a>AdGuard Home</a> <span>Wiki.js</span> paperless-ngx"
    fp, reason = fpmod.match_passive(SHIPPED, "Heimdall", {}, body)
    assert (fp.id, reason) == ("heimdall", "title")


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
