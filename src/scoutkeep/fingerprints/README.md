# Fingerprints

One YAML file per known service. ScoutKeep reads these files and, from `<data_dir>/fingerprints`
(`/var/lib/scoutkeep/fingerprints`), your own; an own file with the same `id` replaces the shipped
one. The worker reads them at the start of every full scan, so no restart is needed.

```yaml
id: grafana                 # unique: lower case letters, digits and -
name: Grafana               # name for the tile
icon: grafana               # slug in homarr-labs/dashboard-icons, optional
category: Monitoring        # suggested category, optional
ports: [3000]               # usual ports, optional: their probes are tried first there
match:                      # passive, from the page ScoutKeep loads anyway
  - title: "^Grafana$"      # page title
  - server: "^MinIO"        # Server header
  - header: {x-plex-protocol: "."}
  - body: "window\\.grafanaBootData *="   # first 256 KiB of the page
probe:                      # active: extra requests, only when nothing matched passively
  - path: /api/health
    status: 200             # default 200
    body: '"database"'
```

- Values are regular expressions, case-insensitive, searched anywhere in the text.
- Any entry of `match` (or `probe`) can match; the keys inside one entry must all match.
- Title rules of all fingerprints are tried first, then Server and other headers, then the page body,
  then probes. A dashboard page that lists other services by name is therefore recognised by its own
  title before the body of the page could match one of the services it lists.
- A title rule should ask for the name at the start of the title or after a separator, as in
  `'(?:^|[-–—|·:»]\s)Gitea'` ("Sign in - Gitea"): "How to install Gitea" is not a Gitea.
- Body rules look for markup (an element, a script variable, an asset path, a footer link), never
  for the bare name: a wiki page that mentions "Gitea" is not a Gitea.
- Probes are extra requests. They only go to new (or "later") services that no rule recognised, one
  request at a time per host (2 s apart, after four 10 s apart), the probes of services whose
  `ports` list the port first, and again only after 7 days or when title or Server header changed.
- The default port list of ScoutKeep holds the `ports` of every shipped file (a test checks that).
- The shipped rules come from the services' usual pages and have not all been checked against a
  running instance yet. A fix or a new service is welcome as a pull request (one file, plus a test in
  `tests/test_fingerprints.py` with the page text it matches).
