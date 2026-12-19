# Working on ScoutKeep

- Code, comments, commit messages and docs in the repository are in English; the README also has a
  German part. Discussion with the maintainer happens in German. UI texts: English base text in the
  templates, German in `src/scoutkeep/web/i18n.py` (a test checks that every text has one).
- The plan is `docs/steckbrief.md`. Stack like AmberKeep and SilverKeep: FastAPI + Jinja2 + htmx + SSE,
  no Node, no build step. Third-party JS goes to `web/static/vendor` with its license file.
- One codebase for Docker and LXC: no Docker-specific logic in the app, settings only from
  `SCOUTKEEP_*` environment variables. Program `/opt/scoutkeep`, data `/var/lib/scoutkeep`.
- The web process never scans. Scans run in `scoutkeep-worker`; the two talk only through the database.
- Every change to `models.py` gets an Alembic migration in `src/scoutkeep/migrations/versions` that
  works on SQLite and MySQL.
- Measure first, then explain. Every fix gets a counter-check.
- No site-specific data in the repository: no real IP addresses, host names, domains, personal names
  or e-mail addresses, also not in commit messages and PR texts. Placeholders are in
  `docs/placeholders.md`. Turn on the hooks in every clone: `python3 tools/private.py install-hooks`
  (real values in `~/.config/scoutkeep/private.toml`, mode 600, never in the repository).
- Check before committing: `uv run pytest && uv run ruff check . && uv run ruff format --check .`
