# Placeholders instead of private data

Nothing in the repository may identify the site or a person: not in files, commit messages, PR texts
or author lines. Real values exist only in local configuration (`/etc/scoutkeep/config.env`, the
compose file on the host) and in the scanner's database.

ScoutKeep scans networks, so examples with addresses are everywhere. Always use these:

| Kind | Placeholder |
|---|---|
| Server network, hosts in it | `192.0.2.0/24` (RFC 5737), e.g. `192.0.2.10` |
| A second network | `198.51.100.0/24` |
| Any other address in tests | `203.0.113.0/24` |
| Domain | `example.com` (e.g. `wiki.example.com`) |
| User name | `admin` or `<name>` |
| Commit author | GitHub noreply address or `Claude <noreply@anthropic.com>` |

Exception: links to the repository itself (`github.com/Gitbuhose/scoutkeep`) are allowed, as in
AmberKeep and SilverKeep, because a clone URL has to name the account.

The project brief (`docs/steckbrief.md`) still uses a generic private range as its example; new
lines must not.

## Automatic check

`tools/private.py` refuses, through git hooks, commits whose new lines or message contain a private
IPv4 address (`10/8`, `172.16/12`, `192.168/16`) or a real value from the local table:

```sh
python3 tools/private.py install-hooks          # once per clone
```

The table lives outside the repository, mode 600:

```toml
# ~/.config/scoutkeep/private.toml
[replace]
"<own domain>"          = "example.com"
"<real name>"           = "<name>"
```

Values match case-insensitively and only as whole words; values shorter than four characters are
refused. Text that goes into the repository by hand (logs, command output) is replaced first:

```sh
journalctl -u scoutkeep-worker | python3 tools/private.py filter
```

Tests that need private addresses build them at run time (see `tests/test_private.py`), otherwise the
hook would refuse the test file itself.
