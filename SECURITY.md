# Security

## Reporting a problem

Please do not open a public issue for something that could be used against other installations.
Report it privately instead: on the repository's **Security** tab, choose **Report a vulnerability**
([direct link](https://github.com/Gitbuhose/scoutkeep/security/advisories/new)). Only the maintainer
sees the report. Say what you found, which version or image it was (`/healthz` shows the version) and,
if you can, how to see it.

ScoutKeep is a spare-time project: expect an answer within about two weeks. A fix goes into `main`
and the image `latest` first; the report is published with the release that carries the fix.

## Which versions get fixes

The newest release and the image `ghcr.io/gitbuhose/scoutkeep:latest`. Older releases do not get
fixes of their own: update to the newest one.

## What ScoutKeep is built for

ScoutKeep is made for a home or lab network. It has one admin, the dashboard may be readable without a
login (`SCOUTKEEP_PUBLIC_DASHBOARD`), and the worker reads pages from every address in the ranges you
give it. Do not put it on the internet as it is; if it has to be reachable from outside, put a reverse
proxy with its own login in front of it. Reports are welcome for everything that goes wrong inside
that picture, for example:

- reaching admin functions or data without the admin login,
- a page or device in the scanned network that makes ScoutKeep stop, hang or use up the machine,
- something a web page opened in the admin's browser can make ScoutKeep do.

## Keeping an installation current

- Docker: `docker compose pull && docker compose up -d`. The image `latest` is built again every week,
  also without a change in ScoutKeep, so that it carries the current base image.
- LXC: run the update command from the README.
