"""scoutkeep-scan: run the scanner from the command line, without database or web UI.

scoutkeep-scan 192.0.2.0/24 --exclude 192.0.2.1 --ports 80,443,8000-8100
scoutkeep-scan 192.0.2.10-192.0.2.20 --json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys

from ..config import get_settings
from ..settings import DEFAULT_PORTS
from . import fingerprints as fpmod
from .core import scan
from .targets import RangeError, expand, parse_ports


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="scoutkeep-scan", description="Find services in address ranges.")
    ap.add_argument("ranges", nargs="+", help="CIDR, span (a-b) or address")
    ap.add_argument("--exclude", action="append", default=[], help="address or range to skip (repeatable)")
    ap.add_argument("--ports", default=",".join(map(str, DEFAULT_PORTS)))
    ap.add_argument("--concurrency", type=int, default=128)
    ap.add_argument("--rate", type=float, default=200, help="new connections per second at most")
    ap.add_argument("--timeout", type=float, default=1.0, help="seconds per TCP connection")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a table")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING)

    try:
        hosts = expand(args.ranges, args.exclude)
        ports = parse_ports(args.ports)
    except RangeError as e:
        print(f"scoutkeep-scan: {e}", file=sys.stderr)
        return 2
    fps = fpmod.load(fpmod.SHIPPED, get_settings().data_dir / "fingerprints")

    def progress(done: int, total: int, found: int) -> None:
        if sys.stderr.isatty():
            print(f"\r{done}/{total} tried, {found} open", end="", file=sys.stderr, flush=True)

    result = asyncio.run(
        scan(
            hosts,
            ports,
            fps,
            concurrency=args.concurrency,
            rate=args.rate,
            timeout=args.timeout,
            progress=progress,
        )
    )
    if sys.stderr.isatty():
        print(file=sys.stderr)

    rows = [
        {
            "address": f"{f.host}:{f.port}",
            "scheme": f.scheme,
            "status": f.http.status if f.http else None,
            "title": f.http.title if f.http else None,
            "server": f.http.headers.get("server") if f.http else None,
            "redirect": f.http.redirect if f.http else None,
            "favicon": f.http.favicon_type if f.http else None,
            "fingerprint": f.fingerprint.id if f.fingerprint else None,
            "reason": f.reason,
            "latency_ms": f.latency_ms,
        }
        for f in result.findings
    ]
    if args.json:
        print(
            json.dumps(
                {"seconds": result.seconds, "tried": result.tried, "slow": result.slow, "found": rows},
                indent=2,
            )
        )
        return 0
    for r in rows:
        what = r["fingerprint"] or ("web" if r["scheme"] else "tcp")
        print(
            f"{r['address']:<22} {r['scheme'] or '-':<6} {r['status'] or '':<4} {what:<22} {r['title'] or ''}"
        )
    print(
        f"{len(rows)} open of {result.tried} tried in {result.seconds} s ({result.slow} timed out)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
