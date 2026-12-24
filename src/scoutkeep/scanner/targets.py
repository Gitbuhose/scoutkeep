"""Scan ranges: CIDR, spans and single addresses in, a sorted list of IPv4 addresses out."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from ipaddress import IPv4Address

# One range may hold at most this many addresses (a /20). Larger ranges are not what ScoutKeep is
# for (no IPAM, see docs/steckbrief.md) and would take long at a polite rate.
MAX_ADDRESSES = 4096

# The spellings accepted in the UI, also used as the pattern of the input fields (so it has to be a
# valid JavaScript regex too).
_ADDR = r"[0-9]{1,3}(\.[0-9]{1,3}){3}"
SPEC_PATTERN = rf"{_ADDR}(/[0-9]{{1,2}}|-{_ADDR}|-[0-9]{{1,3}})?"


class RangeError(ValueError):
    """text is an English message with {placeholders} (translated in the web UI), params their values."""

    def __init__(self, text: str, **params: object):
        super().__init__(text.format(**params))
        self.text, self.params = text, params


def parse(spec: str) -> list[IPv4Address]:
    """192.0.2.0/24, 192.0.2.10-192.0.2.99, 192.0.2.10-99 or 192.0.2.10."""
    spec = spec.strip()
    try:
        if "/" in spec:
            net = ipaddress.IPv4Network(spec, strict=False)
            if net.num_addresses > MAX_ADDRESSES:
                raise RangeError("{spec}: more than {n} addresses", spec=spec, n=MAX_ADDRESSES)
            # hosts() leaves out network and broadcast address (except for /31 and /32)
            return list(net.hosts()) if net.prefixlen < 31 else list(net)
        if "-" in spec:
            first_s, last_s = (p.strip() for p in spec.split("-", 1))
            first = IPv4Address(first_s)
            if "." not in last_s:  # short form 192.0.2.10-99
                last_s = first_s.rsplit(".", 1)[0] + "." + last_s
            last = IPv4Address(last_s)
            if last < first:
                raise RangeError("{spec}: the end is before the start", spec=spec)
            if int(last) - int(first) + 1 > MAX_ADDRESSES:
                raise RangeError("{spec}: more than {n} addresses", spec=spec, n=MAX_ADDRESSES)
            return [IPv4Address(i) for i in range(int(first), int(last) + 1)]
        return [IPv4Address(spec)]
    except ValueError as e:
        if isinstance(e, RangeError):
            raise
        raise RangeError("{spec}: not an IPv4 address or range", spec=spec) from None


def clean_spec(text: str) -> str:
    """For input in the UI: only the documented spellings, without spaces inside. parse() is more
    lenient, so ranges stored earlier keep working."""
    spec = text.strip()
    if not re.fullmatch(SPEC_PATTERN, spec):
        raise RangeError(
            "{spec}: only 192.0.2.0/24, 192.0.2.10-192.0.2.99, 192.0.2.10-99 or 192.0.2.10, no spaces",
            spec=spec,
        )
    parse(spec)
    return spec


def expand(specs: Iterable[str], exclude: Iterable[str] = ()) -> list[IPv4Address]:
    """All addresses of the ranges without the excluded ones (which may be ranges too), sorted."""
    wanted: set[IPv4Address] = set()
    for spec in specs:
        wanted.update(parse(spec))
    for spec in exclude:
        wanted.difference_update(parse(spec))
    return sorted(wanted)


def parse_ports(text: str) -> list[int]:
    """'80, 443 8000-8010' -> [80, 443, 8000, ..., 8010]."""
    ports: set[int] = set()
    for part in text.replace(",", " ").split():
        try:
            if "-" in part:
                a, b = (int(x) for x in part.split("-", 1))
                if b < a or b - a > 1000:
                    raise RangeError("{part}: not a sensible port span", part=part)
                ports.update(range(a, b + 1))
            else:
                ports.add(int(part))
        except ValueError as e:
            if isinstance(e, RangeError):
                raise
            raise RangeError("not a port: {part}", part=part) from None
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise RangeError("not a port: {part}", part=bad[0])
    return sorted(ports)
