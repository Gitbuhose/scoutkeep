from __future__ import annotations

from ipaddress import IPv4Address

import pytest

from scoutkeep.scanner.targets import MAX_ADDRESSES, RangeError, clean_spec, expand, parse, parse_ports


def test_cidr_leaves_out_network_and_broadcast():
    got = parse("192.0.2.0/29")
    assert [str(a) for a in got] == [f"192.0.2.{i}" for i in range(1, 7)]
    assert len(parse("192.0.2.0/24")) == 254
    assert [str(a) for a in parse("192.0.2.4/31")] == ["192.0.2.4", "192.0.2.5"]
    assert parse("192.0.2.7/24")[0] == IPv4Address("192.0.2.1")  # host bits are forgiven


def test_spans_and_single():
    assert [str(a) for a in parse("192.0.2.10-192.0.2.12")] == ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
    assert [str(a) for a in parse("192.0.2.10-11")] == ["192.0.2.10", "192.0.2.11"]
    for spec in ("192.0.2.1 - 192.0.2.71", "192.0.2.1 - 71", " 192.0.2.1-71 "):  # stored before clean_spec
        assert (len(parse(spec)), str(parse(spec)[-1])) == (71, "192.0.2.71")
    assert [str(a) for a in parse(" 198.51.100.7 ")] == ["198.51.100.7"]


@pytest.mark.parametrize(
    "spec",
    [
        "192.0.2.0/16",
        "192.0.2.10-192.0.2.5",
        "nonsense",
        "192.0.2.300",
        "2001:db8::/64",
        "192.0.0.0-192.0.20.0",
    ],
)
def test_bad_ranges(spec):
    with pytest.raises(RangeError):
        parse(spec)


@pytest.mark.parametrize(
    "spec", ["192.0.2.0/24", "192.0.2.1-192.0.2.71", "192.0.2.1-71", "192.0.2.10", " 192.0.2.10 "]
)
def test_clean_spec_accepts_the_documented_spellings(spec):
    assert clean_spec(spec) == spec.strip()


@pytest.mark.parametrize(
    "spec",
    [
        "192.0.2.1 - 192.0.2.71",
        "192.0.2.1 -71",
        "192.0.2.1- 71",
        "192.0.2.0 /24",
        "192.0.2.0/255.255.255.0",
        "192.0.2.1\u2013192.0.2.71",  # en dash
        "192.0.2.1,192.0.2.2",
        "192.0.2",
        "",
    ],
)
def test_clean_spec_refuses_everything_else_and_shows_how(spec):
    with pytest.raises(RangeError, match="no spaces"):
        clean_spec(spec)


@pytest.mark.parametrize("spec", ["192.0.2.71-1", "192.0.2.300", "192.0.0.0/8"])
def test_clean_spec_also_checks_the_values(spec):
    with pytest.raises(RangeError):
        clean_spec(spec)


def test_limit_is_a_slash_20():
    assert len(parse("192.0.0.0/20")) == MAX_ADDRESSES - 2


def test_expand_with_exclusions_sorted_unique():
    got = expand(["192.0.2.8-192.0.2.12", "192.0.2.0/29"], ["192.0.2.1", "192.0.2.10-11"])
    assert [str(a) for a in got] == [f"192.0.2.{i}" for i in (2, 3, 4, 5, 6, 8, 9, 12)]


def test_ports():
    assert parse_ports("443, 80 8000-8002,80") == [80, 443, 8000, 8001, 8002]
    for bad in ("0", "70000", "http", "90-80", "1-5000"):
        with pytest.raises(RangeError):
            parse_ports(bad)
