"""Three made-up days of changes. Every address is from a documentation range.

Each step is (hours after the start, what changed). run_demo.py takes a
snapshot after every step, the same way the scheduled job would.
"""

from __future__ import annotations

from datetime import datetime, timezone

from .sample_client import SampleClient, host

START = datetime(2026, 12, 14, 6, 0, tzinfo=timezone.utc)
QUERY = "net:203.0.113.0/24"


def baseline(c: SampleClient) -> None:
    c.alert_list = [{"id": "sample1", "name": "Edge list", "filters": {"ip": [
        "198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13", "198.51.100.14", "198.51.100.15"]}}]
    c.query_results[QUERY] = ["203.0.113.5", "203.0.113.8", "203.0.113.17", "203.0.113.30", "203.0.113.41"]
    c.hosts.update({
        "198.51.100.10": host([443], "www.example.com", cert="aa01"),
        "198.51.100.11": host([443], "files.example.com", cert="aa02"),
        "198.51.100.12": host([443, 500, 4500], "vpn2.example.com", cert="aa03"),
        "198.51.100.13": host([80, 443], "status.example.net", cert="aa04"),
        "198.51.100.14": host([53], "ns1.example.net"),
        "198.51.100.15": host([443], "old-portal.example.com", cert="aa05"),
        "192.0.2.20": host([500, 4500], "vpn.example.com"),
        "192.0.2.21": host([443], "partners.example.org", cert="bb01"),
        "192.0.2.22": host([123], "time.example.net"),
        "203.0.113.5": host([80, 443], "shop.example.com", cert="cc01"),
        "203.0.113.8": host([443, 8080], "api.example.com", cert="cc02"),
        "203.0.113.17": host([25, 587], "mail.example.org"),
        "203.0.113.30": host([443], "docs.example.com", cert="cc03"),
        "203.0.113.41": host([443], "help.example.net", cert="cc04"),
    })


def quiet(c: SampleClient) -> None:
    pass


def day_two_morning(c: SampleClient) -> None:
    # A new address shows up in the range with remote desktop open.
    c.query_results[QUERY].append("203.0.113.77")
    c.hosts["203.0.113.77"] = host([443, 3389], "lab7.example.com", cert="dd01")
    # SSH opens on a file server.
    c.hosts["198.51.100.11"] = host([22, 443], "files.example.com", cert="aa02")
    # One address leaves the monitor alert.
    c.alert_list[0]["filters"]["ip"].remove("198.51.100.15")


def day_two_midday(c: SampleClient) -> None:
    c.hosts["192.0.2.21"] = host([443], "partners.example.org", cert="bb02")   # certificate renewed


def day_three_morning(c: SampleClient) -> None:
    c.alert_list[0]["filters"]["ip"].append("198.51.100.15")                     # it comes back
    c.hosts["203.0.113.8"] = host([443, 8080], "api.example.com", ["CVE-9999-0101", "CVE-9999-0102"], cert="cc02")
    c.hosts["203.0.113.30"] = host([443, 8443], "docs.example.com", cert="cc03")
    del c.hosts["192.0.2.22"]                                                    # Shodan loses its data


def day_three_midday(c: SampleClient) -> None:
    c.hosts["198.51.100.13"] = host([80, 161, 443], "status.example.net", cert="aa04")   # SNMP opens
    c.hosts["203.0.113.41"] = host([443], "help.example.net", cert="cc05")


def day_three_afternoon(c: SampleClient) -> None:
    c.hosts["198.51.100.12"] = host([443, 500, 4500, 5060], "vpn2.example.com", cert="aa03")   # SIP opens


STEPS = [(0, baseline), (3, quiet), (24, day_two_morning), (27, day_two_midday),
         (48, day_three_morning), (51, day_three_midday), (54, day_three_afternoon)]
ALERT_STEP = 48   # the run whose alert card is saved
