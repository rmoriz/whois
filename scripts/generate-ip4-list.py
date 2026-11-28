#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate data/ip_del_list from IANA, RIR and curated IPv4 data.

The generated list is the effective lookup table after applying, in order:
IANA /8 assignments, RIR delegated records, and data/ipv4_overrides (NIR and
other exceptions). data/ip_del_recovered.h remains a separate upstream layer
and is included before this list by the build.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import ipaddress
import random
import re
import sys
from dataclasses import dataclass
from pathlib import Path

RIR_BY_HOST = {
    "whois.ripe.net": "ripe",
    "whois.apnic.net": "apnic",
    "whois.arin.net": "arin",
    "whois.lacnic.net": "lacnic",
    "whois.afrinic.net": "afrinic",
}

RIR_SNAPSHOTS = {
    "ipv4-ripencc.tsv.gz": "ripe",
    "ipv4-apnic.tsv.gz": "apnic",
    "ipv4-arin.tsv.gz": "arin",
    "ipv4-lacnic.tsv.gz": "lacnic",
    "ipv4-afrinic.tsv.gz": "afrinic",
}


@dataclass(frozen=True)
class Range:
    start: int
    end: int
    server: str
    source: str


def normalize_server(value: str) -> str:
    host = value.strip().splitlines()[0].strip().lower() if value.strip() else ""
    return RIR_BY_HOST.get(host, host)


def read_iana(path: Path) -> list[Range]:
    ranges: list[Range] = []
    with path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            prefix = (row.get("Prefix") or "").strip()
            if not prefix:
                continue
            octet = int(prefix.split("/")[0])
            start = octet << 24
            status = (row.get("Status [1]") or "").strip()
            designation = (row.get("Designation") or "").strip()
            server = normalize_server(row.get("WHOIS") or "")
            if status == "RESERVED":
                # ARIN answers for private and loopback space with an
                # explanation; multicast and future-use space stays unknown.
                server = "arin" if designation in (
                    "IANA - Private Use",
                    "IANA - Loopback",
                ) else "UNKNOWN"
            elif not server:
                server = "UNKNOWN"
            ranges.append(Range(start, start + (1 << 24) - 1, server, "iana"))
    return ranges


def read_rir_stats(directory: Path) -> list[Range]:
    ranges: list[Range] = []
    for filename, server in RIR_SNAPSHOTS.items():
        path = directory / filename
        if not path.exists():
            print(f"warning: {path} is missing; skipping {server}", file=sys.stderr)
            continue
        records: list[tuple[int, int]] = []
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("#"):
                    continue
                fields = line.rstrip("\n").split("\t")
                if len(fields) < 2:
                    continue
                status = fields[2] if len(fields) > 2 else "allocated"
                if status not in ("allocated", "assigned", "reserved"):
                    continue
                address = ipaddress.ip_address(fields[0])
                count = int(fields[1])
                start = int(address)
                records.append((start, start + count - 1))
        records.sort()
        for start, end in records:
            if (
                ranges
                and ranges[-1].server == server
                and ranges[-1].end + 1 >= start
            ):
                previous = ranges[-1]
                ranges[-1] = Range(previous.start, max(previous.end, end), server, "rir")
            else:
                ranges.append(Range(start, end, server, "rir"))
    return ranges


def read_overrides(path: Path) -> list[Range]:
    ranges: list[Range] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) != 2:
            raise SystemExit(f"{path}: cannot parse {line!r}")
        network = ipaddress.ip_network(fields[0], strict=False)
        ranges.append(
            Range(
                int(network.network_address),
                int(network.broadcast_address),
                normalize_server(fields[1]),
                "override",
            )
        )
    return ranges


def subtract(ranges: list[Range], low: int, high: int) -> list[Range]:
    result: list[Range] = []
    for item in ranges:
        if item.end < low or item.start > high:
            result.append(item)
        else:
            if item.start < low:
                result.append(Range(item.start, low - 1, item.server, item.source))
            if item.end > high:
                result.append(Range(high + 1, item.end, item.server, item.source))
    return result


def resolve(base: list[Range], overlays: list[Range]) -> list[Range]:
    result = base
    for overlay in overlays:
        result = subtract(result, overlay.start, overlay.end)
        result.append(overlay)
    result.sort(key=lambda item: item.start)
    for previous, current in zip(result, result[1:]):
        if current.start <= previous.end:
            raise SystemExit(f"overlapping ranges: {previous} and {current}")

    merged: list[Range] = []
    for item in result:
        if merged and merged[-1].end + 1 == item.start and merged[-1].server == item.server:
            previous = merged[-1]
            merged[-1] = Range(previous.start, item.end, previous.server, previous.source)
        else:
            merged.append(item)
    return merged


def render(ranges: list[Range]) -> str:
    prefixes: list[tuple[ipaddress.IPv4Network, str]] = []
    for item in ranges:
        for network in ipaddress.summarize_address_range(
            ipaddress.IPv4Address(item.start), ipaddress.IPv4Address(item.end)
        ):
            prefixes.append((network, item.server))
    prefixes.sort(key=lambda entry: (-entry[0].prefixlen, int(entry[0].network_address)))

    lines = [
        "# Generated by scripts/generate-ip4-list.py.",
        "# Sources: data/sources/ipv4-address-space.csv,",
        "# data/sources/ipv4-*.tsv.gz, data/ipv4_overrides.",
        "# data/ip_del_recovered.h is still included first by the build.",
        "",
    ]
    for network, server in prefixes:
        lines.append(f"{network.with_prefixlen}\t{server}")
    return "\n".join(lines) + "\n"


def read_list(path: Path) -> list[tuple[int, int, str]]:
    ranges: list[tuple[int, int, str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) != 2:
            continue
        network = ipaddress.ip_network(fields[0], strict=False)
        ranges.append(
            (
                int(network.network_address),
                int(network.broadcast_address),
                fields[1],
            )
        )
    return ranges


def read_recovered(path: Path) -> list[tuple[int, int, str]]:
    ranges: list[tuple[int, int, str]] = []
    if not path.exists():
        return ranges
    pattern = re.compile(r'\{\s*(\d+)UL,\s*(\d+)UL,\s*"([^"]+)"\s*\}')
    for line in path.read_text(encoding="utf-8").splitlines():
        match = pattern.search(line)
        if not match:
            continue
        net, mask, server = int(match.group(1)), int(match.group(2)), match.group(3)
        size = (~mask) & 0xFFFFFFFF
        ranges.append((net, net + size, server))
    return ranges


def lookup(ranges: list[tuple[int, int, str]], address: int) -> str:
    for start, end, server in ranges:
        if start <= address <= end:
            return server
    return "unknown"


def diff(old: list[tuple[int, int, str]], new: list[tuple[int, int, str]]) -> None:
    samples = set()
    for start, end, _ in old + new:
        for value in (start - 1, start, end, end + 1):
            if 0 <= value <= 0xFFFFFFFF:
                samples.add(value)
    generator = random.Random(0)
    samples.update(generator.randrange(0, 1 << 32) for _ in range(5000))

    differences = 0
    shown = 0
    for address in sorted(samples):
        before = lookup(old, address)
        after = lookup(new, address)
        if before != after:
            differences += 1
            if shown < 40:
                print(f"  {ipaddress.IPv4Address(address)}: {before} -> {after}")
                shown += 1
    print(f"changed samples: {differences} of {len(samples)}")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--iana", type=Path, default=root / "data/sources/ipv4-address-space.csv"
    )
    parser.add_argument("--rir-stats", type=Path, default=root / "data/sources")
    parser.add_argument("--overrides", type=Path, default=root / "data/ipv4_overrides")
    parser.add_argument("--output", type=Path, default=root / "data/ip_del_list")
    parser.add_argument(
        "--recovered", type=Path, default=root / "data/ip_del_recovered.h"
    )
    parser.add_argument("--diff-against", type=Path)
    parser.add_argument("--no-rir", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    base = read_iana(args.iana)
    if not args.no_rir:
        base = resolve(base, read_rir_stats(args.rir_stats))
    ranges = resolve(base, read_overrides(args.overrides))
    text = render(ranges)

    if args.diff_against and args.diff_against.exists():
        old = read_recovered(args.recovered) + read_list(args.diff_against)
        # The generated file has not been written yet; use the in-memory result.
        new = read_recovered(args.recovered) + [
            (
                int(network.network_address),
                int(network.broadcast_address),
                server,
            )
            for item in ranges
            for network in ipaddress.summarize_address_range(
                ipaddress.IPv4Address(item.start), ipaddress.IPv4Address(item.end)
            )
            for server in [item.server]
        ]
        diff(old, new)

    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if current != text:
            print(f"{args.output} is out of date; run scripts/update-ip4-list.sh", file=sys.stderr)
            return 1
        return 0

    args.output.write_text(text, encoding="utf-8")
    print(f"wrote {args.output} ({len(ranges)} ranges)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
