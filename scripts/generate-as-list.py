#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate data/as_del_list from IANA snapshots and curated overrides.

The IANA registry provides the base allocation, the RIR delegated-stats files
correct legacy/transfer deviations, and data/asn_overrides carries the NIR and
military exceptions on top.
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
from dataclasses import dataclass
from pathlib import Path

RIR_BY_DESCRIPTION = {
    "Assigned by RIPE NCC": "ripe",
    "Assigned by APNIC": "apnic",
    "Assigned by ARIN": "arin",
    "Assigned by LACNIC": "lacnic",
    "Assigned by AFRINIC": "afrinic",
}

RIR_BY_HOST = {
    "whois.ripe.net": "ripe",
    "whois.apnic.net": "apnic",
    "whois.arin.net": "arin",
    "whois.lacnic.net": "lacnic",
    "whois.afrinic.net": "afrinic",
}

RIR_SHORTHANDS = {"ripe", "apnic", "arin", "lacnic", "afrinic"}

RIR_FILES = {
    "delegated-ripencc-extended-latest": "ripe",
    "delegated-apnic-extended-latest": "apnic",
    "delegated-arin-extended-latest": "arin",
    "delegated-lacnic-extended-latest": "lacnic",
    "delegated-afrinic-extended-latest": "afrinic",
}


@dataclass(frozen=True)
class Range:
    start: int
    end: int
    server: str
    source: str


def parse_number(value: str) -> int:
    value = value.strip()
    if "." in value:
        high, low = value.split(".", 1)
        return (int(high) << 16) + int(low)
    return int(value)


def format_number(value: int) -> str:
    if value > 65535:
        return f"{value >> 16}.{value & 0xffff}"
    return str(value)


def parse_range(value: str) -> tuple[int, int]:
    value = value.strip()
    if "-" in value:
        first, last = value.split("-", 1)
        return parse_number(first), parse_number(last)
    number = parse_number(value)
    return number, number


def normalize_server(value: str) -> str:
    host = value.strip().splitlines()[0].strip().lower() if value.strip() else ""
    return RIR_BY_HOST.get(host, host)


def reserved_policy(start: int, end: int, description: str) -> str | None:
    if start == 23456 and end == 23456:
        # AS_TRANS; the upstream list routes it to ARIN.
        return "arin"
    if 64496 <= start and end <= 65534:
        # RFC 5398 documentation and RFC 6996 private use.
        return "ripe"
    if 4200000000 <= start and end <= 4294967294:
        # RFC 6996 private use.
        return "ripe"
    if "Reserved" in description or "reserved" in description:
        return None
    return None


def read_iana(path: Path, skip_16bit: bool) -> list[Range]:
    ranges: list[Range] = []
    with path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            number = (row.get("Number") or "").strip()
            if not number or number == "Number":
                continue
            start, end = parse_range(number)
            if skip_16bit and end <= 65535:
                continue
            description = (row.get("Description") or "").strip()
            server = normalize_server(row.get("WHOIS") or "")
            if not server:
                server = RIR_BY_DESCRIPTION.get(description, "")
            if not server:
                server = reserved_policy(start, end, description) or ""
            if not server:
                # Unknown/reserved ranges are deliberately absent, so the
                # client reports UnknownAllocation.
                continue
            ranges.append(Range(start, end, server, "iana"))
    return ranges


def read_rir_stats(directory: Path) -> list[Range]:
    if not directory.is_dir():
        print(f"warning: {directory} is missing; using IANA data only", file=sys.stderr)
        return []
    ranges: list[Range] = []
    for filename, server in RIR_FILES.items():
        path = directory / filename
        if not path.exists():
            print(f"warning: {path} is missing; skipping {server}", file=sys.stderr)
            continue
        records: list[tuple[int, int]] = []
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("#"):
                    continue
                fields = line.rstrip("\n").split("|")
                if len(fields) < 7 or fields[2] != "asn":
                    continue
                if fields[6] not in ("allocated", "assigned", "reserved"):
                    continue
                start = int(fields[3])
                count = int(fields[4])
                records.append((start, start + count - 1))
        records.sort()
        for start, end in records:
            if (
                ranges
                and ranges[-1].server == server
                and ranges[-1].end + 1 >= start
            ):
                previous = ranges[-1]
                ranges[-1] = Range(
                    previous.start, max(previous.end, end), server, "rir"
                )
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
        if len(fields) != 3:
            raise SystemExit(f"{path}: cannot parse {line!r}")
        start, end = parse_number(fields[0]), parse_number(fields[1])
        if end < start:
            raise SystemExit(f"{path}: invalid range {line!r}")
        server = normalize_server(fields[2])
        ranges.append(Range(start, end, server, "override"))
    return ranges


def subtract(ranges: list[Range], low: int, high: int) -> list[Range]:
    """Remove [low, high] from all ranges."""
    result: list[Range] = []
    for item in ranges:
        if item.end < low or item.start > high:
            result.append(item)
            continue
        if item.start < low:
            result.append(Range(item.start, low - 1, item.server, item.source))
        if item.end > high:
            result.append(Range(high + 1, item.end, item.server, item.source))
    return result


def resolve(base: list[Range], overrides: list[Range]) -> list[Range]:
    result = base
    for override in overrides:
        result = subtract(result, override.start, override.end)
        result.append(override)

    result.sort(key=lambda item: (item.start, item.end))
    for previous, current in zip(result, result[1:]):
        if current.start <= previous.end:
            raise SystemExit(
                "overlapping ranges after resolution: "
                f"{previous} and {current}"
            )

    # Collapse adjacent ranges with the same target.
    merged: list[Range] = []
    for item in result:
        if (
            merged
            and merged[-1].end + 1 == item.start
            and merged[-1].server == item.server
        ):
            previous = merged[-1]
            merged[-1] = Range(previous.start, item.end, previous.server, previous.source)
        else:
            merged.append(item)
    return merged


def render(ranges: list[Range]) -> str:
    lines = [
        "# Generated by scripts/generate-as-list.py.",
        "# Sources: data/sources/as-numbers-1.csv, data/sources/as-numbers-2.csv,",
        "# data/asn_overrides. Do not edit by hand.",
        "",
    ]
    for item in sorted(ranges, key=lambda item: (item.end, item.start)):
        lines.append(
            f"{format_number(item.start)}\t{format_number(item.end)}\t{item.server}"
        )
    return "\n".join(lines) + "\n"


def read_list(path: Path) -> list[Range]:
    ranges: list[Range] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) != 3:
            continue
        start, end = parse_number(fields[0]), parse_number(fields[1])
        ranges.append(Range(start, end, fields[2], "list"))
    return ranges


def lookup(ranges: list[Range], asn: int) -> str:
    for item in ranges:
        if item.start <= asn <= item.end:
            return item.server
    return "unknown"


def diff(old: list[Range], new: list[Range]) -> int:
    changes: list[tuple[int, int, str, str]] = []
    run_start = None
    run_old = run_new = ""
    for asn in range(0, 65536):
        before = lookup(old, asn)
        after = lookup(new, asn)
        if before != after:
            if run_start is None:
                run_start = asn
            run_old, run_new = before, after
        elif run_start is not None:
            changes.append((run_start, asn - 1, run_old, run_new))
            run_start = None
    if run_start is not None:
        changes.append((run_start, 65535, run_old, run_new))

    print(f"16-bit ASNs changed: {sum(end - start + 1 for start, end, _, _ in changes)}")
    for start, end, before, after in changes[:100]:
        span = f"{start}" if start == end else f"{start}-{end}"
        print(f"  AS{span}: {before} -> {after}")

    samples = set()
    for item in old + new:
        for asn in (item.start - 1, item.start, item.end, item.end + 1):
            if 65536 <= asn <= 4294967295:
                samples.add(asn)
    generator = random.Random(0)
    samples.update(generator.randrange(65536, 4294967295) for _ in range(2000))

    differences = 0
    shown = 0
    for asn in sorted(samples):
        before = lookup(old, asn)
        after = lookup(new, asn)
        if before != after:
            differences += 1
            if shown < 30:
                print(f"  AS{format_number(asn)}: {before} -> {after}")
                shown += 1
    print(f"32-bit sample changed: {differences} of {len(samples)}")
    return len(changes) + differences


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=root / "data/sources")
    parser.add_argument("--overrides", type=Path, default=root / "data/asn_overrides")
    parser.add_argument("--rir-stats", type=Path, default=root / "data/sources/rir")
    parser.add_argument("--no-rir", action="store_true")
    parser.add_argument("--output", type=Path, default=root / "data/as_del_list")
    parser.add_argument("--diff-against", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    base = read_iana(args.sources / "as-numbers-1.csv", skip_16bit=False)
    base += read_iana(args.sources / "as-numbers-2.csv", skip_16bit=True)
    if not args.no_rir:
        base = resolve(base, read_rir_stats(args.rir_stats))
    overrides = read_overrides(args.overrides)
    ranges = resolve(base, overrides)
    text = render(ranges)

    if args.diff_against and args.diff_against.exists():
        diff(read_list(args.diff_against), ranges)

    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if current != text:
            print(f"{args.output} is out of date; run scripts/update-as-list.sh", file=sys.stderr)
            return 1
        return 0

    args.output.write_text(text, encoding="utf-8")
    print(f"wrote {args.output} ({len(ranges)} ranges)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
