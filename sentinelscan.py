"""SentinelScan: a small TCP port scanner for one authorized host at a time."""
from __future__ import annotations

import argparse
import sys
import time

from reporter import create_report
from scanner import assess_risk, identify_service, resolve_target, scan_ports


DEFAULT_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379,
    8080, 8443, 27017,
]


def parse_port_spec(value: str) -> list[int]:
    """Parse comma-separated ports and ranges such as 22,80,8000-8010."""
    ports: set[int] = set()
    try:
        for part in value.split(","):
            part = part.strip()
            if not part:
                raise ValueError
            if "-" in part:
                bounds = part.split("-")
                if len(bounds) != 2:
                    raise ValueError
                start, end = map(int, bounds)
                if start > end:
                    raise ValueError
                ports.update(range(start, end + 1))
            else:
                ports.add(int(part))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("use ports like 22,80,8000-8010") from exc
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise argparse.ArgumentTypeError("ports must be between 1 and 65535")
    return sorted(ports)


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a whole number") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def main() -> int:
    parser = argparse.ArgumentParser(
        description="SentinelScan: check TCP ports on one host you own or are authorized to assess."
    )
    parser.add_argument("target", help="One hostname or IP address (no CIDR ranges).")
    parser.add_argument("-p", "--ports", type=parse_port_spec, default=DEFAULT_PORTS,
                        help="Ports to check, e.g. 22,80,443 or 1-1024 (default: common ports).")
    parser.add_argument("--timeout", type=positive_float, default=0.5,
                        help="Connect timeout in seconds per address (default: 0.5).")
    parser.add_argument("--workers", type=positive_int, default=64,
                        help="Concurrent connection limit, 1-256 (default: 64).")
    parser.add_argument("-o", "--output", help="Optional JSON report path.")
    args = parser.parse_args()
    if args.workers > 256:
        parser.error("--workers cannot exceed 256")

    try:
        resolved = resolve_target(args.target)
    except ValueError as exc:
        parser.error(str(exc))
    addresses = [sockaddr[0] for _family, sockaddr in resolved]

    print("=" * 58)
    print("SENTINELSCAN | TCP NETWORK & PORT SCANNER")
    print("=" * 58)
    print(f"Target: {args.target}")
    print(f"Resolved: {', '.join(addresses)}")
    print(f"TCP ports: {len(args.ports)} | timeout: {args.timeout}s | workers: {args.workers}")
    print("Scan started…\n")

    started = time.monotonic()
    try:
        open_ports = scan_ports(resolved, args.ports, workers=args.workers, timeout=args.timeout)
    except KeyboardInterrupt:
        print("\nScan cancelled.", file=sys.stderr)
        return 130
    duration = time.monotonic() - started

    results = []
    if not open_ports:
        print("No open TCP ports found in the selected ports.")
    else:
        print(f"{'PORT':<8} {'SERVICE':<20} {'RISK':<8} REVIEW NOTE")
        print("-" * 78)
        for item in open_ports:
            port = item["port"]
            service = identify_service(port)
            risk, note = assess_risk(port)
            result = {**item, "service": service, "risk": risk, "review_note": note}
            results.append(result)
            print(f"{port:<8} {service:<20} {risk:<8} {note}")

    report = create_report(args.target, addresses, results, len(args.ports), duration, args.output)
    print(f"\nCompleted in {duration:.2f}s. JSON report: {report}")
    print("A reachable port is not by itself proof of a vulnerability.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
