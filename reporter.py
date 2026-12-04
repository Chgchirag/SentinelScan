"""JSON report writer for SentinelScan."""
import json
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent


def create_report(target: str, addresses: list[str], results: list[dict], scanned_ports: int,
                  duration_seconds: float, output: str | None = None) -> Path:
    report = {
        "tool": "SentinelScan",
        "scan_time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target,
        "resolved_addresses": addresses,
        "protocol": "TCP connect scan",
        "ports_scanned": scanned_ports,
        "duration_seconds": round(duration_seconds, 3),
        "open_ports": results,
        "scope_note": "A reachable TCP port is not by itself proof of a vulnerability.",
    }
    if output:
        path = Path(output).expanduser().resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
    else:
        directory = PROJECT_DIR / "reports"
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("scan_%Y%m%d_%H%M%S_%f")
        path = directory / f"{stamp}.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path
