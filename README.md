# SentinelScan — Network & Port Scanner

SentinelScan is a small Python command-line tool that checks TCP ports on one hostname or IP address at a time. It resolves DNS, scans common ports by default, shows open ports with service names and basic defensive review hints, and saves a JSON report. It uses standard Python libraries only.

Use it only on systems and networks you own or have permission to assess. This is a TCP reachability checker, not a vulnerability scanner; an open port alone does not indicate a security flaw.

## Run

Open a terminal in this folder and run:

```powershell
python sentinelscan.py 127.0.0.1
```

Scan a specific set or range of ports:

```powershell
python sentinelscan.py 192.168.1.10 --ports 22,80,443
python sentinelscan.py example.com --ports 1-1024 --timeout 0.3 --workers 64
```

Save a report to a chosen path:

```powershell
python sentinelscan.py 127.0.0.1 --ports 1-1024 --output reports/local_scan.json
```

Without `--output`, reports are saved under `reports/` next to the script.

## Options

- `target`: one hostname or IP address; subnet/CIDR scanning is not supported.
- `-p`, `--ports`: comma-separated ports and ranges, such as `22,80,8000-8010`. Defaults to a short list of common ports.
- `--timeout`: per-address connection timeout in seconds (default `0.5`).
- `--workers`: concurrent connection limit from 1 to 256 (default `64`).
- `-o`, `--output`: optional JSON report path.

No third-party packages are required. The scanner makes ordinary TCP connection attempts and does not attempt logins, exploit services, evade monitoring, or modify the target.
