# Basic Vulnerability Scanner (GUI)

This is a minimal, extensible vulnerability scanner with a Tkinter GUI.

Features:
- Basic TCP port scan (common ports)
- Simple HTTP check (status, Server header, <title>)
- Export report as JSON

Usage:

1. Run the GUI:

```bash
python main.py
```

2. Enter a hostname or URL (e.g. `example.com` or `http://example.com`) and click `Start Scan`.
3. Optionally click `Export JSON` to save the last report.

Notes:
- This is a foundational tool for local testing and learning. Do not scan targets you do not have permission to test.
- To extend: add modules under `scanner/` for more checks (TLS, headers, vulnerability DB lookups, etc.).
