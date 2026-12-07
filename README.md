# MageScan

A lightweight, multi-threaded passive scanner to detect **Mage-OS** and **Magento** versions via the `/magento_version` endpoint and map them against known critical CVEs (including *BlockStrap*, *StyleSmuggler*, *PolyShell*, and *SessionReaper*).

## Features
- **Passive Detection:** Checks `/magento_version` with soft-404 filtering to prevent false positives.
- **CVE Mapping:** Identifies potential exposure to major 2025–2026 Adobe/Magento & Mage-OS vulnerabilities.
- **Clean Output:** Minimalist ANSI terminal colors with silent error and interrupt (`Ctrl+C`) handling.
- **Fast Execution:** Built-in concurrent scanning using `ThreadPoolExecutor`.

## Installation & Usage

1. Install the required dependency:
```bash
pip install requests
```

2. Add your target domains or URLs to `urls.txt` (one per line):
```text
example.com
https://example.org
```

3. Run the scanner:
```bash
python3 recon.py
```

## Disclaimer
This tool is intended for authorized security auditing and passive reconnaissance only. 

---
by **WL** ([https://github.com/williamlaurent](https://github.com/williamlaurent)) — *Free to recode or upgrade as needed.*
