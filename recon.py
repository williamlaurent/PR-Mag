import concurrent.futures
import os
import re
import signal
import sys
from urllib.parse import urlparse
import requests
import urllib3

# Suppress SSL warnings and handle Ctrl+C silently
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
signal.signal(signal.SIGINT, lambda sig, frame: os._exit(0))

INPUT_FILE = "urls.txt"
TIMEOUT = 10
MAX_WORKERS = 15

HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; PassiveVersionAudit/1.0)"}

# Minimalist ANSI Colors
C_RESET = "\033[0m"
C_DIM = "\033[2m"
C_BOLD = "\033[1m"
C_CYAN = "\033[36m"
C_GREEN = "\033[32m"
C_YELLOW = "\033[33m"
C_RED = "\033[31m"

BANNER = f"""{C_CYAN}{C_BOLD}
  __  __                    ____                  

 |  \/  | __ _  __ _  ___  / ___|  ___ __ _ _ __  
 | |\/| |/ _` |/ _` |/ _ \ \___ \ / __/ _` | '_ \ 
 | |  | | (_| | (_| |  __/  ___) | (_| (_| | | | |
 |_|  |_|\__,_|\__, |\___| |____/ \___\__,_|_| |_|
               |___/  {C_RESET}{C_DIM}Passive /magento_version Audit{C_RESET}
  {C_DIM}by WL (https://github.com/williamlaurent)
  Free to recode or upgrade as needed.{C_RESET}
"""


def normalize_url(raw_url: str) -> str:
  raw_url = raw_url.strip()
  if not raw_url:
    return ""
  if not raw_url.startswith(("http://", "https://")):
    raw_url = "https://" + raw_url
  parsed = urlparse(raw_url)
  if not parsed.netloc:
    return ""
  return f"{parsed.scheme}://{parsed.netloc}/magento_version"


def parse_version_tuple(version_str: str) -> tuple:
  clean = re.sub(r"[^0-9.]", ".", version_str)
  parts = [int(p) for p in clean.split(".") if p.isdigit()]
  while len(parts) < 4:
    parts.append(0)
  return tuple(parts[:4])


def check_cves(banner: str) -> list[tuple[str, str]]:
  """Returns list of tuples: (severity_color, cve_description)"""
  cves = []
  banner_lower = banner.lower()

  # 1. Mage-OS Detection
  if "mage-os" in banner_lower:
    match = re.search(r"mage-os/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", banner_lower)
    if not match:
      return [(C_YELLOW, "Unrecognized Mage-OS version format")]

    ver = parse_version_tuple(match.group(1))

    if ver < (3, 5, 0, 0):
      cves.append((
          C_RED,
          "CVE-2026-75650 (StyleSmuggler - Critical RCE CVSS 10.0) & APSB26-138",
      ))
    if ver < (3, 6, 0, 0):
      cves.append(
          (C_RED, "CVE-2026-103849 (BlockStrap - Critical RCE CVSS 10.0)")
      )
      cves.append((C_RED, "CVE-2026-92909 (Auth Bypass / RCE CVSS 9.8)"))
    if ver < (3, 4, 0, 0):
      cves.append((
          C_RED,
          "CVE-2026-48356 (APSB26-73 File Upload RCE) & CVE-2025-54236"
          " (SessionReaper)",
      ))

    if ver == (3, 6, 0, 0):
      cves.append((
          C_YELLOW,
          "No new RCE CVEs (EOS since Oct 2026; RMA upload hardening fixed in"
          " 4.1.0)",
      ))
    elif ver >= (4, 1, 0, 0):
      cves.append((C_GREEN, "No known public CVEs affecting this release"))

    return (
        cves if cves else [(C_YELLOW, "Manual patch verification recommended")]
    )

  # 2. Magento (Open Source / Commerce / Enterprise) Detection
  if "magento" in banner_lower:
    match = re.search(
        r"magento/([0-9]+\.[0-9]+\.[0-9]+(?:-p[0-9]+)?)", banner_lower
    )
    if not match:
      return [(C_YELLOW, "Unrecognized Magento version format")]

    ver = parse_version_tuple(match.group(1))

    # Isolated patches (Sep/Oct 2026) do not alter the /magento_version banner
    cves.append((
        C_YELLOW,
        "CVE-2026-103849 (BlockStrap - CVSS 10.0) [If Oct 2026 isolated patch"
        " APSB26-153 unapplied]",
    ))
    cves.append((
        C_YELLOW,
        "CVE-2026-75650 (StyleSmuggler - CVSS 10.0) [If Sep 2026 hotfix"
        " APSB26-146 unapplied]",
    ))

    if ver <= (2, 4, 9, 0):
      cves.append((
          C_YELLOW,
          "CVE-2026-48356 (APSB26-73 - CVSS 9.3) [If Jul 2026 patch unapplied]",
      ))
    if ver < (2, 4, 8, 3):
      cves.append((
          C_RED,
          "CVE-2025-54236 (SessionReaper - CVSS 9.1) & APSB25-94 (PolyShell)",
      ))
    if ver < (2, 4, 7, 5):
      cves.append((C_RED, "APSB25-26 (CVE-2025-27190, CVE-2025-27191)"))
    if ver < (2, 4, 6, 0):
      cves.append(
          (C_RED, "EOL / Unsupported (Vulnerable to multiple legacy RCE/SQLi)")
      )

    return cves

  return []


def scan_target(raw_url: str) -> dict | None:
  target_url = normalize_url(raw_url)
  if not target_url:
    return None

  try:
    resp = requests.get(
        target_url, headers=HEADERS, timeout=TIMEOUT, verify=False
    )
    if resp.status_code == 200:
      text = resp.text.strip()
      if len(text) < 100 and ("Magento/" in text or "Mage-OS" in text):
        cves = check_cves(text)
        if cves:
          return {"url": target_url, "banner": text, "cves": cves}
  except Exception:
    pass

  return None


def main():
  try:
    if not os.path.exists(INPUT_FILE):
      return
    with open(INPUT_FILE, "r", encoding="utf-8") as f:
      urls = [line.strip() for line in f if line.strip()]
    if not urls:
      return

    print(BANNER)
    print(f"{C_DIM}[*] Scanning {len(urls)} target(s)...{C_RESET}\n")

    found_count = 0
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:
      futures = [executor.submit(scan_target, u) for u in urls]
      for future in concurrent.futures.as_completed(futures):
        res = future.result()
        if res:
          found_count += 1
          print(f"{C_BOLD}{C_CYAN}[+] {res['url']}{C_RESET}")
          print(
              f"    {C_DIM}Version :{C_RESET} {C_BOLD}{res['banner']}{C_RESET}"
          )
          print(f"    {C_DIM}Status  :{C_RESET}")
          for color, desc in res["cves"]:
            print(f"      {color}• {desc}{C_RESET}")
          print()

    print(
        f"{C_DIM}[*] Done. {found_count} exposed endpoint(s) found.{C_RESET}"
    )

  except Exception:
    pass


if __name__ == "__main__":
  try:
    main()
  except BaseException:
    pass
