# Lightweight Python WAF (Web Application Firewall)

A zero-dependency, lightweight Web Application Firewall prototype written in Python 3.13. It inspects incoming text requests and file directories for malicious payloads while protecting against evasion techniques and false positives.

> **Disclaimer:** This project was generated and iteratively audited with the assistance of AI (Google Gemini).

## Features
* **Zero External Dependencies:** Built strictly using Python standard library modules (`re`, `unicodedata`, `urllib.parse`, `itertools`, `collections`, `pathlib`).
* **Input Normalization:** Defeats double URL-encoding, HTML entity masking, zero-width Unicode characters, and inline SQL comments (`/**/`).
* **Allowlist Filtering:** Enforces strict character allowlisting on text inputs with rate-limiting protection.
* **Content-Based Shard Reassembly:** Detects fragmented payloads split across multiple files with randomized names and timestamps using permutation matching and character-frequency (`Counter`) analysis.
* **Zero-Tolerance IP Banning:** Logs security incidents to `security.log` and persists blocked IPs in `banned_ips.txt`.
* **Automated Security Audit (`test_waf.py`):** Includes a self-contained test suite covering both attack vectors and benign edge cases (false-positive checks).

## Quick Start
1. Make sure you have **Python 3.10+** installed.
2. Run the firewall CLI:
   ```bash
   python waf_shield.py
   ```
3. Run the automated security & false-positive test suite:
   ```bash
   python test_waf.py
   ```

## License
MIT License — free to use, modify, and learn from.
