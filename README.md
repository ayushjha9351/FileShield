# FileShield — Local-Only Malware Detection Web Application

**FileShield** is a secure, educational, localhost-only malware triage dashboard built with **Python Flask**, **SQLite**, **ClamAV CLI**, **YARA**, and **ReportLab** for **Windows 10/11**.

> **Important Limitation Notice:** FileShield cannot detect every malware family, zero-day threat, or dynamically loaded payload. A `CLEAN` verdict only means no known signatures or suspicious heuristic indicators matched the currently active engines — it does **not** guarantee a file is completely safe. Heuristic YARA matches are indicators for manual review, not definitive proof of malware.

---

## Features

- **Dark Navy Cybersecurity Dashboard** — responsive sidebar layout, scan statistics, drag-and-drop file uploader, scan progress feedback, recent scan table, and dedicated report/history/diagnostics pages.
- **Strict Upload Validation** — enforces allowed extensions (`.exe`, `.dll`, `.pdf`, `.docx`, `.zip`, `.js`, `.py`, `.txt`), configurable size limit (`MAX_UPLOAD_SIZE_MB`), MIME checks, and magic-byte signature verification (detects spoofed extensions such as an `MZ` header disguised as `.pdf`).
- **Safe Archive Inspection (Anti-ZIP-Bomb / Zip Slip)** — inspects ZIP/DOCX central directory metadata read-only; **never extracts archives automatically**. Flags excessive entries, high compression ratios, large uncompressed totals, nested archives, encrypted entries, executable members, and `..` traversal paths.
- **Cryptographic Hashing & Entropy** — computes streaming SHA-256 (primary), SHA-1 & MD5 (legacy reference), file size, and Shannon entropy.
- **Modular Real Scanner Integrations**:
  - **ClamAV CLI (`clamscan`)** — auto-detects Windows install paths and `PATH`; runs safely with argument lists (`shell=False`) and explicit timeouts; gracefully reports missing scanner or errors.
  - **YARA (`yara-python`)** — compiles configurable `.yar` rules from `scanner/rules/`, including educational heuristic rules and a split-hex EICAR detection rule.
  - **VirusTotal (Optional, Hash Lookup Only)** — queries `GET /api/v3/files/{sha256}` *only* when `VIRUSTOTAL_API_KEY` is configured server-side **and** the user explicitly checks the opt-in box. **Never uploads files to VirusTotal.**
- **Explainable Risk Scoring (0–100)** — classifies scans as `CLEAN`, `SUSPICIOUS`, `MALICIOUS`, or `SCAN ERROR` with an itemized breakdown of points contributed by each indicator.
- **SQLite History & Downloadable PDF Reports** — stores scan metadata (parameterized SQL) with search, verdict filters, pagination, and ReportLab PDF exports.
- **Harmless Demo Mode** — test the real scanning pipeline on inert synthetic samples (clean TXT, inert heuristic JS, spoofed-header dummy PDF, nested dummy ZIP) with zero malware.

---

## Project Structure

```text
fileshield/
├── app.py                   # Flask app factory, security headers, CSRF, routes & API
├── config.py                # Environment-driven configuration & localhost guard
├── requirements.txt         # Python dependencies
├── .env.example             # Sample configuration template
├── README.md                # Windows installation, usage, and EICAR verification guide
├── scanner/
│   ├── __init__.py
│   ├── validators.py        # Extension, MIME, magic bytes, sanitization, safe ZIP inspection
│   ├── hasher.py            # SHA-256/SHA-1/MD5 hashing & Shannon entropy
│   ├── clamav_scanner.py    # Local ClamAV CLI subprocess wrapper
│   ├── yara_scanner.py      # YARA rule compiler & timeout-protected scanner
│   ├── virustotal.py        # Opt-in SHA-256 hash-lookup-only client
│   ├── classifier.py        # Explainable risk score & verdict engine
│   ├── orchestrator.py      # Isolated temp storage, engine pipeline, cleanup & DB save
│   ├── demo_samples.py      # Inert synthetic test files for safe Demo Mode
│   ├── pdf_report.py        # Downloadable PDF report generator (ReportLab)
│   ├── db.py                # SQLite schema & parameterized CRUD operations
│   └── rules/
│       ├── eicar_educational.yar
│       ├── suspicious_scripts.yar
│       ├── pe_heuristics.yar
│       └── document_archive_heuristics.yar
├── templates/               # Jinja2 HTML templates (dark navy theme)
├── static/
│   ├── css/styles.css       # Responsive CSS (no inline styles; strict CSP)
│   └── js/app.js            # Drag-and-drop uploader & UI controller (no inline scripts)
├── uploads/                 # Ephemeral isolated `.scanbin` storage (outside static/, auto-deleted)
├── reports/                 # Generated PDF reports
├── database/                # SQLite database & rotating log file
└── tests/                   # Automated pytest unit & integration tests
```

---

## Security Architecture

- **Localhost Only:** Flask binds strictly to `127.0.0.1` and refuses non-loopback hosts in `config.py`.
- **No Execution:** Uploaded files are written to an isolated random subdirectory inside `uploads/` with a neutral `.scanbin` extension, scanned statically, and **deleted automatically** in a `finally:` block after scanning.
- **No Shell Injection:** Subprocess calls (`clamscan`) use explicit argument lists with `shell=False` and timeouts.
- **No Path Traversal / Filename Injection:** Original filenames are stripped of directories/control chars for display only and never used for filesystem paths. All report/upload path operations verify `is_relative_to(...)`.
- **Web Hardening:** Strict Content Security Policy (zero inline JS/CSS), CSRF token checks on every `POST` route, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and parameterized SQLite queries.
- **Privacy Guarantee:** Secrets (`VIRUSTOTAL_API_KEY`, `FILESHIELD_SECRET_KEY`) remain strictly server-side. VirusTotal receives SHA-256 hashes *only* when opted in; checking a hash discloses to VirusTotal that someone queried that hash.

---

## Dependencies Explained

| Package | Purpose |
| --- | --- |
| `Flask` | Lightweight Python web framework powering routes, templates, sessions, and upload handling. |
| `python-dotenv` | Loads local configuration and optional API keys from `.env` without hardcoding secrets. |
| `yara-python` | Python bindings for libyara to compile and match local `.yar` heuristic/signature rules. |
| `requests` | HTTP client used strictly for optional VirusTotal `GET` SHA-256 hash lookups (never uploads). |
| `reportlab` | Generates downloadable PDF scan reports directly from Python. |
| `pytest` | Automated unit and integration testing framework. |
| **ClamAV** *(external)* | Optional open-source antivirus CLI (`clamscan.exe`) for known malware signature matching. |

---

## Windows 10/11 Installation & Setup (PowerShell)

Open the `fileshield` folder in **VS Code** or **Google Antigravity**, open a **PowerShell** terminal, and run:

### 1. Create and activate a virtual environment
```powershell
cd C:\Users\jha92\.gemini\antigravity\scratch\fileshield
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```
*(If PowerShell blocks activation scripts, run once: `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`)*

### 2. Install Python dependencies
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Configure local environment variables
```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
```
Open `.env` and paste the generated value into `FILESHIELD_SECRET_KEY`.
Optionally add `VIRUSTOTAL_API_KEY` if you want opt-in hash-only reputation lookups.

### 4. (Optional but recommended) Install ClamAV for Windows
1. Download the official Windows installer from [https://www.clamav.net/downloads](https://www.clamav.net/downloads).
2. Install to the default folder (`C:\Program Files\ClamAV\`).
3. Configure `freshclam.conf` inside `C:\Program Files\ClamAV\` (copy from `conf_examples\freshclam.conf.sample` and comment out the `Example` line).
4. Download virus signature definitions:
   ```powershell
   & "C:\Program Files\ClamAV\freshclam.exe"
   ```
5. FileShield auto-detects `C:\Program Files\ClamAV\clamscan.exe`. If installed elsewhere, set `CLAMAV_PATH` in `.env`.

### 5. Run automated tests
```powershell
pytest -v
```

### 6. Start FileShield locally
```powershell
python app.py
```
Open your browser and visit: **http://127.0.0.1:5000**

---

## Safely Verifying Detection With the EICAR Test File

Do **not** download or handle real malware. Use the harmless industry-standard **EICAR test file** (68 ASCII bytes) or FileShield's built-in **Demo Mode**.

> **Note about Windows Defender:** Real-time protection on Windows 10/11 will typically intercept and quarantine any file containing the EICAR string as soon as it touches disk. That is normal behavior and proves Windows Defender is working!

To test FileShield with EICAR safely:
1. If using a dedicated test folder excluded from Windows Defender real-time scanning (for educational lab testing only — remove the exclusion afterward!), create a `.txt` file containing the official 68-byte string from [https://www.eicar.org/download-anti-malware-testfile/](https://www.eicar.org/download-anti-malware-testfile/).
2. Upload that `eicar.txt` file through FileShield's dashboard.
3. Expected result:
   - **With YARA enabled:** Matches `EICAR_Standard_Test_File` -> verdict **`MALICIOUS`** (risk score ≥ 80).
   - **With ClamAV installed & updated:** Matches `Win.Test.EICAR_HDB-1` -> verdict **`MALICIOUS`**.
   - **Temporary upload deleted** immediately from `uploads/`.
4. Delete the test `eicar.txt` file and remove any temporary lab exclusion afterward.

Alternatively, you can verify validation, spoofing detection, safe archive inspection, and YARA heuristic matching anytime with zero endpoint-protection alerts using **Safe Demo Mode** right on the dashboard.
