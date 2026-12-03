# SENTINEL X
**See the Threat Before It Strikes.**

SENTINEL X is a lightweight Digital Threat Intelligence Workbench built with Python and Streamlit. It brings URL checks, email phishing indicators, file fingerprinting, and investigation exports into one local dashboard.

## Features
- URL heuristic scanner (HTTPS, shortened links, punycode, IP hosts, suspicious patterns)
- Email text phishing indicator review
- File SHA-256 fingerprint and metadata basics (files are never executed)
- Session investigation history and CSV export
- Downloadable text investigation reports

## Run locally
### Windows PowerShell (inside the SENTINEL-X folder)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

If PowerShell blocks activation, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### WSL / Ubuntu
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

## Important limitations
This release uses transparent local heuristics. It does not query a live threat-intelligence feed, execute uploaded files, or guarantee that a URL/email/file is safe. A LOW result means only that the configured checks found few indicators.

## Project structure
```text
SENTINEL-X/
├── app.py
├── core/
│   ├── __init__.py
│   ├── analyzers.py
│   └── reports.py
├── requirements.txt
└── README.md
```

---
**Developed by Deepak Kumar**
