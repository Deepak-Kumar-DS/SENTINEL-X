import re
from urllib.parse import urlparse
import hashlib

URL_SHORTENERS = {"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy"}
SUSPICIOUS_TLDS = {".zip",".mov",".click",".top",".xyz"}

def risk_label(score):
    if score >= 75: return "CRITICAL"
    if score >= 50: return "HIGH"
    if score >= 25: return "MEDIUM"
    return "LOW"

def analyze_url(value):
    findings, score = [], 0
    value = (value or "").strip()
    if not value:
        return {"score": 0, "risk": "LOW", "summary": "Enter a URL to begin analysis.", "findings": ["No URL supplied."]}
    candidate = value if "://" in value else "http://" + value
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if not host:
        return {"score": 20, "risk": "LOW", "summary": "The input could not be parsed as a normal URL.", "findings": ["Check the URL format."]}
    if parsed.scheme != "https":
        score += 15; findings.append("URL does not use HTTPS.")
    if "@" in parsed.netloc:
        score += 25; findings.append("Contains an @ symbol in the network location, which can disguise the destination.")
    if host in URL_SHORTENERS:
        score += 20; findings.append("Uses a known URL-shortening domain.")
    if host.startswith("xn--") or ".xn--" in host:
        score += 20; findings.append("Internationalized/punycode hostname detected; verify the spelling carefully.")
    if re.search(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        score += 15; findings.append("Uses an IP address instead of a recognizable domain.")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 15; findings.append("Uses a TLD sometimes seen in disposable or deceptive links.")
    if len(value) > 120:
        score += 10; findings.append("Unusually long URL.")
    if sum(x in value for x in ["login","verify","password","wallet","update","secure"]) >= 2:
        score += 15; findings.append("Several sensitive-action keywords appear in the URL.")
    score = min(score, 100)
    if not findings: findings.append("No configured URL warning patterns were detected.")
    return {"score": score, "risk": risk_label(score), "summary": f"Local heuristic assessment for host: {host}. This is a signal, not a reputation verdict.", "findings": findings}

def analyze_email(text):
    text = text or ""
    low = text.lower()
    score, findings = 0, []
    patterns = [
        (r"\b(urgent|immediately|within 24 hours|final warning)\b", 15, "Urgency or pressure language detected."),
        (r"\b(verify your account|confirm your password|reset your password)\b", 20, "Requests account or password verification."),
        (r"\b(gift card|wire transfer|crypto payment|payment required)\b", 20, "Unusual payment wording detected."),
        (r"\b(click here|open attachment|download now)\b", 10, "Prompts the reader to click or download."),
        (r"\b(suspended|locked|unusual activity)\b", 10, "Account-threat language detected.")
    ]
    for pattern, points, label in patterns:
        if re.search(pattern, low):
            score += points; findings.append(label)
    links = re.findall(r"https?://\S+", text)
    if links:
        score += min(20, 5 * len(links)); findings.append(f"Contains {len(links)} link(s); inspect destinations independently.")
    if not text.strip():
        findings.append("No email content supplied.")
    if not findings: findings.append("No configured phishing language patterns were detected.")
    score = min(score, 100)
    return {"score": score, "risk": risk_label(score), "summary": "Email text was checked against a small set of common social-engineering indicators.", "findings": findings}

def analyze_file(data, filename):
    sha256 = hashlib.sha256(data).hexdigest()
    findings = [f"File name: {filename}", f"Size: {len(data):,} bytes", f"SHA-256: {sha256}"]
    ext = filename.lower().rsplit(".",1)[-1] if "." in filename else ""
    score = 0
    risky = {"exe","dll","scr","bat","cmd","ps1","vbs","js","msi","apk"}
    if ext in risky:
        score += 20; findings.append(f"Executable or script-like extension detected: .{ext}")
    if len(data) == 0:
        findings.append("File is empty.")
    summary = "File fingerprint generated. The file was not executed and no malware verdict is implied."
    return {"score": score, "risk": risk_label(score), "summary": summary, "findings": findings}
