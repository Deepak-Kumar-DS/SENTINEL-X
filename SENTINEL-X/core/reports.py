from datetime import datetime

def make_report(kind, target, result):
    lines = [
        "SENTINEL X | INVESTIGATION REPORT",
        "=" * 42,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Investigation type: {kind}",
        f"Target: {target}",
        f"Risk: {result['risk']} ({result['score']}/100)",
        "",
        "SUMMARY",
        result["summary"],
        "",
        "FINDINGS",
    ]
    lines.extend(f"- {item}" for item in result["findings"])
    lines += ["", "Note: Local heuristic output only. Validate findings with trusted security tools.", "", "Developed by Deepak Kumar"]
    return "\n".join(lines).encode("utf-8")
