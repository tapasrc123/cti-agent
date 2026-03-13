"""
Custom Jinja2 template filters — registered in api/app.py
"""


def format_number(value) -> str:
    """Format large numbers: 1234567 → 1.2M"""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return str(value)
    if n >= 1_000_000:
        return f"{n/1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n/1_000:.1f}K"
    return str(n)


def severity_badge(severity: str) -> str:
    """Return Bootstrap badge HTML for a severity level."""
    severity = (severity or "UNKNOWN").upper()
    classes = {
        "CRITICAL": "bg-danger",
        "HIGH":     "bg-warning text-dark",
        "MEDIUM":   "bg-info text-dark",
        "LOW":      "bg-success",
        "INFO":     "bg-secondary",
        "UNKNOWN":  "bg-dark border border-secondary",
    }
    cls = classes.get(severity, "bg-secondary")
    return f'<span class="badge {cls}">{severity}</span>'
