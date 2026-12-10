from __future__ import annotations

from typing import Any

from security_analyzer.ai.explainer import redact_sensitive_text


def summarize_type_check(raw_type_check: Any) -> dict[str, Any]:
    """Create a small, redacted type-check summary for Security Assistant context."""
    if not isinstance(raw_type_check, dict):
        raw_type_check = {}
    raw_issues = raw_type_check.get("issues", [])
    if not isinstance(raw_issues, list):
        raw_issues = []

    issues: list[dict[str, Any]] = []
    for issue in raw_issues[:3]:
        if not isinstance(issue, dict):
            continue
        try:
            line_number = int(issue.get("line_number", 0) or 0)
        except (TypeError, ValueError):
            line_number = 0
        issues.append(
            {
                "line": line_number,
                "level": str(issue.get("severity", ""))[:12].upper(),
                "code": str(issue.get("code", ""))[:24],
                "message": redact_sensitive_text(issue.get("message", ""))[:160],
            }
        )

    return {
        "status": str(raw_type_check.get("status", "not_requested"))[:24],
        "error_count": int(raw_type_check.get("error_count", 0) or 0),
        "warning_count": int(raw_type_check.get("warning_count", 0) or 0),
        "issues": issues,
    }
