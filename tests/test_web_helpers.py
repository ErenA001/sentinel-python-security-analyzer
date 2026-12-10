from security_analyzer.web_helpers import summarize_type_check


def test_summarize_type_check_uses_mypy_adapter_field_names():
    result = summarize_type_check(
        {
            "status": "completed",
            "error_count": 1,
            "warning_count": 0,
            "issues": [
                {
                    "file_path": "typed.py",
                    "line_number": 14,
                    "column": 3,
                    "severity": "error",
                    "message": "Incompatible types in assignment",
                    "code": "assignment",
                }
            ],
        }
    )
    assert result["issues"] == [
        {
            "line": 14,
            "level": "ERROR",
            "code": "assignment",
            "message": "Incompatible types in assignment",
        }
    ]


def test_summarize_type_check_redacts_secret_like_diagnostic_messages():
    result = summarize_type_check(
        {
            "issues": [
                {
                    "line_number": 3,
                    "severity": "error",
                    "code": "assignment",
                    "message": 'password="this-is-a-secret-value"',
                }
            ]
        }
    )
    assert "this-is-a-secret-value" not in result["issues"][0]["message"]
    assert "[REDACTED]" in result["issues"][0]["message"]


def test_summarize_type_check_handles_missing_or_invalid_issue_lists():
    assert summarize_type_check(None)["issues"] == []
    assert summarize_type_check({"issues": "invalid"})["issues"] == []
