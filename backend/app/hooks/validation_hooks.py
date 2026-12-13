"""Validation hooks. The owner has a separate validation design; these stay empty (plan section 4)."""


def after_extraction(report_id: str, findings: list) -> None:
    """Hook 1: called once findings are stored. Intentionally empty."""


def after_conversion(report_id: str, converted: list) -> None:
    """Hook 2: called after SIEM conversion (Part 4+). Intentionally empty."""
